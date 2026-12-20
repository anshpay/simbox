"""CLI registration and handler for ``simbox dev``."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    optional_cli_path,
    parse_int_arg,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
    resolve_native_device_arg,
    resolve_timeout_arg,
    strip_leading_double_dash,
)
from simbox.cli.formatting import format_dev_projects, format_dev_status
from simbox.errors import SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig

_FLAG_DEFAULT = object()
_print_json = print_json
_print_output = print_output
_require_path = require_cli_path
_optional_path = optional_cli_path
_parse_int_arg = parse_int_arg
_strip_leading_double_dash = strip_leading_double_dash
_resolve_attr = resolve_attr


class _UnsupportedFlutterMode(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        parser.error(
            f"{option_string} is unsupported. Use 'simbox dev flutter build --simulator' "
            "for a debug (JIT) app on x86Sim. Omit --simulator for a release device IPA. "
            "Use a physical iPhone for performance profiling."
        )


def register_dev_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    dev_p = subparsers.add_parser(
        "dev",
        help="Build, test, debug, and ship Apple apps.",
    )
    dev_sub = dev_p.add_subparsers(dest="dev_cmd", required=True)

    dev_sub.add_parser(
        "status", parents=[json_parent], help="Inspect Swift, xtool, iOS SDK, CocoaPods, & tools."
    )

    dev_su = dev_sub.add_parser(
        "setup", parents=[json_parent], help="Install or repair Mac-free Apple dev toolchain."
    )
    dev_su.set_defaults(apple_notice=True)
    dev_su.add_argument(
        "step",
        nargs="?",
        default="all",
        choices=(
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
        ),
        help="Toolchain component to install (default: all). Metal requires x86sim v0.13.3+.",
    )
    dev_su.add_argument(
        "--mode",
        choices=("full", "no-xcode"),
        default=None,
        help="full: SDK from Xcode.xip; no-xcode: work without Xcode.",
    )
    dev_su.add_argument("--xip", default=None, help="Path to user-supplied Xcode.xip.")
    dev_su.add_argument(
        "--ipsw",
        nargs="?",
        const="",
        default=None,
        help=(
            "No-Xcode mode: fetch Apple iOS IPSW sysroot (omit value for latest or pass build ID)."
        ),
    )
    dev_su.add_argument(
        "--device",
        default=None,
        help="No-Xcode mode: device model for --ipsw (e.g. 'iPhone18,2').",
    )
    dev_su.add_argument("--bg", action="store_true", help="Run setup in the background.")
    dev_su.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 1800)."
    )

    dev_nw = dev_sub.add_parser(
        "new", parents=[json_parent], help="Scaffold a new SwiftUI Apple app project on Linux."
    )
    dev_nw.add_argument("name", help="Project name.")
    dev_nw.add_argument("--parent", default=None, help="Parent directory.")

    dev_bd = dev_sub.add_parser(
        "build", parents=[json_parent], help="Build SwiftUI/Xcode/RN/Expo app on Linux."
    )
    dev_bd.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_bd.add_argument("--device", default=None, help="Target simulator device name.")
    dev_bd.add_argument(
        "--platform",
        choices=("ios", "tvos", "watchos", "xros", "visionos"),
        default=None,
        help="Target platform.",
    )
    dev_bd.add_argument("--release", action="store_true", help="Release build configuration.")
    dev_bd.add_argument(
        "--timeout", type=float, default=None, help="Build timeout seconds (default: 1800)."
    )

    dev_rn = dev_sub.add_parser(
        "run", parents=[json_parent], help="Build, install, and launch app on simulator."
    )
    dev_rn.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_rn.add_argument("--device", default=None, help="Target simulator device name.")
    dev_rn.add_argument("--start", action="store_true", help="Boot simulator if stopped.")
    dev_rn.add_argument("--release", action="store_true", help="Release build configuration.")
    dev_rn.add_argument("--no-build", action="store_true", help="Skip rebuild and reuse last .app.")
    dev_rn.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 1800)."
    )

    dev_ts = dev_sub.add_parser(
        "test", parents=[json_parent], help="Run app smoke test or XCTest / Swift Testing suite."
    )
    dev_ts.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_ts.add_argument("--device", default=None, help="Target simulator device name.")
    dev_ts.add_argument("--start", action="store_true", help="Boot simulator if stopped.")
    dev_ts.add_argument("--xctest", action="store_true", help="Run XCTest / Swift Testing tests.")
    dev_ts.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 1800)."
    )

    dev_xt = dev_sub.add_parser(
        "xctest", parents=[json_parent], help="Run XCTest / XCUITest bundles on a simulator."
    )
    dev_xt.add_argument("device", help="Booted device name.")
    dev_xt.add_argument("--spm", default=None, help="SwiftPM package directory.")
    dev_xt.add_argument("--xctestrun", default=None, help="Path to .xctestrun file.")
    dev_xt.add_argument("--app", default=None, help="Path to target .app bundle.")
    dev_xt.add_argument("--test-bundle", default=None, help="Path to .xctest bundle.")
    dev_xt.add_argument("--only-testing", default=None, help="Filter to specific test identifier.")
    dev_xt.add_argument("--json-out", default=None, help="Write detailed JSON report to file.")
    dev_xt.add_argument("--junit-out", default=None, help="Write JUnit XML report to file.")
    dev_xt.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 1800)."
    )

    dev_cv = dev_sub.add_parser(
        "convert", parents=[json_parent], help="Convert an .xcodeproj into a Linux xtool package."
    )
    dev_cv.add_argument("xcodeproj", help="Path to App.xcodeproj.")
    dev_cv.add_argument("--target", default=None, help="Xcode target name.")
    dev_cv.add_argument("--out", default=None, help="Output directory.")
    dev_cv.add_argument("--bundle-id", default=None, help="Override bundle identifier.")

    dev_mt = dev_sub.add_parser(
        "metro", parents=[json_parent], help="Start or stop Metro bundler for RN/Expo Fast Refresh."
    )
    dev_mt.add_argument("project_dir", nargs="?", default=None, help="RN/Expo project directory.")
    dev_mt.add_argument("--stop", action="store_true", help="Stop running Metro server.")

    dev_sub.add_parser(
        "reload", parents=[json_parent], help="Trigger instant JS reload on Metro-connected apps."
    )

    dev_sh = dev_sub.add_parser(
        "ship",
        parents=[json_parent],
        help="Build, sign, validate, and optionally upload iOS/macOS releases on Linux.",
    )
    dev_sh.set_defaults(apple_notice=True)
    dev_sh.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_sh.add_argument("--upload", action="store_true", help="Upload signed IPA to TestFlight.")
    dev_sh.add_argument("--simulator", action="store_true", help="Build simulator bundle instead.")
    dev_sh.add_argument("--mac", action="store_true", help="Ship macOS .app (ship-mac).")
    dev_sh.add_argument("--notarize", action="store_true", help="Notarize & staple macOS .app.")
    dev_sh.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 1800)."
    )

    # dev device (USB / RSD / Tailscale real iPhone deploy, LLDB, crash symbolication)
    dev_dv = dev_sub.add_parser(
        "device",
        help="Deploy, debug (LLDB), pair, or symbolicate crashes on a real iPhone (USB/tailnet).",
    )
    dev_dv_sub = dev_dv.add_subparsers(dest="dev_device_cmd", required=True)

    dev_dv_dep = dev_dv_sub.add_parser(
        "deploy",
        parents=[json_parent],
        help="Build, sign, install, launch, or attach LLDB on a real iPhone.",
    )
    dev_dv_dep.set_defaults(apple_notice=True)
    dev_dv_dep.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_dv_dep.add_argument(
        "--lldb", action="store_true", help="Attach LLDB after USB install & launch."
    )
    dev_dv_dep.add_argument(
        "--attach", action="store_true", help="Attach LLDB to an app already on the iPhone."
    )
    dev_dv_dep.add_argument(
        "--sudo",
        dest="use_sudo",
        action="store_true",
        help="Use kernel tunnel (sudo) with --lldb/--attach.",
    )
    dev_dv_dep.add_argument("--network", action="store_true", help="Deploy over local Wi-Fi.")
    dev_dv_dep.add_argument("-u", "--udid", default=None, help="Target iPhone UDID.")
    dev_dv_dep.add_argument(
        "--rsd",
        nargs=3,
        metavar=("HOST", "PORT", "PACKAGE"),
        default=None,
        help="Install and launch signed .app/.ipa through an RSD address.",
    )
    dev_dv_dep.add_argument(
        "--over-tailnet",
        nargs=2,
        metavar=("HOST", "PACKAGE"),
        default=None,
        help="Install and launch signed .app/.ipa over Tailscale (iOS 27).",
    )
    dev_dv_dep.add_argument(
        "--console",
        nargs="?",
        const=_FLAG_DEFAULT,
        default=None,
        help="With --rsd/--over-tailnet: stream console output for SECONDS (default 20).",
    )
    dev_dv_dep.add_argument(
        "--symbolicate",
        nargs="?",
        const=_FLAG_DEFAULT,
        default=None,
        help="With --rsd/--over-tailnet: pull and symbolicate crash reports (optional output DIR).",
    )
    dev_dv_dep.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 1800)."
    )

    dev_dv_sym = dev_dv_sub.add_parser(
        "symbolicate",
        parents=[json_parent],
        help="Symbolicate an iOS .ips crash report against local Mach-O files.",
    )
    dev_dv_sym.add_argument("report", help="Path to .ips crash report.")
    dev_dv_sym.add_argument(
        "--binary",
        action="append",
        default=[],
        help="Mach-O binary (thin or fat) to resolve frames against (repeatable).",
    )
    dev_dv_sym.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 60)."
    )

    dev_dv_tp = dev_dv_sub.add_parser(
        "tailnet-pair",
        parents=[json_parent],
        help="One-time USB RemotePairing setup for Tailscale deploys.",
    )
    dev_dv_tp.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 180)."
    )

    dev_dv_tn = dev_dv_sub.add_parser(
        "tailnet",
        parents=[json_parent],
        help="Open and hold a RemotePairing tunnel to an iPhone at HOST.",
    )
    dev_dv_tn.add_argument("host", help="iPhone Tailscale IP or MagicDNS hostname.")
    dev_dv_tn.add_argument("--port", type=int, default=None, help="RemotePairing port.")
    dev_dv_tn.add_argument("--hold", type=int, default=None, help="Seconds to hold tunnel.")
    dev_dv_tn.add_argument("-u", "--udid", default=None, help="Target iPhone UDID.")
    dev_dv_tn.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 3660)."
    )

    dev_dv_ls = dev_dv_sub.add_parser(
        "lldb-shadow",
        parents=[json_parent],
        help="Print Swift-expression lldb and iPhoneOS SDK path.",
    )
    dev_dv_ls.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 30)."
    )

    maui = dev_sub.add_parser("maui", help="Build and run .NET MAUI apps on iOS simulators.")
    maui_sub = maui.add_subparsers(dest="maui_cmd", required=True)
    for action, help_text in (
        ("setup", "Install .NET and the MAUI iOS workload in x86Sim's private SDK."),
        ("build", "Build a .NET MAUI app for the arm64 iOS simulator."),
        ("run", "Build, install and launch a .NET MAUI app."),
        ("test", "Launch a .NET MAUI app and check that it stays running."),
    ):
        command = maui_sub.add_parser(action, parents=[json_parent], help=help_text)
        command.add_argument("--timeout", type=float, help="Timeout in seconds (default: 1800).")
        if action == "setup":
            command.set_defaults(apple_notice=True)
            continue
        command.add_argument(
            "project",
            nargs="?",
            default=".",
            help="MAUI app directory or .csproj (default: current directory).",
        )
        command.add_argument("--device", help="Target iOS simulator name.")
        if action != "build":
            command.add_argument("--start", action="store_true", help="Start the simulator if off.")
        if action != "test":
            command.add_argument(
                "--release", action="store_true", help="Use Release configuration."
            )

    # dev flutter (build / ship)
    dev_fl = dev_sub.add_parser("flutter", help="Build and ship Flutter iOS apps on Linux.")
    dev_fl_sub = dev_fl.add_subparsers(dest="dev_flutter_cmd", required=True)

    dev_fl_bd = dev_fl_sub.add_parser(
        "build",
        parents=[json_parent],
        help="Build a Flutter release device .ipa or debug simulator .app.",
    )
    dev_fl_bd.add_argument(
        "project_dir", nargs="?", default=None, help="Flutter project directory."
    )
    dev_fl_bd.add_argument(
        "--install", action="store_true", help="Install built app on a connected USB iPhone."
    )
    dev_fl_bd.add_argument(
        "--simulator",
        action="store_true",
        help="Build Runner.app for iOS Simulator (debug JIT only, no release or profile).",
    )
    dev_fl_bd.add_argument(
        "--release", "--profile", action=_UnsupportedFlutterMode, nargs=0, help=argparse.SUPPRESS
    )
    dev_fl_bd.add_argument(
        "--define",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Dart define passed as KEY=VALUE (repeatable).",
    )
    dev_fl_bd.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 1800)."
    )

    dev_fl_sh = dev_fl_sub.add_parser(
        "ship",
        parents=[json_parent],
        help="Sign, validate, and optionally upload a Flutter iOS release.",
    )
    dev_fl_sh.set_defaults(apple_notice=True)
    dev_fl_sh.add_argument(
        "project_dir", nargs="?", default=None, help="Flutter project directory."
    )
    dev_fl_sh.add_argument("--upload", action="store_true", help="Upload signed IPA to TestFlight.")
    dev_fl_sh.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 1800)."
    )

    # dev pod (CocoaPods passthrough)
    dev_pod = dev_sub.add_parser(
        "pod", parents=[json_parent], help="Run CocoaPods commands via managed Ruby/CocoaPods."
    )
    dev_pod.add_argument(
        "--dir", dest="project_dir", default=None, help="Directory containing Podfile."
    )
    dev_pod.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 600)."
    )
    dev_pod.add_argument(
        "pod_args",
        nargs=argparse.REMAINDER,
        help="Arguments passed to CocoaPods (e.g. install --repo-update).",
    )

    # dev nosdk (no-Xcode iOS build tools)
    dev_ns = dev_sub.add_parser(
        "nosdk",
        parents=[json_parent],
        help="Run no-Xcode iOS toolchain commands (cc, swiftc, swiftui-build, etc.).",
    )
    dev_ns.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 600)."
    )
    dev_ns.add_argument(
        "nosdk_cmd",
        choices=(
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
        ),
        help="No-Xcode build tool subcommand.",
    )
    dev_ns.add_argument(
        "nosdk_args",
        nargs=argparse.REMAINDER,
        help="Arguments forwarded to `x86sim dev nosdk <cmd>`.",
    )

    # dev auth / env / projects
    dev_au = dev_sub.add_parser(
        "auth",
        parents=[json_parent],
        help="Sign in with an Apple ID (`xtool auth`) for real-iPhone installs.",
    )
    dev_au.set_defaults(apple_notice=True)
    dev_au.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 300)."
    )

    dev_sub.add_parser(
        "env",
        parents=[json_parent],
        help='Print shell exports for xtool/swift (`eval "$(simbox dev env)"`).',
    )

    dev_sub.add_parser(
        "projects", parents=[json_parent], help="List recent Linux Apple dev projects."
    )


def handle_dev_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    client = _resolve_attr("NativeTurboClient")(paths=paths)
    cmd = args.dev_cmd

    if cmd == "status":
        doc = client.dev_status()
        if args.json:
            _print_json({**doc, "ok": True})
        else:
            print(format_dev_status(doc))
        return 0

    if cmd == "setup":
        xip_p = _optional_path(args.xip, "--xip")
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        msg = client.dev_setup(
            args.step,
            mode=args.mode,
            xip_path=xip_p,
            ipsw=args.ipsw,
            device_model=args.device,
            background=args.bg,
            timeout=eff_timeout,
        )
        if args.json:
            _print_json({"ok": True, "step": args.step, "message": msg})
        else:
            _print_output(msg or f"Dev setup '{args.step}' complete.")
        return 0

    if cmd == "new":
        parent = _optional_path(args.parent, "--parent")
        msg = client.dev_new(args.name, parent_dir=parent)
        if args.json:
            _print_json({"ok": True, "name": args.name, "message": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "build":
        proj = _optional_path(args.project_dir, "project_dir")
        eff_device = (
            args.device
            if args.platform is not None
            else resolve_native_device_arg(args.device, config=config)
        )
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        msg = client.dev_build(
            proj,
            device=eff_device,
            platform_name=args.platform,
            release=args.release,
            timeout=eff_timeout,
        )
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "run":
        proj = _optional_path(args.project_dir, "project_dir")
        eff_device = resolve_native_device_arg(args.device, config=config)
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        msg = client.dev_run(
            proj,
            device=eff_device,
            start=args.start,
            release=args.release,
            no_build=args.no_build,
            timeout=eff_timeout,
        )
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "test":
        proj = _optional_path(args.project_dir, "project_dir")
        eff_device = resolve_native_device_arg(args.device, config=config)
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        passed, msg = client.dev_test(
            proj,
            device=eff_device,
            start=args.start,
            xctest=args.xctest,
            timeout=eff_timeout,
        )
        if args.json:
            _print_json({"ok": passed, "passed": passed, "output": msg})
        else:
            _print_output(msg)
        return 0 if passed else 1

    if cmd == "xctest":
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        passed, msg = client.run_xctest(
            args.device,
            spm_dir=_optional_path(args.spm, "--spm"),
            xctestrun=_optional_path(args.xctestrun, "--xctestrun"),
            app_path=_optional_path(args.app, "--app"),
            test_bundle=_optional_path(args.test_bundle, "--test-bundle"),
            only_testing=args.only_testing,
            json_out=_optional_path(args.json_out, "--json-out"),
            junit_out=_optional_path(args.junit_out, "--junit-out"),
            timeout=eff_timeout,
        )
        if args.json:
            _print_json({"ok": passed, "passed": passed, "device": args.device, "output": msg})
        else:
            _print_output(msg)
        return 0 if passed else 1

    if cmd == "convert":
        msg = client.dev_convert(
            _require_path(args.xcodeproj, "xcodeproj"),
            target=args.target,
            out_dir=_optional_path(args.out, "--out"),
            bundle_id=args.bundle_id,
        )
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "metro":
        proj = _optional_path(args.project_dir, "project_dir")
        msg = client.dev_metro(proj, stop=args.stop)
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "reload":
        msg = client.dev_reload()
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg or "Reloaded Metro JS bundle.")
        return 0

    if cmd == "ship":
        proj = _optional_path(args.project_dir, "project_dir")
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        msg = client.dev_ship(
            proj,
            upload=args.upload,
            simulator=args.simulator,
            mac=args.mac,
            notarize=args.notarize,
            timeout=eff_timeout,
        )
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "device":
        sub = args.dev_device_cmd
        if sub == "deploy":
            proj = _optional_path(args.project_dir, "project_dir")
            rsd_tuple: tuple[str, int, Path] | None = None
            if args.rsd is not None:
                r_host, r_port_raw, r_pkg_raw = args.rsd
                rsd_tuple = (
                    r_host,
                    _parse_int_arg(r_port_raw, "--rsd PORT"),
                    _require_path(r_pkg_raw, "--rsd PACKAGE"),
                )
            tailnet_tuple: tuple[str, Path] | None = None
            if args.over_tailnet is not None:
                t_host, t_pkg_raw = args.over_tailnet
                tailnet_tuple = (t_host, _require_path(t_pkg_raw, "--over-tailnet PACKAGE"))
            console_val: bool | int | None = None
            if args.console is not None:
                console_val = (
                    True
                    if args.console is _FLAG_DEFAULT
                    else _parse_int_arg(str(args.console), "--console")
                )
            sym_val: bool | Path | None = None
            if args.symbolicate is not None:
                sym_val = (
                    True
                    if args.symbolicate is _FLAG_DEFAULT
                    else _require_path(str(args.symbolicate), "--symbolicate")
                )
            interactive = (args.lldb or args.attach) and not args.json
            eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
            msg = client.dev_device_deploy(
                proj,
                lldb=args.lldb,
                attach=args.attach,
                use_sudo=args.use_sudo,
                network=args.network,
                udid=args.udid,
                rsd=rsd_tuple,
                over_tailnet=tailnet_tuple,
                console=console_val,
                symbolicate=sym_val,
                interactive=interactive,
                timeout=eff_timeout,
            )
            if args.json:
                _print_json({"ok": True, "action": "deploy", "output": msg})
            else:
                _print_output(msg)
            return 0
        if sub == "symbolicate":
            binaries = [_require_path(b, "--binary") for b in args.binary]
            eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=60.0)
            msg = client.dev_device_symbolicate(
                _require_path(args.report, "report"),
                binaries=binaries,
                timeout=eff_timeout,
            )
            if args.json:
                _print_json({"ok": True, "action": "symbolicate", "output": msg})
            else:
                _print_output(msg)
            return 0
        if sub == "tailnet-pair":
            eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=180.0)
            msg = client.dev_device_tailnet_pair(
                interactive=not args.json,
                timeout=eff_timeout,
            )
            if args.json:
                _print_json({"ok": True, "action": "tailnet-pair", "output": msg})
            else:
                _print_output(msg)
            return 0
        if sub == "tailnet":
            eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=3660.0)
            msg = client.dev_device_tailnet(
                args.host,
                port=args.port,
                hold=args.hold,
                udid=args.udid,
                timeout=eff_timeout,
            )
            if args.json:
                _print_json({"ok": True, "action": "tailnet", "host": args.host, "output": msg})
            else:
                _print_output(msg)
            return 0
        if sub == "lldb-shadow":
            eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=30.0)
            msg = client.dev_device_lldb_shadow(timeout=eff_timeout)
            if args.json:
                _print_json({"ok": True, "action": "lldb-shadow", "output": msg})
            else:
                _print_output(msg)
            return 0
        raise SimboxError(f"Unhandled dev device subcommand: {sub!r}")

    if cmd == "maui":
        action = args.maui_cmd
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        if action == "setup":
            msg = client.dev_maui_setup(timeout=eff_timeout)
            passed = True
        else:
            passed, msg = client.dev_maui(
                action,
                _require_path(args.project, "project"),
                device=resolve_native_device_arg(args.device, config=config),
                start=getattr(args, "start", False),
                release=getattr(args, "release", False),
                timeout=eff_timeout,
            )
        if args.json:
            _print_json({"ok": passed, "action": action, "output": msg})
        else:
            _print_output(msg)
        return 0 if passed else 1

    if cmd == "flutter":
        sub = args.dev_flutter_cmd
        proj = _optional_path(args.project_dir, "project_dir")
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        if sub == "build":
            msg = client.dev_flutter_build(
                proj,
                install=args.install,
                simulator=args.simulator,
                dart_defines=args.define,
                timeout=eff_timeout,
            )
        elif sub == "ship":
            msg = client.dev_flutter_ship(
                proj,
                upload=args.upload,
                timeout=eff_timeout,
            )
        else:
            raise SimboxError(f"Unhandled dev flutter subcommand: {sub!r}")
        if args.json:
            _print_json({"ok": True, "action": sub, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "pod":
        proj = _optional_path(args.project_dir, "--dir")
        pod_args = _strip_leading_double_dash(args.pod_args)
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=600.0)
        msg = client.dev_pod(pod_args, project_dir=proj, timeout=eff_timeout)
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "nosdk":
        nosdk_args = list(args.nosdk_args or ())
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=600.0)
        msg = client.dev_nosdk(args.nosdk_cmd, nosdk_args, timeout=eff_timeout)
        if args.json:
            _print_json({"ok": True, "command": args.nosdk_cmd, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "auth":
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=300.0)
        msg = client.dev_auth(interactive=not args.json, timeout=eff_timeout)
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "env":
        from simbox.turbo import parse_dev_env_exports

        raw = client.dev_env()
        if args.json:
            _print_json({"ok": True, "exports": raw, "env": parse_dev_env_exports(raw)})
        else:
            _print_output(raw)
        return 0

    if cmd == "projects":
        doc = client.dev_projects()
        if args.json:
            _print_json({**doc, "ok": True})
        else:
            print(format_dev_projects(doc))
        return 0

    raise SimboxError(f"Unhandled dev subcommand: {cmd!r}")

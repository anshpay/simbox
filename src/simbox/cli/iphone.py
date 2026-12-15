"""CLI registration and handler for ``simbox iphone``."""

from __future__ import annotations

import argparse
import re
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    add_ssh_options,
    build_ssh_config,
    optional_cli_path,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
)
from simbox.cli.formatting import (
    format_guest_env,
    format_simulator_displays,
    format_simulator_list,
    format_smoke_result,
    format_unwedge_result,
)
from simbox.errors import IphoneBridgeError, SimboxError, SshError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig

_SIM_UDID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)
_add_ssh_options = add_ssh_options
_build_ssh_config = build_ssh_config
_optional_cli_path = optional_cli_path
_require_cli_path = require_cli_path
_print_json = print_json
_print_output = print_output
_resolve_attr = resolve_attr
_format_guest_env = format_guest_env
_format_simulator_displays = format_simulator_displays
_format_simulator_list = format_simulator_list
_format_smoke_result = format_smoke_result
_format_unwedge_result = format_unwedge_result


def register_iphone_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    iphone_parser = subparsers.add_parser(
        "iphone",
        help="Control the iOS Simulator inside a macOS VM.",
    )
    iphone_sub = iphone_parser.add_subparsers(dest="iphone_cmd", required=True)

    iphone_status = iphone_sub.add_parser(
        "status", parents=[json_parent], help="Inspect guest macOS/Xcode/simctl."
    )
    iphone_status.add_argument("name", help="VM name.")
    _add_ssh_options(iphone_status)

    iphone_list = iphone_sub.add_parser(
        "list", parents=[json_parent], help="List iOS Simulators on the guest."
    )
    iphone_list.add_argument("name", help="VM name.")
    iphone_list.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl list timeout in seconds (default: 90).",
    )
    _add_ssh_options(iphone_list)

    iphone_boot = iphone_sub.add_parser("boot", help="Boot an iOS Simulator.")
    iphone_boot.add_argument("name", help="VM name.")
    iphone_boot.add_argument("device", help="Simulator UDID or exact device name.")
    iphone_boot.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl boot timeout in seconds (default: 180).",
    )
    _add_ssh_options(iphone_boot)

    iphone_shutdown = iphone_sub.add_parser("shutdown", help="Shut down an iOS Simulator.")
    iphone_shutdown.add_argument("name", help="VM name.")
    iphone_shutdown.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_shutdown.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl shutdown timeout in seconds (default: 60).",
    )
    _add_ssh_options(iphone_shutdown)

    iphone_install = iphone_sub.add_parser(
        "install",
        help="Install a simulator-built .app bundle directory on simulator.",
    )
    iphone_install.add_argument("name", help="VM name.")
    iphone_install.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_install.add_argument("app_path", help="Local path to simulator-built .app directory.")
    iphone_install.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl install timeout in seconds (default: 300).",
    )
    _add_ssh_options(iphone_install)

    iphone_launch = iphone_sub.add_parser("launch", help="Launch an installed app by bundle ID.")
    iphone_launch.add_argument("name", help="VM name.")
    iphone_launch.add_argument("device", help="Simulator UDID, 'booted', or device name/alias.")
    iphone_launch.add_argument("bundle_id", help="App bundle identifier.")
    iphone_launch.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl launch timeout in seconds (default: 60).",
    )
    iphone_launch.add_argument(
        "--no-auto-unwedge",
        action="store_true",
        help="Disable automatic wedged xpcproxy_sim pre-exec launcher recovery.",
    )
    _add_ssh_options(iphone_launch)

    iphone_open_url = iphone_sub.add_parser("open-url", help="Open a URL/deep link on simulator.")
    iphone_open_url.add_argument("name", help="VM name.")
    iphone_open_url.add_argument("device", help="Simulator UDID, 'booted', or device name/alias.")
    iphone_open_url.add_argument("url", help="URL or custom scheme deep link.")
    iphone_open_url.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl openurl timeout in seconds (default: 60).",
    )
    iphone_open_url.add_argument(
        "--no-auto-unwedge",
        action="store_true",
        help="Disable automatic wedged xpcproxy_sim pre-exec launcher recovery.",
    )
    _add_ssh_options(iphone_open_url)

    iphone_unwedge = iphone_sub.add_parser(
        "unwedge",
        parents=[json_parent],
        help="Detect and reap wedged iOS Simulator xpcproxy_sim pre-exec launchers.",
    )
    iphone_unwedge.add_argument("name", help="VM name.")
    iphone_unwedge.add_argument(
        "device",
        nargs="?",
        default="booted",
        help="Simulator UDID, 'booted', or device name/alias (default: booted).",
    )
    iphone_unwedge.add_argument(
        "--min-age",
        type=int,
        default=15,
        help="Minimum process age in seconds to consider wedged (default: 15).",
    )
    iphone_unwedge.add_argument(
        "--max-rss-kb",
        type=int,
        default=4096,
        help="Maximum RSS in KiB for pre-exec xpcproxy_sim processes (default: 4096).",
    )
    iphone_unwedge.add_argument(
        "--all-daemons",
        action="store_true",
        help="Also reap wedged non-UIKitApplication xpcproxy_sim daemon launchers.",
    )
    iphone_unwedge.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest unwedge timeout in seconds (default: 30).",
    )
    _add_ssh_options(iphone_unwedge)

    iphone_tunnel = iphone_sub.add_parser(
        "tunnel",
        parents=[json_parent],
        help=(
            "Run or print a dual-stack (127.0.0.1 + [::1]) reverse SSH tunnel for host "
            "dev servers (Metro/FastAPI)."
        ),
    )
    iphone_tunnel.add_argument("name", help="VM name.")
    iphone_tunnel.add_argument(
        "--port-forward",
        dest="port_forwards",
        action="append",
        required=True,
        help="Port spec 'PORT' or 'HOST_PORT:GUEST_PORT' (repeatable, e.g. 8081, 8000).",
    )
    iphone_tunnel.add_argument(
        "--ipv4-only",
        action="store_true",
        help="Bind only 127.0.0.1 on the macOS guest (skip [::1] IPv6 loopback).",
    )
    iphone_tunnel.add_argument(
        "--print-cmd",
        action="store_true",
        help="Print the SSH reverse-tunnel command without executing it.",
    )
    _add_ssh_options(iphone_tunnel)

    iphone_screenshot = iphone_sub.add_parser(
        "screenshot",
        parents=[json_parent],
        help="Capture an iOS Simulator screenshot to a local file.",
    )
    iphone_screenshot.add_argument("name", help="VM name.")
    iphone_screenshot.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_screenshot.add_argument("--out", required=True, help="Local output PNG path.")
    iphone_screenshot.add_argument(
        "--display",
        default=None,
        help=(
            "Target display selector (<id|cover|inner|internal|external|all>); "
            "'all' captures all integrated displays."
        ),
    )
    iphone_screenshot.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Screenshot timeout in seconds per guest command (default: SIMBOX_TIMEOUT / 60).",
    )
    _add_ssh_options(iphone_screenshot)

    iphone_displays = iphone_sub.add_parser(
        "displays",
        parents=[json_parent],
        help="List connected screens for an iOS Simulator (including iPhone Duo cover/inner).",
    )
    iphone_displays.add_argument("name", help="VM name.")
    iphone_displays.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_displays.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl display enumeration timeout in seconds (default: 60).",
    )
    _add_ssh_options(iphone_displays)

    iphone_display = iphone_sub.add_parser(
        "display",
        parents=[json_parent],
        help="Control simulator display power or foldable posture (folded/unfolded/both).",
    )
    iphone_display.add_argument("name", help="VM name.")
    iphone_display.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_display.add_argument(
        "--posture",
        choices=("folded", "unfolded", "both"),
        default=None,
        help="Set dual-display foldable posture (folded, unfolded, or both).",
    )
    iphone_display.add_argument(
        "--display",
        default=None,
        help="Target single display selector (ID, UUID, cover, inner, internal, external).",
    )
    iphone_display.add_argument(
        "--power",
        choices=("on", "off"),
        default=None,
        help="Power state for --display (on or off).",
    )
    iphone_display.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl display command timeout in seconds per step (default: 60).",
    )
    iphone_display.add_argument(
        "--no-wait-boot",
        action="store_true",
        help="With --posture, skip waiting for simctl bootstatus before toggling displays.",
    )
    iphone_display.add_argument(
        "--settle",
        type=float,
        default=None,
        help=(
            "With --posture, seconds to wait between power-on and power-off (0..30, default: 1.0)."
        ),
    )
    _add_ssh_options(iphone_display)

    iphone_open_ui = iphone_sub.add_parser(
        "open-ui",
        parents=[json_parent],
        help="Open Xcode DeviceHub.app (27.2+) or Simulator.app inside the macOS guest.",
    )
    iphone_open_ui.add_argument("name", help="VM name.")
    iphone_open_ui.add_argument(
        "device",
        nargs="?",
        default=None,
        help="Optional simulator UDID, 'booted', or device name to focus.",
    )
    iphone_open_ui.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest UI launch timeout in seconds (default: 30).",
    )
    _add_ssh_options(iphone_open_ui)

    iphone_ssh_config = iphone_sub.add_parser(
        "ssh-config",
        help="Print a ~/.ssh/config stanza for this VM (T3 Code SSH host compatible).",
    )
    iphone_ssh_config.add_argument("name", help="VM name.")
    _add_ssh_options(iphone_ssh_config)

    iphone_smoke = iphone_sub.add_parser(
        "smoke-test",
        parents=[json_parent],
        help="Run an end-to-end Virtual iPhone Simulator smoke test and verify non-blank PNG.",
    )
    iphone_smoke.add_argument("name", help="VM name.")
    iphone_smoke.add_argument(
        "--device",
        default=None,
        help="Simulator UDID, 'booted', or exact device name (auto-selects if omitted).",
    )
    iphone_smoke.add_argument(
        "--url",
        default=None,
        help=(
            "URL or deep link to open during smoke test "
            "(defaults to https://example.com unless --app or --bundle-id is given)."
        ),
    )
    iphone_smoke.add_argument(
        "--app",
        default=None,
        help="Optional local simulator-built .app bundle directory to install.",
    )
    iphone_smoke.add_argument(
        "--bundle-id",
        default=None,
        help="Optional bundle identifier to launch before opening URL.",
    )
    iphone_smoke.add_argument(
        "--out",
        default=None,
        help="Optional local output path for captured simulator PNG.",
    )
    iphone_smoke.add_argument(
        "--settle",
        type=float,
        default=2.0,
        help=(
            "Seconds to wait after launching app/URL before capturing screenshot "
            "(0..60, default: 2.0)."
        ),
    )
    iphone_smoke.add_argument(
        "--display",
        default=None,
        help="Optional target display selector (e.g. cover, inner, 1, 3) for screenshot.",
    )
    iphone_smoke.add_argument(
        "--boot-timeout",
        type=float,
        default=None,
        help="Optional timeout in seconds for simulator boot / bootstatus.",
    )
    iphone_smoke.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Optional timeout in seconds for install / launch / open-url / screenshot.",
    )
    _add_ssh_options(iphone_smoke)


def handle_iphone_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    ssh_cfg = _build_ssh_config(args.name, args, paths, config=config)

    if args.iphone_cmd == "ssh-config":
        _print_output(_resolve_attr("render_ssh_config_entry")(args.name, ssh_cfg))
        return 0

    bridge = _resolve_attr("IphoneBridge")(_resolve_attr("GuestSshClient")(ssh_cfg))

    if args.iphone_cmd == "status":
        env = bridge.check_environment()
        if args.json:
            _print_json(env.to_dict())
        else:
            print(_format_guest_env(env))
        return 0

    if args.iphone_cmd == "list":
        from simbox.cli.common import resolve_timeout_arg

        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        devices = (
            bridge.list_devices(timeout=eff_timeout)
            if eff_timeout is not None
            else bridge.list_devices()
        )
        if args.json:
            _print_json([dev.to_dict() for dev in devices])
        else:
            print(_format_simulator_list(devices))
        return 0

    if args.iphone_cmd == "boot":
        from simbox.cli.common import resolve_timeout_arg

        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        if eff_timeout is not None:
            _print_output(bridge.boot(args.device, timeout=eff_timeout))
        else:
            _print_output(bridge.boot(args.device))
        return 0

    if args.iphone_cmd == "shutdown":
        from simbox.cli.common import resolve_timeout_arg

        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        if eff_timeout is not None:
            _print_output(bridge.shutdown(args.device, timeout=eff_timeout))
        else:
            _print_output(bridge.shutdown(args.device))
        return 0

    if args.iphone_cmd == "install":
        from simbox.cli.common import resolve_timeout_arg

        app_path = _require_cli_path(args.app_path, "app_path")
        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        if eff_timeout is not None:
            _print_output(bridge.install_app(args.device, app_path, timeout=eff_timeout))
        else:
            _print_output(bridge.install_app(args.device, app_path))
        return 0

    if args.iphone_cmd == "launch":
        from simbox.cli.common import resolve_timeout_arg

        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        launch_kwargs: dict[str, Any] = {}
        if eff_timeout is not None:
            launch_kwargs["timeout"] = eff_timeout
        if args.no_auto_unwedge:
            launch_kwargs["auto_unwedge"] = False
        _print_output(bridge.launch_app(args.device, args.bundle_id, **launch_kwargs))
        return 0

    if args.iphone_cmd == "open-url":
        from simbox.cli.common import resolve_timeout_arg

        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        open_kwargs: dict[str, Any] = {}
        if eff_timeout is not None:
            open_kwargs["timeout"] = eff_timeout
        if args.no_auto_unwedge:
            open_kwargs["auto_unwedge"] = False
        _print_output(bridge.open_url(args.device, args.url, **open_kwargs))
        return 0

    if args.iphone_cmd == "unwedge":
        from simbox.cli.common import resolve_timeout_arg

        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        unwedge_kwargs: dict[str, Any] = {
            "min_age_seconds": args.min_age,
            "max_rss_kb": args.max_rss_kb,
            "include_daemons": args.all_daemons,
        }
        if eff_timeout is not None:
            unwedge_kwargs["timeout"] = eff_timeout
        res = bridge.unwedge_launchers(args.device, **unwedge_kwargs)
        if args.json:
            _print_json({"ok": True, **res.to_dict()})
        else:
            print(_format_unwedge_result(res))
        return 0

    if args.iphone_cmd == "tunnel":
        import shlex
        import shutil
        import subprocess

        client = bridge.ssh
        argv = client.build_reverse_tunnel_argv(
            args.port_forwards,
            dual_stack=not args.ipv4_only,
        )
        cmd_str = shlex.join(argv)
        if args.json:
            _print_json(
                {
                    "ok": True,
                    "argv": argv,
                    "command": cmd_str,
                    "dual_stack": not args.ipv4_only,
                }
            )
            return 0
        if args.print_cmd:
            print(cmd_str)
            return 0
        client.ensure_known_hosts_dir()
        if not shutil.which("ssh"):
            raise SshError(
                "OpenSSH client ('ssh') not found in PATH",
                hint="Install the OpenSSH client package on the host.",
            )
        try:
            proc = subprocess.run(argv, check=False)
        except OSError as exc:
            raise SshError(f"Failed to start SSH reverse tunnel: {exc}") from exc
        return proc.returncode

    if args.iphone_cmd == "screenshot":
        from simbox.cli.common import resolve_timeout_arg

        out_path = _require_cli_path(args.out, "--out")
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=60.0)
        if args.display is not None and args.display.lower() == "all":
            captures = bridge.screenshot_all(args.device, out_path, timeout=eff_timeout)
            if args.json:
                _print_json(
                    {
                        "ok": True,
                        "captures": [
                            {"display": disp.to_dict(), "path": str(saved_path)}
                            for disp, saved_path in captures
                        ],
                    }
                )
            else:
                for disp, saved_path in captures:
                    label = disp.role or disp.screen_id
                    print(f"Saved iOS Simulator screenshot ({label}) to {saved_path}")
            return 0

        shot_kwargs: dict[str, Any] = {}
        if args.display is not None:
            shot_kwargs["display"] = args.display
        if eff_timeout is not None and eff_timeout != 60.0:
            shot_kwargs["timeout"] = eff_timeout
        saved = bridge.screenshot(args.device, out_path, **shot_kwargs)
        if args.json:
            payload: dict[str, Any] = {"ok": True, "path": str(saved)}
            if args.display is not None:
                payload["display"] = args.display
            _print_json(payload)
        else:
            print(f"Saved iOS Simulator screenshot to {saved}")
        return 0

    if args.iphone_cmd == "displays":
        from simbox.cli.common import resolve_timeout_arg

        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        displays = (
            bridge.list_displays(args.device, timeout=eff_timeout)
            if eff_timeout is not None
            else bridge.list_displays(args.device)
        )
        if args.json:
            _print_json([disp.to_dict() for disp in displays])
        else:
            print(_format_simulator_displays(displays))
        return 0

    if args.iphone_cmd == "display":
        from simbox.cli.common import resolve_timeout_arg

        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        has_posture = args.posture is not None
        has_display_or_power = args.display is not None or args.power is not None
        if has_posture and has_display_or_power:
            raise IphoneBridgeError(
                "Cannot combine --posture with --display/--power",
                hint=(
                    "Use either --posture <folded|unfolded|both> OR "
                    "--display <SEL> --power <on|off>."
                ),
            )
        if has_posture:
            posture_kwargs: dict[str, Any] = {}
            if eff_timeout is not None:
                posture_kwargs["timeout"] = eff_timeout
            if args.no_wait_boot:
                posture_kwargs["wait_booted"] = False
            if args.settle is not None:
                posture_kwargs["settle_seconds"] = args.settle
            msg = bridge.set_posture(args.device, args.posture, **posture_kwargs)
            if args.json:
                _print_json({"ok": True, "posture": args.posture, "message": msg})
            else:
                _print_output(msg)
            return 0
        if args.no_wait_boot or args.settle is not None:
            raise IphoneBridgeError(
                "--no-wait-boot and --settle can only be used with --posture",
                hint="Pass --posture <folded|unfolded|both> when using posture safety options.",
            )
        if args.display is None or args.power is None:
            raise IphoneBridgeError(
                "Must specify either --posture <folded|unfolded|both> or both "
                "--display <SEL> and --power <on|off>",
                hint="Example: simbox iphone display ios27 booted --posture unfolded",
            )
        power_on = args.power == "on"
        msg = (
            bridge.set_display_power(args.device, args.display, power_on, timeout=eff_timeout)
            if eff_timeout is not None
            else bridge.set_display_power(args.device, args.display, power_on)
        )
        if args.json:
            _print_json(
                {
                    "ok": True,
                    "display": args.display,
                    "power": args.power,
                    "message": msg,
                }
            )
        else:
            _print_output(msg)
        return 0

    if args.iphone_cmd == "open-ui":
        from simbox.cli.common import resolve_timeout_arg

        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        msg = (
            bridge.open_ui(args.device, timeout=eff_timeout)
            if eff_timeout is not None
            else bridge.open_ui(args.device)
        )
        if args.json:
            _print_json({"ok": True, "message": msg})
        else:
            _print_output(msg)
        return 0

    if args.iphone_cmd == "smoke-test":
        from simbox.cli.common import resolve_timeout_arg
        from simbox.config import resolve_option

        smoke_app_path = _optional_cli_path(args.app, "--app", err_cls=IphoneBridgeError)
        smoke_out_path = _optional_cli_path(args.out, "--out", err_cls=IphoneBridgeError)
        eff_device = resolve_option(
            args.device,
            env_var="SIMBOX_DEVICE",
            config_value=config.device if config is not None else None,
            default=None,
        )
        eff_timeout = resolve_timeout_arg(args.timeout, config=config)
        smoke_kwargs: dict[str, Any] = {
            "device": eff_device,
            "test_url": args.url,
            "screenshot_out": smoke_out_path,
            "app_bundle": smoke_app_path,
            "bundle_id": args.bundle_id,
            "settle_seconds": args.settle,
        }
        if args.display is not None:
            smoke_kwargs["display"] = args.display
        if args.boot_timeout is not None:
            smoke_kwargs["boot_timeout"] = args.boot_timeout
        if eff_timeout is not None:
            smoke_kwargs["action_timeout"] = eff_timeout
        smoke_res = _resolve_attr("run_iphone_smoke_test")(bridge, args.name, **smoke_kwargs)
        if args.json:
            _print_json(smoke_res.to_dict())
        else:
            print(_format_smoke_result(smoke_res))
        return 0 if smoke_res.passed else 1

    raise SimboxError(f"Unhandled iphone subcommand: {args.iphone_cmd!r}")

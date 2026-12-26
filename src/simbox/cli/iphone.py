"""CLI registration and handler for ``simbox iphone``."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    add_ssh_options,
    build_ssh_config,
    emit_list,
    emit_model,
    emit_result,
    optional_cli_path,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
    resolve_timeout_arg,
)
from simbox.cli.table import build_table
from simbox.errors import IphoneBridgeError, SimboxError, SshError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.paths import SimboxPaths


_IPHONE_TABLE = """
iphone >iphone_cmd | $top
iphone status +json | Inspect guest macOS/Xcode/simctl.
  name | VM name.
  +ssh
iphone list +json | List iOS Simulators on the guest.
  name | VM name.
  --timeout:float | Guest simctl list timeout in seconds (default: 90).
  +ssh
iphone boot | Boot an iOS Simulator.
  name | VM name.
  device | Simulator UDID or exact device name.
  --timeout:float | Guest simctl boot timeout in seconds (default: 180).
  +ssh
iphone shutdown | Shut down an iOS Simulator.
  name | VM name.
  device | Simulator UDID, 'booted', or device name.
  --timeout:float | Guest simctl shutdown timeout in seconds (default: 60).
  +ssh
iphone install | Install a simulator-built .app bundle directory on simulator.
  name | VM name.
  device | Simulator UDID, 'booted', or device name.
  app_path | Local path to simulator-built .app directory.
  --timeout:float | Guest simctl install timeout in seconds (default: 300).
  +ssh
iphone launch | Launch an installed app by bundle ID.
  name | VM name.
  device | Simulator UDID, 'booted', or device name/alias.
  bundle_id | App bundle identifier.
  --timeout:float | Guest simctl launch timeout in seconds (default: 60).
  --no-auto-unwedge! | Disable automatic wedged xpcproxy_sim pre-exec launcher recovery.
  +ssh
iphone open-url | Open a URL/deep link on simulator.
  name | VM name.
  device | Simulator UDID, 'booted', or device name/alias.
  url | URL or custom scheme deep link.
  --timeout:float | Guest simctl openurl timeout in seconds (default: 60).
  --no-auto-unwedge! | Disable automatic wedged xpcproxy_sim pre-exec launcher recovery.
  +ssh
iphone unwedge +json | Detect and reap wedged iOS Simulator xpcproxy_sim pre-exec launchers.
  name | VM name.
  device?=booted | Simulator UDID, 'booted', or device name/alias (default: booted).
  --min-age:int=15 | Minimum process age in seconds to consider wedged (default: 15).
  --max-rss-kb:int=4096 | Maximum RSS in KiB for pre-exec xpcproxy_sim processes (default: 4096).
  --all-daemons! | Also reap wedged non-UIKitApplication xpcproxy_sim daemon launchers.
  --timeout:float | Guest unwedge timeout in seconds (default: 30).
  +ssh
iphone tunnel +json | Run or print a dual-stack (127.0.0.1 + [::1]) reverse SSH tunnel for host
    | dev servers (Metro/FastAPI).
  name | VM name.
  --port-forward[]*->port_forwards | Port spec 'PORT' or 'HOST_PORT:GUEST_PORT'
    | (repeatable, e.g. 8081, 8000).
  --ipv4-only! | Bind only 127.0.0.1 on the macOS guest (skip [::1] IPv6 loopback).
  --print-cmd! | Print the SSH reverse-tunnel command without executing it.
  +ssh
iphone screenshot +json | Capture an iOS Simulator screenshot to a local file.
  name | VM name.
  device | Simulator UDID, 'booted', or device name.
  --out* | Local output PNG path.
  --display | Target display selector (<id|cover|inner|internal|external|all>);
    | 'all' captures all integrated displays.
  --timeout:float | Screenshot timeout in seconds per guest command
    | (default: SIMBOX_TIMEOUT / 60).
  +ssh
iphone displays +json | List connected screens for an iOS Simulator
    | (including iPhone Duo cover/inner).
  name | VM name.
  device | Simulator UDID, 'booted', or device name.
  --timeout:float | Guest simctl display enumeration timeout in seconds (default: 60).
  +ssh
iphone display +json | Control simulator display power or foldable posture (folded/unfolded/both).
  name | VM name.
  device | Simulator UDID, 'booted', or device name.
  --posture={folded|unfolded|both} | Set dual-display foldable posture (folded, unfolded, or both).
  --display | Target single display selector (ID, UUID, cover, inner, internal, external).
  --power={on|off} | Power state for --display (on or off).
  --timeout:float | Guest simctl display command timeout in seconds per step (default: 60).
  --no-wait-boot! | With --posture, skip waiting for simctl bootstatus before toggling displays.
  --settle:float | With --posture, seconds to wait between power-on and power-off
    | (0..30, default: 1.0).
  +ssh
iphone open-ui +json | Open Xcode DeviceHub.app (27.2+) or Simulator.app inside the macOS guest.
  name | VM name.
  device? | Optional simulator UDID, 'booted', or device name to focus.
  --timeout:float | Guest UI launch timeout in seconds (default: 30).
  +ssh
iphone ssh-config | Print a ~/.ssh/config stanza for this VM (T3 Code SSH host compatible).
  name | VM name.
  +ssh
iphone smoke-test +json | Run an end-to-end Virtual iPhone Simulator smoke test and verify
    | non-blank PNG.
  name | VM name.
  --device | Simulator UDID, 'booted', or exact device name (auto-selects if omitted).
  --url | URL or deep link to open during smoke test
    | (defaults to https://example.com unless --app or --bundle-id is given).
  --app | Optional local simulator-built .app bundle directory to install.
  --bundle-id | Optional bundle identifier to launch before opening URL.
  --out | Optional local output path for captured simulator PNG.
  --settle:float=2.0 | Seconds to wait after launching app/URL before capturing screenshot
    | (0..60, default: 2.0).
  --display | Optional target display selector (e.g. cover, inner, 1, 3) for screenshot.
  --boot-timeout:float | Optional timeout in seconds for simulator boot / bootstatus.
  --timeout:float | Optional timeout in seconds for install / launch / open-url / screenshot.
  +ssh
"""


def register_iphone_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    build_table(
        subparsers,
        _IPHONE_TABLE,
        parents={"json": json_parent},
        snippets={"ssh": add_ssh_options},
    )


def _timeout_kw(
    raw: float | None,
    config: SimboxConfig | None,
    *,
    key: str = "timeout",
) -> dict[str, Any]:
    eff = resolve_timeout_arg(raw, config=config)
    return {key: eff} if eff is not None else {}


def _handle_display(bridge: Any, args: argparse.Namespace, config: SimboxConfig | None) -> int:
    kw = _timeout_kw(args.timeout, config)
    has_posture = args.posture is not None
    if has_posture and (args.display is not None or args.power is not None):
        raise IphoneBridgeError(
            "Cannot combine --posture with --display/--power",
            hint=(
                "Use either --posture <folded|unfolded|both> OR --display <SEL> --power <on|off>."
            ),
        )
    if has_posture:
        if args.no_wait_boot:
            kw["wait_booted"] = False
        if args.settle is not None:
            kw["settle_seconds"] = args.settle
        msg = bridge.set_posture(args.device, args.posture, **kw)
        emit_result(
            args.json, {"ok": True, "posture": args.posture, "message": msg}, msg, output=True
        )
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
    msg = bridge.set_display_power(args.device, args.display, args.power == "on", **kw)
    emit_result(
        args.json,
        {"ok": True, "display": args.display, "power": args.power, "message": msg},
        msg,
        output=True,
    )
    return 0


def handle_iphone_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    ssh_cfg = build_ssh_config(args.name, args, paths, config=config)
    cmd = args.iphone_cmd

    if cmd == "ssh-config":
        print_output(resolve_attr("render_ssh_config_entry")(args.name, ssh_cfg))
        return 0

    bridge = resolve_attr("IphoneBridge")(resolve_attr("GuestSshClient")(ssh_cfg))

    if cmd == "status":
        from simbox.cli import formatting

        return emit_model(
            args.json, bridge.check_environment(), formatting.format_guest_env, ok=None
        )

    if cmd == "list":
        from simbox.cli import formatting

        return emit_list(
            args.json,
            bridge.list_devices(**_timeout_kw(args.timeout, config)),
            formatting.format_simulator_list,
        )

    if cmd == "boot":
        print_output(bridge.boot(args.device, **_timeout_kw(args.timeout, config)))
        return 0
    if cmd == "shutdown":
        print_output(bridge.shutdown(args.device, **_timeout_kw(args.timeout, config)))
        return 0
    if cmd == "install":
        app_path = require_cli_path(args.app_path, "app_path")
        print_output(bridge.install_app(args.device, app_path, **_timeout_kw(args.timeout, config)))
        return 0

    if cmd in ("launch", "open-url"):
        kw = _timeout_kw(args.timeout, config)
        if args.no_auto_unwedge:
            kw["auto_unwedge"] = False
        out = (
            bridge.launch_app(args.device, args.bundle_id, **kw)
            if cmd == "launch"
            else bridge.open_url(args.device, args.url, **kw)
        )
        print_output(out)
        return 0

    if cmd == "unwedge":
        from simbox.cli import formatting

        res = bridge.unwedge_launchers(
            args.device,
            min_age_seconds=args.min_age,
            max_rss_kb=args.max_rss_kb,
            include_daemons=args.all_daemons,
            **_timeout_kw(args.timeout, config),
        )
        return emit_model(args.json, res, formatting.format_unwedge_result)

    if cmd == "tunnel":
        import shlex
        import shutil
        import subprocess

        client = bridge.ssh
        argv = client.build_reverse_tunnel_argv(args.port_forwards, dual_stack=not args.ipv4_only)
        cmd_str = shlex.join(argv)
        if args.json:
            print_json(
                {"ok": True, "argv": argv, "command": cmd_str, "dual_stack": not args.ipv4_only}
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

    if cmd == "screenshot":
        out_path = require_cli_path(args.out, "--out")
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=60.0)
        if args.display is not None and args.display.lower() == "all":
            captures = bridge.screenshot_all(args.device, out_path, timeout=eff_timeout)
            emit_result(
                args.json,
                lambda: {
                    "ok": True,
                    "captures": [
                        {"display": disp.to_dict(), "path": str(saved_path)}
                        for disp, saved_path in captures
                    ],
                },
                lambda: "\n".join(
                    f"Saved iOS Simulator screenshot ({disp.role or disp.screen_id}) to {saved}"
                    for disp, saved in captures
                ),
                output=True,
            )
            return 0
        shot_kw: dict[str, Any] = {}
        if args.display is not None:
            shot_kw["display"] = args.display
        if eff_timeout != 60.0:
            shot_kw["timeout"] = eff_timeout
        saved = bridge.screenshot(args.device, out_path, **shot_kw)
        payload: dict[str, Any] = {"ok": True, "path": str(saved)}
        if args.display is not None:
            payload["display"] = args.display
        emit_result(args.json, payload, f"Saved iOS Simulator screenshot to {saved}")
        return 0

    if cmd == "displays":
        from simbox.cli import formatting

        return emit_list(
            args.json,
            bridge.list_displays(args.device, **_timeout_kw(args.timeout, config)),
            formatting.format_simulator_displays,
        )

    if cmd == "display":
        return _handle_display(bridge, args, config)

    if cmd == "open-ui":
        msg = bridge.open_ui(args.device, **_timeout_kw(args.timeout, config))
        emit_result(args.json, {"ok": True, "message": msg}, msg, output=True)
        return 0

    if cmd == "smoke-test":
        from simbox.cli import formatting
        from simbox.config import resolve_option

        smoke_app = optional_cli_path(args.app, "--app", err_cls=IphoneBridgeError)
        smoke_out = optional_cli_path(args.out, "--out", err_cls=IphoneBridgeError)
        smoke_kw: dict[str, Any] = {
            "device": resolve_option(
                args.device,
                env_var="SIMBOX_DEVICE",
                config_value=config.device if config is not None else None,
                default=None,
            ),
            "test_url": args.url,
            "screenshot_out": smoke_out,
            "app_bundle": smoke_app,
            "bundle_id": args.bundle_id,
            "settle_seconds": args.settle,
        }
        if args.display is not None:
            smoke_kw["display"] = args.display
        if args.boot_timeout is not None:
            smoke_kw["boot_timeout"] = args.boot_timeout
        smoke_kw.update(_timeout_kw(args.timeout, config, key="action_timeout"))
        smoke_res = resolve_attr("run_iphone_smoke_test")(bridge, args.name, **smoke_kw)
        emit_result(args.json, smoke_res.to_dict, lambda: formatting.format_smoke_result(smoke_res))
        return 0 if smoke_res.passed else 1

    raise SimboxError(f"Unhandled iphone subcommand: {cmd!r}")

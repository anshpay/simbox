"""CLI registration and handlers for the everyday commands (see ``EVERYDAY_COMMANDS``).

These are short paths through the simulator backend. Anything they do can also be done, with
more control, through ``simbox native`` and ``simbox dev``.
"""

from __future__ import annotations

import argparse
import contextlib
import shlex
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
    resolve_native_device_arg,
    resolve_timeout_arg,
)
from simbox.cli.formatting import format_native_boot, format_native_devices, format_setup_plan
from simbox.errors import SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.native import NativeSimulatorClient, X86SimDevice
    from simbox.quickstart import SetupStep

EVERYDAY_COMMANDS: tuple[str, ...] = (
    "setup",
    "status",
    "start",
    "stop",
    "open",
    "screenshot",
    "new",
    "run",
)

_BUILD_TIMEOUT = 1800.0
_DEVICE_HELP = "Simulator name or kind (iphone, ipad, watch, tv). Optional if you have only one."


def _add_command(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
    name: str,
    help_text: str,
    *,
    examples: tuple[str, ...],
) -> argparse.ArgumentParser:
    parser: argparse.ArgumentParser = subparsers.add_parser(
        name,
        parents=[json_parent],
        help=help_text,
        description=help_text,
        epilog="Examples:\n" + "\n".join(f"  {line}" for line in examples),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    return parser


def register_everyday_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    setup = _add_command(
        subparsers,
        json_parent,
        "setup",
        "Install everything a simulator needs. Safe to run again at any time.",
        examples=(
            "simbox setup --xcode ~/Downloads/Xcode.xip",
            "simbox setup ipad",
            "simbox setup --dev          # also install tools for building apps",
            "simbox setup --dry-run      # only show what is missing",
        ),
    )
    setup.add_argument(
        "device",
        nargs="?",
        default=None,
        help="What to create: iphone (default), ipad, watch, tv, vision, duo, or a preset name.",
    )
    setup.add_argument(
        "--xcode",
        metavar="PATH",
        default=None,
        help="Your Xcode.xip or Xcode.app (default: newest Xcode*.xip here or in ~/Downloads).",
    )
    setup.add_argument(
        "--dev", action="store_true", help="Also install Swift, xtool, and the iOS SDK."
    )
    setup.add_argument("-y", "--yes", action="store_true", help="Do not ask for confirmation.")
    setup.add_argument(
        "--dry-run", action="store_true", help="Show what is missing without changing anything."
    )
    setup.set_defaults(apple_notice=True)

    _add_command(
        subparsers,
        json_parent,
        "status",
        "Show setup progress, your simulators, and what to do next.",
        examples=("simbox status",),
    )

    start = _add_command(
        subparsers,
        json_parent,
        "start",
        "Start a simulator and wait for its home screen.",
        examples=("simbox start", "simbox start ipad"),
    )
    start.add_argument("device", nargs="?", default=None, help=_DEVICE_HELP)
    start.add_argument(
        "--timeout", type=float, default=None, help="Seconds to wait (default: 360)."
    )

    stop = _add_command(
        subparsers,
        json_parent,
        "stop",
        "Stop a running simulator.",
        examples=("simbox stop", "simbox stop --all"),
    )
    stop.add_argument("device", nargs="?", default=None, help=_DEVICE_HELP)
    stop.add_argument("--all", action="store_true", dest="stop_all", help="Stop all simulators.")

    open_p = _add_command(
        subparsers,
        json_parent,
        "open",
        "Open the simulator window.",
        examples=("simbox open", "simbox open ipad"),
    )
    open_p.add_argument("device", nargs="?", default=None, help=_DEVICE_HELP)

    shot = _add_command(
        subparsers,
        json_parent,
        "screenshot",
        "Save a PNG of a running simulator.",
        examples=("simbox screenshot", "simbox screenshot ipad -o ipad.png"),
    )
    shot.add_argument("device", nargs="?", default=None, help=_DEVICE_HELP)
    shot.add_argument(
        "-o", "--out", default=None, help="Output file (default: <device>-<time>.png here)."
    )

    new = _add_command(
        subparsers,
        json_parent,
        "new",
        "Create a SwiftUI app project in the current directory.",
        examples=("simbox new MyApp",),
    )
    new.add_argument("name", help="Project name.")

    run = _add_command(
        subparsers,
        json_parent,
        "run",
        "Build an app, install it on a simulator, and launch it.",
        examples=("simbox run", "simbox run MyApp --device ipad"),
    )
    run.add_argument("project", nargs="?", default=".", help="Project folder (default: here).")
    run.add_argument("--device", default=None, help=_DEVICE_HELP)
    run.add_argument("--release", action="store_true", help="Build in release mode.")
    run.add_argument(
        "--timeout", type=float, default=None, help="Seconds to allow (default: 1800)."
    )


@contextlib.contextmanager
def _step_progress(step: SetupStep) -> Iterator[None]:
    """Announce a setup step on stderr, with a live timer when attached to a terminal."""
    print(f"==> {step.title}: {step.detail}", file=sys.stderr, flush=True)
    start = time.monotonic()
    done = threading.Event()

    def _tick() -> None:
        while not done.wait(1.0):
            minutes, seconds = divmod(int(time.monotonic() - start), 60)
            print(f"\r    working... {minutes}:{seconds:02d}", end="", file=sys.stderr, flush=True)

    ticker = threading.Thread(target=_tick, daemon=True) if sys.stderr.isatty() else None
    if ticker is not None:
        ticker.start()
    try:
        yield
    finally:
        done.set()
        if ticker is not None:
            ticker.join()
            print("\r\033[K", end="", file=sys.stderr, flush=True)


def _confirm() -> bool:
    print("Continue? [Y/n] ", end="", file=sys.stderr, flush=True)
    answer = sys.stdin.readline()
    if not answer:  # EOF is not consent
        print("", file=sys.stderr)
        return False
    return answer.strip().lower() in {"", "y", "yes"}


def _default_gpu(config: SimboxConfig | None) -> str | None:
    from simbox.config import resolve_option

    return resolve_option(
        None,
        env_var="SIMBOX_GPU",
        config_value=config.gpu if config is not None else None,
        default=None,
    )


def _handle_setup(
    paths: SimboxPaths, args: argparse.Namespace, *, config: SimboxConfig | None
) -> int:
    from simbox import quickstart
    from simbox.config import resolve_option

    xcode_source = (
        quickstart.validate_xcode_source(require_cli_path(args.xcode, "--xcode"))
        if args.xcode is not None
        else quickstart.find_xcode_archive()
    )
    options = quickstart.SetupOptions(
        device=args.device,
        xcode_source=xcode_source,
        dev_tools=args.dev,
        gpu=_default_gpu(config),
        engine_tag=resolve_option(
            None,
            env_var="SIMBOX_X86SIM_TAG",
            config_value=config.x86sim_tag if config is not None else None,
            default=None,
        ),
    )
    native = resolve_attr("NativeSimulatorClient")(paths=paths)
    turbo = resolve_attr("NativeTurboClient")(paths=paths) if args.dev else None
    plan = quickstart.inspect_setup(paths, options, native=native, turbo=turbo)

    if args.dry_run:
        if args.json:
            print_json({"ok": True, **plan.to_dict()})
        else:
            print(format_setup_plan(plan))
        return 0

    if not plan.ready:
        if not args.json:
            print(format_setup_plan(plan), end="\n\n", flush=True)
        if args.json:
            quickstart.raise_if_blocked(plan)
        elif plan.blocker is not None:  # the plan above already says how to fix it
            print(f"Setup is waiting for you: {plan.blocker.title}", file=sys.stderr)
            return 1
        if not args.yes:
            if args.json or not sys.stdin.isatty():
                raise SimboxError(
                    "Setup needs confirmation before downloading",
                    hint="Pass --yes to run without prompts, or --dry-run to only look.",
                )
            if not _confirm():
                print("Nothing was changed.", file=sys.stderr)
                return 1
        plan = quickstart.run_setup(
            paths, options, native=native, turbo=turbo, plan=plan, progress=_step_progress
        )

    if args.json:
        print_json({"ok": True, **plan.to_dict()})
    else:
        print(f"Ready. Start it with: simbox start {plan.target.name}")
    return 0


def _handle_status(paths: SimboxPaths, args: argparse.Namespace) -> int:
    from simbox import quickstart

    native = resolve_attr("NativeSimulatorClient")(paths=paths)
    options = quickstart.SetupOptions(xcode_source=quickstart.find_xcode_archive())
    plan = quickstart.inspect_setup(paths, options, native=native)
    running = [d for d in plan.devices if d.state == "running"]
    if plan.blocker is not None and plan.blocker.key == "apple-parts":
        next_command = "simbox setup --xcode /path/to/Xcode.xip"
    elif not plan.ready:
        next_command = "simbox setup"
    elif running:
        next_command = f"simbox screenshot {running[0].name}"
    else:
        next_command = f"simbox start {plan.target.name}"

    if args.json:
        print_json(
            {
                "ok": True,
                **plan.to_dict(),
                "devices": [d.to_dict() for d in plan.devices],
                "next": next_command,
            }
        )
        return 0
    print(format_setup_plan(plan))
    if plan.devices:
        print(f"\n{format_native_devices(plan.devices)}")
    print(f"\nNext: {next_command}")
    return 0


def _pick_device(
    native: NativeSimulatorClient,
    cli_device: str | None,
    *,
    config: SimboxConfig | None,
    running_only: bool = False,
) -> X86SimDevice:
    from simbox.quickstart import select_device

    requested = resolve_native_device_arg(cli_device, config=config)
    return select_device(native.list_devices(), requested, running_only=running_only)


def _handle_run(
    paths: SimboxPaths, args: argparse.Namespace, *, config: SimboxConfig | None
) -> int:
    from simbox.quickstart import require_bootable

    project = require_cli_path(args.project, "project")
    if not project.is_dir() or project.suffix.lower() == ".app":
        raise SimboxError(
            f"Not a project folder: {project}",
            hint="To install an app that is already built, use 'simbox native install'.",
        )
    native = resolve_attr("NativeSimulatorClient")(paths=paths)
    device = _pick_device(native, args.device, config=config)
    require_bootable(native)
    turbo = resolve_attr("NativeTurboClient")(paths=paths)
    if turbo.dev_status().get("ready_sim") is not True:
        raise SimboxError(
            "The app build tools are not installed",
            hint="Run 'simbox setup --dev' first.",
        )
    output = turbo.dev_run(
        project,
        device=device.name,
        start=True,
        release=args.release,
        timeout=resolve_timeout_arg(args.timeout, config=config, default=_BUILD_TIMEOUT),
    )
    if args.json:
        print_json({"ok": True, "device": device.name, "output": output})
    else:
        print_output(output or f"Running on {device.name}")
        print(
            "View in a browser: simbox native serve start --listen 127.0.0.1:7380 "
            f"--phone {shlex.quote(device.name)}"
        )
    return 0


def _handle_stop(
    native: NativeSimulatorClient, args: argparse.Namespace, *, config: SimboxConfig | None
) -> int:
    if args.stop_all:
        if args.device is not None:
            raise SimboxError("Pass a device name or --all, not both")
        names = [d.name for d in native.list_devices() if d.state == "running"]
    else:
        names = [_pick_device(native, args.device, config=config, running_only=True).name]
    for name in names:
        native.stop_device(name)
    if args.json:
        print_json({"ok": True, "stopped": names})
    else:
        print(f"Stopped {', '.join(names)}" if names else "No simulator is running.")
    return 0


def handle_everyday_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    from simbox.quickstart import require_bootable, require_engine

    if args.command == "setup":
        return _handle_setup(paths, args, config=config)
    if args.command == "status":
        return _handle_status(paths, args)

    require_engine(paths)
    if args.command == "run":
        return _handle_run(paths, args, config=config)

    if args.command == "new":
        output = resolve_attr("NativeTurboClient")(paths=paths).dev_new(
            args.name, parent_dir=Path.cwd()
        )
        if args.json:
            print_json({"ok": True, "name": args.name, "output": output})
        else:
            print_output(output)
            print(f"Next: simbox run {args.name}")
        return 0

    native = resolve_attr("NativeSimulatorClient")(paths=paths)
    if args.command == "stop":
        return _handle_stop(native, args, config=config)

    if args.command == "start":
        from simbox.native import DEFAULT_X86SIM_BOOT_TIMEOUT

        device = _pick_device(native, args.device, config=config)
        if device.hung:
            raise SimboxError(
                f"Simulator {device.name!r} is hung.",
                hint="Inspect 'simbox status' before stopping or restarting it.",
            )
        if device.state == "running" and device.home:
            if args.json:
                print_json({"ok": True, "device": device.name, "already_running": True})
            else:
                print(f"{device.name} is already running.")
            return 0
        require_bootable(native)
        result = native.start_device(
            device.name,
            home_timeout=resolve_timeout_arg(
                args.timeout, config=config, default=DEFAULT_X86SIM_BOOT_TIMEOUT
            ),
            gpu=_default_gpu(config),
        )
        result.require_ready()
        if args.json:
            print_json({"ok": True, "already_running": False, **result.to_dict()})
        else:
            print(format_native_boot(result))
        return 0

    if args.command == "open":
        device = _pick_device(native, args.device, config=config)
        native.open_hub(device.name)
        if args.json:
            print_json({"ok": True, "device": device.name})
        else:
            print(f"Opened {device.name}")
        return 0

    if args.command == "screenshot":
        device = _pick_device(native, args.device, config=config, running_only=True)
        out = (
            require_cli_path(args.out, "--out")
            if args.out is not None
            else Path(f"{device.name}-{time.strftime('%Y%m%d-%H%M%S')}.png")
        )
        saved = native.screenshot(device.name, out)
        if args.json:
            print_json({"ok": True, "device": device.name, "path": str(saved)})
        else:
            print(f"Saved {saved}")
        return 0

    raise SimboxError(f"Unhandled command: {args.command!r}")

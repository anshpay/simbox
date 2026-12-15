"""Root CLI parser assembly, logging/config wiring, dispatch, and exit-code handling."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Iterable, Sequence
from typing import Any, TypeVar, overload

from simbox import get_version
from simbox.cli.common import add_verbosity_flags, make_json_parent, print_json
from simbox.cli.completion import generate_completion, register_completion_parser
from simbox.cli.dev import handle_dev_command, register_dev_parsers
from simbox.cli.doctor import handle_doctor_command, register_doctor_parser
from simbox.cli.drivers import handle_drivers_command, register_drivers_parsers
from simbox.cli.engine import handle_engine_command, register_engine_parsers
from simbox.cli.everyday import (
    EVERYDAY_COMMANDS,
    handle_everyday_command,
    register_everyday_parsers,
)
from simbox.cli.fabric import (
    handle_fabric_command,
    handle_topology_command,
    register_fabric_parsers,
    register_topology_parsers,
)
from simbox.cli.interop import handle_interop_command, register_interop_parsers
from simbox.cli.iphone import handle_iphone_command, register_iphone_parsers
from simbox.cli.mesh import handle_mesh_command, register_mesh_parsers
from simbox.cli.native import handle_native_command, register_native_parsers
from simbox.cli.profiles import handle_profiles_command, register_profiles_parsers
from simbox.cli.serve import handle_serve_command, register_serve_parsers
from simbox.cli.state import handle_state_command, register_state_parsers
from simbox.cli.sweep import handle_sweep_command, register_sweep_parsers
from simbox.cli.turbo import (
    handle_host_command,
    handle_turbo_command,
    register_turbo_parsers,
)
from simbox.cli.vm import (
    handle_snapshot_command,
    handle_vm_command,
    register_snapshot_parsers,
    register_vm_parsers,
)
from simbox.cli.workflow import handle_workflow_command, register_workflow_parsers
from simbox.config import load_config
from simbox.errors import ExitCode, SimboxError, classify_error_exit_code
from simbox.logging_setup import configure_logging
from simbox.paths import SimboxPaths

_CLI_DESCRIPTION = "Run Apple simulators, build Apple apps, and run macOS VMs on Linux."

_APPLE_NOTICE = (
    "Apple restricts Xcode and SDK use to Apple hardware running macOS. "
    "Apple also prohibits running macOS on non-Apple hosts. "
    "Violations can lead to app rejection or removal, certificate revocation "
    "or loss of developer membership. "
    "https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks"
)

_CLI_EPILOG = f"""\
New here? Run 'simbox setup', then 'simbox start'.
Run 'simbox <command> --help' for details on any command.

{_APPLE_NOTICE}

Exit codes: 0=ok, 1=error, 2=usage. Set SIMBOX_STRUCTURED_EXIT_CODES=1 for
3=host not ready, 4=missing engine, 5=guest or simulator error."""

COMMAND_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Everyday commands", EVERYDAY_COMMANDS),
    ("Simulators and apps, in full", ("native", "dev", "turbo")),
    ("macOS virtual machines", ("vm", "snapshot", "iphone", "profiles", "drivers")),
    (
        "Projects with a simbox.toml",
        ("up", "down", "fabric", "workflow", "build", "test", "verify", "replay", "sweep", "state"),
    ),
    ("Other machines and tools", ("serve", "join", "mesh", "interop")),
    ("This machine", ("doctor", "engine", "host", "completion", "version")),
)


class _LazyVersionAction(argparse.Action):
    """Print ``simbox <version>`` without importing ``importlib.metadata`` at startup."""

    def __init__(
        self,
        option_strings: Sequence[str],
        dest: str = argparse.SUPPRESS,
        default: str = argparse.SUPPRESS,
        help: str | None = "show program's version number and exit",
    ) -> None:
        super().__init__(
            option_strings=option_strings,
            dest=dest,
            default=default,
            nargs=0,
            help=help,
        )

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        parser._print_message(f"simbox {get_version()}\n", sys.stdout)
        parser.exit()


_N = TypeVar("_N")


class _SimboxArgumentParser(argparse.ArgumentParser):
    """ArgumentParser preserving ``--`` forwarded tails consistently across CPython 3.12.0+."""

    double_dash_tail_dest: str | None = None

    @overload
    def parse_known_args(
        self,
        args: Iterable[str] | None = None,
        namespace: None = None,
    ) -> tuple[argparse.Namespace, list[str]]: ...

    @overload
    def parse_known_args(
        self,
        args: Iterable[str] | None,
        namespace: _N,
    ) -> tuple[_N, list[str]]: ...

    @overload
    def parse_known_args(
        self,
        *,
        namespace: _N,
    ) -> tuple[_N, list[str]]: ...

    def parse_known_args(
        self,
        args: Iterable[str] | None = None,
        namespace: Any = None,
    ) -> tuple[Any, list[str]]:
        dest = self.double_dash_tail_dest
        if isinstance(dest, str) and dest and args is not None:
            arg_list = list(args)
            tail: list[str] = []
            if "--" in arg_list:
                sep_idx = arg_list.index("--")
                head = arg_list[:sep_idx]
                tail = arg_list[sep_idx + 1 :]
            else:
                head = arg_list
            ns, extras = super().parse_known_args(head, namespace)
            # CPython 3.12.0-3.12.6 pops nargs='*' positionals when seeing an option
            # before them, stranding subsequent non-option positionals in ``extras``.
            if extras and all(self._parse_optional(tok) is None for tok in extras):
                tail = [*extras, *tail]
                extras = []
            if tail:
                existing = list(getattr(ns, dest, None) or [])
                setattr(ns, dest, [*existing, *tail])
            return ns, extras
        return super().parse_known_args(args, namespace)


class _RootParser(_SimboxArgumentParser):
    """Root parser whose help lists commands by purpose instead of one flat block."""

    def format_help(self) -> str:
        helps: dict[str, str] = {}
        for action in self._actions:
            if isinstance(action, argparse._SubParsersAction):
                helps = {choice.dest: choice.help or "" for choice in action._choices_actions}
        lines = ["usage: simbox <command> [options]", "", _CLI_DESCRIPTION]
        for title, names in COMMAND_GROUPS:
            lines.extend(["", f"{title}:"])
            lines.extend(f"  {name:<12} {helps[name]}" for name in names)
        lines.extend(
            [
                "",
                "Global options (before the command):",
                "  -h, --help     Show this help.",
                "  --version      Show the version.",
                "  -v, --verbose  Show more log output (-vv for debug).",
                "  -q, --quiet    Only show errors.",
                "  --debug        Same as -vv.",
                "",
                _CLI_EPILOG,
                "",
            ]
        )
        return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = _RootParser(prog="simbox", usage="simbox <command> [options]")
    parser.add_argument("--version", action=_LazyVersionAction)
    add_verbosity_flags(parser)

    json_parent = make_json_parent()
    parser_class: type[argparse.ArgumentParser] = _SimboxArgumentParser
    subparsers = parser.add_subparsers(dest="command", prog="simbox", parser_class=parser_class)

    register_everyday_parsers(subparsers, json_parent)
    subparsers.add_parser("version", help="Print simbox version.")
    register_completion_parser(subparsers)
    register_doctor_parser(subparsers, json_parent)
    register_profiles_parsers(subparsers, json_parent)
    register_engine_parsers(subparsers, json_parent)
    register_vm_parsers(subparsers, json_parent)
    register_snapshot_parsers(subparsers, json_parent)
    register_iphone_parsers(subparsers, json_parent)
    register_native_parsers(subparsers, json_parent)
    register_turbo_parsers(subparsers, json_parent)
    register_dev_parsers(subparsers, json_parent)
    register_drivers_parsers(subparsers, json_parent)
    register_serve_parsers(subparsers, json_parent)
    register_fabric_parsers(subparsers, json_parent)
    register_topology_parsers(subparsers, json_parent)
    register_mesh_parsers(subparsers, json_parent)
    register_workflow_parsers(subparsers, json_parent)
    register_sweep_parsers(subparsers, json_parent)
    register_state_parsers(subparsers, json_parent)
    register_interop_parsers(subparsers, json_parent)

    return parser


def _use_structured_exit_codes() -> bool:
    return os.environ.get("SIMBOX_STRUCTURED_EXIT_CODES", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _handle_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.command == "version":
        print(f"simbox {get_version()}")
        return int(ExitCode.OK)

    if args.command == "completion":
        sys.stdout.write(generate_completion(parser, args.shell))
        return int(ExitCode.OK)

    if args.command == "profiles":
        return handle_profiles_command(args)

    paths = SimboxPaths()
    config = load_config()
    structured = _use_structured_exit_codes()

    if args.command in EVERYDAY_COMMANDS:
        return handle_everyday_command(paths, args, config=config)

    if args.command == "host":
        return handle_host_command(paths, args, config=config)

    if args.command == "turbo":
        return handle_turbo_command(paths, args, config=config)

    if args.command == "dev":
        return handle_dev_command(paths, args, config=config)

    if args.command == "drivers":
        return handle_drivers_command(paths, args, config=config)

    if args.command == "serve":
        return handle_serve_command(paths, args, config=config)

    if args.command == "fabric":
        return handle_fabric_command(paths, args, config=config)

    if args.command in {"up", "down"}:
        return handle_topology_command(paths, args, config=config)

    if args.command in {"join", "mesh"}:
        return handle_mesh_command(paths, args, config=config)

    if args.command in {"workflow", "build", "test", "verify", "replay"}:
        return handle_workflow_command(paths, args, config=config)

    if args.command == "sweep":
        return handle_sweep_command(paths, args, config=config)

    if args.command == "state":
        return handle_state_command(paths, args, config=config)

    if args.command == "interop":
        return handle_interop_command(paths, args, config=config)

    if args.command == "doctor":
        rc = handle_doctor_command(paths, args, config=config)
        return int(ExitCode.HOST_UNREADY) if (rc != 0 and structured) else rc

    if args.command == "engine":
        rc = handle_engine_command(paths, args, config=config)
        return int(ExitCode.MISSING_ENGINE) if (rc != 0 and structured) else rc

    if args.command == "vm":
        return handle_vm_command(paths, args, config=config)

    if args.command == "snapshot":
        return handle_snapshot_command(paths, args, config=config)

    if args.command == "iphone":
        rc = handle_iphone_command(paths, args, config=config)
        return int(ExitCode.GUEST_ERROR) if (rc != 0 and structured) else rc

    if args.command == "native":
        rc = handle_native_command(paths, args, config=config)
        if rc != 0 and structured:
            if getattr(args, "native_cmd", None) == "runtime":
                return int(ExitCode.GUEST_ERROR)
            return int(ExitCode.HOST_UNREADY)
        return rc

    raise SimboxError(f"Unhandled command: {args.command!r}")


def _silence_broken_stdout() -> None:
    """Redirect stdout fd to /dev/null so interpreter shutdown flush never exits 120."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except (OSError, ValueError):
        pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return int(ExitCode.OK)
    want_json = bool(getattr(args, "json", False))
    structured_rc = _use_structured_exit_codes()

    configure_logging(
        verbose=int(getattr(args, "verbose", 0)),
        debug=bool(getattr(args, "debug", False)),
        quiet=bool(getattr(args, "quiet", False)),
    )

    try:
        try:
            if (
                getattr(args, "apple_notice", False)
                and not want_json
                and not getattr(args, "quiet", False)
            ):
                print(f"Warning: {_APPLE_NOTICE}", file=sys.stderr)
            rc = _handle_command(args, parser)
        except SimboxError as exc:
            if want_json:
                payload: dict[str, Any] = {
                    "ok": False,
                    "error": exc.message,
                    "type": type(exc).__name__,
                }
                if exc.hint:
                    payload["hint"] = exc.hint
                print_json(payload)
            else:
                print(f"error: {exc.message}", file=sys.stderr)
                if exc.hint:
                    print(f"hint: {exc.hint}", file=sys.stderr)
            rc = (
                int(classify_error_exit_code(exc)) if structured_rc else int(ExitCode.GENERAL_ERROR)
            )
        except BrokenPipeError:
            raise
        except OSError as exc:
            if want_json:
                print_json(
                    {
                        "ok": False,
                        "error": str(exc),
                        "type": type(exc).__name__,
                    }
                )
            else:
                print(f"error: {exc}", file=sys.stderr)
            rc = int(ExitCode.GENERAL_ERROR)
        sys.stdout.flush()
        return rc
    except KeyboardInterrupt:
        return int(ExitCode.INTERRUPTED)
    except BrokenPipeError:
        _silence_broken_stdout()
        return int(ExitCode.BROKEN_PIPE)

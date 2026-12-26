"""Root CLI parser assembly, logging/config wiring, dispatch, and exit-code handling."""

from __future__ import annotations

import argparse
import importlib
import os
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from contextlib import suppress
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any, NoReturn, TypeVar, overload

from simbox import get_version
from simbox.cli.common import (
    EVERYDAY_COMMANDS,
    NATIVE_VERBS,
    TOP_HELP,
    add_verbosity_flags,
    make_json_parent,
    print_json,
)
from simbox.errors import ExitCode, SimboxError, classify_error_exit_code

_CLI_DESCRIPTION = (
    "Run mobile workflows across Linux, team-owned Macs and Android with one simbox.toml."
)

_APPLE_NOTICE = (
    "Apple restricts Xcode and SDK use to Apple hardware running macOS. "
    "Apple also prohibits running macOS on non-Apple hosts. "
    "Violations can lead to app rejection or removal, certificate revocation "
    "or loss of developer membership. "
    "https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks"
)

_CLI_EPILOG = f"""\
Native verification (v2 platform wheels or simbox-v2)
  init-spec, snap, fork, recover-staging, chaos, diff, equiv, verify --world, shrink, bisect
  mcp     Serve local tools over stdio.
  driver  Probe, route, capture, restore and stop mobile devices.
  play    Play recorded movement into a running virtual phone.
Run 'simbox help' for native commands or 'simbox help verify' for .simspec flags.
Python-only installs need the standalone simbox-v2 binary for these commands.

Start offline with 'simbox fabric init' and 'simbox workflow run verify-pr'.
Run 'simbox <command> --help' for details on any command.

{_APPLE_NOTICE}

Exit codes: 0=success. Native commands use 1 for differences, failed checks,
uncertain results or required reconciliation, and 2 for usage or execution errors.
Python commands use 1=error, 2=usage. Set SIMBOX_STRUCTURED_EXIT_CODES=1 for
3=host not ready, 4=missing engine, 5=guest or simulator error."""

COMMAND_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Project workflows",
        ("fabric", "workflow", "build", "test", "verify", "replay", "sweep", "state", "up", "down"),
    ),
    ("Everyday commands", EVERYDAY_COMMANDS),
    ("Simulators and apps, in full", ("native", "dev", "turbo")),
    ("macOS virtual machines", ("vm", "snapshot", "iphone", "profiles", "drivers")),
    (
        "Other machines and tools",
        ("serve", "join", "mesh", "interop", "physical-ios", "acceptance"),
    ),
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
_JSON_USAGE_ERRORS: ContextVar[bool] = ContextVar("_JSON_USAGE_ERRORS", default=False)


class _CliUsageError(Exception):
    """Internal signal translating argparse usage errors to structured JSON."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


if TYPE_CHECKING:
    from _typeshed import SupportsWrite


class _SimboxArgumentParser(argparse.ArgumentParser):
    """ArgumentParser preserving ``--`` forwarded tails consistently across CPython 3.12.0+."""

    double_dash_tail_dest: str | None = None

    def _print_message(self, message: str, file: SupportsWrite[str] | None = None) -> None:
        # argparse suppresses OSError, including EPIPE on unbuffered stdout.
        if file is not None and file is sys.stdout:
            if message:
                try:
                    file.write(message)
                except OSError as exc:
                    raise SystemExit(_stdout_error(exc)) from None
            return
        super()._print_message(message, file)

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        """Flush argparse output before ``SystemExit`` reaches interpreter shutdown.

        Help and version actions call ``ArgumentParser.exit`` directly, so the
        outer ``main`` exception handler cannot translate a pipe closed by the
        consumer.  Flushing here makes that path deterministic and replaces the
        Python stream after ``EPIPE`` so shutdown does not emit a second error.
        """
        if message:
            self._print_message(message, sys.stderr)
        if status == 0:
            try:
                sys.stdout.flush()
            except OSError as exc:
                raise SystemExit(_stdout_error(exc)) from None
        raise SystemExit(status)

    def error(self, message: str) -> NoReturn:
        if _JSON_USAGE_ERRORS.get():
            raise _CliUsageError(message)
        super().error(message)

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


_INVALID_COMMAND = re.compile(
    r"^argument command: invalid choice: (?P<verb>.+) \(choose from (?P<choices>.*)\)$", re.S
)


def _command_choice_error(message: str) -> str:
    """Name native verbs in an invalid-command error (they have no Python parser).

    A native verb that reaches Python means the native frontend is missing, so
    say how to get it instead of calling a real command invalid.
    """
    match = _INVALID_COMMAND.match(message)
    if match is None:
        return message
    verb, choices = match.group("verb"), match.group("choices")
    if verb.strip("'\"") in NATIVE_VERBS:
        return (
            f"{verb} is a native verification command, and this install has no native "
            "frontend. Install a v2 platform wheel or the standalone simbox-v2 binary "
            "to use it."
        )
    quote = "'" if choices.startswith("'") else ""
    native = ", ".join(f"{quote}{name}{quote}" for name in NATIVE_VERBS)
    return f"argument command: invalid choice: {verb} (choose from {choices}, {native})"


def _format_root_help(helps: Mapping[str, str]) -> str:
    lines = ["usage: simbox <command> [options]", "", _CLI_DESCRIPTION]
    for title, names in COMMAND_GROUPS:
        lines.extend(["", f"{title}:"])
        lines.extend(f"  {name:<12} {helps[name]}" for name in names)
    lines.extend(
        [
            "",
            "Global options (before the command):",
            "  -h, --help     Show this help.",
            "  -V, --version  Show the version.",
            "  -v, --verbose  Show more log output (-vv for debug).",
            "  -q, --quiet    Only show errors.",
            "  --debug        Same as -vv.",
            "  --json         Output JSON, the same as --json after the command.",
            "",
            _CLI_EPILOG,
            "",
        ]
    )
    return "\n".join(lines)


class _RootParser(_SimboxArgumentParser):
    """Root parser whose help lists commands by purpose instead of one flat block."""

    def error(self, message: str) -> NoReturn:
        super().error(_command_choice_error(message))

    def format_help(self) -> str:
        helps: Mapping[str, str] = TOP_HELP
        for action in self._actions:
            if isinstance(action, argparse._SubParsersAction):
                helps = {choice.dest: choice.help or "" for choice in action._choices_actions}
        return _format_root_help(helps)


_REGISTRATIONS: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (EVERYDAY_COMMANDS, "everyday", "register_everyday_parsers"),
    (("version",), "", ""),
    (("completion",), "completion", "register_completion_parser"),
    (("doctor",), "doctor", "register_doctor_parser"),
    (("profiles",), "profiles", "register_profiles_parsers"),
    (("engine",), "engine", "register_engine_parsers"),
    (("vm",), "vm", "register_vm_parsers"),
    (("snapshot",), "vm", "register_snapshot_parsers"),
    (("iphone",), "iphone", "register_iphone_parsers"),
    (("physical-ios",), "physical_ios", "register_physical_ios_parsers"),
    (("acceptance",), "acceptance", "register_acceptance"),
    (("native",), "native", "register_native_parsers"),
    (("host", "turbo"), "turbo", "register_turbo_parsers"),
    (("dev",), "dev", "register_dev_parsers"),
    (("drivers",), "drivers", "register_drivers_parsers"),
    (("serve",), "serve", "register_serve_parsers"),
    (("fabric",), "fabric", "register_fabric_parsers"),
    (("up", "down"), "fabric", "register_topology_parsers"),
    (("join", "mesh"), "mesh", "register_mesh_parsers"),
    (("workflow", "build", "test", "verify", "replay"), "workflow", "register_workflow_parsers"),
    (("sweep",), "sweep", "register_sweep_parsers"),
    (("state",), "state", "register_state_parsers"),
    (("interop",), "interop", "register_interop_parsers"),
)

_HANDLERS: dict[str, tuple[str, str]] = {
    **dict.fromkeys(EVERYDAY_COMMANDS, ("everyday", "handle_everyday_command")),
    "host": ("turbo", "handle_host_command"),
    "turbo": ("turbo", "handle_turbo_command"),
    "dev": ("dev", "handle_dev_command"),
    "drivers": ("drivers", "handle_drivers_command"),
    "serve": ("serve", "handle_serve_command"),
    "fabric": ("fabric", "handle_fabric_command"),
    "up": ("fabric", "handle_topology_command"),
    "down": ("fabric", "handle_topology_command"),
    "join": ("mesh", "handle_mesh_command"),
    "mesh": ("mesh", "handle_mesh_command"),
    **dict.fromkeys(
        ("workflow", "build", "test", "verify", "replay"),
        ("workflow", "handle_workflow_command"),
    ),
    "sweep": ("sweep", "handle_sweep_command"),
    "state": ("state", "handle_state_command"),
    "interop": ("interop", "handle_interop_command"),
    "doctor": ("doctor", "handle_doctor_command"),
    "engine": ("engine", "handle_engine_command"),
    "vm": ("vm", "handle_vm_command"),
    "snapshot": ("vm", "handle_snapshot_command"),
    "iphone": ("iphone", "handle_iphone_command"),
    "native": ("native", "handle_native_command"),
}

_STRUCTURED_EXIT: dict[str, ExitCode] = {
    "doctor": ExitCode.HOST_UNREADY,
    "engine": ExitCode.MISSING_ENGINE,
    "iphone": ExitCode.GUEST_ERROR,
}


def _build_parser(*, only: str | None = None) -> argparse.ArgumentParser:
    parser: argparse.ArgumentParser = _RootParser(
        prog="simbox",
        description=_CLI_DESCRIPTION,
        epilog=_CLI_EPILOG,
        # _argv_requests_json and the native CLI only know the full option names.
        allow_abbrev=False,
    )
    parser.add_argument("-V", "--version", action=_LazyVersionAction)
    add_verbosity_flags(parser)
    # Native verbs accept --json before the verb; accept it here too and hand it
    # to the subcommand after parsing (see _apply_root_json).
    parser.add_argument(
        "--json",
        dest="root_json",
        action="store_true",
        help="Output JSON, the same as --json after the command.",
    )

    json_parent = make_json_parent()
    parser_class: type[argparse.ArgumentParser] = _SimboxArgumentParser
    subparsers = parser.add_subparsers(dest="command", prog="simbox", parser_class=parser_class)

    for names, mod_name, reg_name in _REGISTRATIONS:
        if only is not None and only not in names:
            for name in names:
                subparsers.add_parser(name, help=TOP_HELP[name])
            continue
        if not mod_name:
            subparsers.add_parser("version", help=TOP_HELP["version"])
        elif mod_name == "completion":
            importlib.import_module("simbox.cli.completion").register_completion_parser(subparsers)
        else:
            reg = getattr(importlib.import_module(f"simbox.cli.{mod_name}"), reg_name)
            reg(subparsers, json_parent)

    return parser


def build_parser() -> argparse.ArgumentParser:
    return _build_parser(only=None)


def _use_structured_exit_codes() -> bool:
    return os.environ.get("SIMBOX_STRUCTURED_EXIT_CODES", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _argv_requests_json(argv: Sequence[str]) -> bool:
    for tok in argv:
        if tok == "--":
            break
        if tok == "--json":
            return True
    return False


def _selected_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> str:
    """Return the full selected command path, such as ``simbox vm show``."""
    path = [parser.prog]
    while action := next(
        (a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None
    ):
        name = getattr(args, action.dest, None)
        if name not in action.choices:
            break
        path.append(name)
        parser = action.choices[name]
    return " ".join(path)


def _apply_root_json(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Treat ``simbox --json CMD`` like ``simbox CMD --json``."""
    if not getattr(args, "root_json", False):
        return
    if args.command is None:
        parser.error("--json requires a command")
    if not hasattr(args, "json"):
        parser.error(f"--json is not supported by '{_selected_command(args, parser)}'")
    args.json = True


def _handle_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    cmd = args.command
    if cmd == "version":
        print(f"simbox {get_version()}")
        return int(ExitCode.OK)
    if cmd == "completion":
        from simbox.cli.completion import generate_completion

        sys.stdout.write(generate_completion(parser, args.shell))
        return int(ExitCode.OK)
    if cmd == "profiles":
        from simbox.cli.profiles import handle_profiles_command

        return handle_profiles_command(args)

    from simbox.config import load_config
    from simbox.paths import SimboxPaths

    paths = SimboxPaths()
    config = load_config()
    structured = _use_structured_exit_codes()
    if cmd == "acceptance":
        from simbox.cli.acceptance import handle_acceptance

        return handle_acceptance(paths, args)
    if cmd == "physical-ios":
        from simbox.cli.physical_ios import handle_physical_ios

        return handle_physical_ios(paths, args)

    target = _HANDLERS.get(cmd)
    if target is None:
        raise SimboxError(f"Unhandled command: {cmd!r}")
    mod_name, fn_name = target
    handler = getattr(importlib.import_module(f"simbox.cli.{mod_name}"), fn_name)
    rc = int(handler(paths, args, config=config))
    if rc != 0 and structured:
        if cmd in _STRUCTURED_EXIT:
            return int(_STRUCTURED_EXIT[cmd])
        if cmd == "native":
            return int(
                ExitCode.GUEST_ERROR
                if getattr(args, "native_cmd", None) == "runtime"
                else ExitCode.HOST_UNREADY
            )
    return rc


def _stdout_error(exc: OSError) -> int:
    """Replace failed stdout so interpreter shutdown cannot retry the write.

    Do not replace the descriptor underneath ``sys.stdout``.  Test runners and
    embedders may own that descriptor and still need to read it during their
    teardown.  A descriptor-level ``dup2`` therefore turns an otherwise
    handled broken pipe into an ``EBADF`` during pytest capture teardown.
    """
    try:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        sys.stdout = open(  # noqa: SIM115 - intentionally retained until process shutdown
            os.devnull,
            "w",
            encoding=encoding,
            errors="backslashreplace",
        )
    except (OSError, ValueError):
        pass
    if isinstance(exc, BrokenPipeError):
        return int(ExitCode.BROKEN_PIPE)
    with suppress(OSError):
        print(f"error: cannot write to stdout: {exc}", file=sys.stderr)
    return int(ExitCode.GENERAL_ERROR)


def _show_command_help(parser: argparse.ArgumentParser, path: Sequence[str]) -> None:
    """Walk only registered commands. Never parse a help topic as executable argv."""
    for name in path:
        child = next(
            (
                action.choices[name]
                for action in parser._actions
                if isinstance(action, argparse._SubParsersAction) and name in action.choices
            ),
            None,
        )
        if child is None:
            parser.error(f"unknown help topic {name!r} for {parser.prog}")
        parser = child
    parser.print_help()


def _write_stdout(text: str) -> int | None:
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except OSError as exc:
        return _stdout_error(exc)
    return None


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if raw_argv in (["--version"], ["-V"], ["version"]):
            err = _write_stdout(f"simbox {get_version()}\n")
            if err is not None:
                return err
            if raw_argv == ["version"]:
                return int(ExitCode.OK)
            raise SystemExit(0)
        if raw_argv in ([], ["-h"], ["--help"], ["help"]):
            root = _RootParser(prog="simbox", allow_abbrev=False)
            root.print_help()
            if raw_argv in (["-h"], ["--help"]):
                root.exit()
            try:
                sys.stdout.flush()
            except OSError as exc:
                return _stdout_error(exc)
            return int(ExitCode.OK)

        pre_json = _argv_requests_json(raw_argv)
        # Stop at "--" so that argparse, not the help shortcut, handles what follows it.
        verb = next(
            (i for i, arg in enumerate(raw_argv) if arg == "--" or not arg.startswith("-")),
            None,
        )
        if verb is None:
            only: str | None = ""
        elif raw_argv[verb] == "--":
            nxt = raw_argv[verb + 1] if verb + 1 < len(raw_argv) else ""
            only = None if nxt == "completion" else nxt
        elif raw_argv[verb] == "completion":
            only = None
        elif raw_argv[verb] == "help":
            only = raw_argv[verb + 1] if verb + 1 < len(raw_argv) else ""
        else:
            only = raw_argv[verb]
        parser = build_parser() if only is None else _build_parser(only=only)
        token = _JSON_USAGE_ERRORS.set(pre_json)
        try:
            if verb is not None and raw_argv[verb] == "help":
                if parser.parse_args(raw_argv[:verb]).root_json:
                    parser.error("--json is not supported by 'simbox help'")
                _show_command_help(parser, raw_argv[verb + 1 :])
                try:
                    sys.stdout.flush()
                except OSError as exc:
                    return _stdout_error(exc)
                return int(ExitCode.OK)
            args = parser.parse_args(raw_argv)
            _apply_root_json(args, parser)
            if args.command == "verify" and args.spec and args.spec.endswith(".simspec"):
                parser.error(
                    "Native .simspec verification requires --world. Use "
                    "simbox-v2 verify --spec FILE.simspec --world WORLD."
                )
        except _CliUsageError as exc:
            print_json({"ok": False, "error": exc.message, "type": "UsageError"})
            sys.stdout.flush()
            return int(ExitCode.USAGE_ERROR)
        finally:
            _JSON_USAGE_ERRORS.reset(token)

        if args.command is None:
            parser.print_help()
            try:
                sys.stdout.flush()
            except OSError as exc:
                return _stdout_error(exc)
            return int(ExitCode.OK)
        want_json = bool(getattr(args, "json", False))
        structured_rc = _use_structured_exit_codes()

        from simbox.logging_setup import configure_logging

        configure_logging(
            verbose=int(getattr(args, "verbose", 0)),
            debug=bool(getattr(args, "debug", False)),
            quiet=bool(getattr(args, "quiet", False)),
        )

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
        try:
            sys.stdout.flush()
        except OSError as exc:
            return _stdout_error(exc)
        return rc
    except KeyboardInterrupt:
        return int(ExitCode.INTERRUPTED)
    except BrokenPipeError as exc:
        return _stdout_error(exc)

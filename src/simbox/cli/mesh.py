"""CLI registration and handlers for ``simbox join`` and ``simbox mesh``."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from simbox.cli.common import print_json, print_output, resolve_attr
from simbox.core.handoff import HANDOFF_ROLES
from simbox.errors import FabricError, SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.fabric.drivers.remote_mesh import RemoteMeshClient
    from simbox.fabric.mesh_protocol import MeshNodeRecord

_BACKEND_CHOICES: tuple[str, ...] = (
    "linux-x86sim",
    "linux-kvm-vm",
    "mac-native",
    "android",
    "physical-ios",
    "mac-tart-vm",
)
_CODE_ENV_VAR = "SIMBOX_JOIN_CODE"
_AUTH_ENV_VAR = "SIMBOX_AUTH_TOKEN"
_CONSOLE_ENV_VAR = "SIMBOX_CONSOLE_URL"
_MIN_JOIN_TTL = 30
_MAX_JOIN_TTL = 900
_DEFAULT_JOIN_TTL = 300
_SENSITIVE_JOIN_KEYS: frozenset[str] = frozenset(
    {"key", "token", "code", "join_code", "auth_token", "secret"}
)
_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z", re.ASCII)


def _emit_json(payload: Any) -> None:
    try:
        print_json(payload)
    except FabricError:
        raise
    except (SimboxError, ValueError, TypeError) as exc:
        raise FabricError(f"Failed to serialize mesh command output as JSON: {exc}") from exc


def _require_non_empty(raw: str | None, label: str, *, hint: str | None = None) -> str:
    if raw is None or not raw.strip():
        raise FabricError(
            f"Invalid {label}: cannot be empty",
            hint=hint or f"Provide a non-empty value for {label}.",
        )
    return raw.strip()


def _optional_non_empty(raw: str | None, label: str) -> str | None:
    if raw is None:
        return None
    return _require_non_empty(raw, label)


def _validate_env_name(raw: str | None, flag: str, *, allow_dash: bool = False) -> str:
    value = _require_non_empty(raw, flag)
    if allow_dash and value == "-":
        return value
    if not _ENV_VAR_RE.match(value):
        raise FabricError(
            f"Invalid {flag} environment variable name",
            hint=f"Pass a valid POSIX env var name to {flag} (e.g. SIMBOX_AUTH_TOKEN).",
        )
    return value


def _read_secret_stream(prompt: str, max_chars: int, *, hint: str) -> str:
    is_tty = False
    if sys.stdin is not None:
        try:
            is_tty = bool(sys.stdin.isatty())
        except (OSError, ValueError):
            is_tty = False
    if is_tty:
        import getpass

        try:
            return getpass.getpass(prompt).strip()
        except (EOFError, OSError, UnicodeDecodeError) as exc:
            raise FabricError(f"Failed to read secret from terminal: {exc}", hint=hint) from exc
    try:
        return sys.stdin.readline(max_chars).strip() if sys.stdin is not None else ""
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise FabricError(f"Failed to read secret from stdin: {exc}", hint=hint) from exc


def _read_join_code(code_env: str) -> str:
    """Read a one-time join code from env, TTY prompt, or stdin (never CLI argv)."""
    env_var = _validate_env_name(code_env, "--code-env")
    hint = f"Generate a code with 'simbox mesh code' and pass it via {env_var}=... or stdin."
    env_val = os.environ.get(env_var)
    if env_val is not None and env_val.strip():
        raw_code = env_val.strip()
    else:
        raw_code = _read_secret_stream("One-time mesh join code: ", 128, hint=hint)
    if not raw_code:
        raise FabricError(
            f"One-time mesh join code is required (none provided via ${env_var} or stdin)",
            hint=hint,
        )
    from simbox.fabric.mesh_protocol import validate_join_code

    return validate_join_code(raw_code)


def _build_remote_client(args: argparse.Namespace) -> tuple[RemoteMeshClient, str]:
    if args.console is not None:
        console_url = _require_non_empty(args.console, "--console")
    else:
        env_url = os.environ.get(_CONSOLE_ENV_VAR, "").strip()
        if not env_url:
            raise FabricError(
                "Console URL is required for 'simbox mesh'",
                hint=f"Pass --console https://<host> or set {_CONSOLE_ENV_VAR}.",
            )
        console_url = env_url

    env_name = _validate_env_name(args.token_env, "--token-env", allow_dash=True)
    if env_name == "-":
        hint = f"Pipe a valid bearer token to stdin or set {_AUTH_ENV_VAR}."
        token = _read_secret_stream("Console bearer token: ", 512, hint=hint)
        if not token:
            raise FabricError("Console bearer token from stdin cannot be empty", hint=hint)
    else:
        token = os.environ.get(env_name, "").strip()
        if not token:
            raise FabricError(
                f"Console bearer token is not set in environment variable {env_name!r}",
                hint=f"Export {env_name}=<token> or pass --token-env - to read from stdin.",
            )

    client: RemoteMeshClient = resolve_attr("RemoteMeshClient")(console_url, token)
    resolved = getattr(client, "origin", None)
    canonical = resolved if isinstance(resolved, str) else console_url.rstrip("/")
    return client, canonical


def _add_mesh_client_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--console",
        default=None,
        metavar="URL",
        help=f"Console origin URL (defaults to ${_CONSOLE_ENV_VAR}).",
    )
    parser.add_argument(
        "--token-env",
        default=_AUTH_ENV_VAR,
        metavar="VAR",
        help=f"Env var holding console bearer token (default: {_AUTH_ENV_VAR}; '-' for stdin).",
    )


def register_mesh_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register top-level ``simbox join`` and ``simbox mesh`` commands."""
    join_p = subparsers.add_parser(
        "join",
        parents=[json_parent],
        allow_abbrev=False,
        help="Enroll or resume this host as an outbound mesh worker for a Simbox console.",
    )
    join_p.add_argument(
        "console_url",
        nargs="?",
        default=None,
        help="Console HTTPS URL (or http://127.0.0.1:<port>); optional with --resume.",
    )
    join_p.add_argument("--resume", action="store_true", help="Resume using saved credentials.")
    join_p.add_argument("--node-id", default=None, metavar="ID", help="Explicit mesh node ID.")
    join_p.add_argument(
        "--backend", choices=_BACKEND_CHOICES, default=None, help="Explicit local backend driver."
    )
    join_p.add_argument(
        "--label", action="append", default=[], metavar="LABEL", help="Node label (repeatable)."
    )
    join_p.add_argument(
        "--code-env",
        default=_CODE_ENV_VAR,
        metavar="VAR",
        help=f"Env var holding the one-time join code (default: {_CODE_ENV_VAR}).",
    )
    join_p.add_argument("--once", action="store_true", help="Run a single poll cycle and exit.")
    join_p.add_argument(
        "--allow-remote-exec",
        action="store_true",
        help=(
            "Explicit opt-in enabling remote allowlisted build/test step execution on this host "
            "(requires --exec-root; build plugins execute with this user's privileges)."
        ),
    )
    join_p.add_argument(
        "--exec-root",
        default=None,
        metavar="DIR",
        help=(
            "Workspace directory root for remote build/test steps "
            "(required with --allow-remote-exec)."
        ),
    )

    mesh_p = subparsers.add_parser(
        "mesh",
        allow_abbrev=False,
        help="Manage remote outbound mesh worker enrollment and nodes on a Simbox console.",
    )
    mesh_sub = mesh_p.add_subparsers(dest="mesh_cmd", required=True)

    handoff = mesh_sub.add_parser(
        "handoff",
        allow_abbrev=False,
        help="Use a local operator-approved handoff. Output is always JSON.",
    )
    actions = handoff.add_subparsers(dest="handoff_action", required=True)
    actions.add_parser(
        "discover",
        parents=[json_parent],
        allow_abbrev=False,
        help="Show the offline action schema.",
    )
    for action, role in HANDOFF_ROLES.items():
        leaf = actions.add_parser(
            action.replace("_", "-"),
            parents=[json_parent],
            allow_abbrev=False,
            help=f"Read the {role} credential from noninteractive stdin.",
        )
        leaf.add_argument("--socket", required=True, help="Private Unix socket path.")
        leaf.add_argument("--op-id", required=True, help="Approved operation ID.")
        if action == "events":
            leaf.add_argument("--after", default="0", help="Last applied event cursor.")

    code_p = mesh_sub.add_parser(
        "code",
        parents=[json_parent],
        allow_abbrev=False,
        help="Issue a one-time mesh join code for a worker node.",
    )
    _add_mesh_client_options(code_p)
    code_p.add_argument("--node-id", default=None, metavar="ID", help="Pin a specific node ID.")
    code_p.add_argument(
        "--label", action="append", default=[], metavar="LABEL", help="Enforced label (repeatable)."
    )
    code_p.add_argument(
        "--ttl",
        type=int,
        default=_DEFAULT_JOIN_TTL,
        metavar="SECONDS",
        help=f"Join code TTL in seconds ({_MIN_JOIN_TTL}-{_MAX_JOIN_TTL}; default: 300).",
    )

    nodes_p = mesh_sub.add_parser(
        "nodes",
        parents=[json_parent],
        allow_abbrev=False,
        help="List remote mesh nodes enrolled on the console.",
    )
    _add_mesh_client_options(nodes_p)

    revoke_p = mesh_sub.add_parser(
        "revoke",
        parents=[json_parent],
        allow_abbrev=False,
        help="Revoke an enrolled remote mesh node's credentials.",
    )
    revoke_p.add_argument("node_id", help="Mesh node ID to revoke.")
    _add_mesh_client_options(revoke_p)


def _format_join_summary(result: Mapping[str, Any]) -> str:
    labels = ", ".join(str(item) for item in (result.get("labels") or ())) or "-"
    mode = "resumed" if result.get("resumed") else "paired"
    lines = [
        f"Mesh worker {mode}: {result.get('node_id', '-')}",
        f"Origin:      {result.get('origin', '-')}",
        f"Backend:     {result.get('backend', '-')}",
        f"Provenance:  {result.get('provenance', '-')}",
        f"Labels:      {labels}",
    ]
    if result.get("once"):
        lines.append("Mode:        single-cycle (--once)")
    if result.get("credential_path"):
        lines.append(f"Credentials: {result['credential_path']}")
    return "\n".join(lines)


def _format_mesh_code(console_url: str, payload: Mapping[str, Any]) -> str:
    code = str(payload.get("code", ""))
    node_id = payload.get("node_id")
    labels = payload.get("labels") or []
    lines = [f"Join code:   {code}"]
    if node_id:
        lines.append(f"Node ID:     {node_id}")
    if labels:
        lines.append(f"Labels:      {', '.join(str(lbl) for lbl in labels)}")
    lines.append(f"Expires in:  {payload.get('expires_in', _DEFAULT_JOIN_TTL)}s")
    node_flag = f" --node-id {node_id}" if node_id else ""
    lines.append(f"Join cmd:    {_CODE_ENV_VAR}={code} simbox join {console_url}{node_flag}")
    return "\n".join(lines)


def _format_mesh_nodes_table(nodes: list[MeshNodeRecord]) -> str:
    if not nodes:
        return "No remote mesh nodes enrolled."
    headers = ("NODE_ID", "STATUS", "BACKEND", "PROVENANCE", "LABELS", "ACTIVE_JOBS")
    rows = [
        (
            n.node_id,
            "online" if n.online else "offline",
            n.backend.value,
            n.provenance.value,
            ",".join(n.labels) if n.labels else "-",
            str(n.active_jobs),
        )
        for n in nodes
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    lines = [
        "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip(),
        "  ".join("-" * widths[i] for i in range(len(headers))).rstrip(),
    ]
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(row))).rstrip())
    return "\n".join(lines)


def _handle_join(paths: SimboxPaths, args: argparse.Namespace) -> int:
    resume = bool(args.resume)
    if resume:
        origin = _optional_non_empty(args.console_url, "console_url")
        join_code: str | None = None
    else:
        origin = _require_non_empty(
            args.console_url,
            "console_url",
            hint="Pass an HTTPS console URL (e.g. 'simbox join https://...') or '--resume'.",
        )
        join_code = _read_join_code(args.code_env)

    node_id = _optional_non_empty(args.node_id, "--node-id")
    labels = tuple(_require_non_empty(lbl, "--label") for lbl in (args.label or ()))
    backend = resolve_attr("BackendKind")(args.backend) if args.backend is not None else None
    allow_remote_exec = bool(getattr(args, "allow_remote_exec", False))
    raw_exec_root = _optional_non_empty(getattr(args, "exec_root", None), "--exec-root")
    if allow_remote_exec and raw_exec_root is None:
        raise FabricError(
            "--allow-remote-exec requires --exec-root <dir>",
            hint="Pass --exec-root pointing to the trusted build workspace directory.",
        )
    exec_root_path = None
    if raw_exec_root is not None:
        from pathlib import Path

        exec_root_path = Path(raw_exec_root)
    worker_cfg = resolve_attr("MeshWorkerConfig")(
        origin=origin,
        node_id=node_id,
        backend=backend,
        labels=labels,
        resume=resume,
        once=bool(args.once),
        allow_remote_exec=allow_remote_exec,
        exec_root=exec_root_path,
    )
    raw = resolve_attr("run_mesh_worker")(paths, worker_cfg, join_code=join_code)
    safe: dict[str, Any] = {
        k: v
        for k, v in (raw.items() if isinstance(raw, Mapping) else ())
        if k not in _SENSITIVE_JOIN_KEYS
    }
    safe.setdefault("ok", True)
    if args.json:
        _emit_json(safe)
    else:
        print_output(_format_join_summary(safe))
    return 0 if safe.get("ok") is True else 1


def _handoff_credential() -> str:
    import select
    import time

    deadline = time.monotonic() + 5
    fd = sys.stdin.fileno()
    data = bytearray()
    while len(data) < 66:
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError
        chunk = os.read(fd, 66 - len(data))
        data.extend(chunk)
        if not chunk or b"\n" in chunk:
            break
    return data.removesuffix(b"\n").decode("ascii")


def _handle_mesh_subcommand(args: argparse.Namespace) -> int:
    if args.mesh_cmd == "handoff":
        if args.handoff_action == "discover":
            _emit_json(
                {
                    "ok": True,
                    "version": 1,
                    "roles": {k.replace("_", "-"): v for k, v in HANDOFF_ROLES.items()},
                    "required": ["--socket", "--op-id"],
                    "credential": "stdin",
                    "transport": "linux-private-unix-socket",
                    "fixture": "synthetic-counter-v1",
                    "requires_operator_approval": True,
                    "device_restore": False,
                    "optional": {"events": {"--after": 0}},
                }
            )
            return 0
        from pathlib import Path

        from simbox.deploy.private_handoff import exchange, failure

        cursor = getattr(args, "after", "0")
        if not re.fullmatch("[0-9]{1,19}", cursor):
            response = failure("invalid_cursor")
        elif sys.stdin is None or sys.stdin.isatty():
            response = failure("permission_denied")
        else:
            try:
                secret = _handoff_credential()
                response = exchange(
                    Path(args.socket),
                    args.handoff_action.replace("-", "_"),
                    args.op_id,
                    secret,
                    int(cursor),
                )
            except (OSError, ValueError):
                response = failure("invalid_request")
        _emit_json(response)
        return 0 if response["ok"] else 1

    if args.mesh_cmd == "code":
        node_id = _optional_non_empty(args.node_id, "--node-id")
        labels = tuple(_require_non_empty(lbl, "--label") for lbl in (args.label or ()))
        ttl = args.ttl
        if (
            isinstance(ttl, bool)
            or not isinstance(ttl, int)
            or not (_MIN_JOIN_TTL <= ttl <= _MAX_JOIN_TTL)
        ):
            raise FabricError(
                f"--ttl must be an integer between {_MIN_JOIN_TTL} and {_MAX_JOIN_TTL} seconds",
                hint=f"Pass e.g. --ttl {_DEFAULT_JOIN_TTL}.",
            )
        client, console_url = _build_remote_client(args)
        issued = client.issue_join_code(node_id=node_id, labels=labels, ttl_seconds=ttl)
        if args.json:
            _emit_json({"console": console_url, **issued, "ok": True})
        else:
            print_output(_format_mesh_code(console_url, issued))
        return 0

    if args.mesh_cmd == "nodes":
        client, _ = _build_remote_client(args)
        nodes = client.list_nodes()
        if args.json:
            _emit_json({"ok": True, "nodes": [n.to_dict() for n in nodes], "count": len(nodes)})
        else:
            print_output(_format_mesh_nodes_table(nodes))
        return 0

    if args.mesh_cmd == "revoke":
        node_id = _require_non_empty(args.node_id, "node_id")
        client, _ = _build_remote_client(args)
        revoked = bool(client.revoke_node(node_id))
        if args.json:
            _emit_json({"ok": True, "node_id": node_id, "revoked": revoked})
        elif revoked:
            print_output(f"Revoked mesh node {node_id!r}.")
        else:
            print_output(f"Mesh node {node_id!r} was not enrolled.")
        return 0

    raise SimboxError(f"Unhandled mesh subcommand: {args.mesh_cmd!r}")


def handle_mesh_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    """Dispatch ``simbox join`` and ``simbox mesh <subcommand>``."""
    _ = config
    if args.command == "join":
        return _handle_join(paths, args)
    if args.command == "mesh":
        return _handle_mesh_subcommand(args)
    raise SimboxError(f"Unhandled mesh command: {args.command!r}")


__all__ = ["handle_mesh_command", "register_mesh_parsers"]

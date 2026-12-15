"""Shared PEP 562 lazy CLI helpers for fabric, sweep, state, and interop commands."""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import TYPE_CHECKING, Any

from simbox.cli.common import print_json, require_cli_path, resolve_attr
from simbox.errors import FabricError

if TYPE_CHECKING:
    from simbox.fabric.drivers.remote_mesh import RemoteMeshClient
    from simbox.fabric.models import SimboxProjectSpec

AUTH_ENV_VAR = "SIMBOX_AUTH_TOKEN"
CONSOLE_ENV_VAR = "SIMBOX_CONSOLE_URL"
_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z", re.ASCII)


def make_child_json_parent() -> argparse.ArgumentParser:
    """Child-level ``--json`` parser with ``default=argparse.SUPPRESS``.

    Allows ``--json`` to appear either before or after nested subcommand names without
    the leaf subparser's default overwriting a parent-level ``--json`` flag.
    """
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Output JSON.",
    )
    return parent


def validate_env_name(raw: str | None, flag: str, *, allow_dash: bool = False) -> str:
    """Validate a POSIX environment variable name (or ``-`` for stdin when allowed)."""
    if raw is None or not raw.strip():
        raise FabricError(f"Invalid {flag}: cannot be empty")
    value = raw.strip()
    if allow_dash and value == "-":
        return value
    if not _ENV_VAR_RE.match(value):
        raise FabricError(
            f"Invalid {flag} environment variable name",
            hint=f"Pass a valid POSIX env var name to {flag} (e.g. {AUTH_ENV_VAR}).",
        )
    return value


def build_optional_remote_client(args: argparse.Namespace) -> RemoteMeshClient | None:
    """Lazily construct a ``RemoteMeshClient`` when ``--console`` or env var is set."""
    raw_console = getattr(args, "console", None)
    console_url = (
        raw_console.strip()
        if isinstance(raw_console, str) and raw_console.strip()
        else os.environ.get(CONSOLE_ENV_VAR, "").strip()
    )
    if not console_url:
        return None
    env_name = validate_env_name(
        getattr(args, "token_env", AUTH_ENV_VAR), "--token-env", allow_dash=True
    )
    if env_name == "-":
        if sys.stdin is None:
            raise FabricError("Cannot read bearer token from stdin: stdin is unavailable")
        token = sys.stdin.readline(512).strip()
        if not token:
            raise FabricError("Console bearer token from stdin cannot be empty")
    else:
        token = os.environ.get(env_name, "").strip()
        if not token:
            raise FabricError(
                f"Console bearer token is not set in environment variable {env_name!r}",
                hint=f"Export {env_name}=<token> or pass --token-env - to read from stdin.",
            )
    client: RemoteMeshClient = resolve_attr("RemoteMeshClient")(console_url, token)
    return client


def load_optional_spec(
    raw_spec: str | None,
    *,
    include_text: bool = False,
) -> tuple[SimboxProjectSpec | None, str | None]:
    """Lazily discover and load ``simbox.toml`` (optionally returning its original UTF-8 text)."""
    spec_path = (
        require_cli_path(raw_spec, "--spec", err_cls=FabricError)
        if raw_spec is not None
        else resolve_attr("discover_project_spec")()
    )
    if spec_path is None:
        return None, None
    spec: SimboxProjectSpec = resolve_attr("load_project_spec")(spec_path)
    spec_text: str | None = None
    if include_text:
        try:
            spec_text = spec_path.read_text(encoding="utf-8")
        except OSError:
            spec_text = None
    return spec, spec_text


def emit_fabric_json(payload: Any, *, domain: str = "fabric") -> None:
    """Emit strict JSON output, translating serialization errors into ``FabricError``."""
    try:
        print_json(payload)
    except (ValueError, TypeError) as exc:
        raise FabricError(f"Failed to serialize {domain} output as JSON: {exc}") from exc


def add_remote_mesh_flags(parser: argparse.ArgumentParser) -> None:
    """Attach standard ``--console`` and ``--token-env`` options to a subparser."""
    parser.add_argument(
        "--console",
        default=None,
        metavar="URL",
        help=f"Optional remote mesh console URL (or set ${CONSOLE_ENV_VAR}).",
    )
    parser.add_argument(
        "--token-env",
        default=AUTH_ENV_VAR,
        metavar="VAR",
        help=f"Env var holding console bearer token (default: {AUTH_ENV_VAR}; '-' for stdin).",
    )


__all__ = [
    "AUTH_ENV_VAR",
    "CONSOLE_ENV_VAR",
    "add_remote_mesh_flags",
    "build_optional_remote_client",
    "emit_fabric_json",
    "load_optional_spec",
    "make_child_json_parent",
    "validate_env_name",
]

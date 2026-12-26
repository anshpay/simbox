"""Shared PEP 562 lazy CLI helpers for fabric, sweep, state, and interop commands."""

from __future__ import annotations

import argparse
import errno
import os
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import print_json, require_cli_path, resolve_attr
from simbox.errors import FabricError, SimboxError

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


def read_console_token_env(env_name: str) -> str:
    token = os.environ.get(env_name, "").strip()
    if not token:
        raise FabricError(
            f"Console bearer token is not set in environment variable {env_name!r}",
            hint=f"Export {env_name}=<token> or pass --token-env - to read from stdin.",
        )
    return token


def build_optional_remote_client(args: argparse.Namespace) -> RemoteMeshClient | None:
    """Lazily construct a ``RemoteMeshClient`` when ``--console`` or env var is set."""
    raw_console = getattr(args, "console", None)
    if raw_console is not None:
        if not isinstance(raw_console, str) or not raw_console.strip():
            raise FabricError(
                "Invalid --console value: cannot be empty",
                hint="Pass a valid console URL or omit --console.",
            )
        console_url = raw_console.strip()
    else:
        console_url = os.environ.get(CONSOLE_ENV_VAR, "").strip()
    if not console_url:
        return None
    env_name = validate_env_name(
        getattr(args, "token_env", AUTH_ENV_VAR), "--token-env", allow_dash=True
    )
    if env_name == "-":
        if sys.stdin is None:
            raise FabricError("Cannot read bearer token from stdin: stdin is unavailable")
        try:
            token = sys.stdin.readline(512).strip()
        except (OSError, ValueError) as exc:
            raise FabricError(f"Failed to read bearer token from stdin: {exc}") from exc
        if not token:
            raise FabricError("Console bearer token from stdin cannot be empty")
    else:
        token = read_console_token_env(env_name)
    client: RemoteMeshClient = resolve_attr("RemoteMeshClient")(console_url, token)
    return client


def _read_bounded_spec_text(spec_path: Path) -> tuple[Path, str]:
    from simbox.core.fs import read_bounded_regular_bytes
    from simbox.core.validate import has_control_chars, has_surrogates
    from simbox.fabric.spec import DEFAULT_SPEC_FILENAME, MAX_SPEC_BYTES

    raw = str(spec_path)
    if not raw or not raw.strip() or has_control_chars(raw) or has_surrogates(raw):
        raise FabricError(f"Invalid --spec path: {raw!r}")
    try:
        resolved = spec_path.expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise FabricError(
            f"Failed to resolve spec path {spec_path}: {exc}",
            hint=f"Check that {spec_path} is a valid accessible path.",
        ) from exc

    try:
        raw_bytes = read_bounded_regular_bytes(
            resolved,
            MAX_SPEC_BYTES,
            follow_symlinks=True,
        )
        text = raw_bytes.decode("utf-8")
    except FileNotFoundError as exc:
        raise FabricError(
            f"Spec file not found: {resolved}",
            hint=(
                f"Create {DEFAULT_SPEC_FILENAME} with 'simbox fabric init' or verify the file path."
            ),
        ) from exc
    except IsADirectoryError as exc:
        raise FabricError(
            f"Spec path is a directory, not a regular file: {resolved}",
            hint=f"Pass a path to a {DEFAULT_SPEC_FILENAME} file.",
        ) from exc
    except UnicodeDecodeError as exc:
        raise FabricError(
            f"Spec file {resolved} is not valid UTF-8: {exc}",
            hint=f"Re-save {DEFAULT_SPEC_FILENAME} using UTF-8 encoding.",
        ) from exc
    except OSError as exc:
        if exc.errno == errno.EFBIG:
            raise FabricError(
                f"Spec file {resolved} exceeds maximum allowed size of {MAX_SPEC_BYTES} bytes",
                hint=f"Keep {DEFAULT_SPEC_FILENAME} under 1 MiB.",
            ) from exc
        if exc.errno == errno.EINVAL:
            raise FabricError(
                f"Spec path is not a regular file: {resolved}",
                hint=f"Point to a regular {DEFAULT_SPEC_FILENAME} file (not a FIFO or device).",
            ) from exc
        raise FabricError(
            f"Failed to read spec file {resolved}: {exc}",
            hint=f"Check file permissions and readability for {resolved}.",
        ) from exc
    except ValueError as exc:
        raise FabricError(
            f"Invalid spec file {resolved}: {exc}",
            hint=f"Verify {DEFAULT_SPEC_FILENAME} path and contents.",
        ) from exc
    return resolved, text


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
    if not include_text:
        spec: SimboxProjectSpec = resolve_attr("load_project_spec")(spec_path)
        return spec, None

    cli_pkg = sys.modules.get("simbox.cli")
    if cli_pkg is None or "load_project_spec" not in cli_pkg.__dict__:
        from simbox.fabric.spec import parse_project_spec_toml

        resolved, text = _read_bounded_spec_text(spec_path)
        spec = parse_project_spec_toml(text, source_path=str(resolved))
        return spec, text

    spec = resolve_attr("load_project_spec")(spec_path)
    spec_text: str | None = None
    source_candidate = Path(spec.source_path) if spec.source_path else spec_path
    try:
        _, spec_text = _read_bounded_spec_text(source_candidate)
    except FabricError:
        spec_text = None
    return spec, spec_text


def emit_fabric_json(payload: Any, *, domain: str = "fabric") -> None:
    """Emit strict JSON output, translating serialization errors into ``FabricError``."""
    try:
        print_json(payload)
    except FabricError:
        raise
    except (SimboxError, ValueError, TypeError) as exc:
        raise FabricError(f"Failed to serialize {domain} output as JSON: {exc}") from exc


def add_remote_mesh_flags(
    parser: argparse.ArgumentParser,
    *console_aliases: str,
    console_help: str = f"Optional remote mesh console URL (or set ${CONSOLE_ENV_VAR}).",
) -> None:
    """Attach standard ``--console`` and ``--token-env`` options to a subparser."""
    parser.add_argument(
        "--console",
        *console_aliases,
        default=None,
        metavar="URL",
        help=console_help,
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
    "read_console_token_env",
    "validate_env_name",
]

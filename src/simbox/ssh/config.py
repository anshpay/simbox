"""OpenSSH configuration validation, path quoting, port specs, and ~/.ssh/config rendering."""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass
from pathlib import Path

from simbox.core.validate import has_control_chars, validate_vm_name
from simbox.errors import SshError
from simbox.paths import SimboxPaths

_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,63}\Z")
_SSH_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
_REMOTE_PATH_RE = re.compile(r"^[A-Za-z0-9_./~+-][A-Za-z0-9_./@~+-]{0,511}\Z")
_TUNNEL_PORT_SPEC_RE = re.compile(r"^(?P<first>[0-9]{1,5})(?::(?P<second>[0-9]{1,5}))?\Z")

MAX_GUEST_SCRIPT_BYTES = 4 * 1024 * 1024  # 4 MiB
GUEST_TIMEOUT_GRACE_SECONDS = 10.0
GUEST_WATCHDOG_ALLOWANCE_SECONDS = 3.0
PRE_UNWEDGE_BUDGET_SECONDS = 5.0
MAX_GUEST_TIMEOUT_SECS = 86400 * 7  # 7 days (well under Linux epoll/poll INT32_MAX ms cap)
MAX_HOST_SSH_TIMEOUT_SECS = (
    MAX_GUEST_TIMEOUT_SECS
    + PRE_UNWEDGE_BUDGET_SECONDS
    + GUEST_TIMEOUT_GRACE_SECONDS
    + (2.0 * GUEST_WATCHDOG_ALLOWANCE_SECONDS)
)
WAIT_READY_AUTH_FAIL_THRESHOLD = 3


def validate_local_path_raw(path: Path | str, field_name: str, *, err_cls: type[Exception]) -> Path:
    raw = str(path)
    if not raw or has_control_chars(raw):
        raise err_cls(f"Invalid {field_name}: {raw!r}")
    return Path(raw)


def _safe_in_ssh_config(path: Path, field_name: str) -> Path:
    raw = str(path)
    if (
        raw.startswith("-")
        or has_control_chars(raw)
        or any(token in raw for token in ('"', "%", "${"))
    ):
        raise SshError(
            f"Invalid {field_name}: {raw!r}",
            hint=(
                "SSH config paths must not start with '-' or contain control characters, "
                "double quotes, '%', or '${...}' tokens."
            ),
        )
    return path


def validate_ssh_config_path(path: Path, field_name: str) -> Path:
    raw = str(path)
    if not raw or raw.startswith("-") or has_control_chars(raw):
        raise SshError(f"Invalid {field_name}: {raw!r}")
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, OSError) as exc:
        raise SshError(f"Failed to expand {field_name}: {raw!r}: {exc}") from exc
    _safe_in_ssh_config(expanded, field_name)
    try:
        normalized = expanded.absolute()
    except OSError as exc:
        raise SshError(f"Failed to normalize {field_name}: {str(expanded)!r}: {exc}") from exc
    return _safe_in_ssh_config(normalized, field_name)


def format_ssh_config_path(path: Path) -> str:
    escaped = str(path).replace("\\", "\\\\")
    return f'"{escaped}"'


def validate_ssh_host(host: str) -> str:
    if (
        not isinstance(host, str)
        or not host
        or host.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host)
        or (
            "%" in host
            and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", host.partition("%")[2])
        )
        or "@" in host
        or "/" in host
    ):
        raise SshError(
            f"Invalid SSH host {host!r}",
            hint="Use a valid hostname or IP address without leading '-' or whitespace.",
        )
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not _SSH_HOST_RE.match(host):
        raise SshError(
            f"Invalid SSH host {host!r}",
            hint="Host must be a valid IP address or DNS hostname.",
        )
    return host


def validate_ssh_user(user: str) -> str:
    if not isinstance(user, str) or not _SSH_USER_RE.match(user):
        raise SshError(
            f"Invalid SSH username {user!r}",
            hint="Username must match ^[a-z_][a-z0-9_.-]{0,63}$.",
        )
    return user


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise SshError(f"SSH port must be an integer between 1 and 65535, got {port!r}")
    return port


def validate_timeout_int(timeout: int) -> int:
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not (1 <= timeout <= 600):
        raise SshError(f"connect_timeout must be an integer between 1 and 600, got {timeout!r}")
    return timeout


def _finite_float(value: float, rule: str, minimum: float, *, inclusive: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SshError(f"{rule}, got {value!r}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise SshError(f"{rule} (value is too large to represent as a float)") from exc
    if not math.isfinite(val) or val < minimum or (val == minimum and not inclusive):
        raise SshError(f"{rule}, got {value!r}")
    return val


def validate_timeout_float(
    timeout: float,
    label: str = "timeout",
    *,
    max_value: float = MAX_GUEST_TIMEOUT_SECS,
) -> float:
    val = _finite_float(timeout, f"{label} must be a finite number > 0", 0.0, inclusive=False)
    if val > max_value:
        raise SshError(f"{label} must be <= {max_value:g} seconds, got {val:g}")
    return val


def validate_non_negative_float(value: float, label: str) -> float:
    return _finite_float(value, f"{label} must be a finite number >= 0", 0.0, inclusive=True)


def validate_control_persist(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 86400):
        raise SshError(f"control_persist must be an integer between 0 and 86400, got {value!r}")
    return value


def validate_remote_path(remote_path: str) -> str:
    if (
        not isinstance(remote_path, str)
        or not remote_path
        or remote_path.startswith("-")
        or ".." in remote_path.split("/")
        or not _REMOTE_PATH_RE.match(remote_path)
    ):
        raise SshError(f"Invalid remote path {remote_path!r}")
    return remote_path


@dataclass(frozen=True)
class SshConfig:
    """Validated SSH connection settings for a macOS guest VM."""

    host: str = "127.0.0.1"
    port: int = 2222
    user: str = "simbox"
    identity_file: Path | None = None
    known_hosts_file: Path | None = None
    connect_timeout: int = 10
    multiplex: bool = True
    control_persist: int = 300
    require_known_host: bool = False

    def __post_init__(self) -> None:
        validate_ssh_host(self.host)
        validate_port(self.port)
        validate_ssh_user(self.user)
        validate_timeout_int(self.connect_timeout)
        if not isinstance(self.require_known_host, bool):
            raise SshError("require_known_host must be a boolean")
        if not isinstance(self.multiplex, bool):
            raise SshError(f"multiplex must be a boolean, got {self.multiplex!r}")
        validate_control_persist(self.control_persist)
        for name in ("identity_file", "known_hosts_file"):
            path = getattr(self, name)
            if path is not None:
                object.__setattr__(self, name, validate_ssh_config_path(path, name))


class UnsetType:
    """Sentinel type distinguishing omitted optional internal arguments from None."""


UNSET = UnsetType()


def parse_tunnel_port_spec(spec: str) -> tuple[int, int]:
    """Parse a reverse-tunnel port spec ('PORT' or 'HOST_PORT:GUEST_PORT') into (host, guest)."""
    match = _TUNNEL_PORT_SPEC_RE.match(spec) if isinstance(spec, str) else None
    if match is None:
        raise SshError(
            f"Invalid tunnel port specification {spec!r}",
            hint="Use 'PORT' (e.g. '8081') or 'HOST_PORT:GUEST_PORT' (e.g. '8000:8000').",
        )
    host_port = validate_port(int(match.group(1)))
    guest_port = validate_port(int(match.group(2))) if match.group(2) is not None else host_port
    return host_port, guest_port


def render_ssh_config_entry(vm_name: str, ssh: SshConfig) -> str:
    """Render a clean ~/.ssh/config stanza for a simbox VM (T3 Code SSH host compatible)."""
    clean_name = validate_vm_name(vm_name)
    raw_known_hosts = (
        ssh.known_hosts_file
        if ssh.known_hosts_file is not None
        else SimboxPaths().home / "known_hosts"
    )
    known_hosts = validate_ssh_config_path(raw_known_hosts, "known_hosts_file")
    lines = [
        f"# simbox managed macOS VM '{clean_name}' (compatible with T3 Code SSH device host)",
        f"Host simbox-{clean_name}",
        f"    HostName {ssh.host.replace('%', '%%')}",
        f"    Port {ssh.port}",
        f"    User {ssh.user}",
        "    StrictHostKeyChecking accept-new",
        f"    UserKnownHostsFile {format_ssh_config_path(known_hosts)}",
        "    ServerAliveInterval 30",
        "    ServerAliveCountMax 3",
    ]
    if ssh.identity_file is not None:
        identity = validate_ssh_config_path(ssh.identity_file, "identity_file")
        lines += ["    IdentitiesOnly yes", f"    IdentityFile {format_ssh_config_path(identity)}"]
    lines.extend(
        [
            "    # Expose host Metro (8081) & API (8000) inside macOS guest "
            "(dual-stack: macOS resolves localhost -> ::1 first):",
            "    # RemoteForward 127.0.0.1:8081 127.0.0.1:8081",
            "    # RemoteForward [::1]:8081 127.0.0.1:8081",
            "    # RemoteForward 127.0.0.1:8000 127.0.0.1:8000",
            "    # RemoteForward [::1]:8000 127.0.0.1:8000",
            "    # Or forward a guest service back to localhost on Linux:",
            "    # LocalForward 8081 127.0.0.1:8081",
        ]
    )
    return "\n".join(lines) + "\n"

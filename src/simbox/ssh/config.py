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

_has_control_chars = has_control_chars
_MAX_GUEST_TIMEOUT_SECS = MAX_GUEST_TIMEOUT_SECS


def _validate_local_path_raw(
    path: Path | str, field_name: str, *, err_cls: type[Exception]
) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw or _has_control_chars(raw):
        raise err_cls(f"Invalid {field_name}: {raw!r}")
    return Path(raw)


def _validate_ssh_config_path(path: Path, field_name: str) -> Path:
    raw = str(path)
    if not raw or raw.startswith("-") or _has_control_chars(raw):
        raise SshError(f"Invalid {field_name}: {raw!r}")
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, OSError) as exc:
        raise SshError(f"Failed to expand {field_name}: {raw!r}: {exc}") from exc
    expanded_str = str(expanded)
    if (
        not expanded_str
        or expanded_str.startswith("-")
        or _has_control_chars(expanded_str)
        or '"' in expanded_str
        or "%" in expanded_str
        or "${" in expanded_str
    ):
        raise SshError(
            f"Invalid {field_name}: {expanded_str!r}",
            hint=(
                "SSH config paths must not start with '-' or contain control characters, "
                "double quotes, '%', or '${...}' tokens."
            ),
        )
    try:
        normalized = expanded.absolute()
    except OSError as exc:
        raise SshError(f"Failed to normalize {field_name}: {expanded_str!r}: {exc}") from exc
    normalized_str = str(normalized)
    if (
        not normalized_str
        or normalized_str.startswith("-")
        or _has_control_chars(normalized_str)
        or '"' in normalized_str
        or "%" in normalized_str
        or "${" in normalized_str
    ):
        raise SshError(
            f"Invalid {field_name}: {normalized_str!r}",
            hint=(
                "SSH config paths must not start with '-' or contain control characters, "
                "double quotes, '%', or '${...}' tokens."
            ),
        )
    return normalized


def _format_ssh_config_path(path: Path) -> str:
    escaped = str(path).replace("\\", "\\\\")
    return f'"{escaped}"'


def _validate_ssh_host(host: str) -> str:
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


def _validate_ssh_user(user: str) -> str:
    if not isinstance(user, str) or not _SSH_USER_RE.match(user):
        raise SshError(
            f"Invalid SSH username {user!r}",
            hint="Username must match ^[a-z_][a-z0-9_.-]{0,63}$.",
        )
    return user


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise SshError(f"SSH port must be an integer between 1 and 65535, got {port!r}")
    return port


def _validate_timeout_int(timeout: int) -> int:
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not (1 <= timeout <= 600):
        raise SshError(f"connect_timeout must be an integer between 1 and 600, got {timeout!r}")
    return timeout


def _validate_timeout_float(
    timeout: float,
    label: str = "timeout",
    *,
    max_value: float = _MAX_GUEST_TIMEOUT_SECS,
) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise SshError(f"{label} must be a finite number > 0, got {timeout!r}")
    try:
        val = float(timeout)
    except OverflowError as exc:
        raise SshError(
            f"{label} must be a finite number > 0 (value is too large to represent as a float)"
        ) from exc
    if not math.isfinite(val) or val <= 0:
        raise SshError(f"{label} must be a finite number > 0, got {timeout!r}")
    if val > max_value:
        raise SshError(f"{label} must be <= {max_value:g} seconds, got {val:g}")
    return val


def _validate_non_negative_float(value: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SshError(f"{label} must be a finite number >= 0, got {value!r}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise SshError(
            f"{label} must be a finite number >= 0 (value is too large to represent as a float)"
        ) from exc
    if not math.isfinite(val) or val < 0:
        raise SshError(f"{label} must be a finite number >= 0, got {value!r}")
    return val


def _validate_control_persist(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 86400):
        raise SshError(f"control_persist must be an integer between 0 and 86400, got {value!r}")
    return value


def _validate_optional_ssh_path(value: Path | None, field_name: str) -> Path | None:
    if value is None:
        return None
    return _validate_ssh_config_path(value, field_name)


def _validate_remote_path(remote_path: str) -> str:
    if (
        not isinstance(remote_path, str)
        or not remote_path
        or remote_path.startswith("-")
        or "\x00" in remote_path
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

    def __post_init__(self) -> None:
        _validate_ssh_host(self.host)
        _validate_port(self.port)
        _validate_ssh_user(self.user)
        _validate_timeout_int(self.connect_timeout)
        if not isinstance(self.multiplex, bool):
            raise SshError(f"multiplex must be a boolean, got {self.multiplex!r}")
        _validate_control_persist(self.control_persist)
        norm_identity = _validate_optional_ssh_path(self.identity_file, "identity_file")
        norm_known_hosts = _validate_optional_ssh_path(self.known_hosts_file, "known_hosts_file")
        object.__setattr__(self, "identity_file", norm_identity)
        object.__setattr__(self, "known_hosts_file", norm_known_hosts)


class _UnsetType:
    """Sentinel type distinguishing omitted optional internal arguments from None."""


_UNSET = _UnsetType()


def parse_tunnel_port_spec(spec: str) -> tuple[int, int]:
    """Parse a reverse-tunnel port spec ('PORT' or 'HOST_PORT:GUEST_PORT') into (host, guest)."""
    if not isinstance(spec, str) or not spec or spec.startswith("-") or _has_control_chars(spec):
        raise SshError(
            f"Invalid tunnel port specification {spec!r}",
            hint="Use 'PORT' (e.g. '8081') or 'HOST_PORT:GUEST_PORT' (e.g. '8000:8000').",
        )
    match = _TUNNEL_PORT_SPEC_RE.match(spec)
    if not match:
        raise SshError(
            f"Invalid tunnel port specification {spec!r}",
            hint="Use 'PORT' (e.g. '8081') or 'HOST_PORT:GUEST_PORT' (e.g. '8000:8000').",
        )
    host_port = _validate_port(int(match.group(1)))
    guest_port = _validate_port(int(match.group(2))) if match.group(2) is not None else host_port
    return host_port, guest_port


def render_ssh_config_entry(vm_name: str, ssh: SshConfig) -> str:
    """Render a clean ~/.ssh/config stanza for a simbox VM (T3 Code SSH host compatible)."""
    clean_name = validate_vm_name(vm_name)
    raw_known_hosts = (
        ssh.known_hosts_file
        if ssh.known_hosts_file is not None
        else SimboxPaths().home / "known_hosts"
    )
    known_hosts = _validate_ssh_config_path(raw_known_hosts, "known_hosts_file")
    lines = [
        f"# simbox managed macOS VM '{clean_name}' (compatible with T3 Code SSH device host)",
        f"Host simbox-{clean_name}",
        f"    HostName {ssh.host.replace('%', '%%')}",
        f"    Port {ssh.port}",
        f"    User {ssh.user}",
        "    StrictHostKeyChecking accept-new",
        f"    UserKnownHostsFile {_format_ssh_config_path(known_hosts)}",
        "    ServerAliveInterval 30",
        "    ServerAliveCountMax 3",
    ]
    if ssh.identity_file is not None:
        identity = _validate_ssh_config_path(ssh.identity_file, "identity_file")
        lines.append("    IdentitiesOnly yes")
        lines.append(f"    IdentityFile {_format_ssh_config_path(identity)}")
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


validate_local_path_raw = _validate_local_path_raw
validate_ssh_config_path = _validate_ssh_config_path
format_ssh_config_path = _format_ssh_config_path
validate_ssh_host = _validate_ssh_host
validate_ssh_user = _validate_ssh_user
validate_port = _validate_port
validate_timeout_int = _validate_timeout_int
validate_timeout_float = _validate_timeout_float
validate_non_negative_float = _validate_non_negative_float
validate_control_persist = _validate_control_persist
validate_optional_ssh_path = _validate_optional_ssh_path
validate_remote_path = _validate_remote_path
UnsetType = _UnsetType
UNSET = _UNSET

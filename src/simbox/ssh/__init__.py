"""OpenSSH configuration, ControlMaster multiplexing, and streaming guest client."""

from __future__ import annotations

from simbox.ssh.client import GuestSshClient, wrap_guest_timeout
from simbox.ssh.config import (
    GUEST_TIMEOUT_GRACE_SECONDS,
    GUEST_WATCHDOG_ALLOWANCE_SECONDS,
    MAX_GUEST_SCRIPT_BYTES,
    MAX_GUEST_TIMEOUT_SECS,
    MAX_HOST_SSH_TIMEOUT_SECS,
    PRE_UNWEDGE_BUDGET_SECONDS,
    SshConfig,
    parse_tunnel_port_spec,
    render_ssh_config_entry,
    validate_local_path_raw,
    validate_timeout_float,
)
from simbox.ssh.mux import close_ssh_masters_for_port

__all__ = [
    "GUEST_TIMEOUT_GRACE_SECONDS",
    "GUEST_WATCHDOG_ALLOWANCE_SECONDS",
    "MAX_GUEST_SCRIPT_BYTES",
    "MAX_GUEST_TIMEOUT_SECS",
    "MAX_HOST_SSH_TIMEOUT_SECS",
    "PRE_UNWEDGE_BUDGET_SECONDS",
    "GuestSshClient",
    "SshConfig",
    "close_ssh_masters_for_port",
    "parse_tunnel_port_spec",
    "render_ssh_config_entry",
    "validate_local_path_raw",
    "validate_timeout_float",
    "wrap_guest_timeout",
]

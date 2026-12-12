"""User configuration loader ($XDG_CONFIG_HOME/simbox/config.toml) with strict precedence."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simbox.core.fs import MAX_TOML_BYTES, read_bounded_regular_bytes
from simbox.core.validate import (
    has_control_chars,
    validate_positive_timeout,
    validate_safe_segment,
    validate_ssh_user,
    validate_vm_name,
)
from simbox.errors import SimboxError
from simbox.paths import xdg_config_home

SIMBOX_CONFIG_ENV = "SIMBOX_CONFIG"


def default_config_path() -> Path:
    """Return $SIMBOX_CONFIG if set and non-empty, else $XDG_CONFIG_HOME/simbox/config.toml."""
    override = os.environ.get(SIMBOX_CONFIG_ENV, "").strip()
    if override:
        if has_control_chars(override):
            raise SimboxError(f"Invalid {SIMBOX_CONFIG_ENV} path: {override!r}")
        try:
            return Path(override).expanduser()
        except (RuntimeError, OSError) as exc:
            raise SimboxError(f"Invalid {SIMBOX_CONFIG_ENV} path {override!r}: {exc}") from exc
    try:
        config_home = xdg_config_home()
    except (RuntimeError, OSError, ValueError) as exc:
        raise SimboxError(
            f"Could not determine simbox config directory: {exc}",
            hint=(
                "Set HOME to a valid path, set XDG_CONFIG_HOME to an absolute path "
                "without control characters, or set SIMBOX_CONFIG."
            ),
        ) from exc
    return config_home / "simbox" / "config.toml"


@dataclass(frozen=True)
class SimboxConfig:
    """Validated user defaults loaded from ``$XDG_CONFIG_HOME/simbox/config.toml``."""

    gpu: str | None = None
    profile: str | None = None
    vm_name: str | None = None
    device: str | None = None
    ssh_user: str | None = None
    timeout: float | None = None
    x86sim_tag: str | None = None
    reims_tag: str | None = None
    source_path: Path | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "gpu": self.gpu,
            "profile": self.profile,
            "vm_name": self.vm_name,
            "device": self.device,
            "ssh_user": self.ssh_user,
            "timeout": self.timeout,
            "x86sim_tag": self.x86sim_tag,
            "reims_tag": self.reims_tag,
            "source_path": str(self.source_path) if self.source_path is not None else None,
        }


def _optional_clean_str(
    value: Any,
    key: str,
    *,
    forbid_leading_dash: bool = False,
    forbid_path_separators: bool = False,
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or has_control_chars(value):
        raise SimboxError(
            f"Invalid config.toml value for {key!r}: {value!r}",
            hint=f"Set {key!r} to a non-empty string without control characters.",
        )
    cleaned = value.strip()
    if forbid_leading_dash and cleaned.startswith("-"):
        raise SimboxError(
            f"Invalid config.toml value for {key!r}: must not start with '-'",
            hint=f"Set {key!r} to a plain identifier without a leading dash.",
        )
    if forbid_path_separators and ("/" in cleaned or "\\" in cleaned or cleaned in {".", ".."}):
        raise SimboxError(
            f"Invalid config.toml value for {key!r}: must not contain path separators",
            hint=f"Set {key!r} to a plain name without '/' or '..'.",
        )
    return cleaned


def _extract_section(doc: dict[str, Any], name: str) -> dict[str, Any]:
    raw = doc.get(name)
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise SimboxError(
            f"Invalid config.toml section [{name}]: expected a TOML table",
            hint=f"Define [{name}] as a TOML table in config.toml.",
        )
    return raw


def load_config(path: Path | None = None) -> SimboxConfig:
    """Load and validate simbox user configuration from config.toml if present.

    Returns an empty :class:`SimboxConfig` when the default config file does not exist.
    Raises :class:`SimboxError` if an explicitly requested ``path`` (or ``SIMBOX_CONFIG``)
    cannot be read or if an existing ``config.toml`` contains malformed TOML or invalid types.
    """
    explicit = path is not None or bool(os.environ.get(SIMBOX_CONFIG_ENV, "").strip())
    cfg_path = path if path is not None else default_config_path()

    try:
        os.lstat(cfg_path)
        exists = True
    except FileNotFoundError:
        exists = False
    except (OSError, ValueError) as exc:
        raise SimboxError(
            f"Failed to inspect simbox config {cfg_path}: {exc}",
            hint="Check directory permissions or unset SIMBOX_CONFIG.",
        ) from exc

    if not exists:
        if explicit:
            raise SimboxError(
                f"Configuration file not found: {cfg_path}",
                hint="Create the file or unset SIMBOX_CONFIG to use defaults.",
            )
        return SimboxConfig()

    try:
        raw_bytes = read_bounded_regular_bytes(cfg_path, MAX_TOML_BYTES, follow_symlinks=True)
        doc = tomllib.loads(raw_bytes.decode("utf-8"))
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise SimboxError(
            f"Failed to read or parse simbox config {cfg_path}: {exc}",
            hint="Fix syntax errors or permissions in config.toml.",
        ) from exc

    defaults_tbl = _extract_section(doc, "defaults")
    upstream_tbl = _extract_section(doc, "upstream")

    def _pick(key: str, section: dict[str, Any]) -> Any:
        return section[key] if key in section else doc.get(key)

    gpu = _optional_clean_str(_pick("gpu", defaults_tbl), "gpu", forbid_leading_dash=True)
    profile = _optional_clean_str(
        _pick("profile", defaults_tbl),
        "profile",
        forbid_leading_dash=True,
        forbid_path_separators=True,
    )

    raw_vm_name = _optional_clean_str(_pick("vm_name", defaults_tbl), "vm_name")
    vm_name = validate_vm_name(raw_vm_name) if raw_vm_name is not None else None

    device = _optional_clean_str(_pick("device", defaults_tbl), "device", forbid_leading_dash=True)

    raw_ssh_user = _optional_clean_str(_pick("ssh_user", defaults_tbl), "ssh_user")
    ssh_user = (
        validate_ssh_user(raw_ssh_user, error_cls=SimboxError) if raw_ssh_user is not None else None
    )

    raw_timeout = _pick("timeout", defaults_tbl)
    timeout = (
        validate_positive_timeout(raw_timeout, "config.toml timeout", error_cls=SimboxError)
        if raw_timeout is not None
        else None
    )

    raw_x86sim_tag = _optional_clean_str(_pick("x86sim_tag", upstream_tbl), "x86sim_tag")
    x86sim_tag = (
        validate_safe_segment(raw_x86sim_tag, label="x86sim_tag", error_cls=SimboxError)
        if raw_x86sim_tag is not None
        else None
    )

    raw_reims_tag = _optional_clean_str(_pick("reims_tag", upstream_tbl), "reims_tag")
    reims_tag = (
        validate_safe_segment(raw_reims_tag, label="reims_tag", error_cls=SimboxError)
        if raw_reims_tag is not None
        else None
    )

    return SimboxConfig(
        gpu=gpu,
        profile=profile,
        vm_name=vm_name,
        device=device,
        ssh_user=ssh_user,
        timeout=timeout,
        x86sim_tag=x86sim_tag,
        reims_tag=reims_tag,
        source_path=cfg_path,
    )


def resolve_option[T](
    cli_value: T | None,
    *,
    env_var: str | None = None,
    config_value: T | None = None,
    default: T,
    parser: Any = None,
) -> T:
    """Resolve an option using strict precedence: CLI flags > env vars > config.toml > defaults."""
    if cli_value is not None:
        return cli_value
    if env_var:
        raw_env = os.environ.get(env_var)
        if raw_env is not None and raw_env.strip():
            if parser is not None:
                return parser(raw_env.strip())
            return raw_env.strip()  # type: ignore[return-value]
    if config_value is not None:
        return config_value
    return default


def parse_timeout_env(raw: str) -> float:
    """Parse and validate a positive finite float timeout from an environment variable."""
    try:
        parsed = float(raw)
    except ValueError as exc:
        raise SimboxError(
            f"Invalid SIMBOX_TIMEOUT value {raw!r}: expected a positive number",
            hint="Set SIMBOX_TIMEOUT to a finite number > 0 (seconds).",
        ) from exc
    return validate_positive_timeout(parsed, "SIMBOX_TIMEOUT", error_cls=SimboxError)


__all__ = [
    "SIMBOX_CONFIG_ENV",
    "SimboxConfig",
    "default_config_path",
    "load_config",
    "parse_timeout_env",
    "resolve_option",
]

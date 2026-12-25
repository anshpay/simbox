"""Data models, environment configuration, and validators for ``simbox serve``."""

from __future__ import annotations

import ipaddress
import math
import os
import re
import urllib.parse
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any

from simbox import get_version
from simbox.core.validate import has_control_chars, validate_bounded_int, validate_port
from simbox.errors import HostCheckError
from simbox.native.models import (
    DEFAULT_IOS_RUNTIME_BUILD,
    validate_build_id,
    validate_device_name,
    validate_gpu_selector,
)
from simbox.native.presets import NATIVE_DEVICE_PRESETS, resolve_native_device_preset

DEFAULT_LISTEN_HOST = "127.0.0.1"
PUBLIC_LISTEN_HOST = "0.0.0.0"  # noqa: S104  # explicit PaaS bind when PORT is set
DEFAULT_LISTEN_PORT = 8080
DEFAULT_UPSTREAM_PORT = 8081
DEFAULT_DEVICE_NAME = "iphone18"
DEFAULT_DEVICE_PRESET = "iphone-18-pro"
DEFAULT_MAX_UPLOAD_MB = 640
MIN_MAX_UPLOAD_MB = 16
MAX_MAX_UPLOAD_MB = 16_384  # 16 GiB (supports full Xcode.xip uploads if operator opts in)
MIN_AUTH_TOKEN_LEN = 12
MAX_AUTH_TOKEN_LEN = 512
DEFAULT_WORKER_OFFLINE_SECONDS = 15.0
MIN_WORKER_OFFLINE_SECONDS = 2.0
MAX_WORKER_OFFLINE_SECONDS = 300.0

VALID_DEV_BOOTSTRAP_MODES: frozenset[str] = frozenset({"no-xcode"})
VALID_DEPLOY_MODES: frozenset[str] = frozenset({"full", "native", "dev-only"})
VALID_XCODE_UPLOAD_SUFFIXES: frozenset[str] = frozenset({".pkg", ".xip"})

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off", ""})
_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}\Z")
_AUTHORITY_RE = re.compile(r"(?:\[([^\]]*)\]|([^:]*))(?::([0-9]{1,5}))?")


def parse_bool_env(raw: str | None, *, default: bool = False, label: str = "boolean") -> bool:
    """Parse a strict boolean environment flag."""
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned in _TRUTHY:
        return True
    if cleaned in _FALSY:
        return False
    raise HostCheckError(
        f"Invalid boolean value for {label}: {raw!r}",
        hint="Use 1/true/yes/on or 0/false/no/off.",
    )


def parse_optional_bool_env(raw: str | None, *, label: str) -> bool | None:
    """Parse an optional boolean environment variable where unset/empty returns None."""
    if raw is None or not raw.strip():
        return None
    return parse_bool_env(raw, label=label)


def parse_int_env(
    raw: str | None,
    *,
    default: int,
    minimum: int,
    maximum: int,
    label: str,
) -> int:
    """Parse a strict ASCII integer environment variable within [minimum, maximum]."""
    if raw is None or not raw.strip():
        return default
    text = raw.strip()
    if not text.isascii() or not text.isdigit():
        raise HostCheckError(
            f"Invalid integer for {label}: {raw!r}",
            hint=f"Expected an integer between {minimum} and {maximum}.",
        )
    if len(text) > 12:
        raise HostCheckError(f"Oversized integer for {label}")
    return validate_bounded_int(
        int(text),
        label,
        minimum=minimum,
        maximum=maximum,
        error_cls=HostCheckError,
    )


def validate_worker_offline_seconds(
    value: object,
    *,
    label: str = "worker_offline_seconds",
) -> float:
    """Validate a finite numeric worker offline timeout within [2, 300] seconds."""
    limits = f"between {MIN_WORKER_OFFLINE_SECONDS:g} and {MAX_WORKER_OFFLINE_SECONDS:g}"
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise HostCheckError(f"{label} must be a finite number {limits}, got {value!r}")
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise HostCheckError(f"{label} must be {limits}, got overflow value") from exc
    if not MIN_WORKER_OFFLINE_SECONDS <= numeric <= MAX_WORKER_OFFLINE_SECONDS:
        raise HostCheckError(f"{label} must be {limits}, got {value!r}")
    return numeric


def parse_float_env(
    raw: str | None,
    *,
    default: float,
    minimum: float,
    maximum: float,
    label: str,
) -> float:
    """Parse a strict finite ASCII float environment variable within [minimum, maximum]."""
    if raw is None:
        return default
    limits = f"between {minimum:g} and {maximum:g}"
    invalid = HostCheckError(
        f"Invalid number for {label}: {raw!r}", hint=f"Expected a finite number {limits}."
    )
    if not raw.isascii() or has_control_chars(raw):
        raise invalid
    text = raw.strip()
    if not text:
        return default
    if len(text) > 32:
        raise invalid
    try:
        value = float(text)
    except ValueError as exc:
        raise invalid from exc
    if not math.isfinite(value) or not minimum <= value <= maximum:
        raise HostCheckError(
            f"{label} must be {limits}, got {raw!r}",
            hint=f"Set {label} to a finite number {limits}.",
        )
    return value


def validate_listen_host(host: str) -> str:
    """Validate and normalize an HTTP bind host string (stripping IPv6 brackets)."""
    if not isinstance(host, str):
        raise HostCheckError(f"Listen host must be a string, got {type(host).__name__}")
    cleaned = host.strip()
    if not cleaned or has_control_chars(cleaned) or not _HOST_RE.match(cleaned):
        raise HostCheckError(
            f"Invalid listen host {host!r}",
            hint="Use an IP address or hostname such as 127.0.0.1, ::1, or 0.0.0.0.",
        )
    if cleaned.startswith("[") or cleaned.endswith("]"):
        if not (cleaned.startswith("[") and cleaned.endswith("]")):
            raise HostCheckError(f"Malformed bracketed IPv6 listen host {host!r}")
        inner = cleaned[1:-1]
        try:
            addr = ipaddress.ip_address(inner)
        except ValueError as exc:
            raise HostCheckError(f"Invalid bracketed IPv6 listen host {host!r}") from exc
        if not isinstance(addr, ipaddress.IPv6Address):
            raise HostCheckError(f"Bracketed listen host must be IPv6, got {host!r}")
        return inner
    if ":" in cleaned:
        try:
            ipaddress.IPv6Address(cleaned)
        except ValueError as exc:
            raise HostCheckError(f"Invalid IPv6 listen host {host!r}") from exc
    return cleaned


def is_ipv6_host(host: str) -> bool:
    """Return True if ``host`` parses as an IPv6 address."""
    try:
        ipaddress.IPv6Address(host.strip().strip("[]"))
    except ValueError:
        return False
    return True


def _is_loopback_address(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def is_loopback_host(host: str) -> bool:
    """Return True if ``host`` unambiguously refers to loopback."""
    cleaned = host.strip().strip("[]").lower()
    if cleaned == "localhost":
        return True
    try:
        return _is_loopback_address(ipaddress.ip_address(cleaned))
    except ValueError:
        return False


def is_loopback_authority(value: str) -> bool:
    """Accept a literal local HTTP Host with an optional valid decimal port."""
    match = _AUTHORITY_RE.fullmatch(value.strip(" \t"))
    if match is None:
        return False
    bracketed, plain, port = match.groups()
    if port is not None and not 1 <= int(port) <= 65535:
        return False
    if bracketed is None and plain.lower() == "localhost":
        return True
    try:
        if bracketed is None:
            return ipaddress.IPv4Address(plain).is_loopback
        return "%" not in bracketed and _is_loopback_address(ipaddress.IPv6Address(bracketed))
    except ValueError:
        return False


def validate_auth_token(token: str) -> str:
    """Validate an operator-supplied gateway authentication token (printable ASCII only)."""
    if not isinstance(token, str):
        raise HostCheckError("Authentication token must be a string")
    if has_control_chars(token) or any(ch.isspace() for ch in token):
        raise HostCheckError(
            "SIMBOX_AUTH_TOKEN must not contain whitespace or control characters",
            hint=(
                "Generate a URL-safe token with: "
                "python3 -c 'import secrets; print(secrets.token_urlsafe(32))'"
            ),
        )
    if not all(0x21 <= ord(ch) <= 0x7E for ch in token):
        raise HostCheckError(
            "SIMBOX_AUTH_TOKEN must contain only printable ASCII characters",
            hint="Use URL-safe ASCII characters (e.g., secrets.token_urlsafe(32)).",
        )
    if len(token) < MIN_AUTH_TOKEN_LEN:
        raise HostCheckError(
            f"SIMBOX_AUTH_TOKEN is too short (minimum {MIN_AUTH_TOKEN_LEN} characters)",
            hint="Use at least 12 characters (32+ random URL-safe characters recommended).",
        )
    if len(token) > MAX_AUTH_TOKEN_LEN:
        raise HostCheckError(
            f"SIMBOX_AUTH_TOKEN exceeds maximum length ({MAX_AUTH_TOKEN_LEN} characters)"
        )
    return token


def validate_preset_slug(preset: str) -> str:
    """Validate a native device preset slug against ``simbox.native`` presets."""
    if not isinstance(preset, str) or has_control_chars(preset) or not preset.strip():
        raise HostCheckError(
            f"Invalid device preset {preset!r}",
            hint="Run 'simbox native presets' to see valid preset slugs.",
        )
    cleaned = preset.strip()
    matched = resolve_native_device_preset(cleaned)
    if matched is None:
        valid = ", ".join(p.alias for p in NATIVE_DEVICE_PRESETS)
        raise HostCheckError(
            f"Unknown device preset {cleaned!r}",
            hint=f"Use one of: {valid}.",
        )
    return matched.alias


def validate_xcode_url_syntax(url: str) -> tuple[urllib.parse.SplitResult, str, int]:
    """Validate BYO Xcode HTTPS URL syntax without performing DNS resolution."""
    if not isinstance(url, str) or not url.strip() or has_control_chars(url):
        raise HostCheckError("Invalid URL: expected a non-empty HTTPS URL without control chars")
    cleaned = url.strip()
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise HostCheckError(f"Malformed URL: {exc}") from exc

    if parsed.scheme.lower() != "https":
        raise HostCheckError(
            "Only HTTPS URLs are allowed for BYO Xcode downloads",
            hint=(
                "Supply a private https:// pre-signed URL to your "
                "XcodeSystemResources.pkg or Xcode.xip."
            ),
        )
    if parsed.username is not None or parsed.password is not None:
        raise HostCheckError("Refusing URL with embedded username/password credentials")
    if parsed.fragment:
        raise HostCheckError("Refusing URL containing a fragment (#...)")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise HostCheckError("URL is missing a hostname")
    try:
        port = parsed.port if parsed.port is not None else 443
    except ValueError as exc:
        raise HostCheckError(f"Invalid URL port: {exc}") from exc
    if not (1 <= port <= 65535):
        raise HostCheckError(f"Invalid URL port: {port}")
    return parsed, hostname, port


def validate_xcode_upload_filename(filename: str) -> str:
    """Validate an uploaded Xcode archive filename and return its normalized suffix."""
    if not isinstance(filename, str) or has_control_chars(filename):
        raise HostCheckError("Invalid upload filename")
    decoded = urllib.parse.unquote(filename).strip()
    if not decoded or has_control_chars(decoded):
        raise HostCheckError(
            "Missing or invalid upload filename",
            hint="Upload XcodeSystemResources.pkg or Xcode.xip.",
        )
    lower = decoded.lower()
    for suffix in VALID_XCODE_UPLOAD_SUFFIXES:
        if lower.endswith(suffix):
            return suffix
    allowed = ", ".join(sorted(VALID_XCODE_UPLOAD_SUFFIXES))
    raise HostCheckError(
        f"Unsupported upload file type {decoded!r} (expected {allowed})",
        hint="Supply your own XcodeSystemResources.pkg or Xcode.xip.",
    )


_IPV4_MAPPED_V6_NET = ipaddress.IPv6Network("::ffff:0:0/96")


def normalize_trusted_proxy_network(
    raw: str,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse an IP/CIDR and normalize IPv4-mapped IPv6 subnets (``::ffff:0:0/96``) to IPv4."""
    net: ipaddress.IPv4Network | ipaddress.IPv6Network = ipaddress.ip_network(
        raw.strip(), strict=False
    )
    if isinstance(net, ipaddress.IPv6Network) and net.subnet_of(_IPV4_MAPPED_V6_NET):
        mapped_addr = net.network_address.ipv4_mapped
        if mapped_addr is not None:
            return ipaddress.IPv4Network((mapped_addr, net.prefixlen - 96), strict=False)
    return net


def parse_trusted_proxies(raw: str | None) -> tuple[str, ...]:
    """Parse a comma-separated list of trusted proxy IPs or CIDRs."""
    if raw is None or not raw.strip():
        return ()
    if has_control_chars(raw):
        raise HostCheckError("SIMBOX_TRUSTED_PROXIES must not contain control characters")
    out: list[str] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        try:
            net = normalize_trusted_proxy_network(token)
        except ValueError as exc:
            raise HostCheckError(
                f"Invalid entry in SIMBOX_TRUSTED_PROXIES: {token!r}",
                hint="Use comma-separated IP addresses or CIDRs (e.g. '127.0.0.1,::1,10.0.0.0/8').",
            ) from exc
        normalized = str(net)
        if normalized not in out:
            out.append(normalized)
    return tuple(out)


@dataclass(frozen=True)
class DeployConfig:
    """Validated runtime configuration for the clean-room ``simbox serve`` gateway."""

    host: str = DEFAULT_LISTEN_HOST
    port: int = DEFAULT_LISTEN_PORT
    upstream_port: int = DEFAULT_UPSTREAM_PORT
    auth_token: str | None = None
    auto_token: bool = False
    allow_unauthenticated: bool = False
    secure_cookie: bool | None = None
    trusted_proxies: tuple[str, ...] = ()
    auto_bootstrap: bool = False
    auto_install_engine: bool = True
    auto_fetch_runtime: str | None = None
    auto_dev_mode: str | None = None
    xcode_url: str | None = None
    default_device: str = DEFAULT_DEVICE_NAME
    default_preset: str = DEFAULT_DEVICE_PRESET
    gpu: str = "auto"
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_MB * 1024 * 1024
    worker_offline_seconds: float = DEFAULT_WORKER_OFFLINE_SECONDS

    def to_safe_dict(self) -> dict[str, Any]:
        """Serialize configuration with secrets redacted."""
        return {
            "host": self.host,
            "port": self.port,
            "upstream_port": self.upstream_port,
            "auth_enabled": not self.allow_unauthenticated,
            "auto_token": self.auto_token,
            "trusted_proxies": list(self.trusted_proxies),
            "auto_bootstrap": self.auto_bootstrap,
            "auto_install_engine": self.auto_install_engine,
            "auto_fetch_runtime": self.auto_fetch_runtime,
            "auto_dev_mode": self.auto_dev_mode,
            "xcode_url_configured": bool(self.xcode_url),
            "default_device": self.default_device,
            "default_preset": self.default_preset,
            "gpu": self.gpu,
            "max_upload_mb": self.max_upload_bytes // (1024 * 1024),
            "worker_offline_seconds": self.worker_offline_seconds,
        }

    @classmethod
    def from_env_and_args(
        cls,
        *,
        env: Mapping[str, str] | None = None,
        host: str | None = None,
        port: int | None = None,
        upstream_port: int | None = None,
        auth_token: str | None = None,
        auto_token: bool | None = None,
        allow_unauthenticated: bool = False,
        secure_cookie: bool | None = None,
        trusted_proxies: str | None = None,
        auto_bootstrap: bool | None = None,
        auto_install_engine: bool | None = None,
        auto_fetch_runtime: str | None = None,
        auto_dev_mode: str | None = None,
        xcode_url: str | None = None,
        default_device: str | None = None,
        default_preset: str | None = None,
        gpu: str | None = None,
        max_upload_mb: int | None = None,
        worker_offline_seconds: float | None = None,
    ) -> DeployConfig:
        """Build a validated DeployConfig using precedence: CLI args > env > defaults."""
        source = os.environ if env is None else env

        # Reject explicit empty CLI overrides loudly instead of silently falling back or clearing.
        for flag, given in (
            ("--host", host),
            ("--token", auth_token),
            ("--auto-fetch-runtime", auto_fetch_runtime),
            ("--dev-mode", auto_dev_mode),
            ("--xcode-url", xcode_url),
            ("--default-device", default_device),
            ("--default-preset", default_preset),
            ("--gpu", gpu),
            ("--trusted-proxies", trusted_proxies),
        ):
            if given is not None and not given.strip():
                raise HostCheckError(f"Invalid {flag}: value cannot be empty")

        def text(given: str | None, name: str) -> str:
            return given if given is not None else source.get(name, "")

        def choice(given: str | None, name: str, default: str) -> str:
            return given if given is not None else source.get(name, "").strip() or default

        def flag_value(given: bool | None, name: str, *, default: bool = False) -> bool:
            if given is not None:
                return given
            return parse_bool_env(source.get(name), default=default, label=name)

        def port_env(name: str, default: int) -> int:
            return parse_int_env(
                source.get(name), default=default, minimum=1, maximum=65535, label=name
            )

        # Port precedence: CLI > $PORT (Railway/Render/Fly/Cloud Run) > $SIMBOX_PORT > 8080.
        on_paas = bool(source.get("PORT", "").strip())
        if port is not None:
            resolved_port = validate_port(port, "port", error_cls=HostCheckError)
        else:
            resolved_port = port_env("PORT" if on_paas else "SIMBOX_PORT", DEFAULT_LISTEN_PORT)

        # Host precedence: CLI > $SIMBOX_LISTEN_HOST > (0.0.0.0 if $PORT set else 127.0.0.1).
        raw_host = text(host, "SIMBOX_LISTEN_HOST")
        if raw_host.strip():
            resolved_host = validate_listen_host(raw_host)
        else:
            resolved_host = PUBLIC_LISTEN_HOST if on_paas else DEFAULT_LISTEN_HOST

        if upstream_port is not None:
            resolved_upstream = validate_port(
                upstream_port, "upstream_port", error_cls=HostCheckError
            )
        else:
            resolved_upstream = port_env(
                "SIMBOX_UPSTREAM_PORT",
                # A provider can assign our usual loopback port to the public gateway.
                8082 if resolved_port == DEFAULT_UPSTREAM_PORT else DEFAULT_UPSTREAM_PORT,
            )
        if resolved_upstream == resolved_port:
            raise HostCheckError(
                f"Gateway port ({resolved_port}) and upstream x86sim port "
                f"({resolved_upstream}) must differ",
                hint="Pass a distinct --upstream-port or set SIMBOX_UPSTREAM_PORT.",
            )

        raw_token = text(auth_token, "SIMBOX_AUTH_TOKEN")
        resolved_token = validate_auth_token(raw_token) if raw_token else None
        resolved_auto_token = flag_value(auto_token, "SIMBOX_AUTO_TOKEN")
        if (
            not is_loopback_host(resolved_host)
            and resolved_token is None
            and not resolved_auto_token
            and not allow_unauthenticated
        ):
            raise HostCheckError(
                f"Refusing to bind unauthenticated gateway on non-loopback host {resolved_host!r}",
                hint=(
                    "Set SIMBOX_AUTH_TOKEN (recommended), pass --auto-token / "
                    "SIMBOX_AUTO_TOKEN=1, bind to 127.0.0.1, or pass --allow-unauthenticated "
                    "only on a trusted private network."
                ),
            )

        if secure_cookie is None:
            secure_cookie = parse_optional_bool_env(
                source.get("SIMBOX_SECURE_COOKIE"), label="SIMBOX_SECURE_COOKIE"
            )
        proxies = parse_trusted_proxies(text(trusted_proxies, "SIMBOX_TRUSTED_PROXIES"))
        bootstrap = flag_value(auto_bootstrap, "SIMBOX_AUTO_BOOTSTRAP")
        install_engine = flag_value(auto_install_engine, "SIMBOX_AUTO_INSTALL_ENGINE", default=True)

        runtime: str | None = text(auto_fetch_runtime, "SIMBOX_AUTO_FETCH_RUNTIME").strip() or None
        if runtime is not None:
            is_default = runtime.lower() == "default"
            runtime = DEFAULT_IOS_RUNTIME_BUILD if is_default else validate_build_id(runtime)

        raw_dev_mode = text(auto_dev_mode, "SIMBOX_DEV_MODE")
        dev_mode = raw_dev_mode.strip().lower() or None
        if dev_mode is not None and dev_mode not in VALID_DEV_BOOTSTRAP_MODES:
            allowed = ", ".join(sorted(VALID_DEV_BOOTSTRAP_MODES))
            raise HostCheckError(
                f"Invalid SIMBOX_DEV_MODE {raw_dev_mode!r}; expected one of: {allowed}"
            )

        raw_xcode_url = text(xcode_url, "SIMBOX_XCODE_URL")
        if raw_xcode_url.strip():
            validate_xcode_url_syntax(raw_xcode_url)

        device = validate_device_name(
            choice(default_device, "SIMBOX_DEFAULT_DEVICE", DEFAULT_DEVICE_NAME)
        )
        preset = validate_preset_slug(
            choice(default_preset, "SIMBOX_DEFAULT_PRESET", DEFAULT_DEVICE_PRESET)
        )
        resolved_gpu = validate_gpu_selector(choice(gpu, "SIMBOX_GPU", "auto"))

        if max_upload_mb is not None:
            upload_mb = validate_bounded_int(
                max_upload_mb,
                "max_upload_mb",
                minimum=MIN_MAX_UPLOAD_MB,
                maximum=MAX_MAX_UPLOAD_MB,
                error_cls=HostCheckError,
            )
        else:
            upload_mb = parse_int_env(
                source.get("SIMBOX_MAX_UPLOAD_MB"),
                default=DEFAULT_MAX_UPLOAD_MB,
                minimum=MIN_MAX_UPLOAD_MB,
                maximum=MAX_MAX_UPLOAD_MB,
                label="SIMBOX_MAX_UPLOAD_MB",
            )

        if worker_offline_seconds is not None:
            offline_seconds = validate_worker_offline_seconds(worker_offline_seconds)
        else:
            offline_seconds = parse_float_env(
                source.get("SIMBOX_WORKER_OFFLINE_SECONDS"),
                default=DEFAULT_WORKER_OFFLINE_SECONDS,
                minimum=MIN_WORKER_OFFLINE_SECONDS,
                maximum=MAX_WORKER_OFFLINE_SECONDS,
                label="SIMBOX_WORKER_OFFLINE_SECONDS",
            )

        return cls(
            host=resolved_host,
            port=resolved_port,
            upstream_port=resolved_upstream,
            auth_token=resolved_token,
            auto_token=resolved_auto_token,
            allow_unauthenticated=allow_unauthenticated,
            secure_cookie=secure_cookie,
            trusted_proxies=proxies,
            auto_bootstrap=bootstrap,
            auto_install_engine=install_engine,
            auto_fetch_runtime=runtime,
            auto_dev_mode=dev_mode,
            xcode_url=raw_xcode_url.strip() or None,
            default_device=device,
            default_preset=preset,
            gpu=resolved_gpu,
            max_upload_bytes=upload_mb * 1024 * 1024,
            worker_offline_seconds=offline_seconds,
        )


@dataclass(frozen=True)
class HostCapabilityReport:
    """Read-only summary of what workloads this Linux host/container supports."""

    platform_hint: str
    arch: str
    userns_available: bool
    userns_detail: str
    kvm_available: bool
    fuse_available: bool
    udmabuf_available: bool
    gpu_vendor: str
    gpu_summary: str
    mem_total_mb: int | None
    mem_available_mb: int | None
    disk_free_gb: float | None
    data_dir: str
    mode: str
    mode_reason: str
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["warnings"] = list(self.warnings)
        return payload

    def feedback_report(self) -> dict[str, object]:
        """Only include categorical probe results. Never include paths, names or logs."""
        return {
            "version": get_version(),
            "platform": self.platform_hint,
            "arch": self.arch if self.arch in {"x86_64", "amd64", "aarch64", "arm64"} else "other",
            "mode": self.mode,
            "namespaces": self.userns_available,
            "kvm": self.kvm_available,
            "fuse": self.fuse_available,
            "gpu": self.gpu_vendor,
        }

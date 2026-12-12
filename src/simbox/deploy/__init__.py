"""Clean-room cloud deployment gateway, capability probes, and BYO onboarding."""

from __future__ import annotations

from simbox.deploy.models import (
    DEFAULT_DEVICE_NAME,
    DEFAULT_DEVICE_PRESET,
    DEFAULT_LISTEN_HOST,
    DEFAULT_LISTEN_PORT,
    DEFAULT_UPSTREAM_PORT,
    PUBLIC_LISTEN_HOST,
    DeployConfig,
    HostCapabilityReport,
    is_ipv6_host,
    is_loopback_host,
    validate_auth_token,
    validate_listen_host,
    validate_preset_slug,
    validate_xcode_upload_filename,
    validate_xcode_url_syntax,
)
from simbox.deploy.onboarding import (
    OnboardingJob,
    OnboardingManager,
    check_tcp_loopback_open,
    download_user_xcode_url,
    ensure_runtime_dirs,
    validate_public_https_url,
)
from simbox.deploy.probe import (
    detect_platform_hint,
    probe_darling_namespaces,
    probe_host_capabilities,
)
from simbox.deploy.server import (
    SimboxDeployServer,
    create_deploy_server,
    resolve_or_create_deploy_token,
    run_deploy_server,
)
from simbox.deploy.ui import CONSOLE_HTML

__all__ = [
    "CONSOLE_HTML",
    "DEFAULT_DEVICE_NAME",
    "DEFAULT_DEVICE_PRESET",
    "DEFAULT_LISTEN_HOST",
    "DEFAULT_LISTEN_PORT",
    "DEFAULT_UPSTREAM_PORT",
    "PUBLIC_LISTEN_HOST",
    "DeployConfig",
    "HostCapabilityReport",
    "OnboardingJob",
    "OnboardingManager",
    "SimboxDeployServer",
    "check_tcp_loopback_open",
    "create_deploy_server",
    "detect_platform_hint",
    "download_user_xcode_url",
    "ensure_runtime_dirs",
    "is_ipv6_host",
    "is_loopback_host",
    "probe_darling_namespaces",
    "probe_host_capabilities",
    "resolve_or_create_deploy_token",
    "run_deploy_server",
    "validate_auth_token",
    "validate_listen_host",
    "validate_preset_slug",
    "validate_public_https_url",
    "validate_xcode_upload_filename",
    "validate_xcode_url_syntax",
]

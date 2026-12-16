"""Coolify's console contract must hold even on hosts without Docker."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

TEMPLATE = Path(__file__).resolve().parents[1] / "deploy/coolify/docker-compose.yml"
# Resolve before the autouse host isolation fixture stubs shutil.which.
DOCKER = shutil.which("docker")


def test_coolify_restricted_console() -> None:
    compose = yaml.safe_load(TEMPLATE.read_text())
    assert set(compose["services"]) == {"simbox"}
    service = compose["services"]["simbox"]
    assert service["image"] == "ghcr.io/anshpay/simbox:latest"
    assert service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service.keys().isdisjoint(
        {"privileged", "devices", "gpus", "deploy", "runtime", "cap_add", "ports", "network_mode"}
    )
    env = service["environment"]
    assert env["SIMBOX_GPU"] == "cpu"
    assert env["SIMBOX_AUTO_BOOTSTRAP"] == "0"
    assert env["SIMBOX_HOME"] == "/data/simbox"
    assert env["SIMBOX_TRUSTED_PROXIES"] == "${SIMBOX_TRUSTED_PROXIES:-}"
    for name in (
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "X86SIM_DATA",
        "X86SIM_DEVICEMODELS",
    ):
        assert Path(env[name]).is_relative_to(env["SIMBOX_HOME"])
    assert compose["volumes"] == {"simbox_data": {}}
    assert service["volumes"] == [f"simbox_data:{env['SIMBOX_HOME']}"]
    assert service["expose"] == [env["PORT"]] == ["8080"]
    assert service["healthcheck"]["test"] == [
        "CMD",
        "curl",
        "-fsS",
        "http://127.0.0.1:8080/healthz",
    ]
    assert env["SIMBOX_AUTH_TOKEN"] == (
        "${SERVICE_PASSWORD_64:-${SIMBOX_AUTH_TOKEN:?Set SIMBOX_AUTH_TOKEN}}"
    )


@pytest.mark.parametrize(
    ("generated", "supplied"),
    [
        ("", "supplied-test-value"),
        ("generated-test-value", ""),
        ("generated-test-value", "other"),
        ("", ""),
    ],
)
def test_coolify_compose_config(generated: str, supplied: str) -> None:
    if DOCKER is None:
        pytest.skip("Docker CLI unavailable")
    env = {
        **os.environ,
        "LC_ALL": "C",
        "SERVICE_PASSWORD_64": generated,
        "SIMBOX_AUTH_TOKEN": supplied,
        "SIMBOX_TRUSTED_PROXIES": "10.0.1.0/24",
    }
    cmd = [DOCKER, "compose", "-f", str(TEMPLATE), "config"]
    result = subprocess.run([*cmd, "-q"], env=env, capture_output=True, text=True, timeout=30)
    if not (generated or supplied):
        assert result.returncode != 0
        assert "Set SIMBOX_AUTH_TOKEN" in result.stderr
        return
    assert result.returncode == 0, result.stderr
    rendered = subprocess.run(
        [*cmd, "--format", "json"], env=env, capture_output=True, timeout=30, check=True
    )
    service = json.loads(rendered.stdout)["services"]["simbox"]
    assert service["environment"]["SIMBOX_AUTH_TOKEN"] == (generated or supplied)
    assert service["environment"]["SIMBOX_TRUSTED_PROXIES"] == "10.0.1.0/24"

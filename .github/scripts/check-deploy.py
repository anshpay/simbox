"""Validate deployment contracts without creating any cloud resources."""
# ruff: noqa: S101 -- CI acceptance tests

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

import jsonschema
import yaml


def check_env(env: dict[str, str]) -> None:
    assert env.get("SIMBOX_AUTO_BOOTSTRAP") == "0"
    assert not env.get("SIMBOX_AUTO_FETCH_RUNTIME")
    assert not env.get("SIMBOX_AUTH_TOKEN")


def check_coolify(path: Path) -> None:
    compose = yaml.safe_load(path.read_text())
    assert set(compose["services"]) == {"simbox"}
    service = compose["services"]["simbox"]
    assert service["image"] == "ghcr.io/anshpay/simbox:latest"
    # Keep host access, accelerator reservations and command overrides out of this template.
    assert set(service) <= {
        "image",
        "restart",
        "expose",
        "environment",
        "volumes",
        "cap_drop",
        "security_opt",
        "healthcheck",
    }
    assert service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["expose"] == ["8080"]
    assert service["environment"] == {
        "PORT": "8080",
        "SIMBOX_HOME": "/data/simbox",
        "XDG_DATA_HOME": "/data/simbox/xdg",
        "XDG_CONFIG_HOME": "/data/simbox/config",
        "XDG_CACHE_HOME": "/data/simbox/cache",
        "X86SIM_DATA": "/data/simbox/x86sim",
        "X86SIM_DEVICEMODELS": "/data/simbox/x86sim/devicemodels",
        "SIMBOX_TRUSTED_PROXIES": "${SIMBOX_TRUSTED_PROXIES:-}",
        "SIMBOX_GPU": "cpu",
        "SIMBOX_AUTO_BOOTSTRAP": "0",
        "SIMBOX_AUTH_TOKEN": "${SERVICE_PASSWORD_64:-${SIMBOX_AUTH_TOKEN:?Set SIMBOX_AUTH_TOKEN}}",
    }
    assert compose["volumes"] == {"simbox_data": {}}
    assert service["volumes"] == ["simbox_data:/data/simbox"]
    health = service["healthcheck"]
    assert not health.get("disable")
    assert health["test"] == ["CMD", "curl", "-fsS", "http://127.0.0.1:8080/healthz"]


def main() -> None:
    root = Path("deploy")
    check_coolify(root / "coolify/docker-compose.yml")
    render = yaml.safe_load(Path("render.yaml").read_text())
    jsonschema.validate(render, json.loads(Path(sys.argv[1]).read_text()))
    web = render["services"][0]
    assert web["healthCheckPath"] == "/healthz"
    assert web["disk"]["mountPath"] == "/data"
    assert {"key": "SIMBOX_AUTH_TOKEN", "generateValue": True} in web["envVars"]
    check_env({item["key"]: item.get("value", "") for item in web["envVars"]})

    spec = yaml.safe_load((root / "digitalocean/app-spec.yaml").read_text())
    assert yaml.safe_load(Path(".do/deploy.template.yaml").read_text()) == {"spec": spec}
    app = spec["services"][0]
    assert app["http_port"] == 8080
    assert app["health_check"]["http_path"] == "/healthz"
    env = {item["key"]: item for item in app["envs"]}
    assert env["SIMBOX_AUTH_TOKEN"]["type"] == "SECRET"
    assert "SIMBOX_AUTO_TOKEN" not in env
    check_env({key: item.get("value", "") for key, item in env.items()})

    cloud = yaml.safe_load((root / "cloud-init.yaml").read_text())
    compose = cloud["write_files"][0]["content"]
    vm = yaml.safe_load(compose)["services"]["simbox"]
    assert vm["ports"] == ["127.0.0.1:8080:8080"]
    assert "/var/lib/simbox:/data" in vm["volumes"]
    check_env(vm["environment"])
    Path(sys.argv[2]).write_text(compose)

    for name in ("fly.toml", "fly.gpu.toml"):
        fly = tomllib.loads((root / "fly" / name).read_text())
        assert fly["http_service"]["internal_port"] == int(fly["env"]["PORT"]) == 8080
        assert fly["http_service"]["checks"][0]["path"] == "/healthz"
        assert fly["mounts"]["destination"] == "/data"
        check_env(fly["env"])

    pod = json.loads((root / "runpod/template.json").read_text())
    assert pod["ports"] == "8080/http"
    assert pod["volumeMountPath"] == "/data"
    check_env({item["key"]: item["value"] for item in pod["env"]})

    railway_url = "https://railway.com/new/template/p0lBDz"
    for path in (
        "README.md",
        "deploy/README.md",
        "deploy/AGENT_SETUP.md",
        ".github/workflows/docker.yml",
    ):
        assert railway_url in Path(path).read_text(), f"Railway template link missing from {path}"

    legacy = json.loads((root / "railway/railway.json").read_text())
    legacy.pop("$schema")
    assert legacy == tomllib.loads((root / "railway/railway.toml").read_text())
    assert legacy["deploy"]["healthcheckPath"] == "/healthz"


if __name__ == "__main__":
    main()

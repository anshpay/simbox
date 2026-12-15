"""Check the standalone console and compare it with the official Helm release."""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
CHART = DEPLOY / "helm" / "simbox"
STATIC = DEPLOY / "kubernetes"
AUTH = "auth.existingSecret=simbox-auth"
# Resolve before the autouse host isolation fixture replaces shutil.which.
HELM = shutil.which("helm")


def _check_security(pod: dict[str, Any], container: dict[str, Any]) -> None:
    context = pod["securityContext"]
    assert context["runAsNonRoot"] is True
    assert context["runAsUser"] > 0
    assert context["fsGroup"] > 0
    assert context["seccompProfile"] == {"type": "RuntimeDefault"}
    security = container["securityContext"]
    assert security["allowPrivilegeEscalation"] is False
    assert security["capabilities"] == {"drop": ["ALL"]}
    assert not security.get("privileged")


def test_chart_defaults() -> None:
    chart = yaml.safe_load((CHART / "Chart.yaml").read_text())
    assert chart["apiVersion"] == "v2"
    assert chart["type"] == "application"
    assert chart["name"] == "simbox"
    assert chart["version"] == chart["appVersion"] == "0.2.0"
    assert chart["annotations"]["licenses"] == "MIT"
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    assert values["replicaCount"] == 1
    assert values["auth"] == {"existingSecret": "", "secretKey": "SIMBOX_AUTH_TOKEN", "token": ""}
    assert values["persistence"]["enabled"] is True
    assert values["persistence"]["accessModes"] == ["ReadWriteOnce"]
    assert values["persistence"]["size"] == "5Gi"
    assert values["worker"]["enabled"] is False
    assert values["ingress"]["enabled"] is False
    _check_security({"securityContext": values["podSecurityContext"]}, values)


def _static() -> dict[str, Any]:
    return {path.stem: yaml.safe_load(path.read_text()) for path in STATIC.glob("*.yaml")}


def test_standalone_console() -> None:
    docs = _static()
    assert {key: doc["kind"] for key, doc in docs.items()} == {
        "namespace": "Namespace",
        "deployment": "Deployment",
        "pvc": "PersistentVolumeClaim",
        "service": "Service",
    }
    assert docs.pop("namespace")["metadata"]["name"] == "simbox"
    assert all(doc["metadata"]["namespace"] == "simbox" for doc in docs.values())
    claim = docs["pvc"]
    assert claim["spec"]["accessModes"] == ["ReadWriteOnce"]
    assert claim["spec"]["resources"]["requests"]["storage"] == "5Gi"
    deployment = docs["deployment"]["spec"]
    assert deployment["replicas"] == 1
    assert deployment["strategy"] == {"type": "Recreate"}
    service = docs["service"]["spec"]
    assert service["type"] == "ClusterIP"
    assert service["selector"] == deployment["template"]["metadata"]["labels"]
    pod = deployment["template"]["spec"]
    assert pod["automountServiceAccountToken"] is False
    (container,) = pod["containers"]
    _check_security(pod, container)
    assert container["image"] == "ghcr.io/anshpay/simbox:latest"
    assert set(container["resources"]["limits"]) == {"cpu", "memory"}
    for probe in ("livenessProbe", "readinessProbe"):
        assert container[probe]["httpGet"] == {"path": "/healthz", "port": "http"}
    env = {item["name"]: item for item in container["env"]}
    assert "value" not in env["SIMBOX_AUTH_TOKEN"]
    assert env["SIMBOX_AUTH_TOKEN"]["valueFrom"]["secretKeyRef"] == {
        "name": "simbox-auth",
        "key": "SIMBOX_AUTH_TOKEN",
    }
    assert env["SIMBOX_HOME"]["value"] == "/data/simbox"
    (volume,) = pod["volumes"]
    assert "hostPath" not in volume
    assert volume["persistentVolumeClaim"]["claimName"] == claim["metadata"]["name"]
    assert container["volumeMounts"] == [{"name": volume["name"], "mountPath": "/data/simbox"}]


def _helm(*args: str, error: str | None = None) -> str:
    if HELM is None:
        pytest.skip("Helm is not installed")
    result = subprocess.run(
        [HELM, *args],
        capture_output=True,
        text=True,
        timeout=30,
        env=dict(os.environ, LC_ALL="C"),
    )
    if error is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0
        assert error in result.stderr
    return result.stdout


def _render(*settings: str, error: str | None = None) -> list[dict[str, Any]]:
    flags = [arg for setting in settings for arg in ("--set", setting)]
    output = _helm("template", "simbox", str(CHART), "-n", "simbox", *flags, error=error)
    return list(yaml.safe_load_all(output))


def test_helm_console_matches_standalone() -> None:
    _helm("lint", str(CHART))
    rendered = _render(AUTH)
    docs = _static()
    assert len(rendered) == 3
    for key in ("deployment", "service", "pvc"):
        assert docs[key] in rendered


def test_helm_guards() -> None:
    _render(error="auth.existingSecret")
    _render(AUTH, "replicaCount=2", error="single-writer")
    _render("replicaCount=2", error="single-writer")
    _render(
        AUTH,
        "worker.enabled=true",
        "worker.consoleUrl=https://example.org",
        error="worker.existingJoinCodeSecret",
    )


def test_helm_worker_pool() -> None:
    docs = _render(
        AUTH,
        "worker.enabled=true",
        "worker.consoleUrl=https://example.org",
        "worker.existingJoinCodeSecret=join-a",
        "worker.additionalJoinCodeSecrets[0]=join-b",
        "worker.nodeSelector.pool=hardware",
        "worker.backend=linux-kvm-vm",
        r"worker.resources.limits.devices\.kubevirt\.io/kvm=1",
    )
    claims = {d["metadata"]["name"] for d in docs if d["kind"] == "PersistentVolumeClaim"}
    workers = {d["metadata"]["name"]: d["spec"] for d in docs if d["kind"] == "Deployment"}
    assert len(workers) == 3
    for index, secret in enumerate(("join-a", "join-b")):
        name = f"simbox-worker-{index}"
        assert name in claims
        pod = workers[name]["template"]["spec"]
        assert pod["nodeSelector"] == {"pool": "hardware"}
        assert pod["volumes"][0]["persistentVolumeClaim"]["claimName"] == name
        (container,) = pod["containers"]
        _check_security(pod, container)
        assert container["resources"]["limits"]["devices.kubevirt.io/kvm"] == 1
        assert "simbox join" in container["args"][-1]
        assert "--resume" in container["args"][-1]
        env = {item["name"]: item for item in container["env"]}
        assert "SIMBOX_AUTH_TOKEN" not in env
        assert env["BACKEND"]["value"] == "linux-kvm-vm"
        assert env["SIMBOX_JOIN_CODE"]["valueFrom"]["secretKeyRef"]["name"] == secret


def test_helm_optional_ingress_and_token() -> None:
    docs = _render(
        f"auth.token={secrets.token_hex(16)}",
        "auth.secretKey=token",
        "ingress.enabled=true",
        "ingress.host=console.example.org",
        "ingress.tlsSecretName=console-tls",
    )
    resources = {doc["kind"]: doc for doc in docs}
    ingress = resources["Ingress"]["spec"]
    assert ingress["tls"][0]["secretName"] == "console-tls"
    backend = ingress["rules"][0]["http"]["paths"][0]["backend"]
    assert backend["service"]["name"] == resources["Service"]["metadata"]["name"]
    assert set(resources["Secret"]["data"]) == {"token"}
    pod = resources["Deployment"]["spec"]["template"]["spec"]
    auth = next(item for item in pod["containers"][0]["env"] if item["name"] == "SIMBOX_AUTH_TOKEN")
    assert auth["valueFrom"]["secretKeyRef"] == {
        "name": resources["Secret"]["metadata"]["name"],
        "key": "token",
    }

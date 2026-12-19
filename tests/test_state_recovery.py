"""Exercise the Linux file driver with only host capability discovery replaced."""

from __future__ import annotations

import hashlib
import json
import plistlib
import shutil
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from simbox.cli import main
from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
from simbox.fabric.models import NodeCapabilityManifest, NodeStatus, StepKind
from simbox.fabric.simstate import load_simstate


def test_rebuild_from_checkpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    data = tmp_path / "data"
    monkeypatch.setenv("SIMBOX_HOME", str(home))
    monkeypatch.setenv("X86SIM_DATA", str(data))
    probe = LinuxX86SimDriver.probe_capabilities

    def ready(
        self: LinuxX86SimDriver, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        return replace(
            probe(self, node_id=node_id, labels=labels),
            status=NodeStatus.READY,
            supported_platforms=("ios",),
            supported_steps=(StepKind.DEV_RUN,),
        )

    monkeypatch.setattr(LinuxX86SimDriver, "probe_capabilities", ready)
    bundle = "com.example.demo"
    device = data / "devices/iphone18"
    container = device / "app-state" / bundle
    record = container / "Documents/value"
    record.parent.mkdir(parents=True)
    record.write_bytes(b"coffee")
    prefs = container / f"Library/Preferences/{bundle}.plist"
    prefs.parent.mkdir(parents=True)
    defaults = {"offline": True, "count": 2}
    prefs.write_bytes(plistlib.dumps(defaults))
    parent = tmp_path / "parent.simstate"
    child = tmp_path / "child.simstate"

    def run(*args: str, status: int = 0) -> dict[str, Any]:
        code = main(["state", *args, "--json"])
        result: dict[str, Any] = json.loads(capsys.readouterr().out)
        assert code == status, result
        assert result["ok"] == (status == 0)
        if args[0] == "restore" and status == 0:
            assert any("photos" in warning for warning in result["warnings"])
        return result

    run("save", "iphone18", bundle, str(parent), "--permission", "photos=grant")
    digest = hashlib.sha256(parent.read_bytes()).hexdigest()
    for name in ("one", "two"):
        run("fork", str(parent), "--name", name, "--parent-sha256", digest)
    forks = home / "state-forks"
    (forks / "one/files/Documents/value").write_bytes(b"lunch")
    run("checkpoint", "one", str(child), "--parent", str(parent), "--parent-sha256", digest)
    assert (forks / "two/files/Documents/value").read_bytes() == record.read_bytes() == b"coffee"
    assert hashlib.sha256(parent.read_bytes()).hexdigest() == digest
    fixture = load_simstate(child)
    assert fixture.defaults == defaults and fixture.permissions == {"photos": "grant"}
    assert (
        fixture.parent_sha256 == digest
        and fixture.parent_state_id == load_simstate(parent).state_id
    )
    run("diff", str(parent), str(child), "--require-identical", status=1)
    shutil.rmtree(device)
    shutil.rmtree(forks)
    device.mkdir()
    run("restore", str(child), "iphone18", "--strict-permissions", status=1)
    assert not container.exists()
    run("restore", str(child), "iphone18")
    assert record.read_bytes() == b"lunch" and plistlib.loads(prefs.read_bytes()) == defaults
    undeclared = tmp_path / "undeclared.simstate"
    run("capture", "iphone18", bundle, str(undeclared))
    mismatch = run("diff", str(child), str(undeclared), "--require-identical", status=1)
    assert mismatch["type"] == "StateMismatch"
    assert mismatch["diff"]["permissions_changed"] == {"photos": ["grant", None]}
    assert not mismatch["diff"]["modified_files"]

    copy = tmp_path / "copy.simstate"
    run("capture", "iphone18", bundle, str(copy), "--permission", "photos=grant")
    run("compare", str(child), str(copy), "--require-identical")

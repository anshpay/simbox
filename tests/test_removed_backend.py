"""An old project or saved record that names the removed mac-tart-vm backend."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from simbox.cli import main
from simbox.deploy.mesh import MeshBroker
from simbox.errors import FabricError
from simbox.fabric.acceptance import PROVENANCE
from simbox.fabric.models import BackendKind
from simbox.fabric.topology import load_topology_state
from simbox.fabric.warm_pool import get_warm_pool_status
from simbox.fabric.warm_pool_models import (
    WARM_POOL_SCHEMA_VERSION,
    WarmPoolSlot,
    WarmPoolSnapshot,
)
from simbox.paths import SimboxPaths

REMOVED = "The mac-tart-vm backend was removed. Simbox 0.5.0 was the last version with it."
OLD_PROJECT = """\
schema_version = 1

[project]
name = "old-demo"

[devices.mac]
platform = "macos"
preset = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
backend = "mac-tart-vm"
"""


@pytest.mark.parametrize("command", [["up"], ["down"], ["fabric", "plan"]])
def test_an_old_project_is_told_and_left_alone(
    command: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = tmp_path / "simbox.toml"
    project.write_text(OLD_PROJECT, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "home"))
    assert main(command) == 1
    shown = capsys.readouterr()
    assert REMOVED in shown.err
    assert "Your Tart virtual machines are not touched" in shown.err
    assert "Traceback" not in shown.err
    assert project.read_text(encoding="utf-8") == OLD_PROJECT


RECORDS: dict[str, tuple[dict[str, object], Callable[[SimboxPaths], object]]] = {
    "fabric/topology-state.json": (
        {
            "schema_version": 1,
            "project_name": "old-demo",
            "status": "active",
            "updated_at": "2026-01-01T00:00:00Z",
            "devices": {
                "mac": {
                    "name": "mac",
                    "node_id": "local-mac",
                    "backend": "mac-tart-vm",
                    "platform": "macos",
                    "preset": "macos-26",
                }
            },
        },
        load_topology_state,
    ),
    "fabric/warm_pool.json": (
        WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at="2026-01-01T00:00:00Z",
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:mac",
                    device_name="mac",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                ),
            ),
        ).to_dict(),
        get_warm_pool_status,
    ),
    "mesh/nodes.json": (
        {
            "schema_version": 2,
            "next_lease_generation": 2,
            "nodes": {
                "old-mac": {
                    "digest": "a" * 64,
                    "enrollment_id": "b" * 32,
                    "lease_generation": 1,
                    "backend": "mac-tart-vm",
                    "provenance": "apple-hardware",
                }
            },
        },
        lambda paths: MeshBroker(paths.home),
    ),
}


@pytest.mark.parametrize("name", RECORDS)
def test_an_old_record_is_refused_and_kept(name: str, tmp_path: Path) -> None:
    content, read = RECORDS[name]
    record = tmp_path / name
    record.parent.mkdir(mode=0o700)
    # The model can no longer build a Tart record, so the backend is changed in the text.
    before = json.dumps(content).replace("mac-native", "mac-tart-vm")
    record.write_text(before, encoding="utf-8")
    record.chmod(0o600)
    with pytest.raises(FabricError) as refused:
        read(SimboxPaths(home=tmp_path))
    assert str(refused.value) == REMOVED
    assert refused.value.hint is not None
    assert record.read_text(encoding="utf-8") == before


def test_a_full_set_of_old_acceptance_receipts_is_told(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    command = ["acceptance", "--revision", "ab" * 20]
    for backend in [*PROVENANCE, "mac-tart-vm"]:
        receipt = tmp_path / f"{backend}.json"
        receipt.write_text(
            json.dumps({"backend": backend, "status": "mocked", "revision": "ab" * 20}),
            encoding="utf-8",
        )
        command += ["--receipt", str(receipt)]
    assert main(command) == 1
    assert REMOVED in capsys.readouterr().err


def test_other_unknown_backends_are_not_called_removed() -> None:
    with pytest.raises(ValueError, match="'mac-tart' is not a valid BackendKind"):
        BackendKind("mac-tart")

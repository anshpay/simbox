"""A mutable display name can be reassigned after ensure and before dispatch."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock, create_autospec

import pytest

from simbox.deploy.mesh_worker import execute_mesh_job
from simbox.errors import FabricError
from simbox.fabric import sweep, topology, verify
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.drivers import LinuxX86SimDriver
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
from simbox.fabric.mesh_protocol import MeshJobRequest, MeshJobResult
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    SimboxProjectSpec,
)
from simbox.fabric.warm_pool import cool_pool_device, get_warm_pool_status
from simbox.native.client import NativeSimulatorClient
from simbox.native.models import X86SimDevice
from simbox.paths import SimboxPaths

A = "aaaaaaaa-1111-2222-3333-444444444444"
B = "bbbbbbbb-1111-2222-3333-444444444444"


@pytest.mark.parametrize("transport", ["local", "mesh", "forward"])
@pytest.mark.parametrize("consumer", ["sweep", "verify", "topology"])
@pytest.mark.parametrize("source", ["inventory", "folder", "created", "uninitialized", "rewritten"])
@pytest.mark.parametrize("replacement", [True, False])
def test_ensure_identity_is_bound_before_start(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    consumer: str,
    source: str,
    replacement: bool,
    transport: str,
) -> None:
    paths = SimboxPaths(home=tmp_path / "home")

    def device(uid: str) -> X86SimDevice:
        folder = tmp_path / f"device-a64-{uid[0]}"
        folder.mkdir()
        (folder / "data").mkdir()
        (folder / "sim.env").write_text(f"SIMULATOR_UDID={uid}\n", encoding="utf-8")
        return X86SimDevice(
            id=uid if source == "inventory" else folder.name,
            name="phone",
            model="iPhone 17 Pro",
            os_version="iOS 27.2",
            installed=True,
            state="Stopped",
            home=False,
            responsive=None,
            hung=False,
            memory_mb=0,
            gpu_memory_mb=0,
            cpu_pct=0,
            processes=0,
            uptime_ms=0,
            path=str(folder),
        )

    a, b = device(A), device(B)
    client = Mock(spec=NativeSimulatorClient)
    client.create_device.return_value = {"name": "phone", "path": a.path}
    if source == "uninitialized":
        (Path(a.path) / "sim.env").unlink()

    def inventory() -> list[X86SimDevice]:
        if client.list_devices.call_count == 1:
            return [] if source in {"created", "uninitialized"} else [a]
        if source == "rewritten" and replacement:
            (Path(a.path) / "sim.env").write_text(f"SIMULATOR_UDID={B}\n", encoding="utf-8")
            return [a]
        return [b if replacement else a]

    client.list_devices.side_effect = inventory
    client.start_device.side_effect = FabricError("start boundary")
    turbo = Mock(spec=["list_frozen_devices"])
    turbo.list_frozen_devices.return_value = []
    driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
    jobs: list[MeshJobRequest] = []
    if transport == "mesh":
        local = driver
        mesh = RemoteMeshClient("https://mesh.example.com", "fixture")
        driver = RemoteMeshDriver(
            mesh, node_id="worker", backend=local.backend, provenance=local.provenance
        )

        def dispatch(request: MeshJobRequest) -> MeshJobResult:
            job = MeshJobRequest.from_dict(json.loads(json.dumps(request.to_dict())))
            assert job.request_digest == request.request_digest
            jobs.append(job)
            result = execute_mesh_job(local, job, work_dir=tmp_path, node_id="worker")
            return MeshJobResult.from_dict(job.op, json.loads(json.dumps(result.to_dict())))

        monkeypatch.setattr(mesh, "submit_job", dispatch)
    elif transport == "forward":
        local = driver

        def forward(name: str, **kwargs: Any) -> Any:
            return local.boot_device(name, **kwargs)

        driver = Mock(
            spec=["boot_device", "ensure_device", "node_id", "backend", "provenance"],
            node_id=local.node_id,
            backend=local.backend,
            provenance=local.provenance,
        )
        driver.ensure_device = local.ensure_device
        driver.boot_device = forward
    manifest = Mock(
        spec=NodeCapabilityManifest,
        backend=driver.backend,
        node_id=driver.node_id,
        provenance=driver.provenance,
    )
    store = ArtifactStore(paths)
    if consumer == "sweep":
        error = sweep._setup_device_group(
            plan=sweep.SweepPlan(devices=("phone",), bundle_id="com.example.test"),
            manifest=manifest,
            driver=driver,
            first_cell=sweep.SweepCell("cell", "phone", "ios", "iphone-17-pro"),
            resolved_artifact_id=None,
            store=store,
            tmp_root=tmp_path,
            booted_by_sweep={},
        )
        assert error
    elif consumer == "topology":
        targets: list[tuple[str, str, BackendKind, str]] = []
        ok = topology._execute_apply_boot_step(
            clean_spec=Mock(spec=SimboxProjectSpec, project_name="test"),
            dev=DeviceSpec(name="phone", platform="ios", preset="iphone-17-pro"),
            act=topology.TopologyAction(
                device_name="phone",
                action="boot",
                node_id=driver.node_id,
                backend=driver.backend,
                reason="test",
            ),
            driver=driver,
            route=None,
            other_owners_by_name={},
            other_owners_by_id={},
            prior_owned_devices={},
            active_devices_state={},
            resolved_device_ids={},
            executed_routes_by_device={},
            rollback_targets=targets,
            results=[],
            errors=[],
        )
        assert not ok
        if replacement:
            assert targets == []
    else:
        run = verify._run_verify_on_node(
            driver,
            manifest,
            plan=verify.VerifyPlan("phone", "com.example.test", keep_running=True),
            store=store,
            resolved_artifact_id=None,
            run_id="test",
        )
        assert not run.ok and run.stage == "boot", run
    assert client.list_devices.call_count >= 2
    assert client.start_device.call_count == (0 if replacement else 1)
    client.stop_device.assert_not_called()
    if transport == "mesh":
        assert [job.op for job in jobs] == ["ensure_device", "boot_device"]
        assert jobs[-1].params["expected_device_path"] == a.path
        assert jobs[-1].params.get("expected_uuid") == (None if source == "uninitialized" else A)
    else:
        assert client.list_devices.call_count == 2
    if not replacement:
        kwargs = client.start_device.call_args.kwargs
        assert kwargs["device_path"] == Path(a.path)
        assert kwargs.get("expected_uuid") == (None if source == "uninitialized" else A)


@pytest.mark.parametrize("home", [True, False])
def test_recheck_in_place_replacement_before_settling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, home: bool
) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    folder = tmp_path / "device-a64-picked"
    folder.mkdir()
    (folder / "data").mkdir()
    env = folder / "sim.env"
    env.write_text(f"SIMULATOR_UDID={A}\n", encoding="utf-8")
    client = Mock(spec=NativeSimulatorClient)
    running = X86SimDevice(
        folder.name,
        "phone",
        "iPhone 17 Pro",
        "iOS 27.2",
        True,
        "Running",
        home,
        None,
        False,
        0,
        0,
        0,
        0,
        0,
        str(folder),
    )
    client.list_devices.return_value = [running]
    client.start_device.side_effect = FabricError("start boundary")
    turbo = Mock(spec=["list_frozen_devices"])
    turbo.list_frozen_devices.return_value = []
    driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
    settle = driver._settle_running_device
    swaps = []

    def swap(**kwargs: Any) -> object:
        env.write_text(f"SIMULATOR_UDID={B}\n", encoding="utf-8")
        swaps.append(True)
        return settle(**kwargs)

    monkeypatch.setattr(driver, "_settle_running_device", swap)
    result = driver.boot_device("phone", expected_uuid=A)
    assert swaps == [True] and not result.ok
    client.start_device.assert_not_called()


@pytest.mark.parametrize(
    "fields",
    [
        {"expected_uuid": None},
        {"expected_uuid": B, "start_authorized": "false"},
        {"expected_uuid": B, "start_authorized": 1},
        {"expected_uuid": None, "comparison_uuid": B, "start_authorized": True},
        {"expected_uuid": B, "comparison_uuid": A},
    ],
)
def test_legacy_guard_without_any_identity_cannot_adopt_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fields: dict[str, object]
) -> None:
    monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True)
    client = Mock(spec=["list_devices", "start_device"])
    client.list_devices.return_value = [
        X86SimDevice(
            B,
            "phone",
            "iPhone 17 Pro",
            "iOS 27.2",
            True,
            "Running",
            True,
            True,
            False,
            0,
            0,
            0,
            0,
            0,
            "",
        )
    ]
    driver = LinuxX86SimDriver(paths=paths, client=client)
    guard = paths.native_freeze_dir / ".phone.fallback-refused"
    guard.write_text(json.dumps({"device": "phone", **fields}), encoding="utf-8")
    prior = guard.read_bytes()
    result = driver.boot_device("phone")
    assert not result.ok and guard.read_bytes() == prior
    client.start_device.assert_not_called()


def test_immediate_reboot_waits_for_home_across_native_subprocesses(tmp_path: Path) -> None:
    """Exercise the real driver and JSON boundary with a host-isolated x86sim executable."""
    import json

    folder = tmp_path / "device-a64-sim"
    (folder / "data").mkdir(parents=True)
    (folder / "sim.env").write_text(f"SIMULATOR_UDID={A}\n", encoding="utf-8")
    executable = tmp_path / "x86sim"
    executable.write_text(
        r"""#!/usr/bin/env python3
import json
import sys
from pathlib import Path

root = Path(__file__).parent
folder = root / "device-a64-sim"
args = sys.argv[1:]
state = root / "state"
current = state.read_text() if state.exists() else "off"
with (root / "calls").open("a") as log:
    log.write(json.dumps([current, *args]) + "\n")
if args == ["device", "list", "--json"]:
    row = dict(id=folder.name, path=str(folder), name="phone", installed=True,
               state="Running" if current=="settling" else current, home=current=="Running",
               hung=False, model="iPhone 17 Pro", os="27.2")
    print(json.dumps({"schema": 1, "phones": [row]}))
    if current == "starting":
        state.write_text("settling")
    elif current == "settling":
        state.write_text("Running")
elif args == ["start", str(folder)]:
    state.write_text("starting")
elif args[:4] == ["--phone", str(folder), "wait", "home"]:
    pass  # The CLI can finish while inventory still reports a boot in progress.
elif args == ["stop", "phone"]:
    state.write_text("off")
else:
    sys.exit(99)
""",
        encoding="utf-8",
    )
    executable.chmod(0o700)
    driver = LinuxX86SimDriver(
        paths=SimboxPaths(home=tmp_path / "home"),
        binary_path=executable,
        env_overrides={"APPIMAGE_EXTRACT_AND_RUN": "1"},
    )
    for operation in (driver.boot_device, driver.stop_device, driver.boot_device):
        result = operation("phone")
        assert result.ok, result.detail
    calls = [
        json.loads(line) for line in (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    ]
    assert [row[1] for row in calls if row[1] in {"start", "stop"}] == ["start", "stop", "start"]
    assert [row[0] for row in calls if row[1] == "device"].count("settling") == 2
    assert (tmp_path / "state").read_text(encoding="utf-8") == "Running"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("expected_uuid", None),
        ("expected_uuid", "phone"),
        ("expected_uuid", True),
        ("expected_device_path", "../phone"),
        ("expected_device_path", None),
        ("expected_device_path", "/tmp/phone\n"),
        ("expected_device_path", "/tmp/../phone"),
    ],
)
def test_mesh_reservation_rejects_invalid_constraints(field: str, value: object) -> None:
    with pytest.raises(FabricError):
        MeshJobRequest(
            node_id="worker", op="boot_device", params={"device_name": "phone", field: value}
        )


def test_mesh_reservation_is_part_of_the_boot_request_digest() -> None:
    def job(**pins: str) -> MeshJobRequest:
        return MeshJobRequest(
            node_id="worker", op="boot_device", params={"device_name": "phone", **pins}
        )

    unbound = job()
    assert unbound.params == {"device_name": "phone", "preset": None, "dry_run": False}
    bound = job(expected_uuid=A.upper())
    assert bound.params["expected_uuid"] == A
    assert bound.request_digest == job(expected_uuid=A).request_digest
    assert (
        len(
            {
                unbound.request_digest,
                bound.request_digest,
                job(expected_uuid=B).request_digest,
                job(expected_uuid=A, expected_device_path="/worker/phone").request_digest,
            }
        )
        == 4
    )


@pytest.mark.parametrize("backend", [BackendKind.LINUX_X86SIM, BackendKind.LINUX_KVM_VM])
@pytest.mark.parametrize("pins", [{"expected_uuid": A}, {"expected_device_path": "/worker/phone"}])
def test_mesh_worker_never_discards_a_boot_constraint(
    tmp_path: Path, backend: BackendKind, pins: dict[str, str]
) -> None:
    def unsupported(name: str, *, dry_run: bool, preset: str | None) -> None:
        raise AssertionError("unbound worker boot")

    driver = Mock(backend=backend)

    driver.boot_device = create_autospec(unsupported)
    request = MeshJobRequest(
        node_id="worker", op="boot_device", params={"device_name": "phone", **pins}
    )
    result = execute_mesh_job(driver, request, node_id="worker", work_dir=tmp_path)
    assert not result.ok and result.data["did_transition"] is False
    assert result.data["rollback_unauthorized"] is True
    driver.boot_device.assert_not_called()
    driver.list_devices.assert_not_called()


def test_mesh_worker_preserves_uuid_only_stop(tmp_path: Path) -> None:
    def legacy(name: str, *, dry_run: bool, allow_ambiguous_cli: bool) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=BackendKind.LINUX_X86SIM,
            node_id="worker",
            action="stop-device",
            device=name,
            detail="Selected by display name",
        )

    driver = Mock(backend=BackendKind.LINUX_X86SIM)
    driver.stop_device = create_autospec(legacy, side_effect=legacy)
    request = MeshJobRequest(
        node_id="worker",
        op="stop_device",
        params={"device_name": A, "by_uuid": True, "allow_ambiguous_cli": False},
    )
    result = execute_mesh_job(driver, request, node_id="worker", work_dir=tmp_path)
    driver.stop_device.assert_not_called()
    assert not result.ok and "by_uuid" in result.detail


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("reply", [A, B, None])
def test_mesh_cool_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy: bool, reply: str | None
) -> None:
    backend = BackendKind.LINUX_X86SIM
    client = RemoteMeshClient("https://mesh.example.com", "fixture")
    driver = RemoteMeshDriver(
        client, node_id="worker", backend=backend, provenance=HardwareProvenance.LINUX_EMULATED
    )
    worker = Mock(backend=backend)
    worker.list_devices.return_value = [dict(name="phone", id=A, state="Running")]
    effects: list[str] = []

    def stop(
        name: str, *, dry_run: bool, by_uuid: bool | None = None, allow_ambiguous_cli: bool = True
    ) -> DriverActionResult:
        assert not dry_run
        # B acquired the display name between inventory and dispatch.
        effects.append(name if by_uuid is True and not allow_ambiguous_cli else B)
        return DriverActionResult(
            ok=True,
            backend=backend,
            node_id="worker",
            action="stop-device",
            device=name,
            detail="Stopped",
            data={"device_uuid": reply} if reply else {},
        )

    def old(name: str, *, dry_run: bool, allow_ambiguous_cli: bool = True) -> DriverActionResult:
        return stop(name, dry_run=dry_run, allow_ambiguous_cli=allow_ambiguous_cli)

    selected = old if legacy else stop
    worker.stop_device = create_autospec(selected, side_effect=selected)
    jobs: list[MeshJobRequest] = []

    def dispatch(job: MeshJobRequest) -> MeshJobResult:
        wire = MeshJobRequest.from_dict(job.to_dict())
        assert wire.request_digest == job.request_digest
        jobs.append(wire)
        out = execute_mesh_job(worker, wire, node_id="worker", work_dir=tmp_path)
        return MeshJobResult.from_dict(wire.op, out.to_dict())

    monkeypatch.setattr(client, "submit_job", dispatch)
    paths = SimboxPaths(home=tmp_path / "pool")
    res = cool_pool_device(
        paths, device_name="phone", backend=backend, allow_stop=True, driver=driver
    )
    assert effects == ([] if legacy else [A]), (effects, res.detail)
    assert res.ok == (not legacy and reply == A), res.detail
    stops = [job.params for job in jobs if job.op == "stop_device"]
    assert (
        len(stops) == 1
        and stops[0]["by_uuid"] is True
        and stops[0]["device_name"] == A
        and stops[0]["allow_ambiguous_cli"] is False
    )
    if legacy:
        worker.stop_device.assert_not_called()
    assert get_warm_pool_status(paths).slots[0].pending_op is None

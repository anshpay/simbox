"""Distributed topology contracts using real mesh requests and an in-memory console."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest
from test_fabric_topology import _FakeDriver, _make_manifest
from test_mesh_cas_and_remote_exec import _live_console, _wait_online

from simbox.cli import main
from simbox.deploy.mesh_worker import pair_mesh_worker, serve_mesh_worker
from simbox.errors import FabricError
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
from simbox.fabric.mesh_protocol import MeshJobRequest, MeshJobResult, MeshNodeRecord
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeSpec,
    NodeStatus,
    PolicyConfig,
    SimboxProjectSpec,
    StepKind,
)
from simbox.fabric.protocol import DriverRegistry
from simbox.fabric.topology import (
    apply_topology,
    collect_node_manifests,
    load_topology_state,
    plan_topology,
    teardown_topology,
)
from simbox.paths import SimboxPaths

MAC = BackendKind.MAC_NATIVE
APPLE = HardwareProvenance.APPLE_HARDWARE
LINUX = BackendKind.LINUX_X86SIM
ENROLLMENT = "a" * 32
PHONE = DeviceSpec("phone", "ios", "iphone-18-pro", backend=LINUX)
WATCH = DeviceSpec("watch", "watchos", "apple-watch-series-11", backend=MAC)
SPEC = SimboxProjectSpec(
    project_name="mixed",
    devices=(PHONE, WATCH),
    nodes=(NodeSpec("studio", MAC, labels=("remote", "lab")),),
)


class Console(RemoteMeshClient):
    def __init__(self) -> None:
        super().__init__("https://console.example.org", "test-only")
        self.record = MeshNodeRecord(
            "studio",
            MAC,
            APPLE,
            online=True,
            enrollment_id=ENROLLMENT,
            manifest=_make_manifest(
                "studio",
                MAC,
                APPLE,
                host_os="darwin",
                host_arch="arm64",
                platforms=("ios", "watchos"),
            ),
        )
        self.jobs: list[MeshJobRequest] = []
        self.fail: set[str] = set()

    def list_nodes(self) -> list[MeshNodeRecord]:
        return [self.record]

    def submit_job(self, request: MeshJobRequest) -> MeshJobResult:
        assert request.node_id == self.record.node_id
        assert request.enrollment_id == self.record.enrollment_id
        self.jobs.append(request)
        if request.op in self.fail:
            return MeshJobResult(False, request.op, error="unavailable", outcome="uncertain")
        return MeshJobResult(
            True,
            request.op,
            op_id=request.op_id,
            data={"lifecycle_transition": "started"} if request.op == "boot_device" else {},
        )

    @property
    def operations(self) -> list[str]:
        return [job.op for job in self.jobs]


def local_registry() -> tuple[DriverRegistry, _FakeDriver]:
    registry = DriverRegistry()
    local = _FakeDriver(LINUX, HardwareProvenance.LINUX_EMULATED, supported_platforms=("ios",))
    registry.register(local)
    return registry, local


def test_mixed_lifecycle_and_reenrollment(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path)
    registry, local = local_registry()
    client = Console()
    plan = plan_topology(SPEC, registry=registry, remote_client=client)
    assert [a.node_id for a in plan.actions] == ["local-linux-x86sim", "studio"]
    assert "lab" in plan.routes[1].selected_node.labels
    assert "local" not in plan.routes[1].selected_node.labels
    assert not client.jobs
    assert apply_topology(SPEC, paths=paths, registry=registry, remote_client=client).ok
    assert client.operations == ["ensure_device", "boot_device"]
    assert client.jobs[0].params["spec"]["name"] == "watch"
    state = load_topology_state(paths)
    phone, watch = state["projects"]["mixed"]["devices"]
    assert "is_remote" not in phone
    assert (
        watch.items()
        >= {
            "node_id": "studio",
            "backend": MAC.value,
            "is_remote": True,
            "provenance": APPLE.value,
            "enrollment_id": ENROLLMENT,
        }.items()
    )
    assert "test-only" not in json.dumps(state)
    client.jobs.clear()
    local.calls.clear()
    client.record = replace(client.record, enrollment_id="b" * 32)
    for operation in (apply_topology, teardown_topology):
        with pytest.raises(FabricError, match="enrollment_id mismatch"):
            operation(SPEC, paths=paths, registry=registry, remote_client=client)
        with pytest.raises(FabricError, match=r"console-url|eligible|available|matching|support"):
            operation(SPEC, paths=paths, registry=registry)
    assert not client.jobs
    assert all(name == "probe_capabilities" for name, _ in local.calls)
    assert load_topology_state(paths) == state
    client.record = replace(client.record, enrollment_id=ENROLLMENT)
    # Teardown follows saved placement even if the original node and devices leave the spec.
    empty = SimboxProjectSpec(project_name="mixed")
    assert teardown_topology(empty, paths=paths, registry=registry, remote_client=client).ok
    assert client.operations == ["stop_device"]
    assert client.jobs[0].params["device_name"] == "watch"
    assert len(local.stop_calls) == 1
    assert not load_topology_state(paths)["projects"]


def test_apple_policy_disabled_and_collision(tmp_path: Path) -> None:
    registry, local = local_registry()
    client = Console()
    spec = replace(
        SPEC, devices=(PHONE,), policy=PolicyConfig(require_apple_hardware_for=(StepKind.BOOT,))
    )
    result = apply_topology(
        spec, paths=SimboxPaths(home=tmp_path), registry=registry, remote_client=client
    )
    assert result.ok and result.plan.actions[0].node_id == "studio"
    assert client.operations == ["ensure_device", "boot_device"]
    assert all(name == "probe_capabilities" for name, _ in local.calls)
    disabled = replace(spec, nodes=(replace(spec.nodes[0], enabled=False),))
    assert (
        collect_node_manifests(disabled, registry, remote_client=client)[1].status
        is NodeStatus.OFFLINE
    )
    for operation in (apply_topology, teardown_topology):
        with pytest.raises(FabricError, match=r"disabled|eligible|apple-hardware|available"):
            operation(
                disabled, paths=SimboxPaths(home=tmp_path), registry=registry, remote_client=client
            )
    registry.register(_FakeDriver(MAC, APPLE, node_id="studio"))
    with pytest.raises(FabricError, match="collides"):
        apply_topology(
            spec, paths=SimboxPaths(home=tmp_path), registry=registry, remote_client=client
        )
    assert len(client.jobs) == 2


def test_remote_never_uses_local_binding(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path)
    registry = DriverRegistry()
    local = _FakeDriver(MAC, APPLE, node_id="studio")
    registry.register(local)
    spec = replace(SPEC, devices=(WATCH,))
    manifest = replace(local.probe_capabilities(), labels=("remote",))
    with pytest.raises(FabricError, match="configured as remote"):
        apply_topology(spec, paths=paths, registry=registry, nodes=(manifest,))
    client = Console()
    assert apply_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client).ok
    with pytest.raises(FabricError, match="console-url"):
        teardown_topology(replace(spec, nodes=()), paths=paths, registry=registry)
    assert all(name == "probe_capabilities" for name, _ in local.calls)


@pytest.mark.parametrize("enrollment", [None, "b" * 32])
def test_unverified_explicit_executor_rejected(tmp_path: Path, enrollment: str | None) -> None:
    client = Console()
    driver = RemoteMeshDriver(
        client, node_id="studio", backend=MAC, provenance=APPLE, enrollment_id=enrollment
    )
    with pytest.raises(FabricError, match="enrollment_id"):
        apply_topology(
            SPEC,
            paths=SimboxPaths(home=tmp_path),
            registry=DriverRegistry(),
            remote_executors={"studio": driver},
        )
    assert not client.jobs


def test_colocated_pair_requires_capable_remote(tmp_path: Path) -> None:
    client = Console()
    spec = replace(SPEC, devices=(replace(PHONE, backend=MAC), replace(WATCH, paired_with="phone")))
    paths = SimboxPaths(home=tmp_path)
    with pytest.raises(FabricError, match="pair_devices"):
        apply_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client)
    assert not client.jobs
    pairs: list[tuple[str, str]] = []

    class PairDriver(RemoteMeshDriver):
        def pair_devices(
            self, watch: str, phone: str, *, dry_run: bool = False
        ) -> DriverActionResult:
            assert client.operations == ["ensure_device", "boot_device"] * 2
            pairs.append((watch, phone))
            return DriverActionResult(
                ok=True, node_id=self.node_id, backend=self.backend, action="pair-devices"
            )

    driver = PairDriver(
        client, node_id="studio", backend=MAC, provenance=APPLE, enrollment_id=ENROLLMENT
    )
    result = apply_topology(
        spec, paths=paths, registry=DriverRegistry(), remote_executors={"studio": driver}
    )
    assert result.ok and pairs == [("watch", "phone")]
    assert {a.node_id for a in result.plan.actions} == {"studio"}


def test_failed_remote_rollback_keeps_binding(tmp_path: Path) -> None:
    client = Console()
    client.fail.add("stop_device")
    paths = SimboxPaths(home=tmp_path)
    spec = replace(SPEC, devices=(WATCH,))
    with patch(
        "simbox.fabric.topology.append_provenance_audit", side_effect=FabricError("audit failed")
    ):
        result = apply_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client)
    assert not result.ok
    assert client.operations == ["ensure_device", "boot_device", "stop_device"]
    assert (
        load_topology_state(paths)["projects"]["mixed"]["devices"][0]["enrollment_id"] == ENROLLMENT
    )
    client.fail.clear()
    assert teardown_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client).ok


def test_uncertain_remote_boot_quarantined(tmp_path: Path) -> None:
    client = Console()
    client.fail.add("boot_device")
    paths = SimboxPaths(home=tmp_path)
    spec = replace(SPEC, devices=(WATCH,))
    assert not apply_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client).ok
    row = load_topology_state(paths)["projects"]["mixed"]["devices"][0]
    assert row["ownership_unconfirmed"] and row["is_remote"]
    assert not teardown_topology(
        spec, paths=paths, registry=DriverRegistry(), remote_client=client
    ).ok
    assert client.operations == ["ensure_device", "boot_device"]


def test_mesh_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    client = Console()
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path))
    monkeypatch.setenv("LAB_TOKEN", "test-only")
    flags = [
        "--console-url",
        client.origin,
        "--token-env",
        "LAB_TOKEN",
        "--mesh-timeout",
        "12",
        "--json",
    ]
    with (
        patch("simbox.cli.RemoteMeshClient", return_value=client) as factory,
        patch("simbox.cli.load_project_spec", return_value=replace(SPEC, devices=(WATCH,))),
        patch("simbox.fabric.topology.build_default_registry", return_value=DriverRegistry()),
        patch("simbox.cli.build_default_registry", return_value=DriverRegistry()),
    ):
        for verb in ("nodes", "plan", "up", "status", "down"):
            assert main(["fabric", verb, *flags]) == 0
            payload = json.loads(capsys.readouterr().out)
            assert payload["ok"]
            factory.assert_called_with(client.origin, "test-only", timeout=12.0)
            if verb == "plan":
                assert payload["dry_run"] and not client.jobs
            if verb == "status":
                assert payload["mesh_nodes"][0]["node_id"] == "studio"
    assert client.operations == ["ensure_device", "boot_device", "stop_device"]


def test_mesh_parser_is_lazy() -> None:
    script = """import sys
from simbox.cli import build_parser
build_parser().parse_args(['fabric','plan','--console-url','https://console.example.org'])
assert not {'simbox.fabric','simbox.deploy'}.intersection(sys.modules)
"""
    subprocess.run(
        [sys.executable, "-c", script],
        check=True,
        timeout=15,
        env={
            **os.environ,
            "LC_ALL": "C",
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        },
    )


def test_outbound_worker_lifecycle(tmp_path: Path) -> None:
    worker_paths = SimboxPaths(home=tmp_path / "worker")
    paths = SimboxPaths(home=tmp_path / "operator")
    registry, local = local_registry()
    backend = _FakeDriver(MAC, APPLE, node_id="studio", host_os="darwin", host_arch="arm64")
    manifest = backend.probe_capabilities()
    token = secrets.token_hex(16)
    with _live_console(tmp_path, auth_token=token) as (_, origin, _paths):
        client = RemoteMeshClient(origin, token, timeout=10)
        issued = client.issue_join_code(node_id="studio")
        cred = pair_mesh_worker(
            worker_paths,
            origin=origin,
            code=issued["code"],
            driver=backend,
            manifest=manifest,
            node_id="studio",
        )
        stop = threading.Event()
        thread = threading.Thread(
            target=serve_mesh_worker,
            kwargs={
                "paths": worker_paths,
                "origin": origin,
                "key": cred["key"],
                "node_id": "studio",
                "driver": backend,
                "initial_manifest": manifest,
                "enrollment_id": cred["enrollment_id"],
                "expected_generation": cred["lease_generation"],
                "stop_event": stop,
            },
            daemon=True,
        )
        thread.start()
        try:
            _wait_online(client, "studio")
            up = apply_topology(SPEC, paths=paths, registry=registry, remote_client=client)
            assert up.ok, up.errors
            assert (
                load_topology_state(paths)["projects"]["mixed"]["devices"][1]["enrollment_id"]
                == cred["enrollment_id"]
            )
            down = teardown_topology(SPEC, paths=paths, registry=registry, remote_client=client)
            assert down.ok, down.errors
            assert [op for op, _ in backend.calls if op != "probe_capabilities"] == [
                "ensure_device",
                "boot_device",
                "stop_device",
            ]
            assert local.stop_calls[0][0] == "phone"
        finally:
            stop.set()
            thread.join(timeout=5)


def test_pair_cannot_span_hosts(tmp_path: Path) -> None:
    registry, local = local_registry()
    client = Console()
    assert client.record.manifest is not None
    client.record = replace(
        client.record, manifest=replace(client.record.manifest, supported_platforms=("watchos",))
    )
    spec = replace(
        SPEC,
        devices=(replace(PHONE, backend=None), replace(WATCH, backend=None, paired_with="phone")),
    )
    with pytest.raises(FabricError, match="same node"):
        apply_topology(
            spec, paths=SimboxPaths(home=tmp_path), registry=registry, remote_client=client
        )
    assert not client.jobs
    assert all(name == "probe_capabilities" for name, _ in local.calls)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("is_remote", False),
        ("is_remote", 1),
        ("enrollment_id", None),
        ("provenance", HardwareProvenance.LINUX_EMULATED.value),
        ("backend", LINUX.value),
    ],
)
def test_damaged_remote_ownership_blocks_teardown(
    tmp_path: Path, field: str, value: object
) -> None:
    paths = SimboxPaths(home=tmp_path)
    registry, local = local_registry()
    client = Console()
    assert apply_topology(SPEC, paths=paths, registry=registry, remote_client=client).ok
    state = load_topology_state(paths)
    state["projects"]["mixed"]["devices"][1][field] = value
    (tmp_path / "fabric" / "topology-state.json").write_text(json.dumps(state), encoding="utf-8")
    client.jobs.clear()
    with pytest.raises(FabricError, match=r"remote|enrollment_id|is_remote|provenance|console-url"):
        teardown_topology(SPEC, paths=paths, registry=registry, remote_client=client)
    assert not client.jobs and not local.stop_calls


def test_stale_manifest_cannot_supply_live_capabilities(tmp_path: Path) -> None:
    client = Console()
    assert client.record.manifest is not None
    supplied = replace(client.record.manifest, labels=("remote",))
    client.record = replace(client.record, manifest=replace(supplied, supported_platforms=("ios",)))
    with pytest.raises(FabricError, match="watchos"):
        apply_topology(
            SPEC,
            paths=SimboxPaths(home=tmp_path),
            registry=DriverRegistry(),
            remote_client=client,
            nodes=(supplied,),
        )
    assert not client.jobs


def test_discovery_shares_one_inventory_and_ignores_unrelated_offline_node(
    tmp_path: Path,
) -> None:
    client = Console()
    offline = replace(client.record, node_id="absent", online=False, manifest=None)
    drivers = {
        row.node_id: RemoteMeshDriver(
            client, node_id=row.node_id, backend=MAC, provenance=APPLE, enrollment_id=ENROLLMENT
        )
        for row in (client.record, offline)
    }
    with patch.object(client, "list_nodes", return_value=[client.record, offline]) as inventory:
        result = apply_topology(
            replace(SPEC, devices=(WATCH,)),
            paths=SimboxPaths(home=tmp_path),
            registry=DriverRegistry(),
            remote_executors=drivers,
        )
    assert result.ok and client.operations == ["ensure_device", "boot_device"]
    inventory.assert_called_once()


@pytest.mark.parametrize("field", ["backend", "provenance"])
def test_unenrolled_probe_still_checks_pinned_identity(field: str) -> None:
    client = Console()
    driver = RemoteMeshDriver(client, node_id="studio", backend=MAC, provenance=APPLE)
    assert driver.probe_capabilities().status is NodeStatus.READY
    client.record = replace(
        client.record,
        manifest=None,
        **{field: LINUX if field == "backend" else HardwareProvenance.EXTERNAL_PROVIDER},
    )
    assert driver.probe_capabilities().status is NodeStatus.OFFLINE
    assert not client.jobs


@pytest.mark.parametrize("bad_op", ["", "different"])
def test_remote_boot_rejects_ambiguous_inline_ids(bad_op: str) -> None:
    client = Console()
    driver = RemoteMeshDriver(client, node_id="studio", backend=MAC, provenance=APPLE)
    data = {"boot_op_id": bad_op, "op_id": "worker-id", "boot_transition": {"op_id": "worker-id"}}
    with patch.object(
        client, "submit_job", return_value=MeshJobResult(True, "boot_device", data=data)
    ):
        result = driver.boot_device("watch", op_id="transport-id")
    assert result.data["boot_op_id_conflict"] is True
    assert result.data["op_id"] == result.data["mesh_op_id"] == "transport-id"


@pytest.mark.parametrize("lost", ["ensure_device", "boot_device", "stop_device", "rollback"])
def test_topology_reattaches_lost_acknowledgement(
    tmp_path: Path, lost: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = replace(SPEC, devices=(WATCH,))
    client = Console()
    paths = SimboxPaths(home=tmp_path)
    target_op = "stop_device" if lost == "rollback" else lost
    calls: list[MeshJobRequest] = []
    submitted = client.submit_job

    def submit(request: MeshJobRequest) -> MeshJobResult:
        if request.op == target_op:
            calls.append(request)
            if len(calls) == 1:
                raise OSError("lost acknowledgement")
        return submitted(request)

    monkeypatch.setattr(client, "submit_job", submit)

    def up() -> object:
        return apply_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client)

    def down() -> object:
        return teardown_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client)

    if lost == "rollback":
        with patch(
            "simbox.fabric.topology.append_provenance_audit", side_effect=FabricError("full")
        ):
            failed = up()
    elif lost == "stop_device":
        assert up().ok
        failed = down()
    else:
        failed = up()
    assert not failed.ok and len(calls) == 1
    failed_job = next(r for r in failed.results if r.data.get("op_id") == calls[0].op_id)
    assert failed_job.data["outcome"] == "uncertain"
    retry = down() if target_op == "stop_device" else up()
    assert retry.ok and len(calls) == 2
    assert calls[1].reattach_only and not calls[0].reattach_only
    assert calls[0].op_id == calls[1].op_id
    assert calls[0].request_digest == calls[1].request_digest
    assert not list((tmp_path / "fabric").glob("topology-op-*.json"))


@pytest.mark.parametrize("physical", [True, False])
def test_non_destructive_teardown_needs_no_live_console(tmp_path: Path, *, physical: bool) -> None:
    client = Console()
    paths = SimboxPaths(home=tmp_path)
    spec = replace(SPEC, devices=(WATCH,))
    if physical:
        kind = BackendKind.PHYSICAL_IOS
        provenance = HardwareProvenance.PHYSICAL_DEVICE
        spec = replace(
            SPEC, devices=(replace(PHONE, backend=kind),), nodes=(NodeSpec("studio", kind),)
        )
        client.record = replace(
            client.record,
            backend=kind,
            provenance=provenance,
            manifest=_make_manifest(
                "studio", kind, provenance, host_os="darwin", host_arch="arm64"
            ),
        )
    else:
        client.fail.add("boot_device")
    up = apply_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client)
    assert up.ok is physical
    with patch.object(client, "list_nodes", side_effect=AssertionError("offline")):
        result = teardown_topology(
            spec, paths=paths, registry=DriverRegistry(), remote_client=client
        )
    assert result.ok is physical and result.plan.actions[0].action == "noop"
    assert ("mixed" not in load_topology_state(paths)["projects"]) is physical
    assert "stop_device" not in client.operations


def test_interrupt_after_uncertain_reply_retains_quarantine(tmp_path: Path) -> None:
    from simbox.fabric import topology

    paths = SimboxPaths(home=tmp_path)
    spec = replace(SPEC, devices=(WATCH,))
    client = Console()
    client.fail.add("boot_device")
    original = topology._node_id_mismatch_error
    interrupted = False

    def interrupt(result: DriverActionResult, **kwargs: str) -> str | None:
        nonlocal interrupted
        if result.action == "boot-device" and not interrupted:
            interrupted = True
            raise KeyboardInterrupt
        return original(result, **kwargs)

    with (
        patch.object(topology, "_node_id_mismatch_error", interrupt),
        pytest.raises(KeyboardInterrupt),
    ):
        apply_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client)
    assert load_topology_state(paths)["projects"]["mixed"]["devices"][0]["ownership_unconfirmed"]
    assert "stop_device" not in client.operations


def test_failed_reapply_persists_ownership_downgrade(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path)
    registry, driver = local_registry()
    spec = replace(SPEC, devices=(PHONE,))
    driver._boot_data_by_device["phone"] = {"lifecycle_transition": "started"}
    assert apply_topology(spec, paths=paths, registry=registry).ok
    driver._ensure_data_by_device["phone"] = {"state": "shutdown"}
    driver._boot_data_by_device["phone"] = {"lifecycle_transition": "already_running"}
    driver._fail_ensure.add("other")
    failed = apply_topology(
        replace(spec, devices=(PHONE, replace(PHONE, name="other"))), paths=paths, registry=registry
    )
    assert not failed.ok
    assert load_topology_state(paths)["projects"]["mixed"]["devices"][0]["ownership_unconfirmed"]
    assert not teardown_topology(spec, paths=paths, registry=registry).ok
    assert not driver.stop_calls


@pytest.mark.parametrize("backend", [BackendKind.ANDROID, BackendKind.MAC_TART_VM])
@pytest.mark.parametrize("rollback", [True, False])
def test_topology_forwards_stop_identity_through_mesh(
    tmp_path: Path, backend: BackendKind, *, rollback: bool
) -> None:
    from simbox.deploy.mesh_worker import execute_mesh_job

    android = backend is BackendKind.ANDROID
    platform = "android" if android else "macos"
    provenance = HardwareProvenance.ANDROID_HOST if android else APPLE
    device = DeviceSpec("ci", platform, "pixel" if android else "macos-26", backend=backend)
    client = Console()
    client.record = replace(
        client.record,
        backend=backend,
        provenance=provenance,
        manifest=_make_manifest("studio", backend, provenance, platforms=(platform,)),
    )
    spec = SimboxProjectSpec(project_name="test", devices=(device,))
    paths = SimboxPaths(home=tmp_path)
    observed: list[object] = []

    class Driver(_FakeDriver):
        def stop_device(
            self,
            device_name: str,
            *,
            dry_run: bool = False,
            expected_serials: list[str] | None = None,
            expected_tart_identity: str | None = None,
        ) -> DriverActionResult:
            observed.append(expected_serials if android else expected_tart_identity)
            return super().stop_device(device_name, dry_run=dry_run)

    identity = (
        {"serial": "emulator-5554"}
        if android
        else {"boot_transition": {"tart_identity": "a" * 64, "did_transition": True}}
    )
    worker = Driver(
        backend,
        provenance,
        node_id="studio",
        boot_data_by_device={"ci": {"lifecycle_transition": "started", **identity}},
    )

    def submit(job: MeshJobRequest) -> MeshJobResult:
        return execute_mesh_job(worker, job, node_id="studio", work_dir=tmp_path)

    with patch.object(client, "submit_job", submit):
        with patch(
            "simbox.fabric.topology.append_provenance_audit",
            side_effect=FabricError("audit failed") if rollback else None,
        ):
            up = apply_topology(spec, paths=paths, registry=DriverRegistry(), remote_client=client)
        assert up.ok is not rollback, up.errors
        if not rollback:
            down = teardown_topology(
                spec, paths=paths, registry=DriverRegistry(), remote_client=client
            )
            assert down.ok, down.errors
    assert observed == [["emulator-5554"] if android else "a" * 64]


def test_topology_operations_reattach_op_not_found_clears_stale_journal_without_redispatch(
    tmp_path: Path,
) -> None:
    from simbox.fabric.mesh_protocol import MeshOperationError
    from simbox.fabric.topology_operations import TopologyOperations

    ops_dir = tmp_path / "fabric"
    ops_dir.mkdir(parents=True)
    ops = TopologyOperations(ops_dir, "proj", "phone", "https://mesh.example:8443")
    req = MeshJobRequest(
        node_id="studio",
        op="boot_device",
        params={"device_name": "phone"},
        op_id="op_boot_12345678",
    )

    # Attempt 1: pre-admission transport failure leaves journal on disk.
    with pytest.raises(MeshOperationError) as first_exc:
        ops.submit(req, lambda _r: (_ for _ in ()).throw(OSError("connection refused")))
    assert first_exc.value.code == "transport_error"
    assert first_exc.value.outcome == "uncertain"
    assert len(list(ops_dir.glob("topology-op-*.json"))) == 1

    # Attempt 2: reattach_only=True returns op_not_found -> clears stale journal,
    # fails with outcome="uncertain", and does not auto-dispatch.
    seen: list[MeshJobRequest] = []

    def _not_found(r: MeshJobRequest) -> MeshJobResult:
        seen.append(r)
        raise MeshOperationError("not found", code="op_not_found", http_status=404)

    with pytest.raises(MeshOperationError) as second_exc:
        ops.submit(req, _not_found)
    assert len(seen) == 1
    assert seen[0].reattach_only is True
    assert seen[0].op_id == req.op_id
    assert second_exc.value.code == "op_not_found"
    assert second_exc.value.outcome == "uncertain"
    assert list(ops_dir.glob("topology-op-*.json")) == []


def test_topology_operations_cleanup_oserror_does_not_become_uncertain_transport_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from simbox.fabric.mesh_protocol import MeshOperationError
    from simbox.fabric.topology_operations import TopologyOperations

    ops_dir = tmp_path / "fabric"
    ops_dir.mkdir(parents=True)
    ops = TopologyOperations(ops_dir, "proj", "phone", "https://mesh.example:8443")
    req = MeshJobRequest(
        node_id="studio",
        op="boot_device",
        params={"device_name": "phone"},
        op_id="op_boot_12345678",
    )
    monkeypatch.setattr(
        Path, "unlink", lambda _self, missing_ok=False: (_ for _ in ()).throw(OSError("rofs"))
    )

    with pytest.raises(FabricError, match="failed to clear pending topology") as exc_info:
        ops.submit(
            req,
            lambda r: MeshJobResult(
                ok=True, op=r.op, outcome="completed", op_id=r.op_id, detail="booted"
            ),
        )
    assert not isinstance(exc_info.value, MeshOperationError)

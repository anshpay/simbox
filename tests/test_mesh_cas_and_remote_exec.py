"""End-to-end live loopback tests for CAS wire sync, job-scoped auth, and remote run_step."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import socket
import stat
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from simbox.deploy.mesh import MeshBroker
from simbox.deploy.mesh_worker import (
    MeshWorkerConfig,
    WorkerOpJournal,
    _compact_413_result,
    _deliver_completion,
    _execute_leased_with_journal,
    _WorkerOpEntry,
    download_worker_artifact,
    execute_mesh_job,
    pair_mesh_worker,
    serve_mesh_worker,
    upload_worker_artifact,
)
from simbox.deploy.models import DeployConfig
from simbox.deploy.onboarding import OnboardingManager
from simbox.deploy.server import SimboxDeployServer
from simbox.errors import FabricError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.cas_transfer import pack_artifact_archive
from simbox.fabric.drivers.remote_mesh import (
    RemoteMeshClient,
    RemoteMeshDriver,
    build_remote_mesh_executors,
)
from simbox.fabric.mesh_protocol import (
    DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS,
    MAX_STEP_LOG_BYTES,
    MESH_PROTOCOL_VERSION,
    MeshJobRequest,
    MeshJobResult,
    MeshOperationError,
    check_mandatory_step_provenance,
    compute_request_digest,
    generate_op_id,
    verify_git_source_rev,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.paths import SimboxPaths


class _RecordingDriver:
    def __init__(
        self,
        *,
        node_id: str = "mac-cas-1",
        backend: BackendKind = BackendKind.MAC_NATIVE,
        provenance: HardwareProvenance = HardwareProvenance.APPLE_HARDWARE,
    ) -> None:
        self._node_id = node_id
        self._backend = backend
        self._provenance = provenance
        self.installed: list[dict[str, Any]] = []

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def backend(self) -> BackendKind:
        return self._backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._provenance

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        return NodeCapabilityManifest(
            node_id=node_id or self._node_id,
            backend=self._backend,
            provenance=self._provenance,
            status=NodeStatus.READY,
            host_os="darwin",
            host_arch="arm64",
            cpu_cores=8,
            memory_gb=16.0,
            supported_steps=(
                StepKind.BUILD,
                StepKind.TEST,
                StepKind.SIGN,
                StepKind.VERIFY,
            ),
            labels=("apple-hardware", *labels),
        )

    def list_devices(self) -> list[dict[str, Any]]:
        return [{"name": "iphone-17", "state": "Booted"}]

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="ensure-device",
            device=spec.name,
            detail="ensured",
        )

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="boot-device",
            device=device_name,
            detail="booted",
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="stop-device",
            device=device_name,
            detail="stopped",
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        exe_mode = stat.S_IMODE(os.lstat(app_path / "Demo").st_mode) & 0o777
        self.installed.append(
            {
                "device_name": device_name,
                "name": app_path.name,
                "exe_mode": exe_mode,
                "plist": (app_path / "Info.plist").read_text(encoding="utf-8"),
            }
        )
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="install-app",
            device=device_name,
            detail=f"Installed {app_path.name}",
            data={"installed_bundle": app_path.name},
        )

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="launch-app",
            device=device_name,
            detail="launched",
        )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=False,
            backend=self._backend,
            node_id=self._node_id,
            action="screenshot",
            device=device_name,
            detail="unused",
        )


@contextlib.contextmanager
def _live_console(
    tmp_path: Path,
    *,
    auth_token: str | None = "mesh-cas-secret-token",  # noqa: S107
) -> Iterator[tuple[SimboxDeployServer, str, SimboxPaths]]:
    paths = SimboxPaths(home=tmp_path / "console-home")
    cfg = DeployConfig(
        host="127.0.0.1",
        port=0,
        auth_token=auth_token,
        allow_unauthenticated=(auth_token is None),
        auto_token=False,
    )
    mgr = OnboardingManager(paths, cfg)
    server = SimboxDeployServer(
        ("127.0.0.1", 0),
        paths=paths,
        config=cfg,
        manager=mgr,
        auth_token=auth_token,
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield server, origin, paths
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _make_demo_app(root: Path, name: str = "Demo.app") -> Path:
    app = root / name
    app.mkdir(parents=True, exist_ok=True)
    (app / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<plist><dict><key>CFBundleIdentifier</key>"
        "<string>com.example.demo</string></dict></plist>\n",
        encoding="utf-8",
    )
    exe = app / "Demo"
    exe.write_bytes(b"#!/bin/sh\necho ok\n")
    os.chmod(exe, 0o755)  # noqa: S103
    return app


def _wait_online(client: RemoteMeshClient, node_id: str, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        nodes = {n.node_id: n for n in client.list_nodes()}
        if node_id in nodes and nodes[node_id].online:
            return
        time.sleep(0.05)
    raise AssertionError(f"Worker {node_id!r} did not come online within {timeout}s")


class TestCasWireSyncAndInstallE2E:
    def test_remote_install_app_syncs_cas_once_and_hits_cache_on_repeat(
        self, tmp_path: Path
    ) -> None:
        with _live_console(tmp_path) as (_srv, origin, _console_paths):
            op_paths = SimboxPaths(home=tmp_path / "operator-home")
            worker_paths = SimboxPaths(home=tmp_path / "worker-home")
            client = RemoteMeshClient(origin, "mesh-cas-secret-token")
            issued = client.issue_join_code(node_id="mac-cas-1", labels=("team-mac",))

            driver = _RecordingDriver(node_id="mac-cas-1")
            manifest = driver.probe_capabilities()
            cred = pair_mesh_worker(
                worker_paths,
                origin=origin,
                code=issued["code"],
                driver=driver,
                manifest=manifest,
                node_id="mac-cas-1",
            )
            stop = threading.Event()
            worker_thread = threading.Thread(
                target=serve_mesh_worker,
                kwargs={
                    "paths": worker_paths,
                    "origin": origin,
                    "key": cred["key"],
                    "node_id": "mac-cas-1",
                    "driver": driver,
                    "initial_manifest": manifest,
                    "enrollment_id": cred["enrollment_id"],
                    "expected_generation": cred["lease_generation"],
                    "stop_event": stop,
                },
                daemon=True,
            )
            worker_thread.start()
            try:
                _wait_online(client, "mac-cas-1")
                executors, manifests = build_remote_mesh_executors(client, paths=op_paths)
                assert "mac-cas-1" in executors
                assert any(m.node_id == "mac-cas-1" for m in manifests)
                remote = executors["mac-cas-1"]
                assert remote.mesh_features == ("cas-install",)

                app = _make_demo_app(tmp_path / "build-out")
                res1 = remote.install_app("iphone-17", app)
                assert res1.ok is True
                assert res1.data["uploaded"] is True
                assert res1.data["cache_hit"] is False
                assert len(res1.artifacts) == 1
                assert len(driver.installed) == 1
                assert driver.installed[0]["name"] == "Demo.app"
                assert driver.installed[0]["exe_mode"] == 0o755

                # Second install: zero redundant console upload AND zero redundant worker download!
                res2 = remote.install_app("iphone-17", app)
                assert res2.ok is True
                assert res2.data["uploaded"] is False
                assert res2.data["cache_hit"] is True
                assert res2.artifacts == res1.artifacts
            finally:
                stop.set()
                worker_thread.join(timeout=5.0)

    def test_unauthenticated_console_refuses_cas_endpoints(self, tmp_path: Path) -> None:
        with _live_console(tmp_path, auth_token=None) as (_srv, origin, _paths):
            aid = "a" * 64
            port = int(origin.rsplit(":", 1)[1])
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                conn.request("GET", f"/api/mesh/artifacts/{aid}/exists")
                resp = conn.getresponse()
                assert resp.status == 400
                resp.read()

                conn.request(
                    "PUT",
                    f"/api/mesh/artifacts/{aid}",
                    body=b"abc",
                    headers={"Content-Length": "3", "X-Simbox-Request": "1"},
                )
                resp2 = conn.getresponse()
                assert resp2.status == 400
                resp2.read()
            finally:
                conn.close()

    def test_job_scoped_worker_cas_auth_and_single_upload_cap(self, tmp_path: Path) -> None:
        with _live_console(tmp_path) as (srv, origin, console_paths):
            assert srv.mesh is not None
            mesh: MeshBroker = srv.mesh
            op_store = ArtifactStore(console_paths)
            app1 = _make_demo_app(tmp_path / "app1", "One.app")
            app2 = _make_demo_app(tmp_path / "app2", "Two.app")
            (app2 / "Demo").write_bytes(b"#!/bin/sh\necho distinct-two\n")
            m1 = op_store.put(app1)
            m2 = op_store.put(app2)
            assert m1.artifact_id != m2.artifact_id

            issued = mesh.issue_join_code(node_id="w-auth")
            drv = _RecordingDriver(node_id="w-auth")
            paired = mesh.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-auth",
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            sess = "s-auth-test-0001"
            est = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": sess,
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est is not None
            gen = est["lease_generation"]

            # No active op -> download forbidden (403)
            with pytest.raises(MeshOperationError) as exc_dl:
                mesh.authorize_worker_artifact_download(
                    w_key,
                    session_id=sess,
                    lease_generation=gen,
                    op_id=generate_op_id(),
                    artifact_id=m1.artifact_id,
                )
            assert exc_dl.value.http_status == 403

            # Submit a run_step WITH output_artifact, lease it on worker thread, test HTTP PUT!
            op_id = generate_op_id()
            submit_done = threading.Event()
            submit_err: list[BaseException] = []

            def _submit() -> None:
                try:
                    mesh.submit_job(
                        MeshJobRequest(
                            node_id="w-auth",
                            op="run_step",
                            op_id=op_id,
                            timeout_seconds=10.0,
                            params={
                                "step_kind": "build",
                                "command": ["simbox", "--version"],
                                "output_artifact": "out/One.app",
                            },
                        ).to_dict()
                    )
                except BaseException as exc:
                    submit_err.append(exc)
                finally:
                    submit_done.set()

            t = threading.Thread(target=_submit, daemon=True)
            t.start()
            leased = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased is not None and leased.get("op_id") == op_id

            # Worker may NOT download m1 during a run_step op (only matching install_app).
            with pytest.raises(MeshOperationError) as exc_wrong_op:
                mesh.authorize_worker_artifact_download(
                    w_key,
                    session_id=sess,
                    lease_generation=gen,
                    op_id=op_id,
                    artifact_id=m1.artifact_id,
                )
            assert exc_wrong_op.value.http_status == 403

            # Worker uploads m1 via HTTP PUT /mesh/artifacts/<m1> -> 200 OK
            arc1 = tmp_path / "m1.tar.gz"
            arc2 = tmp_path / "m2.tar.gz"
            pack_artifact_archive(op_store, m1.artifact_id, arc1)
            pack_artifact_archive(op_store, m2.artifact_id, arc2)
            port = int(origin.rsplit(":", 1)[1])

            def _put(aid: str, payload: bytes, *, lease_gen: int = gen) -> int:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                try:
                    conn.request(
                        "PUT",
                        f"/mesh/artifacts/{aid}",
                        body=payload,
                        headers={
                            "Authorization": f"Mesh {w_key}",
                            "X-Simbox-Session-Id": sess,
                            "X-Simbox-Lease-Generation": str(lease_gen),
                            "X-Simbox-Op-Id": op_id,
                            "Content-Type": "application/gzip",
                            "Content-Length": str(len(payload)),
                        },
                    )
                    resp = conn.getresponse()
                    resp.read()
                    return resp.status
                finally:
                    conn.close()

            assert _put(m1.artifact_id, arc1.read_bytes()) == 200
            # Idempotent retry of same artifact_id succeeds (200)
            assert _put(m1.artifact_id, arc1.read_bytes()) == 200
            # Second DISTINCT artifact_id for same op_id fails closed with 409!
            assert _put(m2.artifact_id, arc2.read_bytes()) == 409
            # Stale lease_generation fails closed with 409!
            assert _put(m1.artifact_id, arc1.read_bytes(), lease_gen=gen + 99) == 409

            # Complete op so submit thread finishes cleanly
            mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "complete",
                    "session_id": sess,
                    "lease_generation": gen,
                    "op_id": op_id,
                    "job_id": leased["job_id"],
                    "op": "run_step",
                    "request_digest": leased["request_digest"],
                    "exec_ms": 5.0,
                    "result": {
                        "ok": True,
                        "op": "run_step",
                        "outcome": "completed",
                        "detail": "built",
                        "data": {"artifact_id": m1.artifact_id, "exit_code": 0},
                    },
                },
            )
            t.join(timeout=5.0)
            assert submit_done.is_set()
            assert submit_err == []


class TestFeatureGatingAndRemoteExec:
    def test_legacy_worker_without_features_fails_closed_before_admission(
        self, tmp_path: Path
    ) -> None:
        broker = MeshBroker(tmp_path / "broker-home")
        try:
            issued = broker.issue_join_code(node_id="legacy-mac")
            drv = _RecordingDriver(node_id="legacy-mac")
            paired = broker.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "legacy-mac",
                    "manifest": drv.probe_capabilities().to_dict(),
                },
            )
            assert paired is not None
            with pytest.raises(MeshOperationError) as exc1:
                broker.submit_job(
                    MeshJobRequest(
                        node_id="legacy-mac",
                        op="install_app",
                        params={"device_name": "iphone-17", "artifact_id": "a" * 64},
                    ).to_dict()
                )
            assert exc1.value.code == "unsupported_operation"
            assert exc1.value.http_status == 400

            with pytest.raises(MeshOperationError) as exc2:
                broker.submit_job(
                    MeshJobRequest(
                        node_id="legacy-mac",
                        op="run_step",
                        params={"step_kind": "build", "command": ["swift", "build"]},
                    ).to_dict()
                )
            assert exc2.value.code == "unsupported_operation"
            assert exc2.value.http_status == 400
        finally:
            broker.close()

    def test_remote_run_step_e2e_source_rev_allowlist_env_scrub_and_artifact_return(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        git_env["LC_ALL"] = "C"
        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, env=git_env, check=True)
        subprocess.run(
            ["git", "config", "user.email", "ci@example.com"], cwd=repo, env=git_env, check=True
        )
        subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, env=git_env, check=True)

        gradlew = repo / "gradlew"
        gradlew.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            'if [ -n "${SIMBOX_HOME:-}${SWIFT_aPi_KeY:-}" ]; then exit 10; fi\n'
            'if [ -n "${SIMBOX_AUTH_TOKEN:-}" ]; then echo "LEAKED_TOKEN" >&2; exit 9; fi\n'
            'if [ "${CUSTOM_BUILD_FLAG:-}" != "release-42" ]; then '
            'echo "MISSING_FLAG" >&2; exit 8; fi\n'
            "mkdir -p build/Out.app\n"
            'printf "<plist><dict><key>CFBundleIdentifier</key>'
            '<string>com.example.built</string></dict></plist>\\n" '
            "> build/Out.app/Info.plist\n"
            'printf "binary-data" > build/Out.app/Out\n'
            "chmod 755 build/Out.app/Out\n"
            'if [ "$1" = move-head ]; then '
            "git commit --allow-empty -qm moved; echo MOVED >&2; fi\n"
            'echo "BUILD_OK"\n',
            encoding="utf-8",
        )
        os.chmod(gradlew, 0o700)
        subprocess.run(["git", "add", "gradlew"], cwd=repo, env=git_env, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=git_env, check=True)
        head_rev = (
            subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, env=git_env, text=True)
            .strip()
            .lower()
        )
        git_real = subprocess.check_output(["which", "git"], text=True).strip()
        monkeypatch.setattr(
            "simbox.fabric.mesh_protocol.shutil.which",
            lambda name: git_real if name == "git" else None,
        )
        monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "private"))
        monkeypatch.setenv("SWIFT_aPi_KeY", "private")
        monkeypatch.setenv("SIMBOX_AUTH_TOKEN", "must-not-leak-to-step")

        with _live_console(tmp_path) as (_srv, origin, _console_paths):
            op_paths = SimboxPaths(home=tmp_path / "op-home")
            worker_paths = SimboxPaths(home=tmp_path / "w-home")
            client = RemoteMeshClient(origin, "mesh-cas-secret-token")
            issued = client.issue_join_code(node_id="mac-builder")

            drv = _RecordingDriver(node_id="mac-builder")
            manifest = drv.probe_capabilities()
            cred = pair_mesh_worker(
                worker_paths,
                origin=origin,
                code=issued["code"],
                driver=drv,
                manifest=manifest,
                node_id="mac-builder",
                mesh_features=("cas-install", "run-step"),
            )
            stop = threading.Event()
            worker_thread = threading.Thread(
                target=serve_mesh_worker,
                kwargs={
                    "paths": worker_paths,
                    "origin": origin,
                    "key": cred["key"],
                    "node_id": "mac-builder",
                    "driver": drv,
                    "initial_manifest": manifest,
                    "enrollment_id": cred["enrollment_id"],
                    "expected_generation": cred["lease_generation"],
                    "stop_event": stop,
                    "allow_remote_exec": True,
                    "exec_root": repo,
                },
                daemon=True,
            )
            worker_thread.start()
            try:
                _wait_online(client, "mac-builder")
                executors, _ = build_remote_mesh_executors(client, paths=op_paths)
                remote: RemoteMeshDriver = executors["mac-builder"]
                assert remote.mesh_features == ("cas-install", "run-step")

                # 1. Disallowed shell command fails closed
                bad_tool = remote.run_step(StepKind.BUILD, ["/bin/sh", "-c", "id"])
                assert bad_tool.ok is False
                assert "disallowed" in bad_tool.detail.lower()

                # 2. Mismatched expected_source_rev fails closed
                bad_rev = remote.run_step(
                    StepKind.BUILD,
                    ["./gradlew"],
                    expected_source_rev="deadbeef1234",
                )
                assert bad_rev.ok is False
                assert "does not match" in bad_rev.detail.lower()

                # 3. Valid remote build verifies git HEAD, scrubs secrets, uploads CAS output,
                #    and downloads verified artifact into operator's local ArtifactStore!
                op_store = ArtifactStore(op_paths)
                ok_res = remote.run_step(
                    StepKind.BUILD,
                    ["./gradlew", "assemble"],
                    output_artifact="build/Out.app",
                    expected_source_rev=head_rev,
                    env={"CUSTOM_BUILD_FLAG": "release-42"},
                    download_store=op_store,
                )
                assert ok_res.ok is True, ok_res.detail
                assert ok_res.data["exit_code"] == 0
                assert ok_res.data["source_rev"] == head_rev
                assert "BUILD_OK" in ok_res.data["stdout"]
                assert len(ok_res.artifacts) == 1
                aid = ok_res.artifacts[0]
                assert op_store.verify(aid) is True
                assert op_store.get_manifest(aid).bundle_id == "com.example.built"

                # 4. Dirty checkout refused unless allow_dirty=True
                (repo / "untracked.txt").write_text("dirty\n", encoding="utf-8")
                dirty_res = remote.run_step(
                    StepKind.BUILD,
                    ["./gradlew"],
                    expected_source_rev=head_rev,
                    allow_dirty=False,
                )
                assert dirty_res.ok is False
                assert "dirty" in dirty_res.detail.lower()

                # Dirty files are allowed here, but a different commit is not.
                moved = remote.run_step(
                    StepKind.BUILD,
                    ["./gradlew", "move-head"],
                    expected_source_rev=head_rev[:12],
                    allow_dirty=True,
                    output_artifact="build/Out.app",
                    env={"CUSTOM_BUILD_FLAG": "release-42"},
                    download_store=op_store,
                )
                assert not moved.ok
                assert "does not match" in moved.detail
                assert head_rev in moved.detail
                assert moved.data["source_rev"] == head_rev
                assert moved.data["exit_code"] == 0
                assert "BUILD_OK" in moved.data["stdout"]
                assert "MOVED" in moved.data["stderr"]
                assert "artifact_id" not in moved.data
                assert not moved.artifacts
            finally:
                stop.set()
                worker_thread.join(timeout=5.0)

    def test_config_rejects_allow_remote_exec_without_exec_root_and_413_preserves_receipt(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(FabricError, match="exec_root"):
            MeshWorkerConfig(allow_remote_exec=True, exec_root=None)

        entry = _WorkerOpEntry(
            op_id=generate_op_id(),
            job_id="a" * 32,
            op="run_step",
            request_digest="b" * 64,
            session_id="s-compact-1",
            lease_generation=1,
            state="completed",
            acked=False,
            seq=1,
            result_ok=True,
            outcome="completed",
            detail="built",
            data={
                "artifact_id": "c" * 64,
                "artifact_kind": "app-bundle",
                "exit_code": 0,
                "step_kind": "build",
                "source_rev": "0123456789abcdef",
                "stdout": "x" * 100_000,
            },
        )
        compacted = _compact_413_result(entry)
        assert compacted.ok is True
        assert compacted.data["artifact_id"] == "c" * 64
        assert compacted.data["artifact_kind"] == "app-bundle"
        assert compacted.data["exit_code"] == 0
        assert compacted.data["step_kind"] == "build"
        assert compacted.data["source_rev"] == "0123456789abcdef"
        assert compacted.data["stdout_truncated"] is True
        assert "stdout" not in compacted.data

    def test_tombstone_eviction_preserves_build_artifact_id_and_exit_code(
        self, tmp_path: Path
    ) -> None:
        broker = MeshBroker(tmp_path / "tomb-home")
        try:
            issued = broker.issue_join_code(node_id="w-tomb")
            drv = _RecordingDriver(node_id="w-tomb")
            paired = broker.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-tomb",
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            sess = "s-tomb-0001"
            est = broker.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": sess,
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est is not None
            gen = est["lease_generation"]

            op_id = generate_op_id()
            req = MeshJobRequest(
                node_id="w-tomb",
                op="run_step",
                op_id=op_id,
                timeout_seconds=10.0,
                params={
                    "step_kind": "build",
                    "command": ["swift", "build"],
                    "output_artifact": "build/Out.app",
                },
            )
            t = threading.Thread(target=broker.submit_job, args=(req.to_dict(),), daemon=True)
            t.start()
            leased = broker.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased is not None
            aid = "f" * 64
            broker.begin_worker_artifact_upload(
                w_key,
                session_id=sess,
                lease_generation=gen,
                op_id=op_id,
                artifact_id=aid,
            )
            broker.finish_worker_artifact_upload(op_id=op_id, committed_artifact_id=aid)
            broker.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "complete",
                    "session_id": sess,
                    "lease_generation": gen,
                    "op_id": op_id,
                    "job_id": leased["job_id"],
                    "op": "run_step",
                    "request_digest": leased["request_digest"],
                    "exec_ms": 12.0,
                    "result": {
                        "ok": True,
                        "op": "run_step",
                        "outcome": "completed",
                        "detail": "built",
                        "data": {
                            "artifact_id": aid,
                            "artifact_kind": "app-bundle",
                            "source_rev": "0123456789abcdef",
                            "step_kind": "build",
                            "exit_code": 0,
                        },
                    },
                },
            )
            t.join(timeout=5.0)
            # Simulate eviction from active _ops into _tombstones and reload from disk
            with broker._cond:
                rec = broker._ops.pop(op_id)
                broker._tombstones[op_id] = broker._to_tombstone(rec)
                broker._save_ops_unlocked()
            broker.close()

            reloaded = MeshBroker(tmp_path / "tomb-home")
            try:
                recovered = reloaded.submit_job(req.to_dict())
                assert recovered["ok"] is True
                assert recovered["data"]["artifact_id"] == aid
                assert recovered["data"]["artifact_kind"] == "app-bundle"
                assert recovered["data"]["source_rev"] == "0123456789abcdef"
                assert recovered["data"]["step_kind"] == "build"
                assert recovered["data"]["exit_code"] == 0
                assert recovered["data"]["evicted_from_active_journal"] is True
            finally:
                reloaded.close()
        finally:
            broker.close()

    @pytest.mark.parametrize("step", ["sign", "archive", "release", "kmp-link", "xcode-asset"])
    def test_mesh_mandatory_provenance_matches_router(self, step: str) -> None:
        for provenance in HardwareProvenance:
            if provenance in (
                HardwareProvenance.APPLE_HARDWARE,
                HardwareProvenance.PHYSICAL_DEVICE,
            ):
                check_mandatory_step_provenance(step, provenance)
            else:
                with pytest.raises(MeshOperationError, match="apple-hardware-only"):
                    check_mandatory_step_provenance(step, provenance)

    def test_broker_and_worker_enforce_mandatory_apple_hardware_provenance(
        self, tmp_path: Path
    ) -> None:
        # Finding #2: protected Apple steps MUST fail closed on non-Apple workers in BOTH
        # broker admission AND direct worker execution!
        broker = MeshBroker(tmp_path / "prov-broker")
        try:
            issued = broker.issue_join_code(node_id="linux-emu-1")
            linux_drv = _RecordingDriver(
                node_id="linux-emu-1",
                backend=BackendKind.LINUX_X86SIM,
                provenance=HardwareProvenance.LINUX_EMULATED,
            )
            paired = broker.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "linux-emu-1",
                    "manifest": linux_drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            with pytest.raises(FabricError, match="genuine Apple hardware"):
                broker.submit_job(
                    MeshJobRequest(
                        node_id="linux-emu-1",
                        op="run_step",
                        params={"step_kind": "sign", "command": ["xcrun", "codesign"]},
                    ).to_dict()
                )
        finally:
            broker.close()

        # Worker-side defense-in-depth rejects protected steps independently of broker
        ws = tmp_path / "exec-root"
        ws.mkdir()
        res = execute_mesh_job(
            linux_drv,
            MeshJobRequest(
                node_id="linux-emu-1",
                op="run_step",
                params={"step_kind": "sign", "command": ["xcrun", "codesign"]},
            ),
            work_dir=tmp_path / "work",
            node_id="linux-emu-1",
            allow_remote_exec=True,
            exec_root=ws,
        )
        assert res.ok is False
        assert "genuine apple hardware" in (res.error or res.detail).lower()

    def test_completion_binds_committed_cas_upload_and_exit_code(self, tmp_path: Path) -> None:
        # Finding #8: broker MUST reject mismatched/missing/unexpected artifact_id & nonzero exit!
        broker = MeshBroker(tmp_path / "bind-broker")
        try:
            issued = broker.issue_join_code(node_id="w-bind")
            drv = _RecordingDriver(node_id="w-bind")
            paired = broker.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-bind",
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            sess = "s-bind-0001"
            est = broker.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": sess,
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est is not None
            gen = est["lease_generation"]

            # Case 1: output_artifact requested, artifact C committed -> reject missing, D, & exit=1
            op1 = generate_op_id()
            t1 = threading.Thread(
                target=broker.submit_job,
                args=(
                    MeshJobRequest(
                        node_id="w-bind",
                        op="run_step",
                        op_id=op1,
                        timeout_seconds=10.0,
                        params={
                            "step_kind": "build",
                            "command": ["swift", "build"],
                            "output_artifact": "out/App.app",
                        },
                    ).to_dict(),
                ),
                daemon=True,
            )
            t1.start()
            leased1 = broker.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased1 is not None
            aid_c = "c" * 64
            aid_d = "d" * 64
            broker.begin_worker_artifact_upload(
                w_key, session_id=sess, lease_generation=gen, op_id=op1, artifact_id=aid_c
            )
            broker.finish_worker_artifact_upload(op_id=op1, committed_artifact_id=aid_c)

            def _complete(leased: dict[str, Any], op_id: str, data: dict[str, Any]) -> Any:
                return broker.poll(
                    w_key,
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "complete",
                        "session_id": sess,
                        "lease_generation": gen,
                        "op_id": op_id,
                        "job_id": leased["job_id"],
                        "op": "run_step",
                        "request_digest": leased["request_digest"],
                        "exec_ms": 5.0,
                        "result": {
                            "ok": True,
                            "op": "run_step",
                            "outcome": "completed",
                            "detail": "done",
                            "data": data,
                        },
                    },
                )

            with pytest.raises(MeshOperationError, match="exit_code"):
                _complete(leased1, op1, {"artifact_id": aid_c, "exit_code": 1})
            with pytest.raises(MeshOperationError, match="does not match committed CAS upload"):
                _complete(leased1, op1, {"exit_code": 0})
            with pytest.raises(MeshOperationError, match="does not match committed CAS upload"):
                _complete(leased1, op1, {"artifact_id": aid_d, "exit_code": 0})

            # Valid matching completion succeeds
            ack = _complete(leased1, op1, {"artifact_id": aid_c, "exit_code": 0})
            assert ack is not None and ack["ok"] is True
            t1.join(timeout=5.0)

            # Case 2: NO output_artifact requested -> reject unexpected artifact_id
            op2 = generate_op_id()
            t2 = threading.Thread(
                target=broker.submit_job,
                args=(
                    MeshJobRequest(
                        node_id="w-bind",
                        op="run_step",
                        op_id=op2,
                        timeout_seconds=10.0,
                        params={"step_kind": "test", "command": ["swift", "test"]},
                    ).to_dict(),
                ),
                daemon=True,
            )
            t2.start()
            leased2 = broker.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased2 is not None
            with pytest.raises(MeshOperationError, match="Unexpected artifact_id"):
                _complete(leased2, op2, {"artifact_id": aid_c, "exit_code": 0})
            ack2 = _complete(leased2, op2, {"exit_code": 0})
            assert ack2 is not None and ack2["ok"] is True
            t2.join(timeout=5.0)
        finally:
            broker.close()

    def test_large_manifest_cas_upload_succeeds_with_compact_ack(self, tmp_path: Path) -> None:
        # Finding #9: 1,600 regular files produce a >300 KiB manifest (exceeding worker's
        # 256 KiB JSON response cap), yet upload MUST succeed via compact upload ACK!
        big_dir = tmp_path / "ManyFiles.app"
        big_dir.mkdir()
        for idx in range(1600):
            (big_dir / f"file_{idx:04d}.txt").write_bytes(b"x")

        with _live_console(tmp_path) as (srv, origin, _console_paths):
            assert srv.mesh is not None
            w_store = ArtifactStore(SimboxPaths(home=tmp_path / "w-cas-home"))
            m = w_store.put(big_dir)
            full_manifest_json = json.dumps(m.to_dict()).encode("utf-8")
            assert len(full_manifest_json) > 256 * 1024

            # Operator upload succeeds
            op_client = RemoteMeshClient(origin, "mesh-cas-secret-token")
            uploaded_op = op_client.upload_artifact(w_store, m.artifact_id)
            assert uploaded_op.artifact_id == m.artifact_id

            # Worker upload ALSO succeeds cleanly under 256 KiB _MAX_RESPONSE_BYTES
            issued = srv.mesh.issue_join_code(node_id="w-big")
            drv = _RecordingDriver(node_id="w-big")
            paired = srv.mesh.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-big",
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            sess = "s-big-0001"
            est = srv.mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": sess,
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est is not None
            gen = est["lease_generation"]
            op_id = generate_op_id()
            t = threading.Thread(
                target=srv.mesh.submit_job,
                args=(
                    MeshJobRequest(
                        node_id="w-big",
                        op="run_step",
                        op_id=op_id,
                        timeout_seconds=30.0,
                        params={
                            "step_kind": "build",
                            "command": ["swift", "build"],
                            "output_artifact": "out/ManyFiles.app",
                        },
                    ).to_dict(),
                ),
                daemon=True,
            )
            t.start()
            leased = srv.mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased is not None
            uploaded_w = upload_worker_artifact(
                origin,
                w_key,
                session_id=sess,
                lease_generation=gen,
                op_id=op_id,
                artifact_id=m.artifact_id,
                store=w_store,
            )
            assert uploaded_w.artifact_id == m.artifact_id
            srv.mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "complete",
                    "session_id": sess,
                    "lease_generation": gen,
                    "op_id": op_id,
                    "job_id": leased["job_id"],
                    "op": "run_step",
                    "request_digest": leased["request_digest"],
                    "exec_ms": 5.0,
                    "result": {
                        "ok": True,
                        "op": "run_step",
                        "outcome": "completed",
                        "detail": "ok",
                        "data": {"artifact_id": m.artifact_id, "exit_code": 0},
                    },
                },
            )
            t.join(timeout=5.0)

    def test_install_exec_timeout_independent_of_waiter_and_legacy_reconnect_clears_features(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Finding #14: varying waiter timeout MUST NOT mutate install exec_timeout_seconds / digest!
        store = ArtifactStore(SimboxPaths(home=tmp_path / "s14"))
        app = _make_demo_app(tmp_path / "app14")
        m = store.put(app)
        client = RemoteMeshClient("http://127.0.0.1:9999", "tok-14")
        captured: list[MeshJobRequest] = []
        monkeypatch.setattr(client, "ensure_artifact_uploaded", lambda _s, _a: (m, False))

        def _fake_submit(req: MeshJobRequest) -> MeshJobResult:
            captured.append(req)
            return MeshJobResult(ok=True, op="install_app", outcome="completed", detail="ok")

        monkeypatch.setattr(client, "submit_job", _fake_submit)
        drv = RemoteMeshDriver(
            client,
            node_id="mac-14",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            mesh_features=("cas-install",),
        )
        op_id = generate_op_id()
        drv.install_artifact("iphone-17", m.artifact_id, store=store, timeout=60.0, op_id=op_id)
        drv.install_artifact("iphone-17", m.artifact_id, store=store, timeout=240.0, op_id=op_id)
        assert len(captured) == 2
        assert captured[0].params["exec_timeout_seconds"] == DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS
        assert captured[1].params["exec_timeout_seconds"] == DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS
        assert compute_request_digest(
            node_id="mac-14", op="install_app", params=captured[0].params
        ) == compute_request_digest(node_id="mac-14", op="install_app", params=captured[1].params)

        # Finding #15: legacy reconnect without mesh_features clears stale features AND fails
        # queued run_step before dispatch!
        broker = MeshBroker(tmp_path / "legacy-reconn")
        try:
            issued = broker.issue_join_code(node_id="w-legacy")
            rec_drv = _RecordingDriver(node_id="w-legacy")
            paired = broker.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-legacy",
                    "manifest": rec_drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            est1 = broker.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": "s-v2-0001",
                    "manifest": rec_drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est1 is not None

            # Queue a run_step while v2 worker has run-step feature
            result_box: list[dict[str, Any]] = []
            op_q = generate_op_id()
            t_q = threading.Thread(
                target=lambda: result_box.append(
                    broker.submit_job(
                        MeshJobRequest(
                            node_id="w-legacy",
                            op="run_step",
                            op_id=op_q,
                            timeout_seconds=10.0,
                            params={"step_kind": "build", "command": ["swift", "build"]},
                        ).to_dict()
                    )
                ),
                daemon=True,
            )
            t_q.start()
            # Wait briefly for job to enter queue
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with broker._cond:
                    if op_q in broker._ops:
                        break
                time.sleep(0.01)

            # Reconnect as legacy worker omitting mesh_features
            est2 = broker.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": "s-legacy-0002",
                    "expected_generation": est1["lease_generation"],
                    "manifest": rec_drv.probe_capabilities().to_dict(),
                },
            )
            assert est2 is not None
            nodes_after = {n["node_id"]: n for n in broker.list_nodes()}
            assert nodes_after["w-legacy"].get("mesh_features", []) == []

            # Lease poll revalidates queued run_step and fails it instead of dispatching!
            leased = broker.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": "s-legacy-0002",
                    "lease_generation": est2["lease_generation"],
                    "wait_seconds": 0.05,
                },
            )
            assert leased is not None and leased.get("job_id") is None
            t_q.join(timeout=5.0)
            assert len(result_box) == 1
            assert result_box[0]["ok"] is False
            assert "run-step" in result_box[0]["error"]
        finally:
            broker.close()

    def test_git_env_isolation_empty_rev_error_domain_truncated_download_and_log_truncation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Finding #19: poisoned parent GIT_DIR/GIT_WORK_TREE MUST NOT redirect git verification!
        git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        git_env["LC_ALL"] = "C"
        repo_a = tmp_path / "repo_a"
        repo_b = tmp_path / "repo_b"
        for repo in (repo_a, repo_b):
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, env=git_env, check=True)
            subprocess.run(
                ["git", "config", "user.email", "t@example.com"], cwd=repo, env=git_env, check=True
            )
            subprocess.run(["git", "config", "user.name", "T"], cwd=repo, env=git_env, check=True)
            (repo / "f.txt").write_text(f"repo={repo.name}\n", encoding="utf-8")
            subprocess.run(["git", "add", "f.txt"], cwd=repo, env=git_env, check=True)
            subprocess.run(
                ["git", "commit", "-q", "-m", repo.name], cwd=repo, env=git_env, check=True
            )
        rev_a = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo_a, env=git_env, text=True
        ).strip()
        rev_b = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo_b, env=git_env, text=True
        ).strip()
        assert rev_a != rev_b

        git_real = subprocess.check_output(["which", "git"], text=True).strip()
        monkeypatch.setattr(
            "simbox.fabric.mesh_protocol.shutil.which",
            lambda name: git_real if name == "git" else None,
        )
        monkeypatch.setenv("GIT_DIR", str(repo_b / ".git"))
        monkeypatch.setenv("GIT_WORK_TREE", str(repo_b))
        actual = verify_git_source_rev(repo_a, expected_rev=rev_a, allow_dirty=False)
        assert actual == rev_a.lower()

        # Finding #19: empty expected_source_rev="" raises FabricError instead of being dropped
        client = RemoteMeshClient("http://127.0.0.1:9999", "tok-19")
        rdrv = RemoteMeshDriver(
            client,
            node_id="mac-19",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            mesh_features=("run-step",),
        )
        with pytest.raises(FabricError):
            rdrv.run_step(StepKind.BUILD, ["swift", "build"], expected_source_rev="")

        # Finding #18: worker install_app CAS failure attaches error_domain=artifact_transfer
        rec_drv = _RecordingDriver(node_id="w-18")
        res_dl_fail = execute_mesh_job(
            rec_drv,
            MeshJobRequest(
                node_id="w-18",
                op="install_app",
                params={"device_name": "iphone-17", "artifact_id": "a" * 64},
            ),
            work_dir=tmp_path / "w18",
            node_id="w-18",
        )
        assert res_dl_fail.ok is False
        assert res_dl_fail.data.get("error_domain") == "artifact_transfer"

        # Finding #26b: MeshJobResult sets stdout_truncated=True if sanitization shortens stdout
        long_out = "x" * (MAX_STEP_LOG_BYTES + 4096)
        jr = MeshJobResult(
            ok=True,
            op="run_step",
            outcome="completed",
            data={"stdout": long_out, "stdout_truncated": False, "exit_code": 0},
        )
        assert len(jr.data["stdout"]) <= MAX_STEP_LOG_BYTES
        assert jr.data["stdout_truncated"] is True

        # Finding #21: truncated Content-Length CAS download fails closed on client AND worker!
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(4)
        port = srv_sock.getsockname()[1]

        def _serve_truncated() -> None:
            for _ in range(2):
                conn_s, _ = srv_sock.accept()
                with conn_s:
                    conn_s.recv(4096)
                    conn_s.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/gzip\r\n"
                        b"Content-Length: 500\r\n"
                        b"Connection: close\r\n\r\n"
                        b"short-body"
                    )

        t_srv = threading.Thread(target=_serve_truncated, daemon=True)
        t_srv.start()
        try:
            dl_store = ArtifactStore(SimboxPaths(home=tmp_path / "dl21"))
            trunc_client = RemoteMeshClient(f"http://127.0.0.1:{port}", "tok-21")
            with pytest.raises(MeshOperationError, match="truncated"):
                trunc_client.download_artifact("a" * 64, dl_store, timeout=5.0)
            with pytest.raises(FabricError, match="truncated"):
                download_worker_artifact(
                    f"http://127.0.0.1:{port}",
                    "wkey-21",
                    session_id="s-21-0001",
                    lease_generation=1,
                    op_id=generate_op_id(),
                    artifact_id="a" * 64,
                    store=dl_store,
                    timeout=5.0,
                )
        finally:
            t_srv.join(timeout=5.0)
            srv_sock.close()

    def test_worker_journal_replay_reuploads_after_broker_eviction_and_abandons_permanent_400(
        self, tmp_path: Path
    ) -> None:
        # New P1 regression: when broker evicts op + tombstone + session receipt and creates a
        # fresh op record with uploaded_artifact_id=None, worker journal replay re-uploads the
        # cached CAS output before replaying complete; if artifact is gone and broker rejects
        # with permanent 400 invalid_completion, worker marks delivery abandoned instead of looping!
        with _live_console(tmp_path) as (srv, origin, _console_paths):
            assert srv.mesh is not None
            mesh: MeshBroker = srv.mesh
            w_paths = SimboxPaths(home=tmp_path / "w-evict")
            w_store = ArtifactStore(w_paths)
            app = _make_demo_app(tmp_path / "evict-app")
            art_m = w_store.put(app)

            issued = mesh.issue_join_code(node_id="w-evict")
            drv = _RecordingDriver(node_id="w-evict")
            paired = mesh.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-evict",
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            sess = "s-evict-0001"
            est = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": sess,
                    "manifest": drv.probe_capabilities().to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est is not None
            gen = est["lease_generation"]

            op_id = generate_op_id()
            req = MeshJobRequest(
                node_id="w-evict",
                op="run_step",
                op_id=op_id,
                timeout_seconds=10.0,
                params={
                    "step_kind": "build",
                    "command": ["swift", "build"],
                    "output_artifact": "build/Demo.app",
                },
            )
            journal = WorkerOpJournal(
                w_paths,
                origin=origin,
                node_id="w-evict",
                enrollment_id=paired["enrollment_id"],
            )
            try:
                # Seed worker journal with previously completed op (simulating prior broker run
                # that was later evicted from broker ops/tombstones/receipts).
                journal.record_running(
                    op_id=op_id,
                    job_id="1" * 32,
                    op="run_step",
                    request_digest=req.request_digest,
                    session_id=sess,
                    lease_generation=gen,
                )
                journal.record_finished(
                    op_id,
                    result=MeshJobResult(
                        ok=True,
                        op="run_step",
                        outcome="completed",
                        detail="built",
                        data={
                            "artifact_id": art_m.artifact_id,
                            "artifact_kind": art_m.kind,
                            "exit_code": 0,
                        },
                    ),
                    exec_ms=10.0,
                )

                # Broker sees op_id as brand new (uploaded_artifact_id=None)
                res_box: list[dict[str, Any]] = []
                t = threading.Thread(
                    target=lambda: res_box.append(mesh.submit_job(req.to_dict())),
                    daemon=True,
                )
                t.start()
                leased = mesh.poll(
                    w_key,
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": sess,
                        "lease_generation": gen,
                    },
                )
                assert leased is not None
                replayed_entry, _ = _execute_leased_with_journal(
                    journal,
                    drv,
                    origin=origin,
                    key=w_key,
                    session_id=sess,
                    lease_generation=gen,
                    op_id=op_id,
                    job_id=leased["job_id"],
                    request_digest=leased["request_digest"],
                    raw_job=leased["job"],
                    work_dir=tmp_path / "w-work",
                    node_id="w-evict",
                    labels=(),
                    stop_event=threading.Event(),
                    heartbeat_interval=5.0,
                    paths=w_paths,
                    allow_remote_exec=True,
                    exec_root=tmp_path,
                )
                assert replayed_entry is not None
                acked = _deliver_completion(
                    journal,
                    replayed_entry,
                    origin=origin,
                    key=w_key,
                    stop_event=threading.Event(),
                    once=False,
                )
                assert acked is True
                t.join(timeout=5.0)
                assert len(res_box) == 1 and res_box[0]["ok"] is True
                assert res_box[0]["data"]["artifact_id"] == art_m.artifact_id

                # Now test permanent 400 invalid_completion when cached artifact is missing:
                # worker MUST abandon delivery immediately instead of retrying forever!
                op_bad = generate_op_id()
                req_bad = MeshJobRequest(
                    node_id="w-evict",
                    op="run_step",
                    op_id=op_bad,
                    timeout_seconds=5.0,
                    params={
                        "step_kind": "build",
                        "command": ["swift", "build"],
                        "output_artifact": "build/Missing.app",
                    },
                )
                journal.record_running(
                    op_id=op_bad,
                    job_id="2" * 32,
                    op="run_step",
                    request_digest=req_bad.request_digest,
                    session_id=sess,
                    lease_generation=gen,
                )
                bad_entry = journal.record_finished(
                    op_bad,
                    result=MeshJobResult(
                        ok=True,
                        op="run_step",
                        outcome="completed",
                        detail="built",
                        data={"artifact_id": "9" * 64, "exit_code": 0},
                    ),
                    exec_ms=5.0,
                )

                def _submit_bad() -> None:
                    with contextlib.suppress(MeshOperationError, FabricError):
                        mesh.submit_job(req_bad.to_dict())

                t_sub = threading.Thread(target=_submit_bad, daemon=True)
                t_sub.start()
                leased_bad = mesh.poll(
                    w_key,
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": sess,
                        "lease_generation": gen,
                    },
                )
                assert leased_bad is not None
                bad_entry.job_id = leased_bad["job_id"]
                delivered = _deliver_completion(
                    journal,
                    bad_entry,
                    origin=origin,
                    key=w_key,
                    stop_event=threading.Event(),
                    once=False,
                )
                assert delivered is False
                stored_bad = journal.get(op_bad)
                assert stored_bad is not None and stored_bad.delivery_abandoned is True

                # reattach_only=True MUST NOT queue a fresh operation for an unknown op_id!
                unknown_op = generate_op_id()
                with pytest.raises(MeshOperationError) as exc_reattach:
                    mesh.submit_job(
                        MeshJobRequest(
                            node_id="w-evict",
                            op="run_step",
                            op_id=unknown_op,
                            reattach_only=True,
                            params={"step_kind": "build", "command": ["swift", "build"]},
                        ).to_dict()
                    )
                assert exc_reattach.value.code == "op_not_found"
                assert exc_reattach.value.http_status == 404
                with mesh._cond:
                    assert unknown_op not in mesh._ops
            finally:
                journal.close()

    def test_run_step_transient_upload_failure_preserves_build_and_retries_without_rerunning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.deploy import mesh_worker as mw

        repo = tmp_path / "repo-transient"
        repo.mkdir()
        counter_file = tmp_path / "build-runs.log"
        gradlew = repo / "gradlew"
        gradlew.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            f'printf "RUN\\n" >> "{counter_file}"\n'
            "mkdir -p build/Out.app\n"
            'printf "<plist/>\\n" > build/Out.app/Info.plist\n'
            'echo "BUILT_ONCE"\n',
            encoding="utf-8",
        )
        os.chmod(gradlew, 0o700)

        with _live_console(tmp_path) as (srv, origin, _console_paths):
            mesh = srv.mesh
            assert mesh is not None
            worker_paths = SimboxPaths(home=tmp_path / "w-transient")
            issued = mesh.issue_join_code(node_id="w-retry-ul")
            drv = _RecordingDriver(node_id="w-retry-ul")
            manifest = drv.probe_capabilities()
            paired = mesh.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-retry-ul",
                    "manifest": manifest.to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            sess = "s-retry-ul"
            est = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": sess,
                    "manifest": manifest.to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est is not None
            gen = est["lease_generation"]

            op_id = generate_op_id()
            req = MeshJobRequest(
                node_id="w-retry-ul",
                op="run_step",
                op_id=op_id,
                timeout_seconds=15.0,
                params={
                    "step_kind": "build",
                    "command": ["./gradlew", "assemble"],
                    "output_artifact": "build/Out.app",
                },
            )
            res_box: list[dict[str, Any]] = []
            t_sub = threading.Thread(
                target=lambda: res_box.append(mesh.submit_job(req.to_dict())), daemon=True
            )
            t_sub.start()
            leased = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased is not None and leased.get("job_id") is not None

            journal = WorkerOpJournal(
                worker_paths,
                origin=origin,
                node_id="w-retry-ul",
                enrollment_id=paired["enrollment_id"],
            )
            try:
                finished, hb_exc = _execute_leased_with_journal(
                    journal,
                    drv,
                    origin=origin,
                    key=w_key,
                    session_id=sess,
                    lease_generation=gen,
                    op_id=op_id,
                    job_id=leased["job_id"],
                    request_digest=leased["request_digest"],
                    raw_job=leased["job"],
                    work_dir=worker_paths.home / "mesh" / "work",
                    node_id="w-retry-ul",
                    labels=(),
                    stop_event=threading.Event(),
                    heartbeat_interval=5.0,
                    paths=worker_paths,
                    allow_remote_exec=True,
                    exec_root=repo,
                )
                assert hb_exc is None
                assert finished is not None
                assert finished.state == "completed"
                assert finished.result_ok is True
                assert finished.artifact_upload_pending is True
                aid = finished.data["artifact_id"]
                assert isinstance(aid, str) and len(aid) == 64

                # Simulate 2 transient upload errors before succeeding; verify complete is NEVER
                # sent prematurely and build is NEVER re-run!
                real_upload = mw.upload_worker_artifact
                real_exchange = mw.mesh_exchange
                upload_attempts = 0
                complete_attempts_before_upload_ok = 0
                upload_succeeded = False

                def _flaky_upload(*args: Any, **kwargs: Any) -> Any:
                    nonlocal upload_attempts, upload_succeeded
                    upload_attempts += 1
                    if upload_attempts == 1:
                        raise MeshOperationError(
                            "broker restarting", code="broker_restarting", http_status=503
                        )
                    if upload_attempts == 2:
                        raise FabricError("transient connection reset")
                    res = real_upload(*args, **kwargs)
                    upload_succeeded = True
                    return res

                def _spy_exchange(*args: Any, **kwargs: Any) -> Any:
                    nonlocal complete_attempts_before_upload_ok
                    payload = args[3] if len(args) > 3 else kwargs.get("payload", {})
                    if (
                        isinstance(payload, dict)
                        and payload.get("action") == "complete"
                        and not upload_succeeded
                    ):
                        complete_attempts_before_upload_ok += 1
                    return real_exchange(*args, **kwargs)

                monkeypatch.setattr(mw, "upload_worker_artifact", _flaky_upload)
                monkeypatch.setattr(mw, "mesh_exchange", _spy_exchange)
                stop = threading.Event()
                waits = 0

                def _bounded_wait(_t: float | None = None) -> bool:
                    nonlocal waits
                    waits += 1
                    if waits > 8:
                        stop.set()
                        raise AssertionError("Transient upload retry loop exceeded attempt budget")
                    return False

                monkeypatch.setattr(stop, "wait", _bounded_wait)

                acked = _deliver_completion(
                    journal,
                    finished,
                    origin=origin,
                    key=w_key,
                    stop_event=stop,
                    once=False,
                )
                assert acked is True
                assert upload_attempts == 3
                assert complete_attempts_before_upload_ok == 0
                t_sub.join(timeout=5.0)
                assert len(res_box) == 1
                assert res_box[0]["ok"] is True
                assert res_box[0]["data"]["artifact_id"] == aid
                assert counter_file.read_text(encoding="utf-8") == "RUN\n"
                saved = journal.get(op_id)
                assert saved is not None
                assert saved.acked is True
                assert saved.artifact_upload_pending is False
            finally:
                journal.close()

    def test_invalid_completion_repair_upload_retries_transient_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.deploy import mesh_worker as mw

        with _live_console(tmp_path) as (srv, origin, _console_paths):
            mesh = srv.mesh
            assert mesh is not None
            worker_paths = SimboxPaths(home=tmp_path / "w-repair")
            w_store = ArtifactStore(worker_paths)
            app = tmp_path / "Repair.app"
            app.mkdir()
            (app / "Info.plist").write_text("<plist/>", encoding="utf-8")
            art_m = w_store.put(app)

            issued = mesh.issue_join_code(node_id="w-repair")
            drv = _RecordingDriver(node_id="w-repair")
            manifest = drv.probe_capabilities()
            paired = mesh.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-repair",
                    "manifest": manifest.to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            sess = "s-repair-1"
            est = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": sess,
                    "manifest": manifest.to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est is not None
            gen = est["lease_generation"]

            op_id = generate_op_id()
            req = MeshJobRequest(
                node_id="w-repair",
                op="run_step",
                op_id=op_id,
                timeout_seconds=15.0,
                params={
                    "step_kind": "build",
                    "command": ["swift", "build"],
                    "output_artifact": "build/Repair.app",
                },
            )
            res_box: list[dict[str, Any]] = []
            t_sub = threading.Thread(
                target=lambda: res_box.append(mesh.submit_job(req.to_dict())), daemon=True
            )
            t_sub.start()
            leased = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased is not None and leased.get("job_id") is not None

            journal = WorkerOpJournal(
                worker_paths,
                origin=origin,
                node_id="w-repair",
                enrollment_id=paired["enrollment_id"],
            )
            try:
                # Start with artifact_upload_pending=False so first complete gets 400
                # invalid_completion and triggers repair upload!
                journal.record_running(
                    op_id=op_id,
                    job_id=leased["job_id"],
                    op="run_step",
                    request_digest=req.request_digest,
                    session_id=sess,
                    lease_generation=gen,
                )
                entry = journal.record_finished(
                    op_id,
                    result=MeshJobResult(
                        ok=True,
                        op="run_step",
                        outcome="completed",
                        detail="built",
                        data={"artifact_id": art_m.artifact_id, "exit_code": 0},
                    ),
                    exec_ms=10.0,
                    artifact_upload_pending=False,
                )
                real_upload = mw.upload_worker_artifact
                repair_attempts = 0

                def _flaky_repair(*args: Any, **kwargs: Any) -> Any:
                    nonlocal repair_attempts
                    repair_attempts += 1
                    if repair_attempts == 1:
                        raise MeshOperationError("busy", code="broker_restarting", http_status=503)
                    return real_upload(*args, **kwargs)

                monkeypatch.setattr(mw, "upload_worker_artifact", _flaky_repair)
                stop = threading.Event()
                waits = 0

                def _bounded_repair_wait(_t: float | None = None) -> bool:
                    nonlocal waits
                    waits += 1
                    if waits > 8:
                        stop.set()
                        raise AssertionError("Repair upload retry loop exceeded attempt budget")
                    return False

                monkeypatch.setattr(stop, "wait", _bounded_repair_wait)

                acked = _deliver_completion(
                    journal, entry, origin=origin, key=w_key, stop_event=stop, once=False
                )
                assert acked is True
                assert repair_attempts == 2
                t_sub.join(timeout=5.0)
                assert len(res_box) == 1 and res_box[0]["ok"] is True
                assert res_box[0]["data"]["artifact_id"] == art_m.artifact_id
                saved = journal.get(op_id)
                assert saved is not None and saved.acked is True
                assert saved.delivery_abandoned is False
            finally:
                journal.close()

    def test_finish_worker_artifact_upload_fails_closed_when_uncommitted_and_http_rejects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with _live_console(tmp_path) as (srv, origin, _console_paths):
            mesh = srv.mesh
            assert mesh is not None
            worker_paths = SimboxPaths(home=tmp_path / "w-fin")
            w_store = ArtifactStore(worker_paths)
            app = tmp_path / "Fin.app"
            app.mkdir()
            (app / "Info.plist").write_text("<plist/>", encoding="utf-8")
            art_m = w_store.put(app)

            issued = mesh.issue_join_code(node_id="w-fin")
            drv = _RecordingDriver(node_id="w-fin")
            manifest = drv.probe_capabilities()
            paired = mesh.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-fin",
                    "manifest": manifest.to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            sess = "s-fin-0001"
            est = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": sess,
                    "manifest": manifest.to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est is not None
            gen = est["lease_generation"]

            op_id = generate_op_id()
            req = MeshJobRequest(
                node_id="w-fin",
                op="run_step",
                op_id=op_id,
                timeout_seconds=10.0,
                params={
                    "step_kind": "build",
                    "command": ["swift", "build"],
                    "output_artifact": "build/Fin.app",
                },
            )

            def _submit_quiet() -> None:
                with contextlib.suppress(MeshOperationError, FabricError):
                    mesh.submit_job(req.to_dict())

            t_sub = threading.Thread(target=_submit_quiet, daemon=True)
            t_sub.start()
            leased = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased is not None and leased.get("job_id") is not None

            # 1. Active lease commit + idempotent retry succeed; wrong artifact/lease/token fail.
            mesh.begin_worker_artifact_upload(
                w_key,
                session_id=sess,
                lease_generation=gen,
                op_id=op_id,
                artifact_id=art_m.artifact_id,
            )
            mesh.finish_worker_artifact_upload(
                op_id=op_id,
                committed_artifact_id=art_m.artifact_id,
                token=w_key,
                session_id=sess,
                lease_generation=gen,
            )
            # Idempotent retry of same artifact under active lease succeeds
            mesh.finish_worker_artifact_upload(
                op_id=op_id,
                committed_artifact_id=art_m.artifact_id,
                token=w_key,
                session_id=sess,
                lease_generation=gen,
            )
            with pytest.raises(MeshOperationError) as exc_lim:
                mesh.finish_worker_artifact_upload(
                    op_id=op_id,
                    committed_artifact_id="f" * 64,
                    token=w_key,
                    session_id=sess,
                    lease_generation=gen,
                )
            assert exc_lim.value.http_status == 409
            assert exc_lim.value.code == "artifact_upload_limit"

            with pytest.raises(MeshOperationError) as exc_stale:
                mesh.finish_worker_artifact_upload(
                    op_id=op_id,
                    committed_artifact_id=art_m.artifact_id,
                    token=w_key,
                    session_id="s-other-session",
                    lease_generation=gen,
                )
            assert exc_stale.value.http_status == 409
            assert exc_stale.value.code == "stale_lease"

            bad_tok = "revoked-" + "key-value"
            with pytest.raises(MeshOperationError) as exc_tok:
                mesh.finish_worker_artifact_upload(
                    op_id=op_id,
                    committed_artifact_id=art_m.artifact_id,
                    token=bad_tok,
                    session_id=sess,
                    lease_generation=gen,
                )
            assert exc_tok.value.http_status == 401
            assert exc_tok.value.code == "worker_rejected"

            # 2. Live HTTP PUT MUST return 409 op_not_active (NOT 200) if op becomes uncertain
            # mid-upload between begin_worker_artifact_upload and finish_worker_artifact_upload!
            op2 = generate_op_id()
            req2 = MeshJobRequest(
                node_id="w-fin",
                op="run_step",
                op_id=op2,
                timeout_seconds=10.0,
                params={
                    "step_kind": "build",
                    "command": ["swift", "build"],
                    "output_artifact": "build/Fin.app",
                },
            )

            def _sub2() -> None:
                with contextlib.suppress(MeshOperationError, FabricError):
                    mesh.submit_job(req2.to_dict())

            t2 = threading.Thread(target=_sub2, daemon=True)
            t2.start()
            leased2 = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased2 is not None and leased2.get("job_id") is not None

            real_finish = mesh.finish_worker_artifact_upload

            def _mark_uncertain_before_finish(**kwargs: Any) -> None:
                if kwargs.get("op_id") == op2 and kwargs.get("committed_artifact_id") is not None:
                    with mesh._cond:
                        rec2 = mesh._ops.get(op2)
                        if rec2 is not None:
                            rec2.state = "uncertain"
                            rec2.outcome = "uncertain"
                real_finish(**kwargs)

            monkeypatch.setattr(
                mesh, "finish_worker_artifact_upload", _mark_uncertain_before_finish
            )
            with pytest.raises(MeshOperationError) as exc_http:
                upload_worker_artifact(
                    origin,
                    w_key,
                    session_id=sess,
                    lease_generation=gen,
                    op_id=op2,
                    artifact_id=art_m.artifact_id,
                    store=w_store,
                )
            assert exc_http.value.http_status == 409
            assert exc_http.value.code == "op_not_active"

            # 3. Closed broker fails closed with 503 broker_restarting.
            monkeypatch.setattr(mesh, "finish_worker_artifact_upload", real_finish)
            mesh.close()
            with pytest.raises(MeshOperationError) as exc_closed:
                mesh.finish_worker_artifact_upload(
                    op_id=op_id,
                    committed_artifact_id=art_m.artifact_id,
                    token=w_key,
                    session_id=sess,
                    lease_generation=gen,
                )
            assert exc_closed.value.http_status == 503
            assert exc_closed.value.code == "broker_restarting"
            t_sub.join(timeout=2.0)
            t2.join(timeout=2.0)

    def test_deliver_completion_heartbeat_413_report_ops_fsync_retry_and_slot_ownership(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.deploy import mesh as mesh_mod
        from simbox.deploy import mesh_worker as mw
        from simbox.deploy.mesh_worker import MeshUploadRejected

        with _live_console(tmp_path) as (srv, origin, _console_paths):
            mesh = srv.mesh
            assert mesh is not None
            worker_paths = SimboxPaths(home=tmp_path / "w-r3")
            w_store = ArtifactStore(worker_paths)
            app = tmp_path / "R3.app"
            app.mkdir()
            (app / "Info.plist").write_text("<plist/>", encoding="utf-8")
            art_m = w_store.put(app)

            issued = mesh.issue_join_code(node_id="w-r3")
            drv = _RecordingDriver(node_id="w-r3")
            manifest = drv.probe_capabilities()
            paired = mesh.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "w-r3",
                    "manifest": manifest.to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert paired is not None
            w_key = paired["key"]
            sess = "s-r3-0001"
            est = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": sess,
                    "manifest": manifest.to_dict(),
                    "mesh_features": ["cas-install", "run-step"],
                },
            )
            assert est is not None
            gen = est["lease_generation"]

            # 1. Thread #3 + Thread #4: Post-replace ops.json dir fsync failure -> HTTP 507,
            # handler MUST NOT double-release slot in finally, and same-artifact retry MUST retry
            # dir fsync (failing with 507 until fsync succeeds, then fast-pathing once durable)!
            op1 = generate_op_id()
            req1 = MeshJobRequest(
                node_id="w-r3",
                op="run_step",
                op_id=op1,
                timeout_seconds=15.0,
                params={
                    "step_kind": "build",
                    "command": ["swift", "build"],
                    "output_artifact": "build/R3.app",
                },
            )
            res1_box: list[dict[str, Any]] = []
            t1 = threading.Thread(
                target=lambda: res1_box.append(mesh.submit_job(req1.to_dict())), daemon=True
            )
            t1.start()
            leased1 = mesh.poll(
                w_key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": sess,
                    "lease_generation": gen,
                },
            )
            assert leased1 is not None and leased1.get("job_id") is not None

            real_fsync = mesh_mod._fsync_dir_strict
            fsync_fail_remaining = 2
            fsync_calls = 0

            def _flaky_fsync(directory: Path) -> None:
                nonlocal fsync_fail_remaining, fsync_calls
                if directory == mesh.mesh_dir:
                    fsync_calls += 1
                    if fsync_fail_remaining > 0:
                        fsync_fail_remaining -= 1
                        raise OSError(5, "simulated dir fsync EIO")
                real_fsync(directory)

            finish_calls: list[str | None] = []
            real_finish = mesh.finish_worker_artifact_upload

            def _spy_finish(**kwargs: Any) -> None:
                if kwargs.get("op_id") == op1:
                    finish_calls.append(kwargs.get("committed_artifact_id"))
                real_finish(**kwargs)

            monkeypatch.setattr(mesh_mod, "_fsync_dir_strict", _flaky_fsync)
            monkeypatch.setattr(mesh, "finish_worker_artifact_upload", _spy_finish)

            # First PUT replaces ops.json, fails dir fsync -> 507, and MUST call finish ONCE (no
            # extra committed_artifact_id=None cleanup in finally!).
            with pytest.raises(MeshOperationError) as exc_507_a:
                upload_worker_artifact(
                    origin,
                    w_key,
                    session_id=sess,
                    lease_generation=gen,
                    op_id=op1,
                    artifact_id=art_m.artifact_id,
                    store=w_store,
                )
            assert exc_507_a.value.http_status == 507
            assert finish_calls == [art_m.artifact_id]
            assert mesh._ops_dir_fsync_needed is True

            # Second PUT for the SAME artifact MUST retry dir fsync (and still return 507)!
            with pytest.raises(MeshOperationError) as exc_507_b:
                upload_worker_artifact(
                    origin,
                    w_key,
                    session_id=sess,
                    lease_generation=gen,
                    op_id=op1,
                    artifact_id=art_m.artifact_id,
                    store=w_store,
                )
            assert exc_507_b.value.http_status == 507
            assert mesh._ops_dir_fsync_needed is True

            # Third PUT succeeds when fsync recovers, clearing _ops_dir_fsync_needed!
            upload_worker_artifact(
                origin,
                w_key,
                session_id=sess,
                lease_generation=gen,
                op_id=op1,
                artifact_id=art_m.artifact_id,
                store=w_store,
            )
            assert mesh._ops_dir_fsync_needed is False
            # Fast path: fourth same-ID retry performs ZERO additional dir fsyncs!
            calls_before_fast = fsync_calls
            upload_worker_artifact(
                origin,
                w_key,
                session_id=sess,
                lease_generation=gen,
                op_id=op1,
                artifact_id=art_m.artifact_id,
                store=w_store,
            )
            assert fsync_calls == calls_before_fast
            monkeypatch.setattr(mesh_mod, "_fsync_dir_strict", real_fsync)
            monkeypatch.setattr(mesh, "finish_worker_artifact_upload", real_finish)

            # 2. Thread #1: _deliver_completion emits lease heartbeats during slow upload!
            journal = WorkerOpJournal(
                worker_paths,
                origin=origin,
                node_id="w-r3",
                enrollment_id=paired["enrollment_id"],
            )
            try:
                journal.record_running(
                    op_id=op1,
                    job_id=leased1["job_id"],
                    op="run_step",
                    request_digest=req1.request_digest,
                    session_id=sess,
                    lease_generation=gen,
                )
                entry1 = journal.record_finished(
                    op1,
                    result=MeshJobResult(
                        ok=True,
                        op="run_step",
                        outcome="completed",
                        detail="built",
                        data={"artifact_id": art_m.artifact_id, "exit_code": 0},
                    ),
                    exec_ms=12.0,
                    artifact_upload_pending=True,
                )
                real_upload = mw.upload_worker_artifact
                real_exchange = mw.mesh_exchange
                upload_active = threading.Event()
                hb_during_upload = threading.Event()
                hb_during_upload_count = 0

                def _make_bounded_stop(label: str, limit: int = 8) -> threading.Event:
                    ev = threading.Event()
                    waits = 0

                    def _bounded_wait(_t: float | None = None) -> bool:
                        nonlocal waits
                        waits += 1
                        if waits > limit:
                            ev.set()
                            raise AssertionError(f"{label} retry loop exceeded attempt budget")
                        return False

                    monkeypatch.setattr(ev, "wait", _bounded_wait)
                    return ev

                def _count_hb(*args: Any, **kwargs: Any) -> Any:
                    nonlocal hb_during_upload_count
                    payload = args[3] if len(args) > 3 else kwargs.get("payload", {})
                    res = real_exchange(*args, **kwargs)
                    if (
                        isinstance(payload, dict)
                        and payload.get("action") == "heartbeat"
                        and upload_active.is_set()
                    ):
                        hb_during_upload_count += 1
                        hb_during_upload.set()
                    return res

                def _sync_upload(*args: Any, **kwargs: Any) -> Any:
                    upload_active.set()
                    try:
                        assert hb_during_upload.wait(timeout=5.0), (
                            "Expected heartbeat to succeed while upload was in flight"
                        )
                        return real_upload(*args, **kwargs)
                    finally:
                        upload_active.clear()

                monkeypatch.setattr(mw, "mesh_exchange", _count_hb)
                monkeypatch.setattr(mw, "upload_worker_artifact", _sync_upload)
                acked1 = _deliver_completion(
                    journal,
                    entry1,
                    origin=origin,
                    key=w_key,
                    stop_event=_make_bounded_stop("heartbeat-delivery"),
                    once=False,
                    heartbeat_interval=0.05,
                    raise_on_superseded=True,
                )
                assert acked1 is True
                assert hb_during_upload_count >= 1
                t1.join(timeout=5.0)
                assert len(res1_box) == 1 and res1_box[0]["ok"] is True

                # Duplicate completion MUST retry dir fsync if _ops_dir_fsync_needed is set!
                monkeypatch.setattr(mw, "mesh_exchange", real_exchange)
                dup_payload = {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "complete",
                    "session_id": sess,
                    "lease_generation": gen,
                    "op_id": op1,
                    "job_id": leased1["job_id"],
                    "op": "run_step",
                    "request_digest": req1.request_digest,
                    "exec_ms": 12.0,
                    "result": {
                        "ok": True,
                        "op": "run_step",
                        "outcome": "completed",
                        "detail": "built",
                        "data": {"artifact_id": art_m.artifact_id, "exit_code": 0},
                    },
                }
                dup_fsync_fail = 1

                def _dup_flaky_fsync(directory: Path) -> None:
                    nonlocal dup_fsync_fail
                    if directory == mesh.mesh_dir and dup_fsync_fail > 0:
                        dup_fsync_fail -= 1
                        raise OSError(5, "simulated duplicate completion fsync EIO")
                    real_fsync(directory)

                with mesh._cond:
                    mesh._ops_dir_fsync_needed = True
                monkeypatch.setattr(mesh_mod, "_fsync_dir_strict", _dup_flaky_fsync)
                with pytest.raises(MeshOperationError) as exc_dup_507:
                    mesh.poll(w_key, dup_payload)
                assert exc_dup_507.value.http_status == 507
                assert mesh._ops_dir_fsync_needed is True
                dup_ack = mesh.poll(w_key, dup_payload)
                assert dup_ack is not None and dup_ack["ack"]["duplicate"] is True
                assert mesh._ops_dir_fsync_needed is False
                monkeypatch.setattr(mesh_mod, "_fsync_dir_strict", real_fsync)

                # 3. Thread #2 + log truncation: HTTP 413 on archive PUT preserves completed build
                # in local journal, reports failed artifact_transfer completion, AND marks omitted
                # nonempty stdout/stderr as truncated!
                op2 = generate_op_id()
                req2 = MeshJobRequest(
                    node_id="w-r3",
                    op="run_step",
                    op_id=op2,
                    timeout_seconds=15.0,
                    params={
                        "step_kind": "build",
                        "command": ["swift", "build"],
                        "output_artifact": "build/R3.app",
                    },
                )
                res2_box: list[dict[str, Any]] = []
                t2 = threading.Thread(
                    target=lambda: res2_box.append(mesh.submit_job(req2.to_dict())), daemon=True
                )
                t2.start()
                leased2 = mesh.poll(
                    w_key,
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": sess,
                        "lease_generation": gen,
                    },
                )
                assert leased2 is not None and leased2.get("job_id") is not None

                journal.record_running(
                    op_id=op2,
                    job_id=leased2["job_id"],
                    op="run_step",
                    request_digest=req2.request_digest,
                    session_id=sess,
                    lease_generation=gen,
                )
                entry2 = journal.record_finished(
                    op2,
                    result=MeshJobResult(
                        ok=True,
                        op="run_step",
                        outcome="completed",
                        detail="built",
                        data={
                            "artifact_id": art_m.artifact_id,
                            "exit_code": 0,
                            "stdout": "full build output",
                            "stderr": "nonempty warning",
                            "stdout_truncated": False,
                            "stderr_truncated": False,
                        },
                    ),
                    exec_ms=10.0,
                    artifact_upload_pending=True,
                )
                monkeypatch.setattr(
                    mw,
                    "upload_worker_artifact",
                    lambda *_a, **_kw: (_ for _ in ()).throw(
                        MeshUploadRejected("proxy rejected archive (HTTP 413)")
                    ),
                )
                acked2 = _deliver_completion(
                    journal,
                    entry2,
                    origin=origin,
                    key=w_key,
                    stop_event=_make_bounded_stop("413-transfer-delivery"),
                    once=False,
                    heartbeat_interval=5.0,
                    raise_on_superseded=True,
                )
                assert acked2 is True
                t2.join(timeout=5.0)
                assert len(res2_box) == 1
                assert res2_box[0]["ok"] is False
                assert res2_box[0]["outcome"] == "failed"
                assert res2_box[0]["error_type"] == "MeshUploadRejected"
                assert res2_box[0]["data"]["error_domain"] == "artifact_transfer"
                assert res2_box[0]["data"]["artifact_id"] == art_m.artifact_id
                assert res2_box[0]["data"]["stdout_truncated"] is True
                assert res2_box[0]["data"]["stderr_truncated"] is True
                assert "413" in res2_box[0]["error"]
                # Local worker journal STILL preserves the completed build + artifact_id!
                saved2 = journal.get(op2)
                assert saved2 is not None
                assert saved2.state == "completed"
                assert saved2.result_ok is True
                assert saved2.data["artifact_id"] == art_m.artifact_id
                assert saved2.acked is True
            finally:
                journal.close()

    def test_upload_worker_artifact_detects_early_413_before_body_finishes_and_keeps_drop_transient(
        self, tmp_path: Path
    ) -> None:
        import socket

        from simbox.deploy.mesh_worker import MeshUploadRejected

        worker_paths = SimboxPaths(home=tmp_path / "w-early413")
        w_store = ArtifactStore(worker_paths)
        # Create an incompressible ~3 MiB artifact so streaming exceeds kernel TCP send buffers
        # when the peer rejects early without reading the request body.
        big_file = tmp_path / "BigBuild.bin"
        big_file.write_bytes(os.urandom(3 * 1024 * 1024))
        big_m = w_store.put(big_file)

        def _run_peer(mode: str) -> tuple[int, threading.Thread, socket.socket, threading.Event]:
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            port = srv_sock.getsockname()[1]
            peer_release = threading.Event()

            def _serve() -> None:
                try:
                    srv_sock.settimeout(5.0)
                    conn_sock, _ = srv_sock.accept()
                    with conn_sock:
                        conn_sock.settimeout(5.0)
                        buf = b""
                        while b"\r\n\r\n" not in buf:
                            chunk = conn_sock.recv(4096)
                            if not chunk:
                                break
                            buf += chunk
                        if mode == "early_413":
                            body = b'{"ok":false,"error":"payload too large"}'
                            conn_sock.sendall(
                                b"HTTP/1.1 413 Payload Too Large\r\n"
                                b"Content-Type: application/json\r\n"
                                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                                + b"Connection: close\r\n\r\n"
                                + body
                            )
                            with contextlib.suppress(OSError):
                                conn_sock.shutdown(socket.SHUT_WR)
                            # Linger until client finishes reading 413 so Linux does not emit a
                            # TCP RST for unread request-body bytes in the server recv buffer.
                            peer_release.wait(timeout=5.0)
                        # In "abrupt_drop" mode, close immediately without any HTTP response.
                except OSError:
                    pass

            th = threading.Thread(target=_serve, daemon=True)
            th.start()
            return port, th, srv_sock, peer_release

        # 1. Peer sends HTTP 413 immediately after headers without reading the 3 MiB body ->
        # upload_worker_artifact MUST raise MeshUploadRejected (NOT transient FabricError)!
        port_413, th_413, sock_413, release_413 = _run_peer("early_413")
        try:
            with pytest.raises(MeshUploadRejected, match="413"):
                upload_worker_artifact(
                    f"http://127.0.0.1:{port_413}",
                    "worker-early-413-key",
                    session_id="s-early-413",
                    lease_generation=1,
                    op_id=generate_op_id(),
                    artifact_id=big_m.artifact_id,
                    store=w_store,
                    timeout=10.0,
                )
        finally:
            release_413.set()
            th_413.join(timeout=5.0)
            sock_413.close()

        # 2. Peer drops connection without sending any HTTP status -> MUST stay transient
        # FabricError (NOT MeshUploadRejected)!
        port_drop, th_drop, sock_drop, release_drop = _run_peer("abrupt_drop")
        try:
            with pytest.raises(FabricError) as exc_drop:
                upload_worker_artifact(
                    f"http://127.0.0.1:{port_drop}",
                    "worker-early-drop-key",
                    session_id="s-early-drop",
                    lease_generation=1,
                    op_id=generate_op_id(),
                    artifact_id=big_m.artifact_id,
                    store=w_store,
                    timeout=10.0,
                )
            assert not isinstance(exc_drop.value, MeshUploadRejected)
        finally:
            release_drop.set()
            th_drop.join(timeout=5.0)
            sock_drop.close()

    def test_upload_worker_artifact_tls_control_traffic_and_exact_content_length_completion(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import http.client
        import select
        import socket
        import ssl

        from simbox.deploy import mesh_worker as mw
        from simbox.deploy.mesh_worker import MeshUploadRejected

        if not getattr(ssl, "HAS_TLSv1_3", False):
            pytest.skip("TLS 1.3 not supported by local OpenSSL build")

        worker_paths = SimboxPaths(home=tmp_path / "w-tls")
        w_store = ArtifactStore(worker_paths)
        blob = tmp_path / "TlsPayload.bin"
        blob.write_bytes(os.urandom(200 * 1024))
        art_m = w_store.put(blob)

        # Locate openssl directly (conftest stubs shutil.which) with a self-contained config
        # and scrubbed env so host OPENSSL_CONF cannot interfere.
        openssl_bin = next(
            (
                p
                for p in ("/usr/bin/openssl", "/bin/openssl", "/usr/local/bin/openssl")
                if os.access(p, os.X_OK)
            ),
            None,
        )
        if openssl_bin is None:
            pytest.skip("openssl CLI not available for loopback TLS 1.3 test")
        cert_path = tmp_path / "loopback.crt"
        key_path = tmp_path / "loopback.key"
        openssl_cnf = tmp_path / "openssl.cnf"
        openssl_cnf.write_text(
            "[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = tls\n"
            "[dn]\nCN = 127.0.0.1\n[tls]\nbasicConstraints = critical,CA:FALSE\n"
            "subjectAltName = IP:127.0.0.1\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                openssl_bin,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "1",
                "-nodes",
                "-config",
                str(openssl_cnf),
            ],
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            check=True,
            capture_output=True,
        )
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        srv_ctx.load_cert_chain(str(cert_path), str(key_path))
        cli_ctx = ssl.create_default_context(cafile=str(cert_path))
        cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        cli_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        cli_ctx.check_hostname = False

        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", 0))
        ls.listen(3)
        port = ls.getsockname()[1]
        ok_body = json.dumps({"ok": True, "artifact_id": art_m.artifact_id}).encode("utf-8")
        early_413_sent = threading.Event()
        early_413_done = threading.Event()
        premature_200_sent = threading.Event()
        premature_200_done = threading.Event()

        def _read_headers(sock: Any) -> tuple[int, bytes]:
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            head, rest = buf.split(b"\r\n\r\n", 1)
            cl = 0
            for line in head.decode("ascii", errors="replace").split("\r\n"):
                if line.lower().startswith("content-length:"):
                    cl = int(line.split(":", 1)[1].strip())
            return cl, rest

        def _serve_three() -> None:
            try:
                ls.settimeout(10.0)
                # 1. Normal HTTPS TLS 1.3 upload (server sends NewSessionTicket after handshake,
                # reads exact Content-Length, then immediately replies HTTP 200).
                c1, _ = ls.accept()
                with srv_ctx.wrap_socket(c1, server_side=True) as sc:
                    sc.settimeout(5.0)
                    cl, rest = _read_headers(sc)
                    rem = cl - len(rest)
                    while rem > 0:
                        data = sc.recv(min(65536, rem))
                        if not data:
                            break
                        rem -= len(data)
                    sc.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(ok_body)}\r\nConnection: close\r\n\r\n".encode(
                            "ascii"
                        )
                        + ok_body
                    )

                # 2. Early HTTPS TLS 1.3 HTTP 413 right after headers (linger until client reads it
                # so Linux does not send a TCP RST for unread request-body bytes).
                c2, _ = ls.accept()
                with srv_ctx.wrap_socket(c2, server_side=True) as sc:
                    sc.settimeout(5.0)
                    _read_headers(sc)
                    err_body = b'{"ok":false,"error":"too large"}'
                    sc.sendall(
                        b"HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(err_body)}\r\nConnection: close\r\n\r\n".encode(
                            "ascii"
                        )
                        + err_body
                    )
                    early_413_sent.set()
                    early_413_done.wait(timeout=5.0)

                # 3. Premature HTTP 200 right after headers (kept open until client rejects it).
                c3, _ = ls.accept()
                with srv_ctx.wrap_socket(c3, server_side=True) as sc:
                    sc.settimeout(5.0)
                    _read_headers(sc)
                    sc.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(ok_body)}\r\nConnection: close\r\n\r\n".encode(
                            "ascii"
                        )
                        + ok_body
                    )
                    premature_200_sent.set()
                    premature_200_done.wait(timeout=5.0)
            except OSError:
                pass
            finally:
                ls.close()

        th = threading.Thread(target=_serve_three, daemon=True)
        th.start()

        monkeypatch.setattr(
            mw,
            "_open_console_connection",
            lambda _orig, timeout=30.0: http.client.HTTPSConnection(
                "127.0.0.1", port, context=cli_ctx, timeout=timeout
            ),
        )
        real_probe = mw._probe_early_response
        tls13_control_probe_seen = False

        def _wait_for_tls13_ticket_probe(sock: Any) -> tuple[bool, bytes]:
            nonlocal tls13_control_probe_seen
            if not tls13_control_probe_seen and isinstance(sock, ssl.SSLSocket):
                assert sock.version() == "TLSv1.3"
                # Wait briefly for TLS 1.3 post-handshake NewSessionTicket to arrive on the socket
                # so we deterministically exercise probing readable TLS control traffic!
                readable, _, _ = select.select([sock], [], [], 2.0)
                assert readable, "Expected readable TLS 1.3 post-handshake control traffic"
                has_early, prefix = real_probe(sock)
                assert (has_early, prefix) == (False, b"")
                tls13_control_probe_seen = True
                return has_early, prefix
            return real_probe(sock)

        try:
            # 1. Normal HTTPS TLS 1.3 upload continues after probing readable TLS control traffic!
            monkeypatch.setattr(mw, "_probe_early_response", _wait_for_tls13_ticket_probe)
            confirmed = upload_worker_artifact(
                f"https://127.0.0.1:{port}",
                "worker-tls-key",
                session_id="s-tls-0001",
                lease_generation=1,
                op_id=generate_op_id(),
                artifact_id=art_m.artifact_id,
                store=w_store,
                timeout=10.0,
            )
            assert confirmed.artifact_id == art_m.artifact_id
            assert tls13_control_probe_seen is True

            # 2. Early HTTPS 413 raises MeshUploadRejected without losing first byte 'H'!
            def _sync_early_413_probe(sock: Any) -> tuple[bool, bytes]:
                assert early_413_sent.wait(timeout=5.0)
                readable, _, _ = select.select([sock], [], [], 2.0)
                assert readable
                return real_probe(sock)

            monkeypatch.setattr(mw, "_probe_early_response", _sync_early_413_probe)
            try:
                with pytest.raises(MeshUploadRejected, match="413"):
                    upload_worker_artifact(
                        f"https://127.0.0.1:{port}",
                        "worker-tls-key",
                        session_id="s-tls-0001",
                        lease_generation=1,
                        op_id=generate_op_id(),
                        artifact_id=art_m.artifact_id,
                        store=w_store,
                        timeout=10.0,
                    )
            finally:
                early_413_done.set()

            # 3. Premature HTTPS 200 before full body is transmitted MUST hit the exact guard!
            def _sync_premature_probe(sock: Any) -> tuple[bool, bytes]:
                assert premature_200_sent.wait(timeout=5.0)
                readable, _, _ = select.select([sock], [], [], 2.0)
                assert readable
                return real_probe(sock)

            monkeypatch.setattr(mw, "_probe_early_response", _sync_premature_probe)
            try:
                with pytest.raises(FabricError, match="before upload completed"):
                    upload_worker_artifact(
                        f"https://127.0.0.1:{port}",
                        "worker-tls-key",
                        session_id="s-tls-0001",
                        lease_generation=1,
                        op_id=generate_op_id(),
                        artifact_id=art_m.artifact_id,
                        store=w_store,
                        timeout=10.0,
                    )
            finally:
                premature_200_done.set()
        finally:
            th.join(timeout=5.0)


def test_oversized_local_build_is_reported_once_without_upload_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import simbox.deploy.mesh_worker as worker
    import simbox.fabric.cas_transfer as transfer

    paths = SimboxPaths(home=tmp_path / "worker")
    origin = "https://console.example.org"
    store = ArtifactStore(paths)
    artifact = store.put(_make_demo_app(tmp_path))
    monkeypatch.setattr(transfer, "MAX_CAS_UNCOMPRESSED_BYTES", artifact.total_bytes - 1)
    verified: list[str] = []
    original_verify = ArtifactStore.verified_manifest

    def verify(self: ArtifactStore, aid: str) -> Any:
        verified.append(aid)
        return original_verify(self, aid)

    monkeypatch.setattr(ArtifactStore, "verified_manifest", verify)
    completions: list[dict[str, Any]] = []

    def exchange(origin: str, route: str, key: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert payload["action"] == "complete"
        completions.append(payload)
        return {
            "ok": True,
            "ack": {"accepted": True, "op_id": payload["op_id"], "job_id": payload["job_id"]},
        }

    monkeypatch.setattr(worker, "mesh_exchange", exchange)
    with contextlib.closing(WorkerOpJournal(paths, origin=origin, node_id="builder")) as journal:
        op_id = generate_op_id()
        journal.record_running(
            op_id=op_id,
            job_id="1" * 32,
            op="run_step",
            request_digest="2" * 64,
            session_id="build-session",
            lease_generation=1,
        )
        entry = journal.record_finished(
            op_id,
            result=MeshJobResult(
                ok=True,
                op="run_step",
                outcome="completed",
                detail="compiled",
                data={"artifact_id": artifact.artifact_id, "exit_code": 0},
            ),
            artifact_upload_pending=True,
            exec_ms=1.0,
        )
        assert _deliver_completion(
            journal, entry, origin=origin, key="k" * 43, stop_event=threading.Event(), once=True
        )
        assert entry.acked
    assert verified == [artifact.artifact_id]
    (completion,) = completions
    result = completion["result"]
    assert result["ok"] is False and result["outcome"] == "failed"
    assert result["data"]["error_domain"] == "artifact_transfer"
    assert result["data"]["artifact_id"] == artifact.artifact_id
    assert "transfer limit" in result["error"]


def test_console_download_verifies_exactly_once_and_missing_returns_404(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _live_console(tmp_path) as (_, origin, paths):
        artifact = ArtifactStore(paths).put(_make_demo_app(tmp_path))
        verified: list[str] = []
        real = ArtifactStore.verified_manifest

        def verify(self: ArtifactStore, aid: str) -> Any:
            verified.append(aid)
            return real(self, aid)

        monkeypatch.setattr(ArtifactStore, "verified_manifest", verify)
        port = int(origin.rsplit(":", 1)[1])
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
            for aid, status in ((artifact.artifact_id, 200), ("0" * 64, 404)):
                conn.request(
                    "GET",
                    f"/api/mesh/artifacts/{aid}",
                    headers={"Authorization": "Bearer mesh-cas-secret-token"},
                )
                response = conn.getresponse()
                assert response.status == status
                assert response.read()
        assert verified == [artifact.artifact_id, "0" * 64]

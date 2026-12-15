"""Worker protocol, lifecycle and authorization boundaries."""

from __future__ import annotations

import http.client
import json
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from simbox.deploy.models import DeployConfig, HostCapabilityReport
from simbox.deploy.onboarding import OnboardingManager
from simbox.deploy.relay import (
    POLL_SECONDS,
    SHORT_POLL_SECONDS,
    Pending,
    Relay,
    command,
    worker_report,
    worker_result,
)
from simbox.deploy.server import SimboxDeployServer
from simbox.deploy.worker import Rejected, UploadRejected, connection, serve, summary
from simbox.errors import HostCheckError
from simbox.paths import SimboxPaths


def test_pair_expiry_rotation_and_restart(tmp_path: Path) -> None:
    relay = Relay(tmp_path)
    with patch("simbox.deploy.relay.time.monotonic", return_value=10):
        code = relay.issue()
    with patch("simbox.deploy.relay.time.monotonic", return_value=310):
        assert relay.pair(code) is None
    old = relay.issue()
    code = relay.issue()
    assert relay.pair(old) is None
    with ThreadPoolExecutor(2) as pool:
        keys = list(pool.map(relay.pair, [code, code]))
    assert keys.count(None) == 1
    key = next(k for k in keys if k)
    assert key not in relay.path.read_text()
    assert relay.path.stat().st_mode & 0o777 == 0o600
    relay = Relay(tmp_path)
    assert relay.authorized(key)
    assert not relay.status()["online"]
    with pytest.raises(HostCheckError, match="Revoke"):
        relay.issue()
    with pytest.raises(HostCheckError, match="offline"):
        relay.submit({"op": "home", "name": "phone"})
    relay.revoke()
    assert not Relay(tmp_path).authorized(key)


@pytest.mark.parametrize(
    "origin",
    [
        "http://example.org",
        "https://user@host",
        "https://host/path",
        "https://host?query",
        "https://host/#a",
        "http://127.0.0.1.evil",
        "file:///tmp/x",
    ],
)
def test_reject_invalid_console(origin: str) -> None:
    with pytest.raises(HostCheckError):
        connection(origin)


@pytest.mark.parametrize(
    "data",
    [
        {"op": "shell", "name": "phone"},
        {"op": "frame", "name": "../file"},
        {"op": "boot", "name": "-arg", "preset": "iphone-18-pro"},
        {"op": "home", "name": "phone", "url": "http://localhost"},
        {"op": "tap", "name": "phone", "x": True, "y": 2},
        {"op": "tap", "name": "phone", "x": 1, "y": 16385},
    ],
)
def test_reject_invalid_commands(data: dict[str, object]) -> None:
    with pytest.raises(HostCheckError):
        command(data)


@pytest.mark.parametrize("enabled", [True, False])
def test_console_and_worker_auth_separate(tmp_path: Path, *, enabled: bool) -> None:
    token = secrets.token_urlsafe(32) if enabled else None
    with SimboxDeployServer(
        ("127.0.0.1", 0),
        paths=SimboxPaths.resolve(tmp_path),
        config=DeployConfig(),
        manager=Mock(stop_event=threading.Event()),
        auth_token=token,
    ) as server:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()

        def post(path: str, auth: str = "") -> tuple[int, dict[str, str]]:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            try:
                conn.request("POST", path, b"{}", {"Authorization": auth})
                with conn.getresponse() as response:
                    return response.status, json.loads(response.read(8192))
            finally:
                conn.close()

        try:
            assert post("/api/worker/code")[0] == (401 if enabled else 400)
            assert post("/worker/poll", f"Bearer {token}")[0] == 401
            if enabled:
                code = post("/api/worker/code", f"Bearer {token}")[1]["code"]
                key = post("/worker/pair", "Worker " + code)[1]["key"]
                assert post("/worker/pair", "Worker " + code)[0] == 401
                assert post("/api/worker/revoke", "Worker " + key)[0] == 401
                assert post("/api/worker/revoke", f"Bearer {token}")[0] == 200
                assert post("/worker/poll", "Worker " + key)[0] == 401
        finally:
            server.shutdown()
            thread.join(timeout=2)


@pytest.mark.parametrize("failure", [ConnectionError(), UploadRejected("too large")])
def test_reconnect_retries_result_without_replaying_command(failure: Exception) -> None:
    manager = Mock()
    stop_event = threading.Event()
    orig_wait = stop_event.wait
    manager.stop_event = Mock(wraps=stop_event)
    manager.stop_event.wait.side_effect = lambda timeout=None: orig_wait(
        0.0 if timeout == 1 else timeout
    )
    manager.request_shutdown.side_effect = stop_event.set
    action = {"id": "a", "command": {"op": "frame", "name": "phone"}}
    with (
        patch("simbox.deploy.worker.summary", return_value={}),
        patch(
            "simbox.deploy.worker.exchange",
            side_effect=[action, failure, Rejected("revoked")],
        ) as send,
        patch("simbox.deploy.worker.execute", return_value={"ok": True, "png": "frame"}) as run,
        pytest.raises(Rejected),
    ):
        serve(manager, "https://example.org", secrets.token_urlsafe(32))
    run.assert_called_once()
    first, retry = (call.args[-1] for call in send.call_args_list[1:])
    assert first["id"] == retry["id"] == "a"
    assert first["result"]["png"] == "frame"
    if isinstance(failure, UploadRejected):
        assert not retry["result"]["ok"]
        assert "png" not in retry["result"]
    else:
        assert first == retry


def test_revoke_cancels_dispatched_work_and_hides_private_state(tmp_path: Path) -> None:
    relay = Relay(tmp_path)
    key = relay.pair(relay.issue())
    assert key
    with patch("simbox.deploy.relay.POLL_SECONDS", 0):
        relay.poll(
            key,
            {
                "report": {
                    "devices": [{"name": "phone", "state": "Running", "path": "private"}],
                    "imports": ["private"],
                }
            },
        )
        assert "private" not in json.dumps(relay.status())
        with ThreadPoolExecutor(1) as pool:
            with relay.lock:
                result = pool.submit(relay.submit, {"op": "home", "name": "phone"})
                assert relay.lock.wait_for(lambda: bool(relay.pending), timeout=2)
            task = relay.poll(key, {})
            assert task and task["command"]["op"] == "home"
            assert relay.poll(key, {}) == {}
            relay.revoke()
            assert relay.poll(key, {"id": task["id"], "result": {"ok": True}}) is None
            with pytest.raises(HostCheckError, match="disconnected"):
                result.result(timeout=2)
    assert relay.status() == {"paired": False, "online": False, "report": {}}


def test_only_exact_targetable_names_are_offered() -> None:
    prefix = "a" * 64
    devices = [
        {"name": name, "state": "Running"} for name in (prefix + "x", "Test Phone", "a..b", prefix)
    ]
    manager = Mock()
    manager.snapshot_state.return_value = {
        "onboarding": {"devices": devices},
        "active_job": None,
        "last_job": None,
        "simulator": "ready",
    }
    assert summary(manager)["devices"] == [devices[-1]]
    manager.capabilities.mode = "dev-only"
    assert summary(manager) == {"simulator": "unavailable", "job": "", "devices": []}
    assert worker_report({"devices": devices})["devices"] == [devices[-1]]


@pytest.mark.parametrize("png", ["iVBORw0KGgo=", "iVBORw0KGgo!!!", ""])
def test_incomplete_frame_rejected(png: str) -> None:
    assert not worker_result("frame", {"ok": True, "png": png})["ok"]


def test_poll_skips_expired_command_before_waiter_reacquires_lock(tmp_path: Path) -> None:
    relay = Relay(tmp_path)
    key = relay.pair(relay.issue())
    assert key
    request = {"op": "home", "name": "phone"}
    relay.pending["expired"] = Pending(request, 10)
    relay.pending["current"] = Pending(request, 11)
    with patch("simbox.deploy.relay.time.monotonic", return_value=10):
        assert relay.poll(key, {}) == {"id": "current", "command": request}
    assert not relay.pending["expired"].sent


def test_shutdown_cannot_commit_pairing(tmp_path: Path) -> None:
    relay = Relay(tmp_path)
    code = relay.issue()
    relay.close()
    assert relay.pair(code) is None
    assert not relay.path.exists()


def test_shutdown_after_pair_commit_delivers_saved_credential(tmp_path: Path) -> None:
    with SimboxDeployServer(
        ("127.0.0.1", 0),
        paths=SimboxPaths.resolve(tmp_path),
        config=DeployConfig(),
        manager=Mock(stop_event=threading.Event()),
        auth_token=secrets.token_urlsafe(32),
    ) as server:
        relay = server.relay
        assert relay
        code = relay.issue()
        commit = relay.pair

        def commit_then_shutdown(value: str) -> str | None:
            key = commit(value)
            server._shutdown_signaled = True
            return key

        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            with patch.object(relay, "pair", side_effect=commit_then_shutdown):
                conn.request("POST", "/worker/pair", b"{}", {"Authorization": "Worker " + code})
                with conn.getresponse() as response:
                    assert response.status == 200
                    assert Relay(tmp_path).authorized(json.loads(response.read(8192))["key"])
        finally:
            conn.close()
            server.shutdown()
            thread.join(timeout=2)


def test_worker_offline_seconds_config_validation_and_relay_expiry(tmp_path: Path) -> None:
    # Default & blank env fall back to 15.0s.
    assert DeployConfig.from_env_and_args(env={}).worker_offline_seconds == 15.0
    assert (
        DeployConfig.from_env_and_args(
            env={"SIMBOX_WORKER_OFFLINE_SECONDS": "   "}
        ).worker_offline_seconds
        == 15.0
    )
    # Valid override propagates through DeployConfig -> Relay.
    cfg = DeployConfig.from_env_and_args(env={"SIMBOX_WORKER_OFFLINE_SECONDS": "3"})
    assert cfg.worker_offline_seconds == 3.0
    assert cfg.to_safe_dict()["worker_offline_seconds"] == 3.0

    for bad_env in (
        "0",
        "1.9",
        "301",
        "nan",
        "inf",
        "-inf",
        "abc",
        "3\x00",
        "\n3",
        "3\t",
        "\u00a03\u00a0",
    ):
        with pytest.raises(HostCheckError, match="SIMBOX_WORKER_OFFLINE_SECONDS"):
            DeployConfig.from_env_and_args(env={"SIMBOX_WORKER_OFFLINE_SECONDS": bad_env})

    for bad_arg in (True, 1.5, 301.0, float("nan"), float("inf"), 10**5000):
        with pytest.raises(HostCheckError):
            DeployConfig.from_env_and_args(env={}, worker_offline_seconds=bad_arg)  # type: ignore[arg-type]
        with pytest.raises(HostCheckError):
            Relay(tmp_path, offline_seconds=bad_arg)  # type: ignore[arg-type]

    # Verify exact monotonic expiry boundary (just before vs at offline_seconds),
    # and confirm an unexpired in-flight command keeps a busy worker online even when
    # offline_seconds is shorter than command execution time.
    relay = Relay(tmp_path, offline_seconds=3.0)
    key = relay.pair(relay.issue())
    assert key
    with (
        patch("simbox.deploy.relay.POLL_SECONDS", 0),
        patch("simbox.deploy.relay.time.monotonic", return_value=100.0),
    ):
        relay.poll(key, {"report": {"simulator": "ready", "devices": []}})
    with patch("simbox.deploy.relay.time.monotonic", return_value=102.99):
        st = relay.status()
        assert st["online"] is True
        assert st["report"]["simulator"] == "ready"
    with patch("simbox.deploy.relay.time.monotonic", return_value=103.0):
        st = relay.status()
        assert st["online"] is False
        assert st["report"] == {}

    # An in-flight command (sent, no result yet, before deadline) prevents false offline
    # disconnects while the worker runs a synchronous command longer than offline_seconds.
    relay.pending["cmd1"] = Pending({"op": "frame", "name": "phone"}, deadline=112.0, sent=True)
    with patch("simbox.deploy.relay.time.monotonic", return_value=107.0):
        assert relay.status()["online"] is True
    # Once the in-flight deadline passes, offline detection resumes normally.
    with patch("simbox.deploy.relay.time.monotonic", return_value=112.0):
        assert relay.status()["online"] is False
    relay.pending.clear()


def test_relay_poll_timeout_scales_with_offline_seconds_and_short_polls(tmp_path: Path) -> None:
    relay = Relay(tmp_path, offline_seconds=3.0)
    key = relay.pair(relay.issue())
    assert key
    waits: list[float] = []
    real_wait_for = relay.lock.wait_for

    def spy_wait_for(predicate: object, timeout: float | None = None) -> bool:
        if timeout is not None:
            waits.append(timeout)
        return real_wait_for(predicate, timeout=0.0)  # type: ignore[arg-type]

    with patch.object(relay.lock, "wait_for", side_effect=spy_wait_for):
        # Empty initial report -> short-poll (0.5s).
        relay.poll(key, {"report": {}})
        # Populated idle report with offline_seconds=3.0 -> min(POLL_SECONDS, 3.0/3.0) = 1.0s.
        relay.poll(key, {"report": {"simulator": "ready", "job": "succeeded", "devices": []}})
        # Running job -> short-poll (0.5s).
        relay.poll(key, {"report": {"simulator": "busy", "job": "running", "devices": []}})
        # Runtime POLL_SECONDS=0 patch is still honored even after construction.
        with patch("simbox.deploy.relay.POLL_SECONDS", 0):
            relay.poll(key, {"report": {"simulator": "ready", "job": "succeeded", "devices": []}})

    assert waits == [SHORT_POLL_SECONDS, 1.0, SHORT_POLL_SECONDS, 0.0]
    assert POLL_SECONDS == 4

    # Default offline_seconds=15.0 uses full POLL_SECONDS=4 when idle, and short-polls after boot.
    default_relay = Relay(tmp_path / "default_relay")
    default_relay.path.parent.mkdir(parents=True, exist_ok=True)
    dkey = default_relay.pair(default_relay.issue())
    assert dkey
    dwaits: list[float] = []
    dreal = default_relay.lock.wait_for

    def dspy(predicate: object, timeout: float | None = None) -> bool:
        if timeout is not None:
            dwaits.append(timeout)
        return dreal(predicate, timeout=0.0)  # type: ignore[arg-type]

    with patch.object(default_relay.lock, "wait_for", side_effect=dspy):
        default_relay.poll(dkey, {"report": {"simulator": "ready", "job": "", "devices": []}})
        default_relay.pending["b1"] = Pending(
            {"op": "boot", "name": "phone", "preset": "iphone-18-pro"},
            time.monotonic() + 10.0,
        )
        cmd = default_relay.poll(dkey, {"report": {"simulator": "ready", "job": "", "devices": []}})
        assert cmd and cmd["command"]["op"] == "boot"
        # Next poll after dispatching boot short-polls for fast job-completion pickup.
        default_relay.poll(dkey, {"report": {"simulator": "ready", "job": "", "devices": []}})

    assert dwaits[0] == float(POLL_SECONDS)
    assert dwaits[-1] == SHORT_POLL_SECONDS


def test_worker_serve_initial_report_slow_probe_and_event_driven_refresh() -> None:
    # 1. Fast initial report is included on the very first poll (no empty-report 4s stall).
    manager = Mock()
    stop_event = threading.Event()
    state_event = threading.Event()
    manager.stop_event = stop_event
    manager.state_event = state_event

    def shutdown() -> None:
        stop_event.set()
        state_event.set()

    manager.request_shutdown.side_effect = shutdown
    ready_report = {"simulator": "ready", "job": "", "devices": [{"name": "p1", "state": "Booted"}]}
    with (
        patch("simbox.deploy.worker.summary", return_value=ready_report),
        patch("simbox.deploy.worker.exchange", side_effect=Rejected("done")) as send,
        pytest.raises(Rejected),
    ):
        serve(manager, "https://example.org", secrets.token_urlsafe(32))
    assert send.call_args_list[0].args[-1]["report"] == ready_report

    # 2. Slow initial probe does not block first poll past _INITIAL_REPORT_WAIT_SECONDS,
    #    and shutdown wakes reporter immediately.
    gate = threading.Event()
    slow_manager = Mock()
    slow_stop = threading.Event()
    slow_state = threading.Event()
    slow_manager.stop_event = slow_stop
    slow_manager.state_event = slow_state

    def slow_shutdown() -> None:
        slow_stop.set()
        slow_state.set()
        gate.set()

    slow_manager.request_shutdown.side_effect = slow_shutdown

    def slow_summary(_mgr: object) -> dict[str, object]:
        gate.wait(5.0)
        return ready_report

    t0 = time.monotonic()
    with (
        patch("simbox.deploy.worker._INITIAL_REPORT_WAIT_SECONDS", 0.05),
        patch("simbox.deploy.worker.summary", side_effect=slow_summary),
        patch("simbox.deploy.worker.exchange", side_effect=Rejected("done")) as slow_send,
        pytest.raises(Rejected),
    ):
        serve(slow_manager, "https://example.org", secrets.token_urlsafe(32))
    assert time.monotonic() - t0 < 1.0
    assert slow_send.call_args_list[0].args[-1]["report"] == {}

    # 3. Completion arriving *during* summary() refresh triggers an immediate second pass
    #    (state_event is cleared before probing), and shutdown exits promptly.
    mid_manager = Mock()
    mid_stop = threading.Event()
    mid_state = threading.Event()
    mid_manager.stop_event = mid_stop
    mid_manager.state_event = mid_state

    def mid_shutdown() -> None:
        mid_stop.set()
        mid_state.set()

    mid_manager.request_shutdown.side_effect = mid_shutdown
    calls = 0
    second_done = threading.Event()

    def mid_summary(_mgr: object) -> dict[str, object]:
        nonlocal calls
        calls += 1
        if calls == 1:
            # Simulate a background job finishing mid-probe.
            mid_state.set()
            return {"simulator": "busy", "job": "running", "devices": []}
        second_done.set()
        return {"simulator": "ready", "job": "succeeded", "devices": []}

    def mid_exchange(
        _conn: object, _route: str, _key: str, _data: dict[str, object]
    ) -> dict[str, object]:
        assert second_done.wait(1.0), "reporter did not re-run immediately after mid-probe event"
        raise Rejected("done")

    t1 = time.monotonic()
    with (
        patch("simbox.deploy.worker.summary", side_effect=mid_summary),
        patch("simbox.deploy.worker.exchange", side_effect=mid_exchange),
        pytest.raises(Rejected),
    ):
        serve(mid_manager, "https://example.org", secrets.token_urlsafe(32))
    assert calls >= 2
    assert time.monotonic() - t1 < 1.0


def test_onboarding_job_completion_signals_state_event_and_prevents_stale_cache(
    tmp_path: Path,
) -> None:
    caps = HostCapabilityReport(
        platform_hint="linux",
        arch="x86_64",
        userns_available=True,
        userns_detail="ok",
        kvm_available=False,
        fuse_available=True,
        udmabuf_available=False,
        gpu_vendor="cpu",
        gpu_summary="lavapipe",
        mem_total_mb=4096,
        mem_available_mb=2048,
        disk_free_gb=50.0,
        data_dir=str(tmp_path),
        mode="native",
        mode_reason="ok",
    )
    mgr = OnboardingManager(SimboxPaths.resolve(tmp_path), DeployConfig(), capabilities=caps)

    # 1. Both succeeded and failed jobs set state_event after invalidating cache.
    mgr.state_event.clear()
    mgr.start_job("test-ok", "running ok", lambda: {"ok": True})
    assert mgr.state_event.wait(2.0)
    assert mgr.snapshot_state()["last_job"]["status"] == "succeeded"

    mgr.state_event.clear()

    def _boom() -> dict[str, object]:
        raise HostCheckError("simulated failure")

    mgr.start_job("test-fail", "running fail", _boom)
    assert mgr.state_event.wait(2.0)
    assert mgr.snapshot_state()["last_job"]["status"] == "failed"

    # 2. A stale in-flight _probe_native_state() must NOT overwrite _native_cache
    #    if a job invalidated the cache while the probe was running.
    probe_started = threading.Event()
    allow_probe_finish = threading.Event()

    def slow_status(_paths: object) -> object:
        tag = "after" if allow_probe_finish.is_set() else "before"
        probe_started.set()
        assert allow_probe_finish.wait(2.0)
        return Mock(installed=False, tag=tag, source=None)

    mgr.invalidate_state_cache()
    with patch("simbox.deploy.onboarding.get_x86sim_status", side_effect=slow_status):
        probe_thread = threading.Thread(target=mgr._probe_native_state, daemon=True)
        probe_thread.start()
        assert probe_started.wait(2.0)
        # Job finishes while probe is still in-flight -> bumps cache generation.
        mgr.state_event.clear()
        mgr.start_job("mid-probe", "invalidating", lambda: {"done": True})
        assert mgr.state_event.wait(2.0)
        allow_probe_finish.set()
        probe_thread.join(timeout=2.0)

    assert not probe_thread.is_alive()
    assert mgr._native_cache is not None
    assert mgr._native_cache[1]["engine_tag"] == "after"
    mgr.wait_for_shutdown(timeout=2.0)

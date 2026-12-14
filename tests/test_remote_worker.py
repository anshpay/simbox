"""Worker protocol, lifecycle and authorization boundaries."""

from __future__ import annotations

import http.client
import json
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from simbox.deploy.models import DeployConfig
from simbox.deploy.relay import Pending, Relay, command, worker_report, worker_result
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

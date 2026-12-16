from __future__ import annotations

import contextlib
import json
import os
import socket
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from simbox.errors import QmpError
from simbox.qmp import (
    DEFAULT_MAX_EVENTS,
    AutoPauseController,
    QmpClient,
    discover_qmp_socket,
    fnv1a_64,
    parse_qemu_jit_info,
)

HandlerFn = Callable[[dict[str, Any]], list[dict[str, Any]]]


@contextlib.contextmanager
def _short_tmp_dir() -> Iterator[Path]:
    """Create a short /tmp directory so AF_UNIX sun_path stays well under 104 bytes."""
    with tempfile.TemporaryDirectory(prefix="sbx-", dir="/tmp") as td:
        yield Path(td)


@contextlib.contextmanager
def _bound_unix_socket(path: Path) -> Iterator[Path]:
    """Bind a real AF_UNIX socket at path for S_ISSOCK discovery tests."""
    path.parent.mkdir(parents=True, exist_ok=True)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(path))
        srv.listen(1)
        yield path
    finally:
        srv.close()
        path.unlink(missing_ok=True)


class _MockQmpServer:
    """In-process AF_UNIX mock QMP server for deterministic socket tests."""

    def __init__(
        self,
        socket_path: Path,
        handler: HandlerFn | None = None,
        *,
        greeting: dict[str, Any] | bytes | None = None,
        close_after_greeting: bool = False,
        raw_reply: bytes | None = None,
        chunk_delay: float = 0.0,
        chunk_size: int | None = None,
        hold_greeting: bool = False,
        line_ending: bytes = b"\n",
    ) -> None:
        self.socket_path = socket_path
        self.handler = handler or self._default_handler
        self.greeting = (
            greeting
            if greeting is not None
            else {"QMP": {"version": {"qemu": {"major": 9, "minor": 2}}, "capabilities": []}}
        )
        self.close_after_greeting = close_after_greeting
        self.raw_reply = raw_reply
        self.chunk_delay = chunk_delay
        self.chunk_size = chunk_size
        self.hold_greeting = hold_greeting
        self.line_ending = line_ending
        self.received: list[dict[str, Any]] = []
        self.connection_count = 0
        self.running = True
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(socket_path))
        self._sock.listen(4)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _default_handler(self, req: dict[str, Any]) -> list[dict[str, Any]]:
        cmd = req.get("execute")
        if cmd == "qmp_capabilities":
            return [{"return": {}}]
        if cmd == "query-status":
            return [
                {
                    "return": {
                        "running": self.running,
                        "status": "running" if self.running else "paused",
                        "singlestep": False,
                    }
                }
            ]
        if cmd == "stop":
            self.running = False
            return [{"event": "STOP", "timestamp": {"seconds": 1}}, {"return": {}}]
        if cmd == "cont":
            self.running = True
            return [{"event": "RESUME", "timestamp": {"seconds": 2}}, {"return": {}}]
        if cmd == "screendump":
            Path(req["arguments"]["filename"]).write_bytes(b"image")
            return [{"return": {}}]
        if cmd in ("system_powerdown", "send-key", "input-send-event"):
            return [{"return": {}}]
        return [{"error": {"class": "CommandNotFound", "desc": f"Unknown command {cmd}"}}]

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()

    def __enter__(self) -> _MockQmpServer:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()

    def _send_bytes(self, conn: socket.socket, data: bytes) -> None:
        if self.chunk_size is None:
            conn.sendall(data)
            return
        for idx in range(0, len(data), self.chunk_size):
            conn.sendall(data[idx : idx + self.chunk_size])
            if self.chunk_delay > 0:
                time.sleep(self.chunk_delay)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            self.connection_count += 1
            with conn:
                self._handle_conn(conn)

    def _handle_conn(self, conn: socket.socket) -> None:
        if self.hold_greeting:
            while not self._stop.is_set():
                time.sleep(0.02)
            return

        if isinstance(self.greeting, bytes):
            self._send_bytes(conn, self.greeting)
        else:
            self._send_bytes(conn, json.dumps(self.greeting).encode("utf-8") + self.line_ending)

        if self.close_after_greeting:
            return

        buf = b""
        conn.settimeout(0.05)
        while not self._stop.is_set():
            try:
                chunk = conn.recv(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not line.strip():
                    continue
                req = json.loads(line.decode("utf-8"))
                self.received.append(req)
                if self.raw_reply is not None and req.get("execute") != "qmp_capabilities":
                    if self.raw_reply:
                        self._send_bytes(conn, self.raw_reply)
                    return
                for resp in self.handler(req):
                    self._send_bytes(conn, json.dumps(resp).encode("utf-8") + self.line_ending)


class TestQmpClient:
    def test_handshake_events_and_lifecycle_commands(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "q.sock"
            with _MockQmpServer(sock_path) as server, QmpClient(sock_path, timeout=2.0) as qmp:
                assert qmp.connected
                assert qmp.greeting is not None
                assert "QMP" in qmp.greeting

                status = qmp.query_status()
                assert status["running"] is True
                assert status["status"] == "running"

                qmp.pause()
                paused_status = qmp.query_status()
                assert paused_status["running"] is False
                assert paused_status["status"] == "paused"

                qmp.resume()
                resumed_status = qmp.query_status()
                assert resumed_status["running"] is True

                qmp.system_powerdown()

                event_names = [ev["event"] for ev in qmp.events]
                assert event_names == ["STOP", "RESUME"]

                executed = [msg["execute"] for msg in server.received]
                assert executed == [
                    "qmp_capabilities",
                    "query-status",
                    "stop",
                    "query-status",
                    "cont",
                    "query-status",
                    "system_powerdown",
                ]
            # close() resets greeting and connection state.
            assert not qmp.connected
            assert qmp.greeting is None

    def test_screendump_supports_device_head_and_rejects_nul_before_resolve(
        self, tmp_path: Path
    ) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "q.sock"
            out_png = tmp_path / "nested" / "dir" / "frame.png"
            with _MockQmpServer(sock_path) as server, QmpClient(sock_path) as qmp:
                saved = qmp.screendump(out_png, fmt="png", device="reims-gpu0", head=0)
                assert saved == out_png.resolve()
                assert out_png.parent.is_dir()

                dump_calls = [m for m in server.received if m["execute"] == "screendump"]
                assert len(dump_calls) == 1
                staged = Path(dump_calls[0]["arguments"].pop("filename"))
                assert out_png.parent not in staged.parents
                assert staged.parent != out_png.parent
                assert not staged.parent.exists()
                assert saved.read_bytes() == b"image"
                assert dump_calls[0]["arguments"] == {
                    "format": "png",
                    "device": "reims-gpu0",
                    "head": 0,
                }

                with pytest.raises(QmpError, match="Unsupported screendump format"):
                    qmp.screendump(out_png, fmt="jpeg")
                with pytest.raises(QmpError, match="Invalid screendump output path"):
                    qmp.screendump(Path("/tmp/bad\x00.png"))
                with pytest.raises(QmpError, match="head must be >= 0"):
                    qmp.screendump(out_png, head=-1)
                with pytest.raises(QmpError, match="head must be an integer"):
                    qmp.screendump(out_png, head=True)  # type: ignore[arg-type]

        with pytest.raises(QmpError, match="Invalid socket_path"):
            QmpClient(Path("/tmp/bad\x00.sock"))

    def test_screendump_allows_dotdot_and_symlinked_parent_but_rejects_symlink_leaf(
        self, tmp_path: Path
    ) -> None:
        real_parent = tmp_path / "real_parent"
        real_parent.mkdir()
        link_parent = tmp_path / "link_parent"
        link_parent.symlink_to(real_parent)
        secret = tmp_path / "secret.txt"
        secret.write_bytes(b"keep")
        leaf_link = real_parent / "evil.png"
        leaf_link.symlink_to(secret)

        with _short_tmp_dir() as td:
            sock_path = td / "q.sock"
            with _MockQmpServer(sock_path), QmpClient(sock_path) as qmp:
                dotdot_out = tmp_path / "a" / "b" / ".." / "dotdot.png"
                saved_dotdot = qmp.screendump(dotdot_out)
                assert saved_dotdot == (tmp_path / "a" / "dotdot.png").resolve()
                assert saved_dotdot.read_bytes() == b"image"

                via_link = link_parent / "nested" / "via_link.png"
                saved_link = qmp.screendump(via_link)
                assert saved_link == (real_parent / "nested" / "via_link.png").resolve()
                assert saved_link.read_bytes() == b"image"

                with pytest.raises(QmpError, match="Unsafe screendump target"):
                    qmp.screendump(leaf_link)
                assert secret.read_bytes() == b"keep"

                with pytest.raises(QmpError, match="Invalid screendump output path"):
                    qmp.screendump(Path("/tmp/dir/.."))
                with pytest.raises(QmpError, match="Invalid screendump output path"):
                    qmp.screendump(Path("/"))

    def test_send_key_and_send_text(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "q.sock"
            with _MockQmpServer(sock_path) as server, QmpClient(sock_path) as qmp:
                qmp.send_key(["ctrl", "alt", "delete"], hold_time_ms=75)
                qmp.send_text("Hi!\n\t\b", delay_ms=0)

                key_calls = [m for m in server.received if m["execute"] == "send-key"]
                assert len(key_calls) == 7
                assert key_calls[0]["arguments"] == {
                    "keys": [
                        {"type": "qcode", "data": "ctrl"},
                        {"type": "qcode", "data": "alt"},
                        {"type": "qcode", "data": "delete"},
                    ],
                    "hold-time": 75,
                }
                chords = [[k["data"] for k in call["arguments"]["keys"]] for call in key_calls[1:]]
                assert chords == [
                    ["shift", "h"],
                    ["i"],
                    ["shift", "1"],
                    ["ret"],
                    ["tab"],
                    ["backspace"],
                ]

    def test_send_key_and_send_text_reject_invalid_inputs(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "q.sock"
            with _MockQmpServer(sock_path) as server, QmpClient(sock_path) as qmp:
                with pytest.raises(QmpError, match="non-empty sequence"):
                    qmp.send_key("ret")
                with pytest.raises(QmpError, match="Invalid QKeyCode"):
                    qmp.send_key(["BAD-KEY"])
                with pytest.raises(QmpError, match="hold_time_ms"):
                    qmp.send_key(["ret"], hold_time_ms=0)
                with pytest.raises(QmpError, match="Unsupported character"):
                    qmp.send_text("ok\x1b[31m", delay_ms=0)
                with pytest.raises(QmpError, match="Unsupported character"):
                    qmp.send_text("hello\r\n", delay_ms=0)
                with pytest.raises(QmpError, match="Unsupported character"):
                    qmp.send_text("caf\u00e9", delay_ms=0)

                # Invalid send_text must fail upfront without typing any partial characters.
                assert [m["execute"] for m in server.received] == ["qmp_capabilities"]

    def test_mouse_move_abs_and_click_sends_separate_press_and_release(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "q.sock"
            with _MockQmpServer(sock_path) as server, QmpClient(sock_path) as qmp:
                qmp.mouse_move_abs(0, 0, 1280, 800)
                qmp.mouse_move_abs(640, 400, 1280, 800)
                qmp.mouse_move_abs(1280, 800, 1280, 800)
                qmp.mouse_click("left", hold_ms=0)
                qmp.mouse_click("right", hold_ms=0)

                input_calls = [m for m in server.received if m["execute"] == "input-send-event"]
                # 3 move calls + 2 calls per click (press then release) = 7 calls.
                assert len(input_calls) == 7
                assert input_calls[0]["arguments"]["events"] == [
                    {"type": "abs", "data": {"axis": "x", "value": 0}},
                    {"type": "abs", "data": {"axis": "y", "value": 0}},
                ]
                assert input_calls[1]["arguments"]["events"] == [
                    {"type": "abs", "data": {"axis": "x", "value": 16384}},
                    {"type": "abs", "data": {"axis": "y", "value": 16384}},
                ]
                assert input_calls[2]["arguments"]["events"] == [
                    {"type": "abs", "data": {"axis": "x", "value": 32767}},
                    {"type": "abs", "data": {"axis": "y", "value": 32767}},
                ]
                assert input_calls[3]["arguments"]["events"] == [
                    {"type": "btn", "data": {"down": True, "button": "left"}},
                ]
                assert input_calls[4]["arguments"]["events"] == [
                    {"type": "btn", "data": {"down": False, "button": "left"}},
                ]
                assert input_calls[5]["arguments"]["events"] == [
                    {"type": "btn", "data": {"down": True, "button": "right"}},
                ]
                assert input_calls[6]["arguments"]["events"] == [
                    {"type": "btn", "data": {"down": False, "button": "right"}},
                ]

                with pytest.raises(QmpError, match="exceeds screen width"):
                    qmp.mouse_move_abs(1281, 100, 1280, 800)
                with pytest.raises(QmpError, match="width must be >= 1"):
                    qmp.mouse_move_abs(0, 0, 0, 800)
                with pytest.raises(QmpError, match="Invalid mouse button"):
                    qmp.mouse_click("side")
                with pytest.raises(QmpError, match="hold_ms must be >= 0"):
                    qmp.mouse_click("left", hold_ms=-1)
                with pytest.raises(QmpError, match="hold_ms must be an integer"):
                    qmp.mouse_click("left", hold_ms=True)  # type: ignore[arg-type]

    def test_qmp_error_keeps_connection_open_while_framing_errors_close_socket(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "q.sock"
            with _MockQmpServer(sock_path) as _server, QmpClient(sock_path) as qmp:
                with pytest.raises(QmpError, match="CommandNotFound"):
                    qmp.execute("no-such-command")
                # Valid QMP JSON error leaves socket cleanly framed and still usable.
                assert qmp.connected
                assert qmp.query_status()["running"] is True

            # Bad greeting closes socket
            bad_sock = td / "bad.sock"
            with _MockQmpServer(bad_sock, greeting={"not_qmp": True}):
                client = QmpClient(bad_sock)
                with pytest.raises(QmpError, match="Unexpected QMP greeting"):
                    client.connect()
                assert not client.connected

            # Malformed JSON reply closes socket
            mal_sock = td / "mal.sock"
            with _MockQmpServer(mal_sock, raw_reply=b"{not-valid-json\n"), QmpClient(mal_sock) as q:
                with pytest.raises(QmpError, match="Malformed JSON"):
                    q.query_status()
                assert not q.connected

            # EOF closes socket
            eof_sock = td / "eof.sock"
            with _MockQmpServer(eof_sock, raw_reply=b""), QmpClient(eof_sock) as q:
                with pytest.raises(QmpError, match="Unexpected EOF"):
                    q.query_status()
                assert not q.connected

            # Oversized line exceeds max_line_bytes and closes socket
            big_sock = td / "big.sock"
            with (
                _MockQmpServer(big_sock, raw_reply=b'{"return":"' + b"x" * 200 + b'"}\n'),
                QmpClient(big_sock, max_line_bytes=128) as q,
            ):
                with pytest.raises(QmpError, match="max_line_bytes"):
                    q.query_status()
                assert not q.connected

            # Missing socket closes created FD cleanly without leaking
            created_socks: list[socket.socket] = []
            real_socket = socket.socket

            def tracking_socket(*args: Any, **kwargs: Any) -> socket.socket:
                s = real_socket(*args, **kwargs)
                created_socks.append(s)
                return s

            with patch("simbox.qmp.socket.socket", side_effect=tracking_socket):
                missing_client = QmpClient(td / "missing.sock")
                with pytest.raises(QmpError, match="Failed to connect"):
                    missing_client.connect()
            assert not missing_client.connected
            assert len(created_socks) == 1
            assert created_socks[0].fileno() == -1

    def test_partial_chunked_crlf_and_exact_max_line_bytes_bound(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "chunk.sock"
            # Build a JSON payload whose byte length (before \n) is exactly 64 bytes.
            prefix = b'{"return":{"p":"'
            suffix = b'"}}'
            exact_payload = prefix + b"a" * (64 - len(prefix) - len(suffix)) + suffix
            assert len(exact_payload) == 64

            with (
                _MockQmpServer(
                    sock_path,
                    greeting={"QMP": {"version": {}, "capabilities": []}},
                    raw_reply=exact_payload + b"\n",
                    chunk_size=7,
                    line_ending=b"\r\n",
                ),
                QmpClient(sock_path, max_line_bytes=64, timeout=2.0) as qmp,
            ):
                res = qmp.execute("query-status")
                assert res["p"] == "a" * (64 - len(prefix) - len(suffix))

    def test_connect_timeout_reports_single_client_contention_hint(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "busy.sock"
            with _MockQmpServer(sock_path, hold_greeting=True):
                client = QmpClient(sock_path, timeout=0.15)
                with pytest.raises(QmpError, match="Timed out") as exc_info:
                    client.connect()
                assert not client.connected
                assert exc_info.value.hint is not None
                assert "single-client" in exc_info.value.hint

    def test_events_deque_is_bounded(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "events.sock"

            def burst_handler(req: dict[str, Any]) -> list[dict[str, Any]]:
                if req.get("execute") == "qmp_capabilities":
                    return [{"return": {}}]
                return [
                    *[{"event": f"EV_{i}"} for i in range(DEFAULT_MAX_EVENTS + 40)],
                    {"return": {"ok": True}},
                ]

            with _MockQmpServer(sock_path, handler=burst_handler), QmpClient(sock_path) as qmp:
                assert qmp.execute("query-status") == {"ok": True}
                assert len(qmp.events) == DEFAULT_MAX_EVENTS
                assert qmp.events[0]["event"] == "EV_40"
                assert qmp.events[-1]["event"] == f"EV_{DEFAULT_MAX_EVENTS + 39}"


class TestDiscoverQmpSocket:
    def test_discovers_real_unix_sockets_ignores_regular_files_and_rejects_bad_names(self) -> None:
        with _short_tmp_dir() as td:
            reims_dir = td / "rc"
            vm_dir = reims_dir / "vms" / "mac27"
            vm_dir.mkdir(parents=True)

            # Plain regular files must NOT be returned as sockets.
            (vm_dir / "qmp.sock").write_text("stale file", encoding="utf-8")
            with pytest.raises(QmpError, match="No QMP socket found"):
                discover_qmp_socket("mac27", reims_data_dir=reims_dir)
            (vm_dir / "qmp.sock").unlink()

            with _bound_unix_socket(vm_dir / "vm-qmp.sock") as custom:
                assert discover_qmp_socket("mac27", reims_data_dir=reims_dir) == custom

                with _bound_unix_socket(vm_dir / "monitor.sock") as monitor:
                    assert discover_qmp_socket("mac27", reims_data_dir=reims_dir) == monitor

                    with _bound_unix_socket(vm_dir / "qmp.sock") as qmp_sock:
                        assert discover_qmp_socket("mac27", reims_data_dir=reims_dir) == qmp_sock

            with pytest.raises(QmpError, match="Invalid VM name"):
                discover_qmp_socket("../escape", reims_data_dir=reims_dir)
            with pytest.raises(QmpError, match="Invalid VM name"):
                discover_qmp_socket("-bad", reims_data_dir=reims_dir)

    def test_discovers_fnv1a_runtime_socket_and_honors_vms_toml_and_env(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with _short_tmp_dir() as td:
            # Make a long VM directory (> 100 bytes for <vm_dir>/qmp.sock) registered in vms.toml.
            long_vm_dir = td / ("a" * 50) / ("b" * 50) / "ios27"
            long_vm_dir.mkdir(parents=True)

            cfg_dir = td / "cfg"
            cfg_dir.mkdir()
            (cfg_dir / "vms.toml").write_text(
                f'[[vm]]\nname = "ios27"\ndir = "{long_vm_dir}"\n',
                encoding="utf-8",
            )
            rt_dir = td / "rt"
            rt_dir.mkdir()

            monkeypatch.setenv("REIMS_CTL_CONFIG_DIR", str(cfg_dir))
            monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt_dir))

            hashed = f"{fnv1a_64(os.fsencode(os.path.realpath(long_vm_dir))):016x}.qmp"
            expected_sock = rt_dir / "reims-ctl" / hashed
            with _bound_unix_socket(expected_sock):
                found = discover_qmp_socket("ios27")
                assert found == expected_sock

            # Relative XDG_RUNTIME_DIR must be ignored; falls back to $TMPDIR/reims-ctl-<uid>.
            monkeypatch.setenv("XDG_RUNTIME_DIR", "relative/runtime")
            monkeypatch.setenv("TMPDIR", str(td))
            tmpdir_sock = td / f"reims-ctl-{os.getuid()}" / hashed
            with _bound_unix_socket(tmpdir_sock):
                assert discover_qmp_socket("ios27") == tmpdir_sock

            # Explicit vm_dir override also resolves hashed socket.
            with _bound_unix_socket(tmpdir_sock):
                assert discover_qmp_socket("other-name", vm_dir=long_vm_dir) == tmpdir_sock


class TestAutoPauseController:
    def test_short_lived_path_and_factory_sessions_do_not_hold_qmp_socket(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "q.sock"
            ctrl = AutoPauseController(idle_seconds=60.0, now=100.0)
            with _MockQmpServer(sock_path) as server:
                # Before idle threshold: no connection made at all.
                assert ctrl.tick(sock_path, now=159.9) is False
                assert server.connection_count == 0

                # Threshold reached: connects, pauses, and closes immediately.
                assert ctrl.tick(sock_path, now=160.0) is True
                assert ctrl.paused is True
                assert not server.running
                assert server.connection_count == 1

                # Another QMP client can freely connect while VM is paused!
                with QmpClient(sock_path, timeout=2.0) as probe:
                    assert probe.query_status()["running"] is False

                # Resume via factory callable opens a fresh short-lived session.
                assert (
                    ctrl.ensure_running(lambda: QmpClient(sock_path, timeout=2.0), now=200.0)
                    is True
                )
                assert ctrl.paused is False
                assert server.running
                assert ctrl.last_activity_monotonic == 200.0

                # Already running: no extra QMP connection opened.
                before = server.connection_count
                assert ctrl.ensure_running(sock_path, now=210.0) is False
                assert server.connection_count == before

    def test_open_client_injection_still_supported(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "q.sock"
            ctrl = AutoPauseController(idle_seconds=60.0, now=100.0)
            ctrl.record_activity(now=150.0)
            with _MockQmpServer(sock_path) as server, QmpClient(sock_path) as qmp:
                assert ctrl.tick(qmp, now=200.0) is False
                assert ctrl.tick(qmp, now=210.0) is True
                assert ctrl.paused is True
                assert qmp.connected

                assert ctrl.tick(qmp, now=500.0) is False
                assert ctrl.ensure_running(qmp, now=505.0) is True
                assert ctrl.paused is False
                assert qmp.connected

                executed = [m["execute"] for m in server.received]
                assert executed == ["qmp_capabilities", "stop", "cont"]

    def test_rejects_invalid_idle_seconds(self) -> None:
        with pytest.raises(QmpError, match="idle_seconds"):
            AutoPauseController(idle_seconds=0)
        with pytest.raises(QmpError, match="idle_seconds"):
            AutoPauseController(idle_seconds=-5.0)
        with pytest.raises(QmpError, match="idle_seconds"):
            AutoPauseController(idle_seconds=True)  # type: ignore[arg-type]


class TestQueryCpus:
    def test_query_cpus_returns_validated_entries(self) -> None:
        def handler(req: dict[str, Any]) -> list[dict[str, Any]]:
            if req.get("execute") == "query-cpus-fast":
                return [
                    {
                        "return": [
                            {"cpu-index": 0, "thread-id": 1001, "target": "x86_64"},
                            {"cpu-index": 1, "thread-id": 1002, "target": "x86_64"},
                        ]
                    }
                ]
            return [{"return": {}}]

        with _short_tmp_dir() as td:
            sock_path = td / "qmp.sock"
            with _MockQmpServer(sock_path, handler=handler), QmpClient(sock_path) as qmp:
                cpus = qmp.query_cpus()
        assert len(cpus) == 2
        assert cpus[0]["cpu-index"] == 0
        assert cpus[0]["thread-id"] == 1001
        assert cpus[1]["cpu-index"] == 1
        assert cpus[1]["thread-id"] == 1002

    @pytest.mark.parametrize(
        "bad_payload",
        [
            {"cpu-index": 0},  # not a list
            ["not-a-dict"],
            [{"thread-id": 1001}],  # missing cpu-index
            [{"cpu-index": True, "thread-id": 1001}],  # bool cpu-index
            [{"cpu-index": -1, "thread-id": 1001}],  # negative cpu-index
            [{"cpu-index": 0, "thread-id": 0}],  # thread-id < 1
            [{"cpu-index": 0, "thread-id": True}],  # bool thread-id
            [{"cpu-index": 0, "thread-id": "1001"}],  # string thread-id
            [{"cpu-index": 0, "thread-id": None}],  # None thread-id
            [
                {"cpu-index": 0, "thread-id": 1001},
                {"cpu-index": 0, "thread-id": 1002},
            ],  # duplicate cpu-index
        ],
    )
    def test_query_cpus_rejects_malformed_responses(self, bad_payload: object) -> None:
        def handler(req: dict[str, Any]) -> list[dict[str, Any]]:
            if req.get("execute") == "query-cpus-fast":
                return [{"return": bad_payload}]
            return [{"return": {}}]

        with _short_tmp_dir() as td:
            sock_path = td / "qmp.sock"
            with (
                _MockQmpServer(sock_path, handler=handler),
                QmpClient(sock_path) as qmp,
                pytest.raises(QmpError),
            ):
                qmp.query_cpus()


class TestClickAtAndJitTelemetry:
    def test_click_at_moves_settles_and_clicks_separately(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "qmp.sock"
            with (
                _MockQmpServer(sock_path) as server,
                QmpClient(sock_path) as qmp,
                patch("simbox.qmp.time.sleep") as mock_sleep,
            ):
                qmp.click_at(640, 360, 1280, 720, button="right", settle_ms=40, hold_ms=30)

        input_cmds = [m for m in server.received if m.get("execute") == "input-send-event"]
        assert len(input_cmds) == 3
        assert input_cmds[0]["arguments"]["events"] == [
            {"type": "abs", "data": {"axis": "x", "value": 16384}},
            {"type": "abs", "data": {"axis": "y", "value": 16384}},
        ]
        assert input_cmds[1]["arguments"]["events"] == [
            {"type": "btn", "data": {"down": True, "button": "right"}}
        ]
        assert input_cmds[2]["arguments"]["events"] == [
            {"type": "btn", "data": {"down": False, "button": "right"}}
        ]
        assert [call.args[0] for call in mock_sleep.call_args_list] == [0.04, 0.03]

    def test_click_at_zero_delays_skips_sleep(self) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "qmp.sock"
            with (
                _MockQmpServer(sock_path) as server,
                QmpClient(sock_path) as qmp,
                patch("simbox.qmp.time.sleep") as mock_sleep,
            ):
                qmp.click_at(0, 0, 100, 100, settle_ms=0, hold_ms=0)
        assert len([m for m in server.received if m.get("execute") == "input-send-event"]) == 3
        mock_sleep.assert_not_called()

    @pytest.mark.parametrize(
        ("args", "kwargs"),
        [
            ((-1, 0, 100, 100), {}),
            ((0, -1, 100, 100), {}),
            ((101, 0, 100, 100), {}),
            ((0, 101, 100, 100), {}),
            ((0, 0, 0, 100), {}),
            ((0, 0, 100, 0), {}),
            ((True, 0, 100, 100), {}),
            ((0, False, 100, 100), {}),
            ((0, 0, True, 100), {}),
            ((0, 0, 100, True), {}),
            ((10, 10, 100, 100), {"button": "extra"}),
            ((10, 10, 100, 100), {"button": ["left"]}),
            ((10, 10, 100, 100), {"settle_ms": -1}),
            ((10, 10, 100, 100), {"settle_ms": True}),
            ((10, 10, 100, 100), {"settle_ms": 60_001}),
            pytest.param((10, 10, 100, 100), {"settle_ms": 10**400}, id="settle_1e400"),
            pytest.param((10, 10, 100, 100), {"settle_ms": 10**5000}, id="settle_1e5000"),
            ((10, 10, 100, 100), {"settle_ms": float("nan")}),
            ((10, 10, 100, 100), {"settle_ms": float("inf")}),
            ((10, 10, 100, 100), {"hold_ms": -1}),
            ((10, 10, 100, 100), {"hold_ms": False}),
            ((10, 10, 100, 100), {"hold_ms": 60_001}),
            pytest.param((10, 10, 100, 100), {"hold_ms": 10**400}, id="hold_1e400"),
            pytest.param((10, 10, 100, 100), {"hold_ms": 10**5000}, id="hold_1e5000"),
            ((10, 10, 100, 100), {"hold_ms": float("nan")}),
            ((10, 10, 100, 100), {"hold_ms": float("inf")}),
        ],
    )
    def test_click_at_validates_upfront_without_sending_qmp(
        self, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "qmp.sock"
            with (
                _MockQmpServer(sock_path) as server,
                QmpClient(sock_path) as qmp,
                pytest.raises(QmpError),
            ):
                qmp.click_at(*args, **kwargs)
        assert [m["execute"] for m in server.received] == ["qmp_capabilities"]

    @pytest.mark.parametrize(
        "bad_hold",
        [
            60_001,
            pytest.param(10**400, id="1e400"),
            pytest.param(10**5000, id="1e5000"),
            float("nan"),
            float("inf"),
        ],
    )
    def test_mouse_click_rejects_huge_and_non_finite_hold_ms_before_press(
        self, bad_hold: Any
    ) -> None:
        with _short_tmp_dir() as td:
            sock_path = td / "qmp.sock"
            with (
                _MockQmpServer(sock_path) as server,
                QmpClient(sock_path) as qmp,
                pytest.raises(QmpError, match="hold_ms"),
            ):
                qmp.mouse_click("left", hold_ms=bad_hold)
        assert [m["execute"] for m in server.received] == ["qmp_capabilities"]

    def test_human_monitor_command_validation_and_execution(self) -> None:
        def handler(req: dict[str, Any]) -> list[dict[str, Any]]:
            if req.get("execute") == "human-monitor-command":
                cmd = req.get("arguments", {}).get("command-line")
                if cmd == "bad-type":
                    return [{"return": {"unexpected": 1}}]
                if cmd == "qmp-error":
                    return [{"error": {"class": "GenericError", "desc": "unknown HMP command"}}]
                return [{"return": f"ok:{cmd}\r\n"}]
            return [{"return": {}}]

        with _short_tmp_dir() as td:
            sock_path = td / "qmp.sock"
            with _MockQmpServer(sock_path, handler=handler) as server, QmpClient(sock_path) as qmp:
                assert qmp.human_monitor_command("info status") == "ok:info status\r\n"

                for bad_cmd in ("", "   ", "info jit\nquit", "info\x00jit", "info\x7f", 123, None):
                    with pytest.raises(QmpError):
                        qmp.human_monitor_command(bad_cmd)  # type: ignore[arg-type]

                with pytest.raises(QmpError, match="expected str"):
                    qmp.human_monitor_command("bad-type")

                with pytest.raises(QmpError, match="unknown HMP command"):
                    qmp.human_monitor_command("qmp-error")

        hmp_calls = [m for m in server.received if m.get("execute") == "human-monitor-command"]
        assert [c["arguments"]["command-line"] for c in hmp_calls] == [
            "info status",
            "bad-type",
            "qmp-error",
        ]

    def test_parse_qemu_jit_info_tcg_kvm_and_edge_cases(self) -> None:
        tcg_output = (
            "Translation buffer state:\r\n"
            "gen code size       536870912/2147483648\r\n"
            "TB count            1234567\r\n"
            "TB avg target size  28 max=2048 bytes\r\n"
            "Statistics:\r\n"
            "TB flush count      2\r\n"
            "TB invalidate count 98765\r\n"
            "TLB full flushes    44444\r\n"
            "TLB partial flushes 55555\r\n"
            "TLB elided flushes  66666\r\n"
        )
        parsed = parse_qemu_jit_info(tcg_output)
        assert parsed["tcg_active"] is True
        assert parsed["gen_code_bytes"] == 536870912
        assert parsed["tb_capacity_bytes"] == 2147483648
        assert parsed["utilization_pct"] == 25.0
        assert parsed["tb_count"] == 1234567
        assert parsed["tb_flush_count"] == 2
        assert parsed["tb_invalidate_count"] == 98765
        assert parsed["tlb_full_flushes"] == 44444
        assert parsed["tlb_partial_flushes"] == 55555
        assert parsed["tlb_elided_flushes"] == 66666

        # Zero capacity does not divide by zero
        zero_cap = parse_qemu_jit_info("gen code size 0/0\n")
        assert zero_cap["tcg_active"] is True
        assert zero_cap["utilization_pct"] is None
        assert zero_cap["tb_count"] is None

        # KVM VM returns clean inactive dict with None numeric fields
        kvm_parsed = parse_qemu_jit_info("JIT information is only available with accel=tcg\r\n")
        assert kvm_parsed["tcg_active"] is False
        assert kvm_parsed["gen_code_bytes"] is None
        assert kvm_parsed["tb_capacity_bytes"] is None
        assert kvm_parsed["utilization_pct"] is None
        assert kvm_parsed["tb_count"] is None
        assert kvm_parsed["tb_flush_count"] is None
        assert kvm_parsed["tb_invalidate_count"] is None
        assert kvm_parsed["tlb_full_flushes"] is None
        assert kvm_parsed["tlb_partial_flushes"] is None
        assert kvm_parsed["tlb_elided_flushes"] is None
        assert "accel=tcg" in str(kvm_parsed["message"])

        with pytest.raises(QmpError):
            parse_qemu_jit_info(None)  # type: ignore[arg-type]

    def test_query_jit_stats_over_qmp_tcg_and_kvm(self) -> None:
        responses = [
            (
                "gen code size 1073741824/2147483648\r\n"
                "TB count 500000\r\n"
                "TB flush count 0\r\n"
                "TB invalidate count 42\r\n"
                "TLB full flushes 10\r\n"
                "TLB partial flushes 20\r\n"
                "TLB elided flushes 30\r\n"
            ),
            "JIT information is only available with accel=tcg\r\n",
        ]

        def handler(req: dict[str, Any]) -> list[dict[str, Any]]:
            if req.get("execute") == "human-monitor-command":
                assert req["arguments"]["command-line"] == "info jit"
                return [{"return": responses.pop(0)}]
            return [{"return": {}}]

        with _short_tmp_dir() as td:
            sock_path = td / "qmp.sock"
            with _MockQmpServer(sock_path, handler=handler), QmpClient(sock_path) as qmp:
                tcg_stats = qmp.query_jit_stats()
                kvm_stats = qmp.query_jit_stats()

        assert tcg_stats["tcg_active"] is True
        assert tcg_stats["utilization_pct"] == 50.0
        assert tcg_stats["tb_flush_count"] == 0
        assert kvm_stats["tcg_active"] is False
        assert kvm_stats["gen_code_bytes"] is None

    def test_parse_qemu_jit_info_hardens_huge_ints_overflow_infinity_and_anchors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. 5000-digit ints exceed CPython's 4300-digit limit -> safely return None (no ValueError)
        huge_5000 = "9" * 5000
        parsed_5000 = parse_qemu_jit_info(f"gen code size {huge_5000}/1\nTB count {huge_5000}\n")
        assert parsed_5000["tcg_active"] is True
        assert parsed_5000["gen_code_bytes"] is None
        assert parsed_5000["tb_capacity_bytes"] == 1
        assert parsed_5000["utilization_pct"] is None
        assert parsed_5000["tb_count"] is None

        # 2. 400-digit int and 5*10**307 under default 30-digit cap -> None
        huge_400 = "1" + ("0" * 399)
        near_inf = str(5 * 10**307)
        for sample in (huge_400, near_inf):
            res = parse_qemu_jit_info(f"gen code size {sample}/1\n")
            assert res["tcg_active"] is True
            assert res["gen_code_bytes"] is None
            assert res["utilization_pct"] is None

        # 3. Defense-in-depth: even if digit cap were raised, OverflowError (400-digit) and
        #    Infinity (5*10**307 * 100.0) produce utilization_pct=None instead of crashing or inf
        monkeypatch.setattr("simbox.qmp._MAX_JIT_INT_DIGITS", 500)
        res_overflow = parse_qemu_jit_info(f"gen code size {huge_400}/1\n")
        assert res_overflow["gen_code_bytes"] == 10**399
        assert res_overflow["utilization_pct"] is None

        res_inf = parse_qemu_jit_info(f"gen code size {near_inf}/1\n")
        assert res_inf["gen_code_bytes"] == 5 * 10**307
        assert res_inf["utilization_pct"] is None

        # 4. Tightened trailing anchors allow parenthetical suffixes and reject trailing junk
        paren_parsed = parse_qemu_jit_info(
            "gen code size 512/1024 (50%)\r\nTB count 100 (active)\r\nTB flush count 2 (0 full)\r\n"
        )
        assert paren_parsed["tcg_active"] is True
        assert paren_parsed["utilization_pct"] == 50.0
        assert paren_parsed["tb_count"] == 100
        assert paren_parsed["tb_flush_count"] == 2

        junk_parsed = parse_qemu_jit_info("gen code size 512/1024-bogus\nTB count 123.45\n")
        assert junk_parsed["tcg_active"] is False
        assert junk_parsed["tb_count"] is None

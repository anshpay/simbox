"""Host-isolated tests for authenticated conditional GET/HEAD ETag frame streaming and UI JS."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import json
import re
import secrets
import socket
import struct
import threading
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

import pytest

from simbox.deploy import relay
from simbox.deploy.models import DeployConfig
from simbox.deploy.server import SimboxDeployServer, if_none_match_matches
from simbox.deploy.ui import CONSOLE_HTML
from simbox.errors import HostCheckError
from simbox.paths import SimboxPaths


def _make_valid_png(rgb: tuple[int, int, int] = (0x20, 0x90, 0xE0)) -> bytes:
    """Build a deterministic RFC 2083 valid 4x3 RGB PNG payload."""

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    width, height = 4, 3
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    pixel = bytes(rgb)
    raw_rows = b"".join(b"\x00" + (pixel * width) for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw_rows))
        + _chunk(b"IEND", b"")
    )


@contextlib.contextmanager
def _running_deploy_server(
    tmp_path: Path,
    *,
    auth_token: str | None,
) -> Iterator[tuple[SimboxDeployServer, int]]:
    with SimboxDeployServer(
        ("127.0.0.1", 0),
        paths=SimboxPaths.resolve(tmp_path),
        config=DeployConfig(),
        manager=Mock(stop_event=threading.Event()),
        auth_token=auth_token,
    ) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server, server.server_port
        finally:
            server.shutdown()
            thread.join(timeout=3.0)


class TestIfNoneMatchHelper:
    def test_wildcard_strong_weak_and_multitag_lists(self) -> None:
        etag = '"abcdef0123456789"'
        assert if_none_match_matches("*", etag) is True
        assert if_none_match_matches("  *  ", etag) is True
        assert if_none_match_matches(etag, etag) is True
        assert if_none_match_matches(f"W/{etag}", etag) is True
        assert if_none_match_matches(etag, f"W/{etag}") is True
        assert if_none_match_matches(f"W/{etag}", f"W/{etag}") is True
        assert if_none_match_matches(f'"0000", W/{etag}, "9999"', etag) is True
        assert if_none_match_matches(f" , , {etag} , ", etag) is True
        assert if_none_match_matches('"0000", "1111"', etag) is False

    def test_quoted_commas_and_strict_rfc9110_syntax(self) -> None:
        assert if_none_match_matches('"a,b", "c"', '"a,b"') is True
        assert if_none_match_matches('"a,b", "c"', '"c"') is True
        assert if_none_match_matches('"a,b"', '"a"') is False
        assert if_none_match_matches('"a,b"', '"b"') is False

        # RFC 9110 §8.8.3: weak prefix 'W/' is case-sensitive.
        assert if_none_match_matches('w/"abc"', '"abc"') is False

        # Malformed or empty inputs fail closed.
        for bad in (
            None,
            "",
            "   ",
            ",,,",
            "abc",
            '"abc',
            '"abc" trailing',
            '"abc", *',
            '"ab\nc"',
            '"a"' + (" " * 20_000),
        ):
            assert if_none_match_matches(bad, '"abc"') is False

        # Invalid server etag fails closed.
        assert if_none_match_matches("*", "not-quoted") is False
        assert if_none_match_matches('"abc"', 'w/"abc"') is False


class TestWorkerFrameConditionalHttp:
    def test_get_and_head_200_304_etag_headers_and_keepalive(self, tmp_path: Path) -> None:
        token = secrets.token_urlsafe(32)
        png1 = _make_valid_png((0x10, 0x80, 0xF0))
        png2 = _make_valid_png((0xE0, 0x40, 0x20))
        etag1 = f'"{hashlib.sha256(png1).hexdigest()}"'
        etag2 = f'"{hashlib.sha256(png2).hexdigest()}"'
        assert etag1 != etag2

        current_frame = {"png": base64.b64encode(png1).decode("ascii")}

        def _fake_submit(data: dict[str, Any]) -> dict[str, Any]:
            assert data == {"op": "frame", "name": "iphone18"}
            return {"ok": True, "png": current_frame["png"]}

        with _running_deploy_server(tmp_path, auth_token=token) as (server, port):
            assert server.relay is not None
            with patch.object(server.relay, "submit", side_effect=_fake_submit):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                auth_hdr = {"Authorization": f"Bearer {token}"}
                try:
                    # 1. GET -> 200 OK with full PNG body and required headers.
                    conn.request("GET", "/api/worker/frame?name=iphone18", headers=auth_hdr)
                    resp1 = conn.getresponse()
                    body1 = resp1.read()
                    assert resp1.status == 200
                    assert body1 == png1
                    assert resp1.getheader("Content-Type") == "image/png"
                    assert resp1.getheader("ETag") == etag1
                    assert resp1.getheader("Cache-Control") == "private, no-cache"
                    assert resp1.getheader("Vary") == "Authorization, Cookie"
                    assert resp1.getheader("Content-Length") == str(len(png1))
                    assert resp1.getheader("X-Content-Type-Options") == "nosniff"
                    assert resp1.getheader("X-Frame-Options") == "SAMEORIGIN"
                    assert resp1.getheader("Referrer-Policy") == "no-referrer"

                    # 2. Conditional GET with strong ETag -> 304 Not Modified, empty body, no CL.
                    conn.request(
                        "GET",
                        "/api/worker/frame?name=iphone18",
                        headers={**auth_hdr, "If-None-Match": etag1},
                    )
                    resp2 = conn.getresponse()
                    body2 = resp2.read()
                    assert resp2.status == 304
                    assert body2 == b""
                    assert resp2.getheader("Content-Length") is None
                    assert resp2.getheader("ETag") == etag1
                    assert resp2.getheader("Cache-Control") == "private, no-cache"
                    assert resp2.getheader("Vary") == "Authorization, Cookie"
                    assert resp2.getheader("X-Content-Type-Options") == "nosniff"
                    assert resp2.getheader("X-Frame-Options") == "SAMEORIGIN"
                    assert resp2.getheader("Referrer-Policy") == "no-referrer"

                    # 3. Conditional GET with weak ETag, multi-tag list, and wildcard -> 304.
                    for inm in (f"W/{etag1}", f'"deadbeef", W/{etag1}, "cafe"', "*"):
                        conn.request(
                            "GET",
                            "/api/worker/frame?name=iphone18",
                            headers={**auth_hdr, "If-None-Match": inm},
                        )
                        r304 = conn.getresponse()
                        assert r304.read() == b""
                        assert r304.status == 304
                        assert r304.getheader("Content-Length") is None
                        assert r304.getheader("ETag") == etag1

                    # 4. HEAD without If-None-Match -> 200 OK with Content-Length and empty body.
                    conn.request("HEAD", "/api/worker/frame?name=iphone18", headers=auth_hdr)
                    resp_head = conn.getresponse()
                    assert resp_head.read() == b""
                    assert resp_head.status == 200
                    assert resp_head.getheader("Content-Type") == "image/png"
                    assert resp_head.getheader("Content-Length") == str(len(png1))
                    assert resp_head.getheader("ETag") == etag1
                    assert resp_head.getheader("Cache-Control") == "private, no-cache"
                    assert resp_head.getheader("Vary") == "Authorization, Cookie"

                    # 5. HEAD with matching If-None-Match -> 304, no Content-Length, empty body.
                    conn.request(
                        "HEAD",
                        "/api/worker/frame?name=iphone18",
                        headers={**auth_hdr, "If-None-Match": etag1},
                    )
                    resp_head_304 = conn.getresponse()
                    assert resp_head_304.read() == b""
                    assert resp_head_304.status == 304
                    assert resp_head_304.getheader("Content-Length") is None
                    assert resp_head_304.getheader("ETag") == etag1

                    # 6. Frame changes -> old ETag returns 200 OK with new PNG bytes & new ETag.
                    current_frame["png"] = base64.b64encode(png2).decode("ascii")
                    conn.request(
                        "GET",
                        "/api/worker/frame?name=iphone18",
                        headers={**auth_hdr, "If-None-Match": etag1},
                    )
                    resp_new = conn.getresponse()
                    body_new = resp_new.read()
                    assert resp_new.status == 200
                    assert body_new == png2
                    assert resp_new.getheader("ETag") == etag2
                    assert resp_new.getheader("Content-Length") == str(len(png2))

                    # 7. Legacy POST /api/worker/action {op: "frame"} stays backwards compatible.
                    conn.request(
                        "POST",
                        "/api/worker/action",
                        body=json.dumps({"op": "frame", "name": "iphone18"}).encode("utf-8"),
                        headers={
                            **auth_hdr,
                            "Content-Type": "application/json",
                            "X-Simbox-Request": "1",
                        },
                    )
                    resp_post = conn.getresponse()
                    post_payload = json.loads(resp_post.read())
                    assert resp_post.status == 200
                    assert post_payload["ok"] is True
                    assert post_payload["png"] == current_frame["png"]
                finally:
                    conn.close()

    def test_multiple_if_none_match_header_lines_over_raw_socket(self, tmp_path: Path) -> None:
        token = secrets.token_urlsafe(32)
        png = _make_valid_png()
        etag = f'"{hashlib.sha256(png).hexdigest()}"'
        b64 = base64.b64encode(png).decode("ascii")

        with _running_deploy_server(tmp_path, auth_token=token) as (server, port):
            assert server.relay is not None
            with patch.object(server.relay, "submit", return_value={"ok": True, "png": b64}):
                req = (
                    "GET /api/worker/frame?name=iphone18 HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {token}\r\n"
                    'If-None-Match: "other-tag"\r\n'
                    f"If-None-Match: W/{etag}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                ).encode("ascii")
                with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                    sock.sendall(req)
                    chunks: list[bytes] = []
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                raw_resp = b"".join(chunks)
                head, _, body = raw_resp.partition(b"\r\n\r\n")
                head_text = head.decode("iso-8859-1")
                assert head_text.startswith("HTTP/1.1 304 ")
                assert body == b""
                assert "content-length:" not in head_text.lower()
                assert f"ETag: {etag}" in head_text
                assert "Cache-Control: private, no-cache" in head_text
                assert "Vary: Authorization, Cookie" in head_text

    def test_auth_session_cookie_and_unauthenticated_rejection(self, tmp_path: Path) -> None:
        token = secrets.token_urlsafe(32)
        png = _make_valid_png()
        b64 = base64.b64encode(png).decode("ascii")

        with _running_deploy_server(tmp_path, auth_token=token) as (server, port):
            assert server.relay is not None
            with patch.object(server.relay, "submit", return_value={"ok": True, "png": b64}):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    # Unauthenticated GET -> 401
                    conn.request("GET", "/api/worker/frame?name=iphone18")
                    r_unauth = conn.getresponse()
                    r_unauth.read()
                    assert r_unauth.status == 401

                    # Unauthenticated HEAD -> 401 with empty body
                    conn.request("HEAD", "/api/worker/frame?name=iphone18")
                    r_head_unauth = conn.getresponse()
                    assert r_head_unauth.read() == b""
                    assert r_head_unauth.status == 401

                    # Bad Bearer token -> 401
                    conn.request(
                        "GET",
                        "/api/worker/frame?name=iphone18",
                        headers={"Authorization": "Bearer wrong-token"},
                    )
                    r_bad = conn.getresponse()
                    r_bad.read()
                    assert r_bad.status == 401

                    # Login to obtain HttpOnly session cookie, then fetch frame via cookie.
                    conn.request(
                        "POST",
                        "/api/auth/login",
                        body=json.dumps({"token": token}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    r_login = conn.getresponse()
                    r_login.read()
                    assert r_login.status == 200
                    set_cookie = r_login.getheader("Set-Cookie") or ""
                    cookie_pair = set_cookie.split(";", 1)[0]
                    assert cookie_pair.startswith("simbox_session=")

                    conn.request(
                        "GET",
                        "/api/worker/frame?name=iphone18",
                        headers={"Cookie": cookie_pair},
                    )
                    r_cookie = conn.getresponse()
                    assert r_cookie.read() == png
                    assert r_cookie.status == 200
                finally:
                    conn.close()

        # Unauthenticated server (relay is None) rejects cleanly with 400.
        with _running_deploy_server(tmp_path / "noauth", auth_token=None) as (_srv, port_noauth):
            conn = http.client.HTTPConnection("127.0.0.1", port_noauth, timeout=5)
            try:
                conn.request("GET", "/api/worker/frame?name=iphone18")
                r = conn.getresponse()
                payload = json.loads(r.read())
                assert r.status == 400
                assert payload["ok"] is False
            finally:
                conn.close()

    @pytest.mark.parametrize(
        "target",
        [
            "/api/worker/frame",
            "/api/worker/frame?name=",
            "/api/worker/frame?name=a&name=b",
            "/api/worker/frame?name=../secret",
            "/api/worker/frame?name=-flag",
            "/api/worker/frame?name=bad%0Aname",
            "/api/worker/frame?name=bad%20name",
            "/api/worker/frame?other=iphone18",
        ],
    )
    def test_invalid_or_missing_name_returns_400(self, tmp_path: Path, target: str) -> None:
        token = secrets.token_urlsafe(32)
        with _running_deploy_server(tmp_path, auth_token=token) as (server, port):
            assert server.relay is not None
            with patch.object(server.relay, "submit") as mock_submit:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("GET", target, headers={"Authorization": f"Bearer {token}"})
                    resp = conn.getresponse()
                    payload = json.loads(resp.read())
                    assert resp.status == 400
                    assert payload["ok"] is False
                finally:
                    conn.close()
                mock_submit.assert_not_called()

    @pytest.mark.parametrize(
        "relay_return",
        [
            {"ok": True, "png": "!!!not-base64!!!"},
            {"ok": True, "png": base64.b64encode(b"not a png payload").decode("ascii")},
            {"ok": True, "png": base64.b64encode(b"\x89PNG\r\n\x1a\ntruncated").decode("ascii")},
            {"ok": True},
            {"ok": False, "error": "Simulator is not running"},
        ],
    )
    def test_corrupt_or_failed_worker_frame_returns_502(
        self, tmp_path: Path, relay_return: dict[str, Any]
    ) -> None:
        token = secrets.token_urlsafe(32)
        with _running_deploy_server(tmp_path, auth_token=token) as (server, port):
            assert server.relay is not None
            with patch.object(server.relay, "submit", return_value=relay_return):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request(
                        "GET",
                        "/api/worker/frame?name=iphone18",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    resp = conn.getresponse()
                    payload = json.loads(resp.read())
                    assert resp.status == 502
                    assert payload["ok"] is False
                finally:
                    conn.close()

    def test_worker_offline_returns_503(self, tmp_path: Path) -> None:
        token = secrets.token_urlsafe(32)
        with _running_deploy_server(tmp_path, auth_token=token) as (server, port):
            assert server.relay is not None
            with patch.object(
                server.relay,
                "submit",
                side_effect=HostCheckError("Worker offline. Restart simbox serve worker."),
            ):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request(
                        "GET",
                        "/api/worker/frame?name=iphone18",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    resp = conn.getresponse()
                    payload = json.loads(resp.read())
                    assert resp.status == 503
                    assert payload["ok"] is False
                finally:
                    conn.close()


class TestConsoleUiEtagFrameContract:
    def test_ui_viewer_uses_conditional_get_304_before_ok_and_resets_cache(self) -> None:
        assert "/api/worker/frame?name=" in CONSOLE_HTML
        assert "encodeURIComponent(" in CONSOLE_HTML
        assert 'credentials: "same-origin"' in CONSOLE_HTML
        assert 'headers["If-None-Match"] = lastFrameEtag' in CONSOLE_HTML
        assert "URL.createObjectURL(" in CONSOLE_HTML
        assert "URL.revokeObjectURL(" in CONSOLE_HTML

        # Extract the remote-view click handler and verify 304 is checked BEFORE !response.ok.
        viewer_match = re.search(
            r'\$\("remote-view"\)\.onclick\s*=\s*async\s*\(\)\s*=>\s*\{(.*?)\n  \};',
            CONSOLE_HTML,
            re.DOTALL,
        )
        assert viewer_match is not None
        viewer_body = viewer_match.group(1)
        idx_304 = viewer_body.index("response.status === 304")
        idx_not_ok = viewer_body.index("!response.ok")
        assert idx_304 < idx_not_ok, "304 Not Modified must be checked before !response.ok"
        assert "response.status === 401" in viewer_body
        assert "showAuth(" in viewer_body
        assert 'response.headers.get("ETag")' in viewer_body
        assert "response.blob()" in viewer_body

        # stopView() must clear lastFrameEtag and revoke frameObjectUrl.
        stop_match = re.search(r"function stopView\(\)\s*\{(.*?)\n  \}", CONSOLE_HTML, re.DOTALL)
        assert stop_match is not None
        stop_body = stop_match.group(1)
        assert "lastFrameEtag = null" in stop_body
        assert "URL.revokeObjectURL(frameObjectUrl)" in stop_body
        assert "frameObjectUrl = null" in stop_body

        # Both device change (selectDevice) and logout/session lock (showAuth) call stopView().
        select_match = re.search(
            r"function selectDevice\(\)\s*\{(.*?)\n  \}", CONSOLE_HTML, re.DOTALL
        )
        assert select_match is not None
        assert "stopView()" in select_match.group(1)
        assert "device.onchange = selectDevice;" in CONSOLE_HTML

        auth_match = re.search(r"function showAuth\(msg\)\s*\{(.*?)\n  \}", CONSOLE_HTML, re.DOTALL)
        assert auth_match is not None
        assert "stopView()" in auth_match.group(1)


def test_conditional_frames_cross_paired_worker_http_queue(tmp_path: Path) -> None:
    """Exercise both HTTP connections and the real relay, with only the PNG source simulated."""
    from concurrent.futures import ThreadPoolExecutor

    token = secrets.token_urlsafe(32)
    frames = (_make_valid_png(), _make_valid_png((50, 60, 70)))
    cases = (
        ("GET", False, 200, 0),
        ("HEAD", False, 200, 0),
        ("GET", True, 304, 0),
        ("GET", True, 200, 1),
        ("HEAD", True, 304, 1),
    )
    with _running_deploy_server(tmp_path, auth_token=token) as (server, port):
        assert server.relay is not None

        def exchange(path: str, key: str, data: dict[str, Any]) -> dict[str, Any]:
            with contextlib.closing(
                http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            ) as conn:
                conn.request(
                    "POST",
                    "/worker/" + path,
                    json.dumps(data),
                    {"Authorization": "Worker " + key, "Content-Type": "application/json"},
                )
                response = conn.getresponse()
                assert response.status == 200
                return json.loads(response.read())

        key = exchange("pair", server.relay.issue(), {})["key"]
        assert (
            exchange("poll", key, {"report": {"devices": [{"name": "phone", "state": "Running"}]}})
            == {}
        )

        def worker() -> None:
            data: dict[str, Any] = {}
            for _, _, _, index in cases:
                job = exchange("poll", key, data)
                # An idle poll can expire while the HTTP client is descheduled.
                # Only the first poll carries the previous result.
                for _ in range(8):
                    if job:
                        break
                    job = exchange("poll", key, {})
                assert job["command"] == {"op": "frame", "name": "phone"}
                data = {
                    "id": job["id"],
                    "result": {"ok": True, "png": base64.b64encode(frames[index]).decode("ascii")},
                }
            assert exchange("poll", key, data) == {}

        with (
            patch.object(base64, "b64decode", wraps=base64.b64decode) as decode,
            patch.object(
                relay, "parse_and_validate_png_bytes", wraps=relay.parse_and_validate_png_bytes
            ) as validate,
            ThreadPoolExecutor(max_workers=1) as pool,
            contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=8)) as conn,
        ):
            task = pool.submit(worker)
            seen = ""
            for method, conditional, status, index in cases:
                headers = {"Authorization": "Bearer " + token}
                if conditional:
                    headers["If-None-Match"] = seen
                conn.request(method, "/api/worker/frame?name=phone", headers=headers)
                response = conn.getresponse()
                body = response.read()
                assert response.status == status
                assert body == (frames[index] if method == "GET" and status == 200 else b"")
                seen = f'"{hashlib.sha256(frames[index]).hexdigest()}"'
                assert response.getheader("ETag") == seen
            task.result(timeout=10)
            assert decode.call_count == validate.call_count == len(cases)

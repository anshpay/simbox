"""Loopback JSON HTTP surface for agents. Bind address must be loopback."""

from __future__ import annotations

import ipaddress
import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from simbox.carplay.backends import list_backends
from simbox.carplay.fields import integer_field, number_field, text_field
from simbox.carplay.profiles import load_app_profiles, load_display_profiles
from simbox.carplay.review import review_frame
from simbox.carplay.sessions import SessionManager
from simbox.core.validate import strict_json_loads
from simbox.errors import CarPlayError, SimboxError
from simbox.paths import SimboxPaths

_MAX_BODY = 16 * 1024


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in {"localhost"}


class _IPv6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class CarPlayHandler(BaseHTTPRequestHandler):
    manager: SessionManager

    def log_message(self, format: str, *args: object) -> None:
        del format, args

    def _send(self, status: int, payload: dict[str, Any] | list[Any]) -> None:
        body = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length < 0 or length > _MAX_BODY:
            raise CarPlayError("Request body is too large")
        if length == 0:
            return {}
        payload = strict_json_loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(payload, dict):
            raise CarPlayError("JSON body must be an object")
        return payload

    def _token(self) -> str:
        header = self.headers.get("X-Simbox-Lease")
        if not header:
            raise CarPlayError("CarPlay lease token is required")
        return header

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        try:
            self._route(method, urlparse(self.path).path)
        except SimboxError as exc:
            self._send(400, {"ok": False, "error": exc.message, "hint": exc.hint})
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            self._send(400, {"ok": False, "error": str(exc)})

    def _route(self, method: str, path: str) -> None:
        manager = self.manager
        if method == "GET" and path == "/v1/health":
            self._send(200, {"ok": True, "service": "simbox-carplay"})
            return
        if method == "GET" and path == "/v1/backends":
            self._send(200, {"ok": True, "backends": [item.to_dict() for item in list_backends()]})
            return
        if method == "GET" and path == "/v1/profiles":
            self._send(
                200,
                {
                    "ok": True,
                    "displays": [
                        item.to_dict() for item in load_display_profiles(manager.paths).values()
                    ],
                    "apps": [item.to_dict() for item in load_app_profiles(manager.paths).values()],
                },
            )
            return
        if method == "GET" and path == "/v1/sessions":
            sessions = [item.to_dict() for item in manager.list_sessions()]
            self._send(200, {"ok": True, "sessions": sessions})
            return
        if method == "POST" and path == "/v1/sessions":
            body = self._read_json()
            record = manager.start(
                backend=text_field(body, "backend", "auto"),
                app_id=text_field(body, "app", "charge-a-smile"),
                display_id=text_field(body, "display", "default"),
                ttl_seconds=integer_field(body, "ttl_seconds", 3600),
                udid=text_field(body, "udid"),
            )
            self._send(201, {"ok": True, "session": record.to_dict(include_token=True)})
            return
        parts = path.strip("/").split("/")
        if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "sessions":
            self._session_route(method, parts[2], parts[3] if len(parts) > 3 else "")
            return
        self._send(404, {"ok": False, "error": "not found"})

    def _session_route(self, method: str, session_id: str, action: str) -> None:
        manager = self.manager
        token = self._token()
        if method == "GET" and not action:
            record = manager.get(session_id, lease_token=token)
            self._send(200, {"ok": True, "session": record.to_dict()})
            return
        if method == "DELETE" and not action:
            manager.stop(session_id, lease_token=token)
            self._send(200, {"ok": True})
            return
        if method == "POST" and action == "enable":
            record = manager.enable(session_id, lease_token=token)
            self._send(200, {"ok": True, "session": record.to_dict()})
            return
        if method == "POST" and action == "screenshot":
            body = self._read_json()
            record = manager.get(session_id, lease_token=token)
            workdir = Path(record.workdir).resolve()
            raw_dest = body.get("path")
            dest = Path(str(raw_dest)) if raw_dest else workdir / "carplay.png"
            if not dest.is_absolute():
                dest = workdir / dest
            resolved = dest.expanduser().resolve()
            if workdir not in resolved.parents:
                raise CarPlayError("Screenshot path must stay inside the session workdir")
            written = manager.capture(session_id, resolved, lease_token=token)
            self._send(200, {"ok": True, "path": str(written)})
            return
        if method == "POST" and action == "review":
            record = manager.get(session_id, lease_token=token)
            workdir = Path(record.workdir)
            phone = workdir / "phone.png"
            self._send(
                200,
                {
                    "ok": True,
                    "review": review_frame(
                        workdir / "carplay.png",
                        phone_png=phone if phone.is_file() else None,
                    ),
                },
            )
            return
        if method == "POST" and action == "tap":
            body = self._read_json()
            x, y = number_field(body, "x"), number_field(body, "y")
            manager.tap(session_id, x, y, lease_token=token)
            self._send(200, {"ok": True})
            return
        self._send(404, {"ok": False, "error": "not found"})


def serve_carplay_http(
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    paths: SimboxPaths | None = None,
) -> ThreadingHTTPServer:
    if not _is_loopback(host):
        raise CarPlayError("CarPlay HTTP binds to loopback only")
    manager = SessionManager(paths)

    class BoundHandler(CarPlayHandler):
        pass

    BoundHandler.manager = manager
    server_class = _IPv6Server if ":" in host else ThreadingHTTPServer
    return server_class((host, port), BoundHandler)

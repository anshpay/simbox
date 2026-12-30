"""Stdio MCP tools for CarPlay sessions. Lease tokens stay mandatory."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from typing import Any

from simbox.carplay.backends import list_backends
from simbox.carplay.fields import number_field, text_field
from simbox.carplay.profiles import load_app_profiles, load_display_profiles
from simbox.carplay.review import review_frame
from simbox.carplay.sessions import SessionManager
from simbox.core.validate import strict_json_loads
from simbox.errors import CarPlayError, SimboxError
from simbox.paths import SimboxPaths

_STRING = {"type": "string"}
_NUMBER = {"type": "number"}


def _schema(properties: dict[str, Any], required: tuple[str, ...] = ()) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": list(required)}


_LEASED = _schema({"session_id": _STRING, "lease": _STRING}, ("session_id", "lease"))
_TOOLS: dict[str, dict[str, Any]] = {
    "carplay_backends": _schema({}),
    "carplay_profiles": _schema({}),
    "carplay_start": _schema(
        {
            "backend": _STRING,
            "app": _STRING,
            "display": _STRING,
            "udid": {**_STRING, "description": "Simulator UDID. The mac-sim backend needs it."},
        }
    ),
    "carplay_status": _LEASED,
    "carplay_enable": _LEASED,
    "carplay_screenshot": _LEASED,
    "carplay_tap": _schema(
        {"session_id": _STRING, "lease": _STRING, "x": _NUMBER, "y": _NUMBER},
        ("session_id", "lease", "x", "y"),
    ),
    "carplay_review": _LEASED,
    "carplay_stop": _LEASED,
}


class _RpcError(Exception):
    """A malformed JSON-RPC message, with the code the protocol assigns to it."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def _result(payload: dict[str, Any]) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}]}


def call_tool(name: str, arguments: dict[str, Any], manager: SessionManager) -> dict[str, Any]:
    """Run one CarPlay MCP tool."""
    if name == "carplay_backends":
        return _result({"backends": [item.to_dict() for item in list_backends()]})
    if name == "carplay_profiles":
        return _result(
            {
                "displays": [
                    item.to_dict() for item in load_display_profiles(manager.paths).values()
                ],
                "apps": [item.to_dict() for item in load_app_profiles(manager.paths).values()],
            }
        )
    if name == "carplay_start":
        record = manager.start(
            backend=text_field(arguments, "backend", "auto"),
            app_id=text_field(arguments, "app", "charge-a-smile"),
            display_id=text_field(arguments, "display", "default"),
            udid=text_field(arguments, "udid"),
        )
        return _result({"session": record.to_dict(include_token=True)})
    session_id = text_field(arguments, "session_id")
    lease = text_field(arguments, "lease")
    if name == "carplay_status":
        record = manager.get(session_id, lease_token=lease)
        return _result({"session": record.to_dict()})
    if name == "carplay_enable":
        record = manager.enable(session_id, lease_token=lease)
        return _result({"session": record.to_dict()})
    if name == "carplay_screenshot":
        record = manager.get(session_id, lease_token=lease)
        dest = Path(record.workdir) / "carplay.png"
        written = manager.capture(session_id, dest, lease_token=lease)
        return _result({"path": str(written)})
    if name == "carplay_tap":
        x, y = number_field(arguments, "x"), number_field(arguments, "y")
        manager.tap(session_id, x, y, lease_token=lease)
        return _result({"ok": True})
    if name == "carplay_review":
        record = manager.get(session_id, lease_token=lease)
        frame = Path(record.workdir) / "carplay.png"
        phone = Path(record.workdir) / "phone.png"
        return _result(review_frame(frame, phone_png=phone if phone.is_file() else None))
    if name == "carplay_stop":
        manager.stop(session_id, lease_token=lease)
        return _result({"ok": True})
    raise CarPlayError(f"Unknown CarPlay MCP tool {name!r}")


def _parse_request(line: str) -> dict[str, Any]:
    try:
        request = strict_json_loads(line)
    except ValueError as exc:
        raise _RpcError(-32700, f"Parse error: {exc}") from exc
    if not isinstance(request, dict):
        raise _RpcError(-32600, "Request must be a JSON object")
    return request


def _call_params(request: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    params = request.get("params", {})
    if not isinstance(params, dict):
        raise _RpcError(-32602, "params must be an object")
    arguments = params.get("arguments", {})
    if not isinstance(arguments, dict):
        raise _RpcError(-32602, "arguments must be an object")
    return text_field(params, "name"), arguments


def serve_carplay_mcp(paths: SimboxPaths | None = None) -> None:
    """Serve newline-delimited MCP JSON-RPC on stdio."""
    manager = SessionManager(paths)
    if isinstance(sys.stdin, io.TextIOWrapper):
        # Invalid UTF-8 must fail one request, not the read loop.
        sys.stdin.reconfigure(errors="replace")
    for line in sys.stdin:
        if not line.strip():
            continue
        req_id: Any = None
        try:
            request = _parse_request(line)
            req_id = request.get("id")
            method = request.get("method")
            if method == "initialize":
                result: dict[str, Any] = {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "simbox-carplay", "version": "0"},
                }
            elif method == "tools/list":
                result = {
                    "tools": [
                        {"name": name, "description": name, "inputSchema": schema}
                        for name, schema in _TOOLS.items()
                    ]
                }
            elif method == "tools/call":
                name, arguments = _call_params(request)
                result = call_tool(name, arguments, manager)
            elif method == "notifications/initialized":
                continue
            else:
                raise CarPlayError(f"Unknown MCP method {method!r}")
            response = {"jsonrpc": "2.0", "id": req_id, "result": result}
        except (_RpcError, SimboxError, OSError, TypeError, ValueError) as exc:
            response = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": exc.code if isinstance(exc, _RpcError) else -32000,
                    "message": str(exc),
                },
            }
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()

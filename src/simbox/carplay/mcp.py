"""Stdio MCP tools for CarPlay sessions. Lease tokens stay mandatory."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from simbox.carplay.backends import list_backends
from simbox.carplay.profiles import load_app_profiles, load_display_profiles
from simbox.carplay.review import review_frame
from simbox.carplay.sessions import SessionManager
from simbox.errors import CarPlayError
from simbox.paths import SimboxPaths

_TOOLS = (
    "carplay_backends",
    "carplay_profiles",
    "carplay_start",
    "carplay_status",
    "carplay_enable",
    "carplay_screenshot",
    "carplay_tap",
    "carplay_review",
    "carplay_stop",
)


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
            backend=str(arguments.get("backend", "auto")),
            app_id=str(arguments.get("app", "charge-a-smile")),
            display_id=str(arguments.get("display", "default")),
        )
        return _result({"session": record.to_dict(include_token=True)})
    session_id = str(arguments.get("session_id", ""))
    lease = str(arguments.get("lease", ""))
    if name == "carplay_status":
        record = manager.get(session_id, lease_token=lease)
        return _result({"session": record.to_dict()})
    if name == "carplay_enable":
        record = manager.enable(session_id, lease_token=lease)
        return _result({"session": record.to_dict()})
    if name == "carplay_screenshot":
        record = manager.get(session_id, lease_token=lease)
        dest = Path(record.workdir) / "carplay.png"
        if dest.exists():
            dest.unlink()
        written = manager.capture(session_id, dest, lease_token=lease)
        return _result({"path": str(written)})
    if name == "carplay_tap":
        manager.tap(
            session_id,
            float(arguments.get("x", 0)),
            float(arguments.get("y", 0)),
            lease_token=lease,
        )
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


def serve_carplay_mcp(paths: SimboxPaths | None = None) -> None:
    """Serve newline-delimited MCP JSON-RPC on stdio."""
    manager = SessionManager(paths)
    for line in sys.stdin:
        if not line.strip():
            continue
        request = json.loads(line)
        req_id = request.get("id")
        method = request.get("method")
        try:
            if method == "initialize":
                result: dict[str, Any] = {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "simbox-carplay", "version": "0"},
                }
            elif method == "tools/list":
                result = {
                    "tools": [
                        {"name": name, "description": name, "inputSchema": {"type": "object"}}
                        for name in _TOOLS
                    ]
                }
            elif method == "tools/call":
                params = request.get("params") or {}
                result = call_tool(
                    str(params.get("name", "")),
                    dict(params.get("arguments") or {}),
                    manager,
                )
            elif method == "notifications/initialized":
                continue
            else:
                raise CarPlayError(f"Unknown MCP method {method!r}")
            response = {"jsonrpc": "2.0", "id": req_id, "result": result}
        except (CarPlayError, json.JSONDecodeError, TypeError, ValueError) as exc:
            message = exc.message if isinstance(exc, CarPlayError) else str(exc)
            response = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": message},
            }
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()

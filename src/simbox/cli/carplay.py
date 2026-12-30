"""CLI registration and handler for ``simbox carplay``."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from simbox.carplay.backends import list_backends
from simbox.carplay.profiles import load_app_profiles, load_display_profiles
from simbox.carplay.review import review_frame
from simbox.carplay.sessions import SessionManager
from simbox.cli.common import print_json, resolve_attr
from simbox.errors import CarPlayError
from simbox.paths import SimboxPaths


def register_carplay_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    parser = subparsers.add_parser(
        "carplay",
        help="Start isolated CarPlay sessions, inspect backends, and serve the agent HTTP API.",
    )
    sub = parser.add_subparsers(dest="carplay_cmd", required=True)
    sub.add_parser(
        "backends",
        parents=[json_parent],
        help="List CarPlay backends and attach capability.",
    )
    profiles = sub.add_parser(
        "profiles", parents=[json_parent], help="List CarPlay display and app profiles."
    )
    profiles.add_argument(
        "--kind",
        choices=("display", "app", "all"),
        default="all",
        help="Profile kind to list.",
    )
    start = sub.add_parser(
        "start",
        parents=[json_parent],
        help="Create an isolated CarPlay session lease.",
    )
    start.add_argument("--backend", default="auto", help="Backend name, or auto.")
    start.add_argument("--app", default="charge-a-smile", help="App profile id.")
    start.add_argument("--display", default="default", help="Display profile id.")
    start.add_argument("--ttl", type=int, default=3600, help="Lease lifetime in seconds.")
    start.add_argument("--udid", default="", help="Simulator UDID for the mac-sim backend.")
    sub.add_parser("list", parents=[json_parent], help="List live CarPlay sessions.")
    for name, help_text in (
        ("status", "Show one CarPlay session."),
        ("enable", "Ask the session backend to attach a CarPlay display."),
        ("stop", "Stop a CarPlay session and release its port and workdir."),
    ):
        item = sub.add_parser(name, parents=[json_parent], help=help_text)
        item.add_argument("session_id", help="Session id from simbox carplay start.")
        item.add_argument(
            "--lease",
            required=True,
            help="Lease token returned at session start.",
        )
    shot = sub.add_parser(
        "screenshot", parents=[json_parent], help="Capture the session CarPlay display."
    )
    shot.add_argument("session_id", help="Session id from simbox carplay start.")
    shot.add_argument("-o", "--output", required=True, help="PNG output path.")
    shot.add_argument(
        "--lease",
        required=True,
        help="Lease token returned at session start.",
    )
    tap = sub.add_parser(
        "tap",
        parents=[json_parent],
        help=(
            "Tap the session CarPlay display. On Linux this creates the CarPlay "
            "touch service on the first tap and sends digitizer down/up to simhid.sock."
        ),
    )
    tap.add_argument("session_id", help="Session id from simbox carplay start.")
    tap.add_argument("x", type=float, help="CarPlay X coordinate in pixels.")
    tap.add_argument("y", type=float, help="CarPlay Y coordinate in pixels.")
    tap.add_argument(
        "--lease",
        required=True,
        help="Lease token returned at session start.",
    )
    serve = sub.add_parser(
        "serve", parents=[json_parent], help="Serve the loopback CarPlay HTTP API."
    )
    serve.add_argument("--host", default="127.0.0.1", help="Loopback bind address.")
    serve.add_argument("--port", type=int, default=8765, help="HTTP port.")
    review = sub.add_parser(
        "review", parents=[json_parent], help="Review the session CarPlay frame."
    )
    review.add_argument("session_id", help="Session id from simbox carplay start.")
    review.add_argument("--lease", required=True, help="Lease token returned at session start.")
    sub.add_parser("mcp", parents=[json_parent], help="Serve CarPlay MCP tools on stdio.")


def handle_carplay_command(
    paths: SimboxPaths, args: argparse.Namespace, config: object | None = None
) -> int:
    del config
    manager = SessionManager(paths)
    cmd = args.carplay_cmd
    if cmd == "backends":
        backends = [item.to_dict() for item in list_backends()]
        if args.json:
            print_json(backends)
        else:
            print("\n".join(f"{item['name']}: {item['reason']}" for item in backends))
        return 0
    if cmd == "profiles":
        displays = [item.to_dict() for item in load_display_profiles(paths).values()]
        apps = [item.to_dict() for item in load_app_profiles(paths).values()]
        profiles: dict[str, Any] | list[Any]
        if args.kind == "display":
            profiles = displays
        elif args.kind == "app":
            profiles = apps
        else:
            profiles = {"displays": displays, "apps": apps}
        print_json(profiles)
        return 0
    if cmd == "start":
        record = manager.start(
            backend=args.backend,
            app_id=args.app,
            display_id=args.display,
            ttl_seconds=args.ttl,
            udid=args.udid,
        )
        if args.json:
            print_json(record.to_dict(include_token=True))
        else:
            print(f"{record.session_id} port={record.port} lease={record.lease_token}")
        return 0
    if cmd == "list":
        sessions = [item.to_dict() for item in manager.list_sessions()]
        if args.json:
            print_json(sessions)
        else:
            print("\n".join(str(item["session_id"]) for item in sessions) or "none")
        return 0
    if cmd == "status":
        record = manager.get(args.session_id, lease_token=args.lease)
        if args.json:
            print_json(record.to_dict())
        else:
            print(record.session_id)
        return 0
    if cmd == "enable":
        record = manager.enable(args.session_id, lease_token=args.lease)
        if args.json:
            print_json(record.to_dict())
        else:
            print("attached")
        return 0
    if cmd == "screenshot":
        written = manager.capture(args.session_id, Path(args.output), lease_token=args.lease)
        if args.json:
            print_json({"path": str(written)})
        else:
            print(written)
        return 0
    if cmd == "tap":
        manager.tap(args.session_id, args.x, args.y, lease_token=args.lease)
        if args.json:
            print_json({"ok": True})
        else:
            print("ok")
        return 0
    if cmd == "stop":
        manager.stop(args.session_id, lease_token=args.lease)
        if args.json:
            print_json({"ok": True})
        else:
            print("stopped")
        return 0
    if cmd == "review":
        record = manager.get(args.session_id, lease_token=args.lease)
        workdir = Path(record.workdir)
        phone = workdir / "phone.png"
        report = review_frame(
            workdir / "carplay.png",
            phone_png=phone if phone.is_file() else None,
        )
        print_json(report)
        return 0 if report["accepted"] else 1
    if cmd == "mcp":
        if args.json:
            raise CarPlayError("simbox carplay mcp does not support --json")
        resolve_attr("serve_carplay_mcp")(paths=paths)
        return 0
    if cmd == "serve":
        if args.json:
            raise CarPlayError("simbox carplay serve does not support --json")
        server = resolve_attr("serve_carplay_http")(host=args.host, port=args.port, paths=paths)
        url_host = f"[{args.host}]" if ":" in args.host else args.host
        print(f"CarPlay HTTP on http://{url_host}:{args.port}/v1/health")
        try:
            server.serve_forever()
        finally:
            server.server_close()
        return 0
    raise CarPlayError(f"Unhandled carplay command {cmd!r}")

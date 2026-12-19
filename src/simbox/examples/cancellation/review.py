"""Review one synthetic cancellation comparison on IPv4 loopback for five minutes."""

from __future__ import annotations

import argparse
import secrets
import signal
import sys
from html import escape
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import FrameType
from typing import Any

from simbox.core.fs import atomic_write_text
from simbox.errors import SimboxError
from simbox.examples.cancellation.scenario import compare
from simbox.paths import SimboxPaths

_LIFETIME = 300
_PAGE = """<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cancellation review · Simbox</title>
<style nonce="NONCE">
body { margin: auto; max-width: 58rem; padding: 1rem; background: #f3f6f9;
       color: #172437; font: 1rem/1.5 system-ui,sans-serif; overflow-wrap: anywhere }
h1,h2 { line-height: 1.2 }
h2 { color: #075e55 }
div { display: grid; grid-template-columns: repeat(auto-fit,minmax(min(22rem,100%),1fr));
      gap: 1rem }
section,form { background: white; padding: 1rem; border-radius: .7rem }
input,button { box-sizing: border-box; max-width: 100%; font: inherit; padding: .5rem }
button { background: #075e55; color: white; border: none; cursor: pointer }
strong { color: #902e12 }
ul { padding-left: 1.2rem }
li { margin-bottom: .6rem }
</style>
<main><h1>Cancellation review</h1>
<p>Read only · Synthetic order · One Linux host and OS user · No real payments</p>
"""
_FORM = """<form method="post" action="/review" autocomplete="off">
<label>View key <input type="password" name="key" required minlength="64" maxlength="64"
pattern="[0-9a-f]{64}" autocomplete="off"></label>
<button>Compare branches</button></form>"""


def _text(value: object) -> str:
    return escape(str(value)) if value is not None else "none"


def _branch(branch: dict[str, Any]) -> str:
    parts = [f"<section><h2>{_text(branch['revision'])} · {_text(branch['status'])}</h2>"]
    difference = branch["first_difference"]
    if branch["status"] == "uncertain":
        parts.append("<strong>Lookup unavailable. Refund unconfirmed. Comparison stopped.</strong>")
    elif difference:
        parts.append(
            f"<strong>First difference · {_text(difference['actor'])} "
            f"{_text(difference['field'])}</strong> · expected {_text(difference['expected'])}, "
            f"observed {_text(difference['actual'])}"
        )
    else:
        parts.append("No difference from the expected cancellation.")
    backend = branch["backend"]
    parts.append("<h3>Order views</h3><ul>")
    for actor in ("backend", "customer", "restaurant", "driver"):
        view = backend if actor == "backend" else branch["clients"][actor]
        agreement = "matches backend" if view == backend else "differs from backend"
        parts.append(
            f"<li><b>{actor}</b> · {_text(view['status'])} · {_text(view['refund_cents'])} cents "
            f"· {_text(view['order'])} · {_text(view['op_id'])}"
            f"{'' if actor == 'backend' else ' · ' + agreement}</li>"
        )
    ledger = branch["ledger"]
    parts.append(
        f"</ul><h3>Backend evidence</h3>Refund POSTs · {_text(branch['refund_posts'])}"
        f"<br>Ledger entries · {len(ledger)}"
    )
    for entry in ledger:
        parts.append(
            f"<br>{_text(entry['order'])} · {_text(entry['op_id'])} · "
            f"{_text(entry['amount_cents'])} cents"
        )
    if restart := branch.get("driver_restart"):
        parts.append(
            f"<h3>Driver recovery</h3>Saved cursor · {_text(restart['saved_cursor'])}"
            f"<br>Resumed cursor · {_text(restart['resumed_cursor'])}"
            f"<br>New process · {'yes' if restart['distinct_driver'] else 'no'}"
        )
    return "".join(parts) + "</section>"


def render(report: dict[str, Any]) -> str:
    broken, fixed = report["branches"]
    if broken["timeline"] != fixed["timeline"]:
        raise ValueError("No common timeline")
    events = "".join(
        f"<li>{_text(event['actor'])} · {_text(event['action'])}</li>"
        for event in broken["timeline"]
    )
    return (
        f"<div>{_branch(broken)}{_branch(fixed)}</div>"
        f"<h2>Shared timeline</h2><p>Logical steps in each independent fork</p><ol>{events}</ol>"
    )


class Reviewer(HTTPServer):
    def __init__(self, result: str, key: str) -> None:
        self.result = result
        self.expected = b"key=" + key.encode("ascii")
        self.deadline = monotonic() + _LIFETIME
        super().__init__(("127.0.0.1", 0), _Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.host}"

    def handle_error(self, request: Any, client_address: Any) -> None:
        # A disconnected client must never put request details in logs.
        pass


class _Handler(BaseHTTPRequestHandler):
    server: Reviewer
    timeout = 3

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send(self, code: int, content: str) -> None:
        nonce = secrets.token_hex(16)
        body = (_PAGE.replace("NONCE", nonce) + content + "</main></html>").encode()
        self.close_connection = True
        self.send_response(code)
        self.send_header("Connection", "close")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
            f"form-action 'self'; style-src 'nonce-{nonce}'",
        )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self._send(code, "Review unavailable.")

    def _allowed(self, path: str) -> bool:
        return (
            self.requestline.split()[1] == path
            and self.headers.get_all("Host") == [self.server.host]
            and self.headers.get_all("Origin", []) in ([], [self.server.origin])
            and not any(
                h in self.headers for h in ("Transfer-Encoding", "Content-Encoding", "Expect")
            )
            and monotonic() < self.server.deadline
        )

    def do_GET(self) -> None:
        if not self._allowed("/") or "Content-Length" in self.headers:
            self.send_error(403)
            return
        self._send(200, _FORM)

    def do_POST(self) -> None:
        expected = self.server.expected
        if (
            not self._allowed("/review")
            or self.headers.get_all("Origin") != [self.server.origin]
            or self.headers.get_all("Content-Type") != ["application/x-www-form-urlencoded"]
            or self.headers.get_all("Content-Length") != [str(len(expected))]
            or not secrets.compare_digest(self.rfile.read(len(expected)), expected)
            or monotonic() >= self.server.deadline
        ):
            self.send_error(403)
            return
        self._send(200, self.server.result)


def _stop(signum: int, frame: FrameType | None) -> None:
    raise KeyboardInterrupt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--processes", action="store_true", help="use separate client processes")
    parser.add_argument("--unavailable", action="store_true", help="simulate lookup failure")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGALRM, _stop)
    try:
        result = render(compare(processes=args.processes, unavailable=args.unavailable))
        key = secrets.token_hex(32)
        with (
            TemporaryDirectory(dir=SimboxPaths().home, prefix="review-") as directory,
            Reviewer(result, key) as server,
        ):
            path = Path(directory) / "view.key"
            atomic_write_text(path, key + "\n", mode=0o600)
            signal.alarm(_LIFETIME)
            sys.stderr.write(f"Private view key file: {path}\nCtrl+C revokes access.\n")
            sys.stdout.write(server.origin + "/\n")
            sys.stdout.flush()
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except (SimboxError, HTTPException, OSError, ValueError):
        sys.stderr.write("Cannot prepare cancellation review.\n")
        return 2
    finally:
        signal.alarm(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

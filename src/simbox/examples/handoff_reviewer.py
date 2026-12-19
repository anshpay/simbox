"""Local, single-operation browser for a synthetic counter handoff on Linux."""

from __future__ import annotations

import argparse
import json
import re
import secrets
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from simbox.core.handoff import HANDOFF_ROLES
from simbox.deploy.private_handoff import exchange, failure

_PAGE = r"""<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Simbox counter review</title>
<style nonce="NONCE">
* { box-sizing: border-box }
body { margin: 0; background: #f5f7fa; color: #172437; font: 1rem/1.5 system-ui, sans-serif }
main { max-width: 42rem; margin: 5vh auto; padding: 0 1rem }
h1 { margin: .3rem 0; font-size: clamp(1.5rem, 5vw, 2rem) }
small, legend { color: #075e55; font-weight: 650; letter-spacing: .04em }
fieldset, pre { min-width: 0; margin: 1.5rem 0; padding: 1rem; border-radius: .7rem }
fieldset { background: white; border: 1px solid #ced7e1 }
label { display: block; font-weight: 600 }
input, button { padding: .55rem .8rem; font: inherit; border-radius: .4rem }
input { width: 100%; margin-top: .25rem; border: 1px solid #74869a }
#after { width: 6rem }
div { display: flex; flex-wrap: wrap; align-items: end; gap: .6rem; margin-top: 1rem }
button { background: #eaf0f6; color: inherit; border: 1px solid #c6d2e0; cursor: pointer }
button[data-action="events"] { background: #075e55; color: white; border-color: #075e55 }
button:hover { filter: brightness(.93) }
button:disabled { opacity: .6; cursor: wait }
:focus-visible { outline: 3px solid #146bc3; outline-offset: 2px }
pre { background: #172437; color: #e2f4f2; white-space: pre-wrap; overflow-wrap: anywhere }
pre:empty { display: none }
</style>
<main>
<small>SIMBOX · LOCAL HANDOFF</small>
<h1>Synthetic counter review</h1>
<p>Enter the role credential for each action. Check events before retrying.</p>
<fieldset id="actions"><legend>Approved handoff</legend>
<label>Credential <input id="key" type="password" autocomplete="off" maxlength="64"></label>
<div><label>Events after cursor<br><input id="after" type="number" value="0" min="0"></label>
<button data-action="events">Resume events (view)</button></div>
<div><button data-action="dry_run">Dry run (fork)</button>
<button data-action="fork">Queue fork (fork)</button></div>
<div><button data-action="cancel">Cancel fork (control)</button>
<button data-action="cleanup">Queue cleanup (control)</button></div>
</fieldset>
<pre id="result" role="status"></pre>
</main>
<script nonce="NONCE">
const field = id => document.getElementById(id);
const key = field("key"), after = field("after"), output = field("result");
const actions = field("actions");
let generation = 0;
addEventListener("pagehide", () => {
  ++generation;
  key.value = "";
  after.value = "0";
  output.textContent = "";
  actions.disabled = false;
});
actions.addEventListener("click", async event => {
  const action = event.target.dataset.action;
  if (!action || actions.disabled) return;
  const current = generation;
  const payload = {action, credential: key.value.trim()};
  key.value = "";
  if (action === "events") payload.after = after.valueAsNumber;
  actions.disabled = true;
  output.textContent = "Waiting for broker…";
  const unknown = "Outcome unconfirmed. Resume events before retrying.";
  try {
    const response = await fetch("/review", {
      method: "POST", mode: "same-origin", credentials: "omit", redirect: "error",
      headers: {"Content-Type": "application/json", "X-Simbox-Request": "1"},
      body: JSON.stringify(payload), signal: AbortSignal.timeout(12000)
    });
    const {ok, result, code, type} = await response.json();
    if (generation !== current) return;
    if (!response.ok || ok !== true) {
      if (![400, 403].includes(response.status) || ok !== false || type !== "MeshOperationError") {
        output.textContent = unknown;
        return;
      }
      output.textContent = new Map([
        ["permission_denied", "Permission denied. Check the role credential."],
        ["grant_revoked", "Access revoked or expired."],
        ["invalid_cursor", "Invalid cursor. Resume from zero."],
        ["still_active", "Fork still active. Check events before cleanup."],
        ["unknown_run", "Unknown operation. Ask the operator to check the handoff."],
        ["invalid_request", "Invalid request. Check the handoff with the operator."],
        ["broker_restarting", "Broker restarting. Resume events once it is ready."],
        ["request_mismatch", "Request differs from the approved operation."],
        ["project_mismatch", "Project differs from the approved operation."],
        ["target_mismatch", "Target differs from the approved operation."],
        ["digest_mismatch", "The approved digest does not match."],
        ["unavailable_seed", "Approved seed unavailable."]
      ]).get(code) || unknown;
      return;
    }
    output.textContent = [
      result.request.op_id + " · " + result.request.project_id + " / " + result.request.target_id,
      "Fork: " + result.state, "Cleanup: " + result.cleanup,
      "Cursor: " + result.cursor + (result.gap ? " — history gap, using snapshot" : ""),
      ...result.events.map(e => e.cursor + " " + e.phase + " " + e.state)
    ].join("\n");
    after.value = result.cursor;
  } catch {
    if (generation === current) output.textContent = unknown;
  } finally {
    if (generation === current) actions.disabled = false;
  }
});
</script></html>"""


class _Reviewer(HTTPServer):
    def __init__(self, endpoint: Path, op_id: str) -> None:
        if not endpoint.is_absolute() or not re.fullmatch(r"op-[0-9a-f]{32}", op_id):
            raise ValueError
        self.endpoint = endpoint
        self.op_id = op_id
        super().__init__(("127.0.0.1", 0), _Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.host}"

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Never dump an HTTP request or traceback to the operator terminal.
        pass


def _unique(fields: list[tuple[str, Any]]) -> dict[str, Any]:
    data = dict(fields)
    if len(data) != len(fields):
        raise ValueError
    return data


class _Handler(BaseHTTPRequestHandler):
    server: _Reviewer
    timeout = 5

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send(self, status: int, data: bytes, nonce: str = "") -> None:
        self.close_connection = True
        self.send_response(status)
        self.send_header("Connection", "close")
        self.send_header(
            "Content-Type", "text/html; charset=utf-8" if nonce else "application/json"
        )
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; "
            "connect-src 'self'; "
            + (f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'" if nonce else ""),
        )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self._send(code, json.dumps(failure("invalid_request")).encode())

    def _allowed(self, path: str) -> bool:
        return (
            self.headers.get_all("Host") == [self.server.host]
            and self.requestline.split()[1] == path
            and "Transfer-Encoding" not in self.headers
            and "Content-Encoding" not in self.headers
            and "Expect" not in self.headers
        )

    def do_GET(self) -> None:
        if not self._allowed("/") or "Content-Length" in self.headers:
            self.send_error(404)
            return
        nonce = secrets.token_hex(16)
        self._send(200, _PAGE.replace("NONCE", nonce).encode(), nonce)

    def do_POST(self) -> None:
        if (
            not self._allowed("/review")
            or self.headers.get_all("Origin") != [self.server.origin]
            or self.headers.get_all("X-Simbox-Request") != ["1"]
            or self.headers.get_all("Content-Type") != ["application/json"]
        ):
            self.send_error(403)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch("[1-9][0-9]{0,3}", lengths[0]):
            self.send_error(400)
            return
        size = int(lengths[0])
        if size > 1024:
            self.send_error(413)
            return
        try:
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError
            data = json.loads(raw.decode(), object_pairs_hook=_unique)
            if not isinstance(data, dict):
                raise ValueError
            action = data.get("action")
            fields = {"action", "credential"}
            if action == "events":
                fields.add("after")
            if (
                not isinstance(action, str)
                or action not in HANDOFF_ROLES
                or data.keys() != fields
                or not isinstance(data["credential"], str)
            ):
                raise ValueError
        except (ValueError, RecursionError):
            self.send_error(400)
            return
        reply = exchange(
            self.server.endpoint,
            action,
            self.server.op_id,
            data["credential"],
            data.get("after", 0),
        )
        self._send(200 if reply["ok"] else 403, json.dumps(reply).encode())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--socket", required=True, type=Path)
    parser.add_argument("--op-id", required=True)
    args = parser.parse_args()
    try:
        with _Reviewer(args.socket, args.op_id) as server:
            sys.stdout.write(server.origin + "/\n")
            sys.stdout.flush()
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError):
        sys.stderr.write("Cannot start reviewer. Use an absolute socket path and valid ID.\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Check retained synthetic expense clients against isolated loopback APIs."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

from simbox.core.fs import read_bounded_regular_bytes

FIXTURES = Path(__file__).with_name("clients")
SUPPORTED = {
    "101": "4acf73425a61e5bcd55828c3b047bbde05fe96da6610dd878a2571ad3d304daf",
    "202": "a6115486102b69dd7f8a41b0bd0794fb8c27970ddc2801147f7a2d8101ccb5b9",
}
WORKFLOWS = {"list-expenses": "/expenses", "open-expense": "/expenses/e-coffee"}


@contextmanager
def backend(revision: str) -> Iterator[int]:
    """Serve one immutable seed per build and API revision."""
    if revision not in ("stable", "broken", "fixed"):
        raise ValueError("unknown revision")

    class Handler(BaseHTTPRequestHandler):
        timeout = 2

        def log_message(self, *_: object) -> None:
            pass

        def do_GET(self) -> None:
            item = {"id": "e-coffee", "currency": "EUR", "total": 450}
            if self.path == "/expenses":
                payload = json.dumps([item])
            elif self.path == "/expenses/e-coffee":
                if revision != "broken":
                    item["amount"] = item["total"]
                payload = json.dumps(item)
            else:
                self.send_error(404)
                return
            body = payload.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def observe(port: int, path: str, field: str) -> object:
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", path)
        with connection.getresponse() as response:
            if response.status != 200 or response.length is None or response.length > 4096:
                raise ValueError("invalid response")
            data = json.loads(response.read())
    finally:
        connection.close()
    if path == "/expenses":
        if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
            raise ValueError("invalid list")
        return [row.get("id") for row in data]
    if not isinstance(data, dict):
        raise ValueError("invalid expense")
    return {"id": data.get("id"), "currency": data.get("currency"), field: data.get(field)}


def _outcome(pair: list[dict[str, object]], candidate: str, digest: str) -> str:
    """A missing, duplicate or inconsistent observation cannot establish compatibility."""
    if len(pair) != 2 or any(row.get("role") not in ("baseline", "candidate") for row in pair):
        return "untested"
    roles = {row["role"]: row for row in pair}
    if len(roles) != 2:
        return "untested"
    baseline, proposal = roles["baseline"], roles["candidate"]
    expected = baseline.get("expected")
    if (
        baseline.get("api_revision") != "stable"
        or proposal.get("api_revision") != candidate
        or baseline.get("status") != "passed"
        or expected is None
        or baseline.get("observed") != expected
        or proposal.get("expected") != expected
        or any(row.get("fixture_sha256") != digest for row in pair)
        or "observed" not in proposal
    ):
        return "untested"
    matches = proposal["observed"] == expected
    if proposal.get("status") != ("passed" if matches else "failed"):
        return "untested"
    return "unaffected" if matches else "affected"


def compare(rows: list[dict[str, object]], candidate: str) -> dict[str, dict[str, str]]:
    comparison: dict[str, dict[str, str]] = {}
    for workflow in WORKFLOWS:
        comparison[workflow] = {}
        for build, digest in SUPPORTED.items():
            pair = [
                row for row in rows if row.get("workflow") == workflow and row.get("build") == build
            ]
            comparison[workflow][build] = _outcome(pair, candidate, digest)
    return comparison


class _FixtureError(ValueError):
    """A safe diagnostic containing only a supported build name and a fixed reason."""


def matrix(candidate: str, fixtures: Path = FIXTURES) -> dict[str, object]:
    if candidate not in ("broken", "fixed"):
        raise ValueError("unknown candidate")
    rows: list[dict[str, object]] = []
    for build in SUPPORTED:
        try:
            raw = read_bounded_regular_bytes(fixtures / f"{build}.json", 4096)
        except FileNotFoundError:
            raw = None
        except OSError as exc:
            raise _FixtureError(
                f"Cannot read {build}.json as a regular file up to 4096 bytes"
            ) from exc
        digest = hashlib.sha256(raw).hexdigest() if raw is not None else None
        if digest is not None and digest != SUPPORTED[build]:
            raise _FixtureError(f"Unexpected SHA-256 for {build}.json")
        for role, revision in (("baseline", "stable"), ("candidate", candidate)):
            identity = {
                "build": build,
                "fixture_sha256": digest,
                "role": role,
                "api_revision": revision,
            }
            if raw is None:
                for workflow in WORKFLOWS:
                    rows.append(
                        {
                            **identity,
                            "workflow": workflow,
                            "status": "untested",
                            "reason": "missing-build",
                        }
                    )
                continue
            field = json.loads(raw)["amount_field"]
            with backend(revision) as port:
                for workflow, path in WORKFLOWS.items():
                    expected = (
                        ["e-coffee"]
                        if path == "/expenses"
                        else {"id": "e-coffee", "currency": "EUR", field: 450}
                    )
                    observed = observe(port, path, field)
                    rows.append(
                        {
                            **identity,
                            "workflow": workflow,
                            "expected": expected,
                            "observed": observed,
                            "status": "passed" if observed == expected else "failed",
                        }
                    )
    comparison = compare(rows, candidate)
    return {
        "schema_version": 1,
        "evidence": "synthetic-loopback-http",
        "scope": "service-only",
        "client_kind": "synthetic-contract",
        "comparison": comparison,
        "ok": all(
            outcome == "unaffected" for builds in comparison.values() for outcome in builds.values()
        ),
        "results": rows,
    }


def main(
    argv: list[str] | None = None, *, prog: str | None = None, fixtures: Path = FIXTURES
) -> int:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__)
    parser.add_argument("--candidate", required=True, choices=("broken", "fixed"))
    parser.add_argument("--fixtures", type=Path, default=fixtures)
    args = parser.parse_args(argv)
    try:
        report = matrix(args.candidate, args.fixtures)
    except (OSError, HTTPException, ValueError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, _FixtureError) else "incomplete matrix"
        kind = "ValueError" if isinstance(exc, _FixtureError) else type(exc).__name__
        sys.stdout.write(json.dumps({"ok": False, "type": kind, "error": reason}) + "\n")
        return 2
    sys.stdout.write(json.dumps(report, sort_keys=True) + "\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

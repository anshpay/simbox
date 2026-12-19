"""Compile retained Android sync code and exercise the expense service on Linux."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from http.server import HTTPServer
from pathlib import Path
from threading import Thread

from service import Handler, Store

ROOT = Path(__file__).resolve().parent
BUILDS = {
    "v1": "f2362b9723479929fd3ffae6b52329a011ccfe3f5f47d7efbd4f2df20ce5944a",
    "v2": "641473fbc501473b9434b81e9575d8873a75aef2356a71ecbfa6e7b0c4244ec4",
}
EXPECTED = [{"id": "e-coffee", "description": "coffee", "amount": 4.5, "currency": "EUR"}]


def run(*argv: str) -> str:
    return subprocess.run(
        argv,
        check=True,
        timeout=20,
        stdout=subprocess.PIPE,
        text=True,
        env={**os.environ, "LC_ALL": "C"},
    ).stdout.strip()


def exercise(classes: Path, revision: str) -> list[str]:
    statuses: list[int] = []

    class Api(Handler):
        timeout = 3
        store = Store(classes / revision)
        retry_status = 204 if revision == "broken" else 200

        def send_response(self, code: int, message: str | None = None) -> None:
            statuses.append(code)
            super().send_response(code, message)

    results = []
    with HTTPServer(("127.0.0.1", 0), Api) as server:
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            for expected in (201, Api.retry_status):
                statuses.clear()
                reply = run(
                    "java",
                    "-cp",
                    str(classes),
                    "org.simbox.offlineexpenses.Replay",
                    str(server.server_port),
                )
                if (
                    statuses != [expected]
                    or Api.store.load() != EXPECTED
                    or reply not in ("true", "false")
                ):
                    raise ValueError(f"unexpected service or JVM result for {revision}: {statuses}")
                results.append("pass" if reply == "true" else "fail")
        finally:
            server.shutdown()
            thread.join()
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", choices=("broken", "fixed"), required=True)
    parser.add_argument("--builds", type=Path, default=ROOT)
    args = parser.parse_args()
    home = Path(os.environ.get("SIMBOX_HOME", Path.home() / ".local/share/simbox"))
    home.mkdir(parents=True, exist_ok=True)
    rows = []
    for build, digest in BUILDS.items():
        try:
            source = (args.builds / build / "ExpenseClient.java").read_bytes()
        except FileNotFoundError:
            source = None
        with tempfile.TemporaryDirectory(dir=home) as tmp:
            classes = Path(tmp)
            if source is not None:
                if hashlib.sha256(source).hexdigest() != digest:
                    raise ValueError(f"{build} source digest mismatch")
                client = classes / "ExpenseClient.java"
                client.write_bytes(source)
                run(
                    "javac",
                    "-proc:none",
                    "--release",
                    "8",
                    "-classpath",
                    tmp,
                    "-d",
                    tmp,
                    str(client),
                    str(ROOT / "Replay.java"),
                )
            for revision in ("stable", args.candidate):
                results = exercise(classes, revision) if source is not None else ["untested"] * 2
                for workflow, status in zip(("create", "retry"), results, strict=True):
                    rows.append(
                        {
                            "build": build,
                            "expected_source_sha256": digest,
                            "api": revision,
                            "workflow": workflow,
                            "status": status,
                            "reason": "missing-build" if source is None else None,
                        }
                    )
    print(json.dumps(rows, indent=2))  # noqa: T201
    return int(any(row["status"] != "pass" for row in rows))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(exc, file=sys.stderr)  # noqa: T201
        sys.exit(2)

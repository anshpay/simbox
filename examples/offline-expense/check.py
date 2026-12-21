"""Exercise the offline expense policy against a supplied native Simbox binary."""
# ruff: noqa: PT009, PT027 -- use stdlib unittest without installing pytest.

from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import select
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from typing import Any

import demo
import expense

BINARY: Path
MINIMAL = expense.load_trace(expense.FIXTURES / "minimal.json")


def contents(world: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in world.iterdir()}


class ExpenseContract(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="offline expense ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.env = {**os.environ, "SIMBOX_HOME": str(self.root / "home"), "LC_ALL": "C"}
        self.before = self.root / "before"
        expense.initialize(self.before)
        self.fixed = self.play("fixed")
        self.other = self.root / "other"
        shutil.copytree(self.fixed, self.other)

    def play(self, mode: str, trace: list[str] | None = None) -> Path:
        world = self.root / mode
        shutil.copytree(self.before, world)
        if trace is None:
            trace = expense.load_trace(demo.TRACE)
        expense.run(world, mode, trace)
        return world

    def cli(self, *argv: str | Path, status: int = 0) -> dict[str, Any]:
        return demo.cli(BINARY, self.root, *argv, status=status)

    def verify(self, world: Path, status: int = 0) -> dict[str, Any]:
        return self.cli(
            "verify", "--before", self.before, "--world", world, *demo.POLICY, status=status
        )

    def test_installed_demo(self) -> None:
        result = subprocess.run(
            [sys.executable, "-E", "-s", "-B", demo.__file__, BINARY],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            timeout=240,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        saved = Path(report["directory"])
        self.assertEqual(contents(saved / "before"), contents(self.before))
        self.assertEqual(hashlib.sha256(expense.SPEC.read_bytes()).hexdigest(), expense.PIN)
        sidecar = expense.SPEC.with_suffix(".simspec.sha256")
        self.assertEqual(sidecar.read_text(encoding="ascii").strip(), expense.PIN)
        bad = report["buggy"]
        witness = bad["first_difference"]
        self.assertEqual((witness["kind"], witness["table"]), ("extra_row", "charges"))
        self.assertEqual(
            witness["actual"], {"seq": 2, "op": "travel-42", "expense_id": 42, "cents": 1299}
        )
        self.assertEqual(bad["receipt"]["first_difference"]["kind"], "http_duplicate")
        good = report["fixed"]
        self.assertTrue(good["equivalent"])
        self.assertTrue(good["receipt"]["passed"])
        self.assertEqual(good["receipt"]["seeds_checked"], [0])
        self.assertEqual(good["receipt"]["spec_sha256"], expense.PIN)
        self.assertEqual(good["receipt"]["checkpoint_sha256"], bad["checkpoint_sha256"])
        self.assertNotEqual(good["candidate_sha256"], bad["candidate_sha256"])
        small = report["reduction"]
        self.assertEqual(small["trace"], MINIMAL)
        self.assertEqual(json.loads((saved / "minimal.json").read_bytes()), MINIMAL)
        self.assertEqual(small["failure_id"], bad["receipt"]["failure_id"])
        self.assertEqual(small["failure_id"], report["verification"]["buggy"]["failure_id"])
        self.assertTrue(report["verification"]["fixed"]["passed"])
        self.assertEqual(len(MINIMAL), 5)
        self.assertEqual(small["original_steps"], 8)
        self.assertEqual(
            small["passes"] + small["failures"] + small["other_failures"], 2 * small["probes"]
        )
        self.assertEqual(report["boundary"]["last_good"]["revision"], "baseline")
        self.assertEqual(report["boundary"]["first_bad"]["revision"], "buggy")
        self.assertTrue(self.cli("diff", saved / "baseline", saved / "fixed")["equivalent"])

    def test_removing_any_event_loses_the_duplicate(self) -> None:
        for index, event in enumerate(MINIMAL):
            with self.subTest(remove=event):
                probe = self.root / f"probe-{index}"
                shutil.copytree(self.before, probe)
                expense.run(probe, "buggy", MINIMAL[:index] + MINIMAL[index + 1 :])
                # Even incomplete schedules can violate another invariant.
                failure = self.verify(probe, 1)["first_difference"]
                self.assertEqual(failure["kind"], "json_field_equals")

    def test_commit_precedes_retry(self) -> None:
        lost = self.play("buggy", MINIMAL[:-1])
        with closing(sqlite3.connect(lost / "expenses.sqlite")) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (2,))
            self.assertEqual(db.execute("SELECT * FROM outbox").fetchall(), [(42, "travel-42")])
            self.assertEqual(
                db.execute("SELECT op,cents FROM charges").fetchall(), [("travel-42", 1299)]
            )
        self.assertEqual(json.loads((lost / "client.json").read_bytes())["acknowledged"], [])
        self.assertTrue(self.verify(self.fixed)["passed"])

    def test_formatting_does_not_change_semantics(self) -> None:
        prefs = self.other / "prefs.plist"
        prefs.write_bytes(
            plistlib.dumps(plistlib.loads(prefs.read_bytes()), fmt=plistlib.FMT_BINARY)
        )
        client = self.other / "client.json"
        values = json.loads(client.read_bytes())
        client.write_text(json.dumps(dict(reversed(values.items())), indent=4), encoding="utf-8")
        with closing(sqlite3.connect(self.other / "expenses.sqlite")) as db:
            db.execute("VACUUM")
        self.assertTrue(self.cli("diff", self.fixed, self.other)["equivalent"])
        self.assertNotEqual(
            self.verify(self.other)["world_sha256"], self.verify(self.fixed)["world_sha256"]
        )

    def test_preservation_and_exact_diff_are_distinct(self) -> None:
        prefs = self.other / "prefs.plist"
        prefs.write_bytes(plistlib.dumps({"currency": "USD", "sync": True, "theme": "dark"}))
        self.assertTrue(self.verify(self.other)["passed"])
        diff = self.cli("diff", self.fixed, self.other, status=1)
        self.assertEqual(diff["first_difference"]["pointer"], "/theme")
        prefs.write_bytes(plistlib.dumps({"currency": "USD", "sync": False}))
        self.assertEqual(self.verify(self.other, 1)["first_difference"]["pointer"], "/sync")

    def test_same_balance_does_not_excuse_an_extra_charge(self) -> None:
        with closing(sqlite3.connect(self.other / "expenses.sqlite")) as db:
            db.executescript("""
                INSERT INTO charges VALUES(2,'travel-42',42,1299);
                INSERT INTO charges VALUES(3,'refund-42',42,-1299);
            """)
            self.assertEqual(db.execute("SELECT SUM(cents) FROM charges").fetchone(), (1299,))
        self.assertEqual(self.verify(self.other, 1)["first_difference"]["kind"], "sqlite_row_count")

    def test_migration_must_preserve_the_queued_purchase(self) -> None:
        with closing(sqlite3.connect(self.other / "expenses.sqlite")) as db:
            db.execute("PRAGMA user_version = 1")
        diff = self.cli("diff", self.fixed, self.other, status=1)
        self.assertEqual(diff["first_difference"]["kind"], "user_version_changed")
        with closing(sqlite3.connect(self.other / "expenses.sqlite")) as db, db:
            db.execute("PRAGMA user_version = 2")
            db.execute("DELETE FROM expenses WHERE id=42")
        d = self.verify(self.other, 1)["first_difference"]
        self.assertEqual((d["kind"], d["key"]), ("missing_row", {"id": 42}))

    def test_numeric_type_and_convergence(self) -> None:
        (self.other / "client.json").write_bytes(
            b'{"acknowledged":["travel-42"],"total_cents":1299.0}'
        )
        self.assertTrue(self.verify(self.other)["passed"])
        (self.other / "client.json").write_bytes(
            b'{"acknowledged":["travel-42"],"total_cents":"1299"}'
        )
        d = self.verify(self.other, 1)["first_difference"]
        self.assertEqual(d["pointer"], "/total_cents")
        (self.other / "client.json").write_bytes((self.fixed / "client.json").read_bytes())
        (self.other / "server.json").write_bytes(b'{"acknowledged":[],"total_cents":1299}')
        self.assertEqual(self.verify(self.other, 1)["first_difference"]["kind"], "world_diverged")

    def test_transcript_is_required_and_ordered(self) -> None:
        wire = self.other / "wire.http.json"
        rows = json.loads(wire.read_bytes())
        wire.unlink()
        self.assertEqual(self.verify(self.other, 1)["first_difference"]["kind"], "missing_file")
        for changed in ([], rows[::-1], [rows[0], {**rows[1], "idempotency_key": "different"}]):
            with self.subTest(changed=changed):
                wire.write_text(json.dumps(changed), encoding="utf-8")
                self.assertEqual(
                    self.verify(self.other, 1)["first_difference"]["kind"], "json_field_equals"
                )
                if changed:
                    self.assertEqual(
                        self.cli("diff", self.fixed, self.other, status=1)["first_difference"][
                            "kind"
                        ],
                        "http_changed",
                    )
        rows[0]["acknowledged"] = True
        wire.write_text(json.dumps(rows), encoding="utf-8")
        change = self.cli("diff", self.fixed, self.other, status=1)["first_difference"]
        self.assertEqual((change["kind"], change["pointer"]), ("http_changed", "/0/acknowledged"))
        self.assertEqual(
            self.verify(self.other, 1)["first_difference"]["kind"], "json_field_equals"
        )

    def test_unsafe_paths_and_damaged_queue_are_rejected_before_migration(self) -> None:
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, "regular trace"):
            expense.load_trace(fifo)
        link = self.root / "trace"
        link.symlink_to(demo.TRACE)
        with self.assertRaises(OSError):
            expense.load_trace(link)
        path = self.before / "expenses.sqlite"
        saved = contents(self.before)
        alias = self.root / "alias"
        os.link(path, alias)
        with self.assertRaisesRegex(ValueError, "private fixture"):
            expense.run(self.before, "fixed", MINIMAL)
        alias.unlink()
        self.assertEqual(contents(self.before), saved)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("DELETE FROM outbox")
        damaged = contents(self.before)
        with self.assertRaisesRegex(ValueError, "queued travel-42"):
            expense.run(self.before, "fixed", MINIMAL)
        self.assertEqual(contents(self.before), damaged)

    def test_trace_validation_precedes_mutation(self) -> None:
        original = contents(self.before)
        malformed = self.root / "invalid.json"
        for raw in (
            b"{}",
            b'["migrate", "reconnect", "wrong"]',
            b"[" * 1500 + b"]" * 1500,
            b"\xff",
            b'[["sync"]]',
            b'["unknown"]',
            b"[]" + b" " * 4095,
            json.dumps(["sync"] * 65).encode(),
        ):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                expense.read_trace(io.BytesIO(raw))
            malformed.write_bytes(raw)
            run = subprocess.run(
                [*demo.APP, "buggy", malformed],
                cwd=self.before,
                env=self.env,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(run.returncode, 2, run.stderr)
            self.assertEqual(run.stdout, b"")
            error = json.loads(run.stderr)
            self.assertIs(error["ok"], False)
            self.assertIn(error["type"], {"ValueError", "UnicodeDecodeError", "JSONDecodeError"})
            self.assertTrue(error["error"])
            self.assertEqual(original, contents(self.before))
        replay = subprocess.run(
            [*demo.APP, "replay", BINARY],
            cwd=self.before,
            env=self.env,
            input=b'["migrate",',
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(replay.returncode, 2, replay.stderr)
        self.assertEqual(replay.stdout, b"")
        self.assertEqual(json.loads(replay.stderr)["type"], "JSONDecodeError")
        self.assertEqual(original, contents(self.before))
        with self.assertRaises(ValueError):
            expense.run(self.before, "buggy", ["migrate", "wrong"])
        self.assertEqual(original, contents(self.before))
        with self.assertRaises(FileExistsError):
            expense.initialize(self.before)
        with self.assertRaises(ValueError):
            expense.run(self.fixed, "buggy", MINIMAL)
        self.assertTrue(self.verify(self.fixed)["passed"])

    def test_bad_inputs_are_errors(self) -> None:
        before = contents(self.before)
        fixed = contents(self.fixed)
        for name, payload in (
            ("client.json", rb'{"a":1,"\u0061":2}'),
            ("prefs.plist", b"not a plist"),
            ("wire.http.json", b'[{"method":"POST","path":"/expenses","status":999}]'),
            ("expenses.sqlite", b"invalid database"),
        ):
            with self.subTest(name=name):
                path = self.other / name
                path.write_bytes(payload)
                damaged = contents(self.other)
                error = self.verify(self.other, 2)
                self.assertFalse(error["ok"])
                self.assertTrue(error["error"])
                self.assertEqual(contents(self.other), damaged)
                path.write_bytes((self.fixed / name).read_bytes())
        changed = self.root / "tampered.simspec"
        changed.write_bytes(expense.SPEC.read_bytes() + b"\n")
        error = self.cli(
            "verify",
            "--world",
            self.fixed,
            "--before",
            self.before,
            "--spec",
            changed,
            "--spec-sha256",
            expense.PIN,
            status=2,
        )
        self.assertIn("mismatch", error["error"])
        self.assertEqual(contents(self.before), before)
        self.assertEqual(contents(self.fixed), fixed)

    def test_mcp_clock_and_verification(self) -> None:
        calls = [
            (
                "simbox_verify",
                dict(
                    world="fixed", before="before", spec=str(expense.SPEC), spec_sha256=expense.PIN
                ),
            ),
            ("fault_arm", dict(upstream="127.0.0.1:1", epoch_ms=10)),
            ("clock_advance", dict(expected_ms=10, millis=5)),
            ("clock_advance", dict(expected_ms=10, millis=50)),
            ("clock_advance", dict(expected_ms=15, millis="1")),
            ("clock_advance", dict(expected_ms=15, millis=1)),
            ("fault_stop", {}),
        ]
        messages = [
            dict(jsonrpc="2.0", method="initialize", id=0, params={}),
            dict(jsonrpc="2.0", method="notifications/initialized"),
            *(
                dict(
                    jsonrpc="2.0", method="tools/call", id=i, params=dict(name=name, arguments=args)
                )
                for i, (name, args) in enumerate(calls, 1)
            ),
        ]
        original = contents(self.fixed)
        # A malformed frame between calls must not consume the following request.
        lines = [(json.dumps(message), "id" in message) for message in messages]
        lines.insert(-2, ('{"jsonrpc":', True))
        replies = []
        with subprocess.Popen(
            [BINARY, "mcp"],
            cwd=self.root,
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            try:
                if proc.stdin is None or proc.stdout is None:
                    self.fail("missing MCP pipes")
                for line, expect_reply in lines:
                    proc.stdin.write((line + "\n").encode())
                    proc.stdin.flush()
                    if expect_reply:
                        self.assertTrue(select.select([proc.stdout], [], [], 15)[0])
                        replies.append(json.loads(proc.stdout.readline()))
                extra, stderr = proc.communicate(timeout=15)
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(extra, b"")
                self.assertNotIn(b"panicked", stderr)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.assertEqual(contents(self.fixed), original)
        self.assertEqual([r["id"] for r in replies], [0, 1, 2, 3, 4, 5, None, 6, 7])
        self.assertEqual(replies[5]["error"]["code"], -32602)
        self.assertEqual(replies[6]["error"]["code"], -32700)
        outcomes = [r["result"] for r in replies[1:] if "result" in r]
        self.assertEqual(
            [r["isError"] for r in outcomes], [False, False, False, True, False, False]
        )
        data = [r["structuredContent"] for r in outcomes]
        self.assertEqual(data[0], self.verify(self.fixed))
        self.assertEqual(data[3]["error"], "stale clock value")
        self.assertEqual((data[2]["epoch_ms"], data[4]["epoch_ms"]), (15, 16))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: check.py PATH_TO_SIMBOX [unittest options]")
    BINARY = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main(verbosity=2)

#!/usr/bin/env bash
# Run against exactly the installed executable, independent of the checkout.
set -euo pipefail
case "${1:-}" in
  /*) test -x "$1" ;;
  *) echo "Expected an absolute path to the installed simbox executable" >&2; exit 2 ;;
esac
exec python3 -I - "$1" "${BASH_SOURCE[0]}" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import shutil
import select
import sqlite3
import subprocess
import sys
import tempfile

binary = sys.argv[1]
repo = Path(sys.argv[2]).resolve().parents[3]
tmp = tempfile.TemporaryDirectory(prefix="simbox release ")
root = Path(tmp.name).resolve()
os.chdir(root)
os.environ["SIMBOX_HOME"] = str(root / "scratch")
os.environ["LC_ALL"] = "C"


def diagnose_snapshot():
    # Separate store setup and directory capture from file-copy failures.
    # Never retry publication into a store with an uncertain outcome.
    store = root / "scratch" / "worlds"
    paths = (store.parent, store, store / "snapshots", store / "forks")
    print("Snapshot directories present:", [p.name for p in paths if p.is_dir()], file=sys.stderr)
    with tempfile.TemporaryDirectory(dir=root) as probe:
        empty = Path(probe) / "empty"
        empty.mkdir()
        result = subprocess.run(
            [binary, "snap", empty, "--json"], capture_output=True, timeout=10,
            env={**os.environ, "SIMBOX_HOME": str(Path(probe) / "store")},
        )
        print("Empty snapshot control:", result.returncode, result.stdout, file=sys.stderr)


def cli(*args, status=0):
    run = subprocess.run([binary, *args, "--json"], capture_output=True, timeout=60)
    if run.returncode != status and args[0] == "snap":
        try:
            diagnose_snapshot()
        except (OSError, subprocess.TimeoutExpired) as error:
            print("Snapshot diagnostics failed:", error, file=sys.stderr)
    assert run.returncode == status, (args, run.returncode, run.stdout, run.stderr)
    return json.loads(run.stdout)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def closed_pipe():
    reader, writer = os.pipe()
    os.close(reader)
    return os.fdopen(writer, "wb")


def check_output_contracts():
    # The mixed wheel must accept the same root options as its Python module.
    bindir = Path(binary).resolve().parent
    wheel = bindir.name == "bin" and (bindir.parent / "pyvenv.cfg").is_file()
    cases = [[], ["--help"], ["--version"]]
    if wheel:
        cases.extend([["-v", "--version"], ["--debug", "--help"]])
    full = Path("/dev/full")
    for args in cases:
        normal = subprocess.run([binary, *args], capture_output=True, timeout=10, check=True)
        assert normal.stdout and not normal.stderr, (args, normal)
        if wheel:
            module = subprocess.run(
                [bindir / "python", "-I", "-m", "simbox", *args],
                capture_output=True, timeout=10, check=True,
            )
            assert normal.stdout == module.stdout, args
        with closed_pipe() as pipe:
            run = subprocess.run([binary, *args], stdout=pipe, stderr=subprocess.PIPE, timeout=10)
        assert run.returncode == 141 and not run.stderr, (args, run)
        if full.is_char_device():
            with full.open("wb") as sink:
                run = subprocess.run([binary, *args], stdout=sink, stderr=subprocess.PIPE, timeout=10)
            assert run.returncode == 1 and len(run.stderr.splitlines()) == 1, (args, run)
            assert run.stderr.startswith(b"error: ") and b"No space left on device" in run.stderr, run

    # Diagnostic failures must preserve the outcome, including semantic failures.
    Path("empty").mkdir()
    Path("changed").mkdir()
    Path("changed/extra").touch()
    for args, code in [(["diff", "empty", "empty"], 0), (["diff", "empty", "changed"], 1),
                       (["snap", "missing"], 2)]:
        normal = subprocess.run([binary, *args], capture_output=True, timeout=10)
        assert normal.returncode == code and normal.stderr and not normal.stdout, normal
        with closed_pipe() as pipe:
            run = subprocess.run([binary, *args], stdout=subprocess.PIPE, stderr=pipe, timeout=10)
        assert run.returncode == code and not run.stdout, (args, run)
        if full.is_char_device():
            with full.open("wb") as sink:
                run = subprocess.run([binary, *args], stdout=subprocess.PIPE, stderr=sink, timeout=10)
            assert run.returncode == code and not run.stdout, (args, run)


check_output_contracts()
start = root / "before"
start.mkdir()
db = start / "expenses.sqlite"
with sqlite3.connect(db) as conn:
    conn.execute("CREATE TABLE expenses(id INTEGER PRIMARY KEY, state TEXT, cents INTEGER)")
    conn.executemany("INSERT INTO expenses VALUES(?, ?, ?)", [(1, "paid", 90), (42, "pending", 123)])
conn.close()
original = sha(db)
snap = cli("snap", start, "--epoch-ms", "17")
fork = cli("fork", snap["digest"], "--label", "retry")
control = cli("fork", snap["digest"], "--label", "control")
assert control["epoch_ms"] == fork["epoch_ms"] == 17
fork_dir = Path(fork["path"])
assert cli("diff", start, fork_dir)["equivalent"]
assert cli("fork", snap["digest"], "--label", "retry", status=2)["ok"] is False

upgrade = root / "upgrade.py"
upgrade.write_text("""
import json, os, sqlite3, sys
assert os.environ["SIMBOX_SEED"] == "91"
with sqlite3.connect("expenses.sqlite") as c:
    c.execute("ALTER TABLE expenses ADD COLUMN memo TEXT")
    if sys.argv[1] == "broken":
        c.execute("DELETE FROM expenses WHERE state = 'pending'")
    if sys.argv[1] == "fixed":
        c.execute("UPDATE expenses SET memo = NULL WHERE state = 'pending'")
with open("settings.json", "w") as f:
    json.dump({"seed": int(os.environ["SIMBOX_SEED"]), "migrated": True}, f)
""")
spec = root / "expense.simspec"
spec.write_text("""version = 1
[[invariants]]
kind = "sqlite_rows_preserved"
path = "expenses.sqlite"
table = "expenses"

[[invariants]]
kind = "sqlite_query_assert"
path = "expenses.sqlite"
query = "SELECT count(*) FROM expenses WHERE id=42 AND state='pending'"
op = "=="
expected = 1
""")
pin = sha(spec)
Path(str(spec)+".sha256").write_text(pin)
cmd = [sys.executable, "-I", str(upgrade)]
base = ["equiv", "--from", start, "--spec", spec, "--seed", "91", "--old", *cmd, "baseline", "--new", *cmd]
broken = cli(*base, "broken", status=1)
d = broken["first_difference"]
assert not broken["equivalent"] and not broken["receipt"]["passed"]
assert d["kind"] == "missing_row" and d["key"] == {"id": 42} and d["table"] == "expenses", d
assert d["expected"]["state"] == "pending" and d["expected"]["cents"] == 123
assert sha(db) == original and not (start / "settings.json").exists()
fixed = cli(*base, "fixed")
receipt = fixed["receipt"]
assert fixed["equivalent"] and receipt["passed"] and receipt["seeds_checked"] == [91]
assert receipt["spec_sha256"] == pin and receipt["first_difference"] is None
assert receipt["candidate_sha256"] != broken["candidate_sha256"]
assert len(receipt["world_sha256"]) == 64

history = []
for mode in ("fixed", "broken"):
    dest = root / mode
    shutil.copytree(start, dest)
    subprocess.run([*cmd, mode], cwd=dest, env=dict(os.environ, SIMBOX_SEED="91"), check=True, timeout=10)
    result = cli("verify", "--world", dest, "--before", start, "--spec", spec, status=int(mode=="broken"))
    assert result["passed"] == (mode=="fixed") and result["spec_sha256"] == pin
    if mode=="broken":
        assert result["first_difference"]["key"] == {"id":42}
        # Equal outputs can still violate the pin. Preserve verify's failure ID.
        both = cli("equiv", "--from", start, "--spec", spec, "--seed", "91",
                   "--old", *cmd, mode, "--new", *cmd, mode, status=1)
        assert not both["equivalent"] and both["failure_id"] == result["failure_id"]
        assert both["first_difference"] == result["first_difference"]
    history.append(dict(revision=mode, world=mode, artifact_sha256=result["world_sha256"]))
Path("history.json").write_text(json.dumps(dict(checkpoint="before", checkpoint_sha256=receipt["checkpoint_sha256"],
                                             spec_sha256=pin, revisions=history)))
boundary = cli("bisect", "--spec", spec, "--history", "history.json")
assert boundary["verdict"] == "Exact" and boundary["first_bad"]["revision"] == "broken"
spec.write_text(spec.read_text().replace("expected = 1", "expected = 0"))
assert "mismatch" in cli("verify", "--world", "broken", "--spec", spec, status=2)["error"]
spec.write_text(spec.read_text().replace("expected = 0", "expected = 1"))

replay = root / "replay.py"
replay.write_text("""
import json, sqlite3, sys
steps = json.load(sys.stdin)
with sqlite3.connect("pending.db") as c:
    c.execute("CREATE TABLE expenses(id INTEGER PRIMARY KEY, pending INTEGER)")
    offline = False
    for step in steps:
        if step == "offline":
            offline = True
        elif step == "enqueue":
            c.execute("INSERT INTO expenses VALUES(42, ?)", (offline,))
        elif step == "upgrade":
            cur = c.execute("DELETE FROM expenses WHERE pending=1")
            if cur.rowcount:
                print(json.dumps({"failure_id": "expenses:42:missing"}))
                sys.exit(1)
""")
steps = ["open", "refresh", "read", "offline", "scroll", "enqueue", "sleep", "tick", "back", "upgrade", "save", "close"]
Path("trace.json").write_text(json.dumps(steps))
small = cli("shrink", "--trace", "trace.json", "--retries", "2", "--cmd", sys.executable, "-I", replay)
assert small["failure_id"] == "expenses:42:missing" and small["trace"] == ["offline","enqueue","upgrade"], small
assert small["original_steps"] == 12 and small["passes"] + small["failures"] == 2 * small["probes"]

# Exercise lost acknowledgments on a real TCP connection. The backend records
# commits separately from the response status visible to a retrying client.
refund_spec = root / "refund.simspec"
refund_spec.write_text("""version = 1
[[invariants]]
kind = "http_at_most_once"
path = "wire.jsonl"
endpoint = "/refunds"

[[invariants]]
kind = "sqlite_query_assert"
path = "refunds.db"
query = "SELECT count(*) FROM refunds WHERE op_id='refund-42'"
op = "<="
expected = 1
""")


upload = root / "upload.py"
upload.write_text(r"""
import json, os, socket, sqlite3, subprocess, sys
from pathlib import Path
from threading import Thread
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer

world = Path.cwd()
binary, mode = sys.argv[1:3]
replaying = mode == "broken" and len(sys.argv) > 3
events = json.load(sys.stdin) if replaying else ["drop_after_commit", "upload", "retry"]

def post(endpoint, *, expect_continue=False, media=b"application/json"):
    host, port = endpoint.rsplit(":", 1)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(3)
        conn.connect((host, int(port)))
        headers = (b'POST /refunds HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n'
                   b'Content-Type: ' + media + b'\r\nIdempotency-Key: refund-42\r\n'
                   b'Content-Length: 13\r\n')
        # A 100-continue client withholds the body until the interim reply.
        conn.sendall(headers + (b'Expect: 100-continue\r\n\r\n' if expect_continue
                                else b'\r\n{"amount":42}'))
        response = bytearray()
        while True:
            try:
                block = conn.recv(4096)
            except ConnectionResetError:
                break
            if not block:
                break
            response.extend(block)
            assert len(response) <= 16384
        return bytes(response)


def count():
    with sqlite3.connect("refunds.db") as db:
        n = db.execute("SELECT count(*) FROM refunds").fetchone()[0]
    db.close()
    return n


def expect_loss(proxy):
    assert post(proxy) == b""
    assert count() == 1


def expect_fired(timeline):
    assert timeline[1]["event"]["Response"]["status"] == 201, timeline
    assert timeline[2]["event"] == {"Fault":"DropAfterCommit"}, timeline
    assert timeline[1]["request_id"] == timeline[2]["request_id"]
    assert timeline[1]["unix_ms"] == 42


if mode == "client":
    proxy = os.environ["SIMBOX_PROXY"]
    expect_loss(proxy)
    if "retry" in sys.argv[3:]:
        assert post(proxy).startswith(b"HTTP/1.1 201")
    sys.exit(0)


if mode == "probe":
    if "literal" in sys.argv:
        assert sys.argv[3:] == ["literal", "--count", "9", "--method=PATCH"]
    post(os.environ["SIMBOX_PROXY"])
    sys.exit(0)


def option_trial(upstream):
    client = ["--cmd", sys.executable, "-I", __file__, binary, "probe"]
    options = ["--upstream", upstream, "--seed=91", "--epoch-ms", "42",
               "--fault=drop_after_commit"]
    def run(args, expected):
        result = subprocess.run([binary, "--json", "chaos", *args], capture_output=True, timeout=10)
        assert result.returncode == expected, (args, result.stdout, result.stderr)
        return json.loads(result.stdout)
    # One POST is insufficient for two drops, regardless of argument order.
    for flags, drops in [(["--count", "2"], 1), (["--method=PUT"], 0),
                         (["--path-prefix", "/cart"], 0)]:
        before = run([*options, *flags, *client], 1)
        after = run([*options, *client, *flags], 1)
        assert before == after and after["drops"] == drops and after["exit_code"] == 0
    literal = [*client, "literal", "--cmd=--count", "--cmd=9", "--cmd=--method=PATCH"]
    ok = run([*literal, *options], 0)
    assert ok["passed"] and ok["drops"] == 1 and ok["seed"] == 91
    expect_fired(ok["events"])
    assert not run(["--upstream", upstream, *client, "--fault", "invalid"], 2)["ok"]
    assert count() == 7


def rpc(proc, ident, method, **params):
    message = dict(jsonrpc="2.0",method=method,params=params)
    if ident is not None:
        message["id"] = ident
    print(json.dumps(message), file=proc.stdin, flush=True)
    if ident is None:
        return
    reply = json.loads(proc.stdout.readline())
    assert reply["id"] == ident and "error" not in reply, reply
    return reply["result"]


def agent_trial(server, upstream):
    with subprocess.Popen([binary,"mcp"],text=True,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
        try:
            rpc(proc,0,"initialize",protocolVersion="2025-06-18")
            rpc(proc,None,"notifications/initialized")
            def tool(ident, name, **args):
                result = rpc(proc,ident,"tools/call",name=name,arguments=args)
                assert not result["isError"], result
                return result["structuredContent"]
            proxy = tool(1,"fault_arm",upstream=upstream,seed=91,epoch_ms=17,path_prefix="/refunds")["proxy"]
            assert tool(2,"clock_advance",expected_ms=17,millis=25)["epoch_ms"] == 42
            assert post(proxy, expect_continue=True) == b"" and count() == 0
            rejected = tool(3,"fault_events",cursor=0)["events"][-1]
            assert rejected["event"] == "Failed"
            expect_loss(proxy)
            expect_fired(tool(4,"fault_events",cursor=rejected["cursor"])["events"])
            server.shutdown()
            server.server_close()
            offline = tool(5,"fault_replay")
            # Identical bytes with an opaque media type cannot consume a JSON record.
            assert post(offline["proxy"], media=b"application/octet-stream") == b""
            assert offline["replay"] and post(offline["proxy"]).startswith(b"HTTP/1.1 201")
            assert tool(6,"fault_events")["events"][-1]["event"]["Response"]["replay"]
            assert count() == 1
            assert tool(7,"fault_stop")["stopped"]
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)


class Refunds(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 3
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        key = self.headers["Idempotency-Key"]
        with sqlite3.connect(self.server.db) as db:
            if mode in ("fixed", "mcp"):
                cursor = db.execute("INSERT INTO refunds SELECT ? WHERE NOT EXISTS (SELECT 1 FROM refunds WHERE op_id=?)", (key,key))
            elif mode == "legacy":
                db.execute("BEGIN IMMEDIATE")
                existing = db.execute("SELECT 1 FROM refunds WHERE op_id=?", (key,)).fetchone()
                cursor = None if existing else db.execute("INSERT INTO refunds VALUES (?)", (key,))
            else:
                cursor = db.execute("INSERT INTO refunds VALUES (?)", (key,))
        db.close()
        row = dict(method="POST", path=self.path, status=201, idempotency_key=key,
                   body=body, committed=cursor is not None and cursor.rowcount == 1)
        with self.server.wire.open("a") as stream:
            print(json.dumps(row), file=stream)
        if self.headers.get("X-Simbox-Virtual-Time-Ms"):
            assert self.headers["X-Simbox-Virtual-Time-Ms"] == "42"
        self.send_response_only(201)
        self.send_header("Content-Length","0")
        self.end_headers()


# HTTPServer.server_bind calls getfqdn even for numeric loopback addresses.
# The handler needs only a TCP listener. Keep DNS out of every replay.
with TCPServer(("127.0.0.1", 0), Refunds) as server:
    server.db = world / "refunds.db"
    server.wire = world / "wire.jsonl"
    server.wire.touch()
    with sqlite3.connect(server.db) as db_conn:
        db_conn.execute("CREATE TABLE refunds(op_id TEXT)")
    db_conn.close()
    thread = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        upstream = "%s:%d" % server.server_address
        if mode == "options":
            option_trial(upstream)
        elif mode == "mcp":
            agent_trial(server, upstream)
        elif "upload" in events:
            where = events.index("upload")
            if "drop_after_commit" in events[:where]:
                chaos = subprocess.run(
                    [binary,"chaos","--json","--upstream",upstream,"--path-prefix","/refunds",
                     "--seed","91","--epoch-ms","42","--fault","drop_after_commit",
                     "--cmd",sys.executable,"-I",__file__,binary,"client",*events[where+1:]],
                    capture_output=True,timeout=10,check=True)
                evidence = json.loads(chaos.stdout)
                assert evidence["passed"] and evidence["drops"] == 1
                expect_fired(evidence["events"])
            else:
                assert post(upstream).startswith(b"HTTP/1.1 201")
    finally:
        server.shutdown()
        thread.join(3)
if replaying:
    result = subprocess.run([binary, "verify", "--spec", sys.argv[3], "--spec-sha256",
                             sys.argv[4], "--world", ".", "--json"], timeout=5)
    sys.exit(result.returncode)
if mode != "options":
    assert count() == (2 if mode == "broken" else 1)
""")
upload_cmd = [sys.executable, "-I", str(upload), binary]
for scenario in ("mcp", "options"):
    scenario_dir = root / scenario
    scenario_dir.mkdir()
    subprocess.run([*upload_cmd, scenario], cwd=scenario_dir, timeout=15, check=True)
compare = ["equiv", "--from", fork_dir, "--spec", refund_spec, "--spec-sha256", sha(refund_spec),
           "--seed", "91", "--old", *upload_cmd, "legacy", "--new", *upload_cmd]
duplicate = cli(*compare, "broken", status=1)
assert duplicate["first_difference"]["kind"] == "extra_row", duplicate
assert duplicate["first_difference"]["key"] == {"rowid":2}
assert duplicate["receipt"]["first_difference"]["kind"] == "http_duplicate"
dedup = cli(*compare, "fixed")
assert dedup["equivalent"] and dedup["receipt"]["passed"]
events = ["open","drop_after_commit","tick","upload","back","retry","close"]
Path("faults.json").write_text(json.dumps(events))
minimal = cli("shrink", "--trace", "faults.json", "--cmd", *upload_cmd, "broken", refund_spec, sha(refund_spec))
assert minimal["trace"] == ["drop_after_commit","upload","retry"], minimal
assert minimal["failure_id"] == duplicate["receipt"]["failure_id"]
print(json.dumps({"seed":duplicate["seed"], "failure_id":minimal["failure_id"],
                  "trace":minimal["trace"]}, sort_keys=True))
for protected in (False, True):
    world = Path(control["path"]) if protected else fork_dir
    subprocess.run([*upload_cmd, "fixed" if protected else "broken"], cwd=world, timeout=10, check=True)
    result = cli("verify", "--spec", refund_spec, "--spec-sha256", sha(refund_spec),
                 "--world", world, status=int(not protected))
    assert result["passed"] == protected
    if not protected:
        assert result["first_difference"]["kind"] == "http_duplicate"
    assert len((world / "wire.jsonl").read_text().splitlines()) == 2
assert sha(db) == original and not (start / "refunds.db").exists()
assert cli("snap", start, "--epoch-ms", "17")["digest"] == snap["digest"]
print("Live proxy and offline replay passed. Lost HTTP acknowledgement reproduced, duplicate commit detected, idempotent retry passed")

def request(method, **params):
    return dict(jsonrpc="2.0", method=method, params=params)

requests = [
    dict(request("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name":"test","version":"1"}), id=0),
    request("notifications/initialized"),
    dict(request("tools/list"), id=1),
    dict(request("tools/call", name="simbox_diff", arguments={"world_a":"fixed","world_b":"broken"}), id="d"),
    dict(request("tools/call", name="simbox_verify", arguments={"spec":str(spec),"before":"before","world":"fixed"}), id=3),
    dict(request("tools/call", name="simbox_equiv", arguments={"from":"before","old":[*cmd,"baseline"],"new":[*cmd,"broken"],"seed":91}), id=4),
    dict(request("tools/call", name="simbox_bisect", arguments={"spec":str(spec),"history":"history.json"}), id=5),
    dict(request("tools/call", name="simbox_discover"), id=6),
    dict(request("tools/call", name="simbox_shrink", arguments={"trace":"trace.json","cmd":[sys.executable,"-I",str(replay)]}), id=7),
    dict(request("tools/call", name="world_snap", arguments={"world":str(start),"epoch_ms":17}), id=8),
    dict(request("tools/call", name="world_fork", arguments={"digest":snap["digest"],"label":"agent-fork"}), id=9),
]
# Explicit discovery must remain usable without SDKs or access to the host inventory.
offline = {"HOME":str(root), "SIMBOX_HOME":os.environ["SIMBOX_HOME"],
           "PATH":str(root / "no-tools"), "LC_ALL":"C", "SIMBOX_FORCE_COPY":"1"}
answers = []
with subprocess.Popen([binary,"mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=offline) as proc:
    try:
        for message in requests:
            print(json.dumps(message), file=proc.stdin, flush=True)
            if "id" in message:
                assert select.select([proc.stdout], [], [], 60)[0], message["id"]
                answers.append(json.loads(proc.stdout.readline()))
        assert proc.communicate(timeout=60)[0] == "" and proc.returncode == 0
    finally:
        if proc.poll() is None:
            proc.kill()
assert [r["id"] for r in answers] == [0,1,"d",3,4,5,6,7,8,9], answers
assert answers[0]["result"]["protocolVersion"] == "2025-06-18"
assert len(answers[1]["result"]["tools"]) >= 6
results = [r["result"]["structuredContent"] for r in answers[2:]]
assert results[0]["first_difference"] == d and results[1]["passed"] and results[2]["first_difference"] == d
assert results[3]["verdict"] == "Exact" and "simbox_verify" in results[4]["tools"]
assert len(results[4]["drivers"]) == 3 and not any(d["node"]["ready"] for d in results[4]["drivers"])
assert results[7]["copy_strategy"] == "copy" and results[7]["copy_stats"]["reflink_files"] == 0
assert results[5]["trace"] == small["trace"]
assert results[6]["digest"] == results[7]["parent_digest"] == snap["digest"]
assert cli("diff", start, results[7]["path"])["equivalent"]
starter = cli("init-spec")
assert cli("verify", "--world", starter["world"], "--spec", starter["spec"])["passed"]
assert not cli("init-spec", status=2)["ok"]
print("SQLite migration caught pending expense 42, fixed receipt verified, 12 → 3 steps, Tier 0 MCP checks passed")

# Run the checked-in app from outside the checkout with the exact executable
# under test. v2-smoke invokes us for both the standalone and the upgraded CLI.
example = repo / "examples" / "offline-expense"
subprocess.run([sys.executable, "-E", "-s", "-B", example / "check.py", binary],
               check=True, timeout=300)

# At packaging time the standalone artifact and its wheel share target/native.
# Reproduce in a second environment that has never contained the legacy CLI.
artifacts = repo / "target" / "native"
if Path(binary).parent.resolve() == artifacts:
    wheel, = artifacts.glob("simbox-*.whl")
    fresh = root / "fresh"
    subprocess.run([sys.executable, "-I", "-m", "venv", fresh], check=True, timeout=60)
    python = fresh / "bin" / "python"
    subprocess.run([python, "-I", "-m", "pip", "--isolated", "install", "--no-index",
                    "--no-deps", wheel], check=True, timeout=60)
    subprocess.run([python, "-E", "-s", "-B", example / "demo.py", fresh / "bin" / "simbox"],
                   check=True, timeout=240)
    print("Offline expense replay passed on a fresh wheel install")
os.chdir("/")
tmp.cleanup()
PY

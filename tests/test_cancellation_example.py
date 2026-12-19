"""Black-box contracts for the installed synthetic cancellation example."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from http.client import RemoteDisconnected
from pathlib import Path

import pytest

from simbox.core.fs import atomic_write_json
from simbox.examples.cancellation.backend import OPERATION, REFUND, Session, read, service
from simbox.examples.cancellation.scenario import Client, prepare
from simbox.fabric.state_fork import fork_simstate
from simbox.paths import SimboxPaths


def run(home: Path, *args: str, code: int = 0) -> dict:
    home = home / "cancellation"
    result = subprocess.run(
        [sys.executable, "-m", "simbox.examples.cancellation", *args],
        env={
            **os.environ,
            "LC_ALL": "C",
            "SIMBOX_HOME": str(home),
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        },
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == code, result
    assert not result.stderr
    assert list(home.iterdir()) == []
    return json.loads(result.stdout)


def test_cancellation_comparison(tmp_path: Path) -> None:
    report = run(tmp_path)
    assert report["ok"] is True
    assert report["scope"] == "synthetic-loopback"
    broken, fixed = report["branches"]
    assert broken["status"] == "fail"
    assert fixed["status"] == "pass"
    assert broken["checkpoint_sha256"] == fixed["checkpoint_sha256"]
    assert broken["first_difference"] == {
        "actor": "driver",
        "field": "status",
        "actual": "assigned",
        "expected": "cancelled",
    }
    assert fixed["first_difference"] is None
    for branch in (broken, fixed):
        assert branch["ledger"] == [
            {"op_id": "refund-42", "order": "order-42", "amount_cents": 1850}
        ]
        assert branch["refund_posts"] == 1
        events = branch["timeline"]
        assert [e["tick"] for e in events] == list(range(1, len(events) + 1))
        assert [e["action"] for e in events] == [
            "disconnect",
            "cancel",
            "commit-refund",
            "uncertain",
            "restart",
            "reconcile",
            "sync",
            "sync",
            "reconnect",
            "sync",
        ]
        assert branch["clients"]["customer"] == branch["clients"]["restaurant"]
        assert branch["clients"]["customer"]["status"] == "cancelled"
    assert fixed["clients"]["driver"] == fixed["clients"]["customer"]
    assert broken["clients"]["driver"]["refund_cents"] == 0
    assert run(tmp_path) == report


def test_uncertain_never_reports_success(tmp_path: Path) -> None:
    report = run(tmp_path, "--unavailable", code=2)
    assert report["ok"] is False
    assert report["type"] == "UncertainRefund"
    for branch in report["branches"]:
        assert branch["status"] == "uncertain"
        assert branch["refund_posts"] == 1
        assert branch["timeline"][-1]["action"] == "lookup-unavailable"
        assert branch["first_difference"] is None


def test_restart_and_fork_isolation(tmp_path: Path) -> None:
    snapshot, digest = prepare(tmp_path)
    original = snapshot.read_bytes()

    def fork(name: str) -> Path:
        return (
            fork_simstate(
                SimboxPaths(tmp_path), snapshot, name=name, parent_sha256=digest
            ).workspace
            / "files/Documents"
        )

    left, right = fork("left"), fork("right")
    before = {p.name: p.read_bytes() for p in right.iterdir()}
    assert {p.name: p.read_bytes() for p in left.iterdir()} == before
    with service(left) as a, service(right) as b:
        foreign = Session(b["customer"].port, a["customer"].access)
        assert foreign.request("POST", OPERATION)[0] == 403
        assert a["restaurant"].request("POST", OPERATION)[0] == 403
        assert a["driver"].request("GET", OPERATION)[0] == 403
        driver = Client(left / "driver.json", a["driver"])
        driver.set_online(False)
        with pytest.raises(ValueError, match="offline"):
            driver.sync()
        with pytest.raises(RemoteDisconnected):
            Client(left / "customer.json", a["customer"]).cancel()
    state = left / "customer.json"
    assert read(state)["pending"] == REFUND
    ledger = (left / "backend.json").read_bytes()
    with service(left, unavailable=True) as restarted:
        customer = Client(state, restarted["customer"])
        assert not customer.reconcile()
        with pytest.raises(ValueError, match="already started"):
            customer.cancel()
    assert read(state)["pending"] == REFUND
    with service(left) as recovered:
        customer = Client(state, recovered["customer"])
        assert customer.reconcile()
        customer.sync()
        customer.sync()
    assert read(state)["pending"] is None
    assert read(state)["view"]["refund_cents"] == 1850
    assert (left / "backend.json").read_bytes() == ledger
    assert {p.name: p.read_bytes() for p in right.iterdir()} == before
    assert snapshot.read_bytes() == original


@pytest.mark.parametrize(
    "receipts",
    [
        [],
        [REFUND, REFUND],
        [{**REFUND, "amount_cents": 1800}],
        [{**REFUND, "amount_cents": 1850.0}],
        [{**REFUND, "order": "other"}],
        [{**REFUND, "op_id": "other"}],
    ],
)
def test_conflicting_lookup_preserves_pending(tmp_path: Path, receipts: list[dict]) -> None:
    snapshot, digest = prepare(tmp_path)
    root = (
        fork_simstate(
            SimboxPaths(tmp_path), snapshot, name="conflict", parent_sha256=digest
        ).workspace
        / "files/Documents"
    )
    path = root / "customer.json"
    with service(root) as sessions, pytest.raises(RemoteDisconnected):
        Client(path, sessions["customer"]).cancel()
    backend = root / "backend.json"
    atomic_write_json(backend, {**read(backend), "ledger": receipts})
    before = path.read_bytes(), backend.read_bytes()
    with service(root) as sessions:
        assert not Client(path, sessions["customer"]).reconcile()
    assert (path.read_bytes(), backend.read_bytes()) == before


def test_service_failure_is_not_a_simulated_lost_response(tmp_path: Path) -> None:
    snapshot, digest = prepare(tmp_path)
    root = (
        fork_simstate(
            SimboxPaths(tmp_path), snapshot, name="failure", parent_sha256=digest
        ).workspace
        / "files/Documents"
    )
    (root / "backend.json").unlink()
    with (
        pytest.raises(ValueError, match="fixture service failed"),
        service(root) as sessions,
        pytest.raises(RemoteDisconnected),
    ):
        Client(root / "customer.json", sessions["customer"]).cancel()


@pytest.mark.parametrize(("args", "code"), [((), 0), (("--unavailable",), 2)])
def test_process_comparison_matches_default(
    tmp_path: Path, args: tuple[str, ...], code: int
) -> None:
    report = run(tmp_path, "--processes", *args, code=code)
    assert report.pop("execution") == "synthetic-same-host-client-processes"
    for branch in report["branches"]:
        assert branch.pop("driver_restart") == {
            "distinct_driver": code == 0,
            "saved_cursor": 0,
            "resumed_cursor": 0 if code == 0 else None,
        }
    assert report == run(tmp_path, *args, code=code)


@pytest.mark.parametrize("failure", [KeyboardInterrupt, TimeoutError])
def test_process_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: type[BaseException]
) -> None:
    from simbox.examples.cancellation.processes import Participant
    from simbox.examples.cancellation.scenario import compare

    home = tmp_path / "private"
    monkeypatch.setenv("SIMBOX_HOME", str(home))
    monkeypatch.setenv("UNRELATED_SECRET", "unrelated")
    children = []
    exchange = Participant.exchange

    def observe(self: Participant, action: str, session: Session | None = None) -> int:
        if action == "ready":
            children.append(self.process)
        if action == "disconnect":
            assert len({child.pid for child in children}) == 3
            paths = set()
            for child in children:
                assert child.pid != os.getpid() and child.poll() is None
                proc = Path(f"/proc/{child.pid}")
                assert b"UNRELATED_SECRET" not in (proc / "environ").read_bytes()
                folder = (proc / "cwd").resolve()
                assert folder.is_relative_to(home)
                assert list(folder.iterdir()) == [folder / "state.json"]
                paths.add(folder.name)
            assert paths == {"customer", "driver", "restaurant"}
            if failure is TimeoutError:
                self.channel.settimeout(0.01)
                self.channel.recv(1)
            raise failure
        return exchange(self, action, session)

    monkeypatch.setattr(Participant, "exchange", observe)
    with pytest.raises(failure):
        compare(processes=True)
    assert all(child.returncode is not None for child in children)
    assert not list(home.iterdir())


def test_participant_role_and_saved_cursor(tmp_path: Path) -> None:
    from simbox.examples.cancellation.processes import launch

    path = tmp_path / "state.json"
    atomic_write_json(path, {"account": "driver", "cursor": 7}, mode=0o600)
    with launch(tmp_path, "driver") as driver:
        assert driver.cursor == 7
        with pytest.raises((ValueError, ConnectionError)):
            driver.exchange("cancel", Session(1, "unused"))
    assert read(path) == {"account": "driver", "cursor": 7}
    with pytest.raises((ValueError, ConnectionError)), launch(tmp_path, "customer"):
        pytest.fail("wrong account accepted")

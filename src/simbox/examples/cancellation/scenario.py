"""Fork a single order, lose a response and compare persisted observations."""

from __future__ import annotations

import json
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from hashlib import sha256
from http.client import HTTPException, RemoteDisconnected
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from simbox.core.fs import atomic_write_json
from simbox.examples.cancellation.backend import (
    INITIAL,
    OPERATION,
    REFUND,
    ROLES,
    Session,
    read,
    record,
    service,
)
from simbox.examples.cancellation.processes import launch
from simbox.fabric.simstate import create_simstate
from simbox.fabric.state_fork import fork_simstate
from simbox.paths import SimboxPaths

BUNDLE = "org.simbox.cancellation"
# Keep the assertion independent of the service's message construction.
EXPECTED = {"order": "order-42", "status": "cancelled", "refund_cents": 1850, "op_id": "refund-42"}


def matches_refund(receipt: object) -> bool:
    return (
        isinstance(receipt, dict) and type(receipt.get("amount_cents")) is int and receipt == REFUND
    )


def prepare(root: Path) -> tuple[Path, str]:
    snapshot = root / "order.simstate"
    files = {
        "backend.json": {
            "order": INITIAL,
            "outbox": {role: [] for role in ROLES},
            "ledger": [],
            "refund_posts": 0,
        },
        "clock.json": {"tick": 0, "events": []},
        **{
            f"{role}.json": {
                "account": role,
                "online": True,
                "cursor": 0,
                "view": INITIAL,
                "pending": None,
            }
            for role in ROLES
        },
    }
    create_simstate(
        snapshot,
        name="cancellation",
        state_id="assigned-42",
        bundle_id=BUNDLE,
        platform="linux",
        created_at="2026-01-01T00:00:00Z",
        files_map={
            f"Documents/{k}": json.dumps(v, sort_keys=True).encode() for k, v in files.items()
        },
    )
    return snapshot, sha256(snapshot.read_bytes()).hexdigest()


@dataclass(frozen=True)
class Client:
    path: Path
    session: Session

    def persist_online(self, online: bool) -> None:
        state = read(self.path)
        state["online"] = online
        atomic_write_json(self.path, state, mode=0o600)

    def set_online(self, online: bool) -> None:
        self.persist_online(online)
        record(
            self.path.parent, read(self.path)["account"], "reconnect" if online else "disconnect"
        )

    def cancel(self) -> None:
        state = read(self.path)
        if not state["online"] or state["pending"] is not None or state["view"] != INITIAL:
            raise ValueError("cancellation already started")
        state["pending"] = REFUND
        atomic_write_json(self.path, state, mode=0o600)
        self.session.request("POST", OPERATION)
        raise ValueError("expected a lost response")

    def reconcile(self) -> bool:
        state = read(self.path)
        if not state["online"] or not matches_refund(state["pending"]):
            return False
        try:
            status, body = self.session.request("GET", OPERATION)
            receipts = json.loads(body)
            if (
                status != 200
                or not isinstance(receipts, list)
                or len(receipts) != 1
                or not matches_refund(receipts[0])
            ):
                return False
        except (HTTPException, OSError, ValueError, RecursionError):
            return False
        state["pending"] = None
        atomic_write_json(self.path, state, mode=0o600)
        return True

    def sync(self, *, skip_backlog: bool = False) -> None:
        state = read(self.path)
        if not state["online"] or state["pending"] is not None:
            raise ValueError("client is offline or has a pending operation")
        code, body = self.session.request("GET", "/messages")
        if code != 200:
            raise ValueError("client cannot synchronize")
        messages = json.loads(body)
        if skip_backlog and messages:
            # Broken reconnect starts at the high-water mark before reading the backlog.
            state["cursor"] = messages[-1]["sequence"]
        for message in messages:
            if message["sequence"] > state["cursor"]:
                state["view"] = message["view"]
                state["cursor"] = message["sequence"]
        atomic_write_json(self.path, state, mode=0o600)


def first_difference(clients: dict[str, Any], server: dict[str, Any]) -> dict[str, object] | None:
    for actor, view in {"backend": server["order"], **clients}.items():
        for field, expected in EXPECTED.items():
            if type(view.get(field)) is not type(expected) or view.get(field) != expected:
                return {
                    "actor": actor,
                    "field": field,
                    "expected": expected,
                    "actual": view.get(field),
                }
    return None


def exercise(root: Path, revision: str, digest: str, *, unavailable: bool) -> dict[str, Any]:
    customer = root / "customer.json"
    with service(root) as sessions:
        Client(root / "driver.json", sessions["driver"]).set_online(False)
        with suppress(RemoteDisconnected):
            Client(customer, sessions["customer"]).cancel()
    record(root, "customer", "uncertain")
    record(root, "backend", "restart")
    with service(root, unavailable=unavailable) as sessions:
        clients = {role: Client(root / f"{role}.json", sessions[role]) for role in ROLES}
        confirmed = clients["customer"].reconcile()
        record(root, "customer", "reconcile" if confirmed else "lookup-unavailable")
        if confirmed:
            for role, client in clients.items():
                if role == "driver":
                    client.set_online(True)
                client.sync(skip_backlog=role == "driver" and revision == "broken")
                record(root, role, "sync")

    views = {role: read(client.path)["view"] for role, client in clients.items()}
    return outcome(root, revision, digest, views, confirmed)


def exercise_processes(
    root: Path, revision: str, digest: str, *, unavailable: bool
) -> dict[str, Any]:
    folders = {role: root / role for role in ROLES}
    for role, folder in folders.items():
        folder.mkdir(mode=0o700)
        (root / f"{role}.json").rename(folder / "state.json")
    with ExitStack() as stack:
        clients = {
            role: stack.enter_context(launch(folder, role)) for role, folder in folders.items()
        }
        driver = clients["driver"]
        customer = clients["customer"]
        with service(root) as sessions:
            saved = driver.exchange("disconnect", sessions["driver"])
            driver.finish()
            record(root, "driver", "disconnect")
            customer.exchange("cancel", sessions["customer"])
        record(root, "customer", "uncertain")
        record(root, "backend", "restart")
        evidence = {"saved_cursor": saved, "resumed_cursor": None, "distinct_driver": False}
        with service(root, unavailable=unavailable) as sessions:
            confirmed = bool(customer.exchange("reconcile", sessions["customer"]))
            record(root, "customer", "reconcile" if confirmed else "lookup-unavailable")
            if confirmed:
                for role in ("customer", "restaurant"):
                    clients[role].exchange("sync", sessions[role])
                    record(root, role, "sync")
                resumed = stack.enter_context(launch(folders["driver"], "driver"))
                if resumed.process.pid == driver.process.pid or resumed.cursor != saved:
                    raise ValueError("driver restart mismatch")
                evidence.update(resumed_cursor=resumed.cursor, distinct_driver=True)
                resumed.exchange(revision, sessions["driver"])
                record(root, "driver", "reconnect")
                record(root, "driver", "sync")
                resumed.exchange("stop")
                resumed.finish()
        for role in ("customer", "restaurant"):
            clients[role].exchange("stop")
            clients[role].finish()
    views = {role: read(folder / "state.json")["view"] for role, folder in folders.items()}
    return {**outcome(root, revision, digest, views, confirmed), "driver_restart": evidence}


def outcome(
    root: Path, revision: str, digest: str, views: dict[str, Any], confirmed: bool
) -> dict[str, Any]:
    server = read(root / "backend.json")
    difference = first_difference(views, server) if confirmed else None
    if confirmed and (server["ledger"] != [REFUND] or server["refund_posts"] != 1):
        raise ValueError("refund ledger mismatch")
    return {
        "revision": revision,
        "checkpoint_sha256": digest,
        "status": ("fail" if difference else "pass") if confirmed else "uncertain",
        "clients": views,
        "backend": server["order"],
        "ledger": server["ledger"],
        "refund_posts": server["refund_posts"],
        "first_difference": difference,
        "timeline": read(root / "clock.json")["events"],
    }


def compare(*, unavailable: bool = False, processes: bool = False) -> dict[str, Any]:
    home = SimboxPaths().home
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=home, prefix="cancellation-") as tmp:
        root = Path(tmp)
        snapshot, digest = prepare(root)
        forks = {
            revision: fork_simstate(
                SimboxPaths(root),
                snapshot,
                name=revision,
                parent_sha256=digest,
                expected_bundle_id=BUNDLE,
                expected_platform="linux",
            ).workspace
            / "files/Documents"
            for revision in ("broken", "fixed")
        }
        run = exercise_processes if processes else exercise
        broken, fixed = branches = [
            run(folder, revision, digest, unavailable=unavailable)
            for revision, folder in forks.items()
        ]
        if sha256(snapshot.read_bytes()).hexdigest() != digest:
            raise ValueError("checkpoint changed")
    report: dict[str, Any] = {"scope": "synthetic-loopback", "branches": branches}
    if processes:
        report["execution"] = "synthetic-same-host-client-processes"
    if any(branch["status"] == "uncertain" for branch in branches):
        return {
            **report,
            "ok": False,
            "type": "UncertainRefund",
            "error": "Cannot confirm the original refund. No second request was sent.",
        }
    expected = {"actor": "driver", "field": "status", "expected": "cancelled", "actual": "assigned"}
    reproduced = (
        broken["first_difference"] == expected
        and broken["clients"]["driver"] == INITIAL
        and fixed["status"] == "pass"
    )
    return {**report, "ok": reproduced}

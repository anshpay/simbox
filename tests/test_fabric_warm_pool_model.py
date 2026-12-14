"""Single-slot lifecycle traces. Replay any schedule with its pytest node ID."""

from __future__ import annotations

import fcntl
import json
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest

from simbox.core.fs import atomic_write_json
from simbox.fabric import warm_pool as pool
from simbox.fabric.models import BackendKind
from simbox.paths import SimboxPaths

MOBILE = (BackendKind.ANDROID, BackendKind.MAC_NATIVE)
STOP_BACKENDS = (
    *MOBILE,
    BackendKind.LINUX_X86SIM,
    BackendKind.LINUX_KVM_VM,
    BackendKind.MAC_TART_VM,
    BackendKind.EXTERNAL_INTEROP,
)


class Driver:
    """One running device. Capture inventory *before* letting a competing caller run."""

    def __init__(self, backend: BackendKind) -> None:
        self.backend = backend
        self.name = (
            "11111111-aaaa-4bbb-8ccc-111111111111" if backend == BackendKind.MAC_NATIVE else "pixel"
        )
        self.on_probe: Callable[[], None] | None = None
        self.running = True
        self.fail_stop = False
        self.stops: list[str] = []

    def list_devices(self) -> list[dict[str, str]]:
        entry = {"name": self.name, "state": "Running" if self.running else "Stopped"}
        if self.backend == BackendKind.MAC_NATIVE:
            entry.update(name="phone", udid=self.name)
        if self.backend == BackendKind.ANDROID and self.running:
            entry["serial"] = "emulator-5554"
        if self.on_probe:
            callback, self.on_probe = self.on_probe, None
            callback()
        return [entry]

    def boot_device(self, device_name: str, *, preset: str | None = None) -> dict[str, bool]:
        self.running = True
        return {"ok": True}

    def stop_device(
        self,
        device_name: str,
        *,
        allow_ambiguous_cli: bool = True,
        expected_serials: Collection[str] | None = None,
    ) -> dict[str, bool]:
        self.stops.append(device_name)
        if not self.fail_stop:
            self.running = False
        return {"ok": not self.fail_stop}


@dataclass
class Trace:
    """A stop may consume only a request still pending in the caller's generation."""

    paths: SimboxPaths
    driver: Driver
    generation: int = 0
    owner: str | None = None
    token: str | None = None  # Opaque grant ID, retained after release until the next grant.
    pending: bool = False
    cold: bool = False
    attempts: int = 0

    def check(self, step: str) -> None:
        (row,) = pool.get_warm_pool_status(self.paths).slots
        assert self.driver.stops == [self.driver.name] * self.attempts, step
        assert self.driver.running != self.cold, step
        assert row.state == ("leased" if self.owner else "cold" if self.cold else "warm"), step
        assert row.lease_owner == self.owner, step
        assert row.lease_id == (self.token if self.owner else None), step
        assert (row.lease_expires_at is None) == (self.owner is None), step
        assert row.last_released_lease_id == (None if self.owner else self.token), step
        assert row.lease_generation == self.generation, step
        assert row.cooling_pending == self.pending, step
        assert row.pending_op is None, step

    def acquire(self, owner: str) -> str:
        result = pool.acquire_warm_slot(
            self.paths,
            device_name=self.driver.name,
            backend=self.driver.backend,
            owner=owner,
            driver=self.driver,
        )
        assert result.ok and result.slot and result.slot.lease_id, result.detail
        assert result.slot.lease_id != self.token
        self.generation += 1
        self.owner, self.token = owner, result.slot.lease_id
        self.pending = self.cold = False
        self.check(f"acquire {owner}")
        return self.token

    def load_idless(self, *, legacy_pending: bool = False) -> None:
        # Model a persisted owner-only grant, including snapshots predating generations.
        with pool.warm_pool_lock(self.paths):
            path = pool.warm_pool_state_path(self.paths)
            snapshot = json.loads(path.read_text(encoding="utf-8"))
            (row,) = snapshot["slots"]
            del row["lease_id"]
            if legacy_pending:
                del row["lease_generation"]
                del row["last_released_lease_id"]
                row.pop("last_released_owner", None)
                self.generation = 0
            atomic_write_json(path, snapshot, mode=0o600)
        self.token = None
        self.check("reload ID-less snapshot")

    def release(
        self, token: str | None = None, *, owner: str | None = None, cool: bool = True
    ) -> pool.WarmPoolActionResult:
        return pool.release_warm_slot(
            self.paths,
            device_name=self.driver.name,
            backend=self.driver.backend,
            driver=self.driver,
            lease_id=token,
            owner=owner,
            cool_after=cool,
            allow_stop=True,
        )

    def expect_release(self, *, cool: bool = True) -> None:
        assert self.owner
        self.owner = None
        self.generation += 1
        self.pending = cool

    def noop(self, result: pool.WarmPoolActionResult, step: str) -> None:
        assert result.ok and result.transition == "noop" and not result.data["released"], step
        self.check(step)

    def release_warm(self) -> None:
        result = self.release(self.token, owner=self.owner, cool=False)
        assert result.ok and result.data["released"], result.detail
        self.expect_release(cool=False)
        self.check("release without cooling")

    def fail_release(self) -> None:
        self.driver.fail_stop = True
        result = self.release(self.token, owner=self.owner)
        self.driver.fail_stop = False
        self.expect_release()
        self.attempts += 1
        assert not result.ok and result.transition == "failed", result.detail
        assert result.data["released"] and result.data["cool_failed"]
        self.check("failed stop")

    def finish(self, result: pool.WarmPoolActionResult) -> None:
        assert self.pending
        self.attempts += 1
        self.pending, self.cold = False, True
        assert result.ok and result.transition == "stopped", result.detail
        self.check("stop completed")


@pytest.mark.parametrize("backend", STOP_BACKENDS)
def test_failure_reconcile_retry(tmp_path: Path, backend: BackendKind) -> None:
    trace = Trace(SimboxPaths(home=tmp_path), Driver(backend))
    token = trace.acquire("alice")
    refused = pool.cool_pool_device(
        trace.paths,
        device_name=trace.driver.name,
        backend=backend,
        driver=trace.driver,
        allow_stop=True,
    )
    assert not refused.ok and refused.transition == "refused_leased"
    trace.check("cool while leased")
    wrong_owner = trace.release(owner="bob")
    assert not wrong_owner.ok and wrong_owner.transition == "owner_mismatch"
    trace.check("wrong owner")

    trace.fail_release()
    pool.reconcile_warm_pool(trace.paths, drivers={backend: trace.driver})
    trace.check("reconcile still running")
    # Reconciliation must preserve the identity of the last release.
    trace.noop(trace.release(owner="bob"), "unrelated owner")
    trace.noop(trace.release("wrong-id"), "unrelated release ID")
    retry = trace.release(token)
    trace.finish(retry)
    assert not retry.data["released"]
    trace.noop(trace.release(token), "retry after success")

    trace.acquire("bob")
    stale = trace.release(token)
    assert not stale.ok and stale.transition == "lease_mismatch"
    trace.check("old ID against replacement")


@pytest.mark.parametrize("backend", STOP_BACKENDS)
def test_reconcile_after_external_stop(tmp_path: Path, backend: BackendKind) -> None:
    trace = Trace(SimboxPaths(home=tmp_path), Driver(backend))
    token = trace.acquire("alice")
    trace.fail_release()
    trace.driver.running = False
    pool.reconcile_warm_pool(trace.paths, drivers={backend: trace.driver})
    trace.pending, trace.cold = False, True
    trace.check("reconcile stopped device")
    trace.noop(trace.release(token), "retry after external stop")


def after_unlock(monkeypatch: pytest.MonkeyPatch, callback: Callable[[], None]) -> None:
    original = pool.warm_pool_lock

    @contextmanager
    def once(paths: SimboxPaths) -> Iterator[None]:
        with original(paths):
            yield
        monkeypatch.setattr(pool, "warm_pool_lock", original)
        callback()

    monkeypatch.setattr(pool, "warm_pool_lock", once)


@pytest.mark.parametrize("backend", MOBILE)
@pytest.mark.parametrize("window", ["unlock", "probe"])
@pytest.mark.parametrize(
    "start", ["by-owner", "retry-id", "deferred", "no-id", "retry-no-id", "legacy-retry"]
)
@pytest.mark.parametrize("other", ["current", "held", "released", "pending", "finished"])
def test_release_race(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    backend: BackendKind,
    window: str,
    start: str,
    other: str,
) -> None:
    trace = Trace(SimboxPaths(home=tmp_path), Driver(backend))
    trace.acquire("alice")
    if start in {"no-id", "retry-no-id"}:
        trace.load_idless()
    fresh = start in {"by-owner", "no-id"}
    if fresh:
        trace.expect_release()
    elif start == "deferred":
        trace.release_warm()
        trace.noop(trace.release(owner="alice"), "only the exact ID can start deferred cooling")
        trace.generation += 1
        trace.pending = True
    else:
        trace.fail_release()
        if start == "legacy-retry":
            trace.load_idless(legacy_pending=True)

    # The outer caller has released the lease or requested a retry by the first unlock.
    generation = trace.generation
    # Reuse the owner on ID-less grants so only the generation distinguishes two requests.
    replacement = "alice" if trace.token is None else "bob"
    completed: list[str] = []

    def compete() -> None:
        # Fail immediately if a regression runs inventory under the lock.
        with pool.warm_pool_lock_path(trace.paths).open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        trace.check("before competing work")
        if other == "finished":
            trace.finish(trace.release(trace.token, owner="alice"))
        elif other != "current":
            trace.acquire(replacement)
            if replacement == "alice":
                trace.load_idless()
            if other == "released":
                trace.release_warm()
            elif other == "pending":
                trace.fail_release()
        trace.check("after competing work")
        completed.append(other)

    if window == "unlock":
        after_unlock(monkeypatch, compete)
    else:
        trace.driver.on_probe = compete
    if start in {"retry-id", "deferred"}:
        result = trace.release(trace.token)
    else:
        result = trace.release(owner="alice")
    assert completed == [other], result.detail
    assert result.data["released"] is fresh
    if trace.generation == generation and trace.pending:
        trace.finish(result)
    else:
        trace.check("stale caller returned")
        assert not result.ok and result.data["cool_result"]["data"]["stale_release"]
        if trace.pending:
            trace.finish(trace.release(trace.token, owner=replacement))

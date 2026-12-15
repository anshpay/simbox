"""Recovery when a live name is also a stored freeze reference."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from simbox.core.fs import atomic_write_json
from simbox.errors import FabricError
from simbox.fabric.models import BackendKind
from simbox.fabric.warm_pool import (
    WarmPoolSlot,
    WarmPoolSnapshot,
    acquire_warm_slot,
    canonical_slot_id,
    reconcile_warm_pool,
    warm_pool_state_path,
)
from simbox.paths import SimboxPaths


@pytest.mark.parametrize("live_name", ["phone", "unrelated"])
@pytest.mark.parametrize("sibling", [True, False])
def test_partial_scan_cannot_retire_a_live_name_before_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_name: str, sibling: bool
) -> None:
    paths = SimboxPaths(home=tmp_path)
    backend = BackendKind.LINUX_X86SIM
    uid = "aaaaaaaa-1111-2222-3333-444444444444"
    directory = paths.native_freeze_dir
    directory.mkdir(parents=True)
    names = ("phone.json", "other.json") if sibling else ("phone.json",)
    for name in names:
        (directory / name).write_text("{", encoding="utf-8")
    slot = WarmPoolSlot(
        canonical_slot_id(backend, uid),
        uid,
        backend,
        aliases=(uid,),
        state="warm",
        cooling_pending=True,
        tracked_freeze_record_basenames=names,
        tracked_freeze_record_owners=tuple((name, uid) for name in names),
    )
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)
    driver = Mock(spec=["list_devices"])
    driver.list_devices.return_value = [{"name": live_name, "id": uid, "state": "Running"}]
    real_is_file = os.DirEntry.is_file
    denied: list[str] = []

    def deny_phone(entry: os.DirEntry[str], *, follow_symlinks: bool = True) -> bool:
        if entry.path == str(directory / "phone.json"):
            denied.append(entry.name)
            raise PermissionError(entry.path)
        return real_is_file(entry, follow_symlinks=follow_symlinks)

    with monkeypatch.context() as patch:
        patch.setattr(os.DirEntry, "is_file", deny_phone)
        first = reconcile_warm_pool(paths, drivers={backend: driver}).slots[0]
        assert denied and first.state == "cold" and first.cooling_pending

    (directory / "other.json").unlink(missing_ok=True)
    driver.list_devices.return_value = [{"name": "renamed", "id": uid, "state": "Running"}]
    for _ in range(2):
        observed = reconcile_warm_pool(paths, drivers={backend: driver}).slots[0]
        result = acquire_warm_slot(
            paths, device_name=uid, backend=backend, driver=driver, auto_warm=False, owner="bob"
        )
        assert not result.ok, result.detail
        assert observed.state == "cold" and observed.cooling_pending
        assert ("phone.json", uid) in observed.tracked_freeze_record_owners
    (directory / "phone.json").unlink()
    clean = reconcile_warm_pool(paths, drivers={backend: driver}).slots[0]
    assert clean.state == "warm" and not clean.tracked_freeze_record_basenames
    assert acquire_warm_slot(
        paths, device_name=uid, backend=backend, driver=driver, auto_warm=False, owner="bob"
    ).ok


@pytest.mark.parametrize("survivor", ["first", "last", "new", "none"])
def test_repeated_rename_at_freeze_record_limit(tmp_path: Path, survivor: str) -> None:
    paths = SimboxPaths(home=tmp_path)
    backend = BackendKind.LINUX_X86SIM
    uid = "aaaaaaaa-1111-2222-3333-444444444444"
    directory = paths.native_freeze_dir
    directory.mkdir(parents=True)
    prior = tuple(f"damaged{i}.json" for i in range(32))
    for filename in (*prior, "new.json"):
        (directory / filename).write_text("{", encoding="utf-8")
    slot = WarmPoolSlot(
        canonical_slot_id(backend, uid),
        uid,
        backend,
        aliases=(uid, "old"),
        state="cold",
        tracked_freeze_record_basenames=prior,
        tracked_freeze_record_owners=tuple((base, uid) for base in prior),
    )
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)
    driver = Mock(spec=["list_devices"])

    def observe(name: str) -> WarmPoolSlot:
        driver.list_devices.return_value = [dict(name=name, id=uid, state="Running")]
        return reconcile_warm_pool(paths, drivers={backend: driver}).slots[0]

    def grant() -> bool:
        return acquire_warm_slot(
            paths, device_name=uid, backend=backend, owner="bob", driver=driver, auto_warm=False
        ).ok

    first = observe("new")
    assert first.state == "cold"
    assert set(first.tracked_freeze_record_basenames) == set(prior)
    assert first.to_dict()["tracked_freeze_records_overflow"] is True
    malformed = dict(first.to_dict(), tracked_freeze_records_overflow=1)
    with pytest.raises(FabricError):
        WarmPoolSlot.from_dict(malformed)
    remaining = {"first": prior[0], "last": prior[-1], "new": "new.json"}.get(survivor)
    for filename in (*prior, "new.json"):
        if filename != remaining:
            (directory / filename).unlink()
    if remaining:
        for name in ("after", "again"):
            assert observe(name).state == "cold"
            assert not grant()
        (directory / remaining).unlink()
    clean = observe("recovered")
    assert clean.state == "warm" and not clean.tracked_freeze_record_basenames
    assert "tracked_freeze_records_overflow" not in clean.to_dict()
    assert grant()

"""Effects and lookup evidence when the freeze journal is only partly visible."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from simbox.core.fs import atomic_write_json
from simbox.fabric import warm_pool_index
from simbox.fabric.models import BackendKind, DriverActionResult
from simbox.fabric.protocol import reconcile_boot_ownership
from simbox.fabric.warm_pool import (
    WarmPoolSlot,
    WarmPoolSnapshot,
    canonical_slot_id,
    reconcile_warm_pool,
    warm_pool_state_path,
)
from simbox.fabric.warm_pool_cooldown import next_cool_freeze_refs
from simbox.fabric.warm_pool_freeze import FreezeRecordRefs, X86SimFreezeCheckResult
from simbox.fabric.warm_pool_index import check_x86sim_freeze_records
from simbox.paths import SimboxPaths
from simbox.turbo.freeze import FrozenDeviceRecord, thaw_intent_paths

A = "aaaaaaaa-1111-2222-3333-444444444444"
B = "bbbbbbbb-1111-2222-3333-444444444444"
BACKEND = BackendKind.LINUX_X86SIM


def _record(paths: SimboxPaths) -> None:
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    rec = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        device_uuid=A,
        pids=((4321, 54321),),
        frozen_at="2026-12-15T00:00:00Z",
    )
    (paths.native_freeze_dir / "old.json").write_text(json.dumps(rec.to_dict()), encoding="utf-8")


@pytest.mark.parametrize("case", ["limit", "corrupt", "lock", "complete"])
@pytest.mark.parametrize("late", [True, False])
def test_moved_record_requires_a_complete_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, late: bool
) -> None:
    paths = SimboxPaths(home=tmp_path)
    _record(paths)
    slot = WarmPoolSlot(
        canonical_slot_id(BACKEND, "old"),
        "old",
        BACKEND,
        aliases=("old", A),
        cooling_pending=not late,
        late_cool_eligible=late,
        last_error="uncertain",
    )
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)
    if case == "limit":
        monkeypatch.setattr(warm_pool_index, "MAX_X86SIM_FREEZE_DIR_SCAN", 0)
    if case == "corrupt":
        thaw_intent_paths(paths.native_freeze_dir, "phone")[0].write_text("{", encoding="utf-8")
    if case == "lock":
        (paths.native_freeze_dir / ".freeze.lock").mkdir()
        monkeypatch.setattr(
            warm_pool_index,
            "inspect_x86sim_freeze_file_with_digest",
            Mock(side_effect=AssertionError("unlocked freeze record read")),
        )
    driver = Mock()
    driver.list_devices.return_value = [{"name": "old", "id": A, "state": "Running"}]
    for _ in range(2):
        observed = reconcile_warm_pool(paths, drivers={BACKEND: driver}).slots[0]
        if case == "complete":
            assert observed.state == "frozen"
            assert not observed.cooling_pending and not observed.late_cool_eligible
            assert observed.freeze_record_basename == "old.json"
        else:
            assert observed.state == "cold"
            assert (observed.cooling_pending, observed.late_cool_eligible) == (not late, late)
            assert observed.last_error == "uncertain"
            if case == "lock":
                assert observed.freeze_refs() == slot.freeze_refs()


def test_missing_index_entries_never_trigger_unlocked_reread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path)
    _record(paths)
    index = warm_pool_index.X86SimFreezeIndex({}, frozenset(), {}, True)
    read = Mock(side_effect=AssertionError("read outside the validated index"))
    monkeypatch.setattr(warm_pool_index, "inspect_x86sim_freeze_file_with_digest", read)
    check = check_x86sim_freeze_records(paths, ("old",), frozenset({A}), freeze_index=index)
    assert not check.confirmed and check.unverified
    read.assert_not_called()


@pytest.mark.parametrize("case", ["refused", "cool", "tainted"])
def test_current_authority_supersedes_prior_owner_without_losing_siblings(case: str) -> None:
    prior = FreezeRecordRefs(
        "phone", "phone.json", ("phone.json", "old.json"), (("old.json", B), ("phone.json", B))
    )
    if case == "cool":
        slot = WarmPoolSlot(
            canonical_slot_id(BACKEND, A),
            A,
            BACKEND,
            aliases=(A, B),
            tracked_freeze_record_basenames=prior.tracked_basenames,
            tracked_freeze_record_owners=prior.tracked_owners,
        )
        refs = next_cool_freeze_refs(
            slot,
            clean_backend=BACKEND,
            cool_froze_x86sim=True,
            dispatch_device_name="phone",
            dispatched_uuid=A,
        )
    else:
        confirmed = case == "refused"
        check = X86SimFreezeCheckResult(
            confirmed,
            not confirmed,
            tracked_basenames=("phone.json",),
            owned_basenames=("phone.json",),
            owner_uuid=A,
        )
        refs = check.refs_after_refusal(prior)
    assert dict(refs.tracked_owners) == {"old.json": B, "phone.json": A}
    assert refs.scoped(frozenset({B})).tracked_basenames == ("old.json",)


@pytest.mark.parametrize("case", ["ready", "interrupt", "owned"])
def test_unauthorized_transition_cannot_register_cleanup(case: str) -> None:
    driver = Mock()
    driver.last_boot_transition = None
    result = DriverActionResult(
        ok=True,
        action="boot-device",
        device="phone",
        backend=BACKEND,
        node_id="local",
        data={"lifecycle_transition": "thawed", "rollback_unauthorized": case != "owned"},
    )
    exc = None
    if case == "interrupt":
        driver.last_boot_transition = {
            "did_transition": False,
            "prior_state": "absent",
            "attempted": True,
            "rollback_unauthorized": True,
        }
        exc = KeyboardInterrupt()
    started, _, _, _ = reconcile_boot_ownership(
        driver, boot_res=result if exc is None else None, boot_exc=exc, created_by_ensure=False
    )
    assert started is (case == "owned")


@pytest.mark.parametrize("intent", [None, A, B])
@pytest.mark.parametrize("multi", [True, False])
def test_journal_reassignment_and_conflicting_current_owners(
    tmp_path: Path, intent: str | None, multi: bool
) -> None:
    import hashlib

    paths = SimboxPaths(home=tmp_path)
    _record(paths)
    directory = paths.native_freeze_dir
    record = (directory / "old.json").rename(directory / "phone.json")
    if intent:
        atomic_write_json(
            thaw_intent_paths(directory, "phone")[0],
            {
                "device": "phone",
                "device_uuid": intent,
                "record_sha256": hashlib.sha256(record.read_bytes()).hexdigest(),
                "started_at": "2026-12-15T00:00:00Z",
                "state_filename": record.name,
            },
            mode=0o600,
        )
    prior = FreezeRecordRefs("phone", record.name, (record.name,), ((record.name, B),))
    expected = frozenset({A, B} if multi else {A})
    check = check_x86sim_freeze_records(
        paths,
        ("phone",),
        expected,
        prior_freeze_record_name=prior.name,
        prior_freeze_record_basename=prior.basename,
        prior_tracked_freeze_basenames=prior.tracked_basenames,
        prior_tracked_freeze_owners=dict(prior.tracked_owners),
        prior_tracked_freeze_overflow=prior.overflow,
    )
    assert check.confirmed is (not multi and intent is None)
    assert check.unverified is (multi or intent is not None)
    single = check_x86sim_freeze_records(paths, ("phone",), frozenset({A}))
    assert single.confirmed is (intent is None)
    assert single.unverified is (intent is not None)
    refs = check.refs_after_refusal(prior)
    assert refs.tracked_basenames == (record.name,)
    assert refs.tracked_owners == (() if intent == B else ((record.name, A),))
    sibling = check_x86sim_freeze_records(
        paths,
        ("phone",),
        frozenset({B}),
        prior_freeze_record_name=prior.name,
        prior_freeze_record_basename=prior.basename,
        prior_tracked_freeze_basenames=prior.tracked_basenames,
        prior_tracked_freeze_owners=dict(prior.tracked_owners),
        prior_tracked_freeze_overflow=prior.overflow,
    )
    assert sibling.unverified is (intent == B)
    assert not sibling.confirmed
    for marker in thaw_intent_paths(directory, "phone"):
        marker.unlink(missing_ok=True)
    record.write_text("{", encoding="utf-8")
    for uid in (A, B):
        damaged = check_x86sim_freeze_records(
            paths,
            ("phone",),
            frozenset({uid}),
            prior_freeze_record_name=refs.name,
            prior_freeze_record_basename=refs.basename,
            prior_tracked_freeze_basenames=refs.tracked_basenames,
            prior_tracked_freeze_owners=dict(refs.tracked_owners),
            prior_tracked_freeze_overflow=refs.overflow,
        )
        assert damaged.unverified is (uid == A or intent == B)
        assert not damaged.confirmed


@pytest.mark.parametrize("refusal", [False, True])
@pytest.mark.parametrize("keep_sibling", [False, True])
def test_final_projection_tracks_only_retained_siblings(refusal: bool, keep_sibling: bool) -> None:
    prior = FreezeRecordRefs(
        "phone", "phone.json", ("phone.json", "old.json"), (("old.json", B), ("phone.json", A))
    )
    check = X86SimFreezeCheckResult(False, refusal, owner_uuid=A)
    remaining = frozenset({A, B} if keep_sibling else {A})
    refs = check.refs_for_commit(prior, remaining)
    assert ("old.json" in refs.tracked_basenames) is keep_sibling
    assert (("old.json", B) in refs.tracked_owners) is keep_sibling
    assert ("phone.json" in refs.tracked_basenames) is refusal


@pytest.mark.parametrize("device", ["phone", "tablet"])
def test_only_matching_tombstone_clears_a_tracked_record(tmp_path: Path, device: str) -> None:
    paths = SimboxPaths(home=tmp_path)
    paths.native_freeze_dir.mkdir(parents=True)
    atomic_write_json(
        paths.native_freeze_dir / "phone.json",
        {"device": device, "thawed": True, "thawed_at": "2026-12-15T00:00:00Z"},
        mode=0o600,
    )
    check = check_x86sim_freeze_records(paths, ("phone",), frozenset({A}))
    assert check.unverified is (device != "phone")
    assert not check.confirmed


def test_full_set_of_discoverable_copies_cannot_evict_a_damaged_sibling(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path)
    _record(paths)
    old = paths.native_freeze_dir / "old.json"
    for i in range(32):
        (old.parent / f"copy{i}.json").write_bytes(old.read_bytes())
    old.write_text("{", encoding="utf-8")
    prior = FreezeRecordRefs(tracked_basenames=("old.json",), tracked_owners=(("old.json", B),))
    check = check_x86sim_freeze_records(
        paths,
        ("phone",),
        frozenset({A}),
        prior_freeze_record_name=prior.name,
        prior_freeze_record_basename=prior.basename,
        prior_tracked_freeze_basenames=prior.tracked_basenames,
        prior_tracked_freeze_owners=dict(prior.tracked_owners),
        prior_tracked_freeze_overflow=prior.overflow,
    )
    assert check.confirmed
    assert check.confirmed_basename == f"{check.confirmed_name}.json"
    refs = check.refs_after_refusal(prior)
    assert len(refs.tracked_basenames) == 32
    assert ("old.json", B) in refs.tracked_owners
    assert check_x86sim_freeze_records(
        paths,
        (),
        frozenset({B}),
        prior_freeze_record_name=refs.name,
        prior_freeze_record_basename=refs.basename,
        prior_tracked_freeze_basenames=refs.tracked_basenames,
        prior_tracked_freeze_owners=dict(refs.tracked_owners),
        prior_tracked_freeze_overflow=refs.overflow,
    ).unverified


@pytest.mark.parametrize("copies", [31, 32, 34])
@pytest.mark.parametrize("primary", [A, B])
@pytest.mark.parametrize("present", [True, False])
def test_reconcile_retains_damaged_secondary_until_removed(
    tmp_path: Path, copies: int, primary: str, present: bool
) -> None:
    paths = SimboxPaths(home=tmp_path)
    secondary = B if primary == A else A
    _record(paths)
    old = paths.native_freeze_dir / "old.json"
    data = json.loads(old.read_bytes())
    data["device_uuid"] = primary
    for i in range(copies):
        (old.parent / f"copy{i}.json").write_text(json.dumps(data))
    old.write_text("{")
    slot = WarmPoolSlot(
        canonical_slot_id(BACKEND, primary),
        primary,
        BACKEND,
        aliases=(primary, secondary),
        cooling_pending=True,
        last_error="uncertain",
        tracked_freeze_record_basenames=(old.name,),
        tracked_freeze_record_owners=((old.name, secondary),),
    )
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)
    driver = Mock()
    devices = [{"name": "other", "id": secondary, "state": "Stopped"}]
    if present:
        devices.append({"name": "phone", "id": primary, "state": "Running"})
    driver.list_devices.return_value = devices
    for _ in range(3):
        observed = reconcile_warm_pool(paths, drivers={BACKEND: driver}).slots[0]
        assert observed.cooling_pending and observed.last_error == "uncertain"
        assert secondary in observed.aliases
        assert (old.name, secondary) in observed.tracked_freeze_record_owners
    old.unlink()
    for copy in old.parent.glob("copy*.json"):
        copy.unlink()
    for device in devices:
        device["state"] = "Stopped"
    for _ in range(2):
        observed = reconcile_warm_pool(paths, drivers={BACKEND: driver}).slots[0]
        assert not observed.cooling_pending and not observed.last_error
        assert not observed.tracked_freeze_record_basenames


def test_digest_only_thaw_intent_travels_with_renamed_bytes(tmp_path: Path) -> None:
    import hashlib

    paths = SimboxPaths(home=tmp_path)
    _record(paths)
    directory = paths.native_freeze_dir
    old = directory / "old.json"
    marker = thaw_intent_paths(directory, "phone")[0]
    atomic_write_json(
        marker,
        {
            "device": "phone",
            "device_uuid": A,
            "record_sha256": hashlib.sha256(old.read_bytes()).hexdigest(),
            "started_at": "2026-12-15T00:00:00Z",
            "state_filename": "phone.json",
        },
        mode=0o600,
    )
    check = check_x86sim_freeze_records(paths, ("phone",), frozenset({A}))
    assert not check.confirmed and check.unverified
    assert check.tracked_basenames == ("old.json",)
    marker.unlink()
    clean = check_x86sim_freeze_records(paths, ("phone",), frozenset({A}))
    assert clean.confirmed and not clean.unverified


@pytest.mark.parametrize("prior", [B, A, None])
def test_named_cool_uses_backend_record_owner(tmp_path: Path, prior: str | None) -> None:
    from simbox.fabric.warm_pool import cool_pool_device, get_warm_pool_status

    paths = SimboxPaths(home=tmp_path)
    slot = WarmPoolSlot(
        canonical_slot_id(BACKEND, "phone"),
        "phone",
        BACKEND,
        aliases=("phone", A),
        state="warm",
        tracked_freeze_record_basenames=("phone.json",) if prior else (),
        tracked_freeze_record_owners=(("phone.json", prior),) if prior else (),
    )
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)
    driver = Mock(spec=["list_devices", "freeze_device", "thaw_device"])
    driver.list_devices.return_value = [{"name": "phone", "id": A, "state": "Running"}]

    def freeze(name: str, *, expected_uuid: str, **kwargs: object) -> DriverActionResult:
        assert name == "phone" and expected_uuid == A
        return DriverActionResult(
            ok=True,
            action="freeze-device",
            device="phone",
            backend=BACKEND,
            node_id="local",
            data={"record": {"device": "phone", "device_uuid": A}},
        )

    driver.freeze_device = freeze
    result = cool_pool_device(paths, backend=BACKEND, device_name="phone", driver=driver)
    assert result.ok and result.data["dispatch_device"] == "phone"
    assert get_warm_pool_status(paths).slots[0].tracked_freeze_record_owners == (("phone.json", A),)

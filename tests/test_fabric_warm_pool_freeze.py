"""Recovery evidence is bounded, validated and distinct from a dispatch identity."""

from __future__ import annotations

from dataclasses import replace

import pytest

from simbox.errors import FabricError
from simbox.fabric.models import BackendKind
from simbox.fabric.warm_pool import WarmPoolSlot, canonical_slot_id
from simbox.fabric.warm_pool_freeze import (
    MAX_TRACKED_FREEZE_BASENAMES,
    FreezeRecordRefs,
    X86SimFreezeCheckResult,
    merge_tracked_freeze_basenames,
)
from simbox.fabric.warm_pool_models import LiveDeviceProbe
from simbox.fabric.warm_pool_reconciliation import next_reconciled_freeze_refs

BACKEND = BackendKind.LINUX_X86SIM
PRIOR = FreezeRecordRefs("old", "alias.json", ("copy.json",))


def _slot() -> WarmPoolSlot:
    return WarmPoolSlot(
        canonical_slot_id(BACKEND, "new"),
        "new",
        BACKEND,
        freeze_record_name=PRIOR.name,
        freeze_record_basename=PRIOR.basename,
        tracked_freeze_record_basenames=PRIOR.tracked_basenames,
    )


@pytest.mark.parametrize(
    "bad", [".json", "../a.json", "a\\b.json", "a\n.json", "a", "a" * 251 + ".json"]
)
def test_invalid_basename_rejected_at_both_boundaries(bad: str) -> None:
    with pytest.raises(FabricError):
        FreezeRecordRefs(basename=bad)
    with pytest.raises(FabricError):
        WarmPoolSlot.from_dict({**_slot().to_dict(), "tracked_freeze_record_basenames": [bad]})


def test_limit_applies_after_deduplication() -> None:
    names = tuple(f"{i}.json" for i in range(MAX_TRACKED_FREEZE_BASENAMES))
    assert merge_tracked_freeze_basenames(names, names) == (names, False)
    assert merge_tracked_freeze_basenames(names, ("extra.json",)) == (names, True)
    assert FreezeRecordRefs(tracked_basenames=names).tracked_basenames == names
    with pytest.raises(FabricError):
        FreezeRecordRefs(tracked_basenames=(*names, "extra.json"))


def test_wire_round_trip_preserves_lookup_evidence_without_adding_aliases() -> None:
    data = _slot().to_dict()
    assert data["tracked_freeze_record_basenames"] == ["copy.json"]
    assert "freeze_refs" not in data
    slot = WarmPoolSlot.from_dict(data)
    assert slot.freeze_refs() == PRIOR
    assert set(slot.all_aliases()) == {"new"}


def test_uncertain_refusal_retains_evidence_until_confirmed() -> None:
    uncertain = X86SimFreezeCheckResult(False, True, "other", "other.json")
    assert uncertain.refs_after_refusal(PRIOR) == PRIOR
    confirmed = replace(uncertain, confirmed=True, unverified=False)
    assert confirmed.refs_after_refusal(PRIOR) == FreezeRecordRefs(
        "other", "other.json", ("copy.json",)
    )
    observed = replace(uncertain, tracked_basenames=("changed.json",))
    assert observed.refs_after_refusal(PRIOR) == replace(PRIOR, tracked_basenames=("changed.json",))


def test_reconciliation_preserves_then_retires_unresolved_evidence() -> None:
    probe = LiveDeviceProbe("cold", None, (), (), None, False)
    slot = _slot()
    for uncertain in (
        replace(probe, unverified_freeze_record=True),
        replace(probe, ambiguous_display_name=True),
    ):
        assert next_reconciled_freeze_refs(slot, uncertain) == FreezeRecordRefs(
            "old", "alias.json", ("copy.json", "old.json", "alias.json")
        )
    assert next_reconciled_freeze_refs(slot, probe) == FreezeRecordRefs()
    renamed = replace(probe, verified_freeze_record_basename="reassigned.json")
    assert next_reconciled_freeze_refs(slot, renamed) == FreezeRecordRefs(
        basename="reassigned.json"
    )


A = "aaaaaaaa-1111-2222-3333-444444444444"
B = "bbbbbbbb-1111-2222-3333-444444444444"
OWNED = FreezeRecordRefs(
    "old",
    "alias.json",
    ("old.json", "alias.json", "copy.json"),
    (("alias.json", A), ("old.json", B)),
)


@pytest.mark.parametrize(
    ("allowed", "expected"),
    [
        ((), OWNED),
        ((A, B), OWNED),
        (
            (A,),
            FreezeRecordRefs(None, "alias.json", ("alias.json", "copy.json"), (("alias.json", A),)),
        ),
        ((B,), FreezeRecordRefs("old", None, ("old.json", "copy.json"), (("old.json", B),))),
    ],
)
def test_scoping_covers_primary_and_tracked_names(
    allowed: tuple[str, ...], expected: FreezeRecordRefs
) -> None:
    assert OWNED.scoped(frozenset(allowed)) == expected
    assert OWNED.scoped(frozenset(allowed)).scoped(frozenset(allowed)) == expected
    assert dict(OWNED.tracked_owners)["old.json"] == B


@pytest.mark.parametrize(
    "pairs", [(("other.json", A),), (("copy.json", "bad"),), (("copy.json", A), ("copy.json", B))]
)
def test_owner_must_be_unique_valid_and_tracked(pairs: tuple[tuple[str, str], ...]) -> None:
    with pytest.raises(FabricError):
        replace(OWNED, tracked_owners=pairs)
    with pytest.raises(FabricError):
        replace(_slot(), tracked_freeze_record_owners=pairs)


def test_reassignment_supersedes_old_owner_and_round_trips() -> None:
    check = X86SimFreezeCheckResult(
        True,
        False,
        "old",
        "old.json",
        ("old.json", "copy.json"),
        owned_basenames=("old.json",),
        owner_uuid=A,
    )
    refs = check.refs_after_refusal(OWNED)
    assert refs.tracked_owners == (("old.json", A),)
    slot = replace(
        _slot(),
        freeze_record_name=refs.name,
        freeze_record_basename=refs.basename,
        tracked_freeze_record_basenames=refs.tracked_basenames,
        tracked_freeze_record_owners=refs.tracked_owners,
    )
    assert slot.to_dict()["tracked_freeze_record_owners"] == {"old.json": A}
    assert WarmPoolSlot.from_dict(slot.to_dict()).freeze_refs() == refs
    probe = LiveDeviceProbe("unknown", None, (), (), None, False, unverified_freeze_record=True)
    assert next_reconciled_freeze_refs(
        slot, probe, remaining_uuids=frozenset({B})
    ) == FreezeRecordRefs(tracked_basenames=("copy.json",))

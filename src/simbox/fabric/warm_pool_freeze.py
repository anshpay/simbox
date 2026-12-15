"""Validated freeze references and ownership rules for stored recovery evidence."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
)
from simbox.errors import FabricError
from simbox.fabric.models import (
    is_uuid_identifier,
)
from simbox.fabric.protocol import (
    validate_driver_device_name,
)

MAX_TRACKED_FREEZE_BASENAMES = 32


X86SIM_FREEZE_LOCK_NAME = ".freeze.lock"


@dataclass(frozen=True)
class FreezeRecordRefs:
    """Lookup evidence only. Basenames and prior owners never authorize dispatch."""

    name: str | None = None
    basename: str | None = None
    tracked_basenames: tuple[str, ...] = ()
    tracked_owners: tuple[tuple[str, str], ...] = ()
    overflow: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.overflow, bool):
            raise FabricError("tracked_freeze_records_overflow must be a bool")
        if self.name is not None:
            validate_driver_device_name(self.name)
        if self.basename is not None:
            validate_freeze_record_basename(self.basename)
        if not isinstance(self.tracked_basenames, tuple):
            raise FabricError(
                "tracked_freeze_record_basenames must be a tuple of str, "
                f"got {type(self.tracked_basenames).__name__}"
            )
        if len(self.tracked_basenames) > MAX_TRACKED_FREEZE_BASENAMES:
            raise FabricError(
                "tracked_freeze_record_basenames exceeds maximum of "
                f"{MAX_TRACKED_FREEZE_BASENAMES} entries"
            )
        for tracked_name in self.tracked_basenames:
            validate_freeze_record_basename(tracked_name)
        if not isinstance(self.tracked_owners, tuple):
            raise FabricError(
                "tracked_freeze_record_owners must be a tuple of (basename, uuid) pairs, "
                f"got {type(self.tracked_owners).__name__}"
            )
        if len(self.tracked_owners) > MAX_TRACKED_FREEZE_BASENAMES:
            raise FabricError(
                "tracked_freeze_record_owners exceeds maximum of "
                f"{MAX_TRACKED_FREEZE_BASENAMES} entries"
            )
        tracked_set = set(self.tracked_basenames)
        seen_owner_bases: set[str] = set()
        for pair in self.tracked_owners:
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2
                or not isinstance(pair[0], str)
                or not isinstance(pair[1], str)
            ):
                raise FabricError(
                    "Each tracked_freeze_record_owners entry must be a (basename, uuid) pair"
                )
            owner_base, owner_uuid = pair
            validate_freeze_record_basename(owner_base)
            if not is_uuid_identifier(owner_uuid):
                raise FabricError(
                    f"tracked_freeze_record_owners UUID must be canonical, got {owner_uuid!r}"
                )
            if owner_base not in tracked_set:
                raise FabricError(
                    f"tracked_freeze_record_owners entry {owner_base!r} is not in "
                    "tracked_freeze_record_basenames"
                )
            if owner_base in seen_owner_bases:
                raise FabricError(
                    f"Duplicate tracked_freeze_record_owners entry for {owner_base!r}"
                )
            seen_owner_bases.add(owner_base)

    def scoped(self, expected: frozenset[str]) -> FreezeRecordRefs:
        """Keep unknown owners. Without an identity all evidence remains relevant."""
        if not expected or not self.tracked_owners:
            return self
        excluded = {base for base, uid in self.tracked_owners if uid not in expected}
        if not excluded:
            return self
        return FreezeRecordRefs(
            None if self.name is not None and f"{self.name}.json" in excluded else self.name,
            None if self.basename in excluded else self.basename,
            tuple(base for base in self.tracked_basenames if base not in excluded),
            tuple(pair for pair in self.tracked_owners if pair[0] not in excluded),
            self.overflow,
        )

    def other_owners(self, target: str | None) -> FreezeRecordRefs:
        """A single-target observation cannot retire evidence for another UUID."""
        if target is None:
            return FreezeRecordRefs()
        pairs = tuple(pair for pair in self.tracked_owners if pair[1] != target)
        owned = dict(pairs)
        return FreezeRecordRefs(
            tracked_basenames=tuple(b for b in self.tracked_basenames if b in owned),
            tracked_owners=pairs,
        )

    def primary_basenames(self) -> tuple[str | None, str | None]:
        return (f"{self.name}.json" if self.name is not None else None, self.basename)


@dataclass(frozen=True)
class X86SimFreezeCheckResult:
    """Aggregated freeze-record inspection across aliases, prior references, and UUID index."""

    confirmed: bool
    unverified: bool
    confirmed_name: str | None = None
    confirmed_basename: str | None = None
    tracked_basenames: tuple[str, ...] = ()
    unresolved_basenames: tuple[str, ...] = ()
    owned_basenames: tuple[str, ...] = ()
    owner_uuid: str | None = None
    observed_owners: tuple[tuple[str, str | None], ...] = ()
    checked_uuids: frozenset[str] = frozenset()
    overflow: bool = False

    def refs_for_commit(
        self, prior: FreezeRecordRefs, remaining: frozenset[str]
    ) -> FreezeRecordRefs:
        """A successful single-device check retires only the checked device's evidence."""
        if self.confirmed or self.unverified:
            return self.refs_after_refusal(prior).scoped(remaining)
        return prior.other_owners(self.owner_uuid).scoped(remaining)

    def refs_after_refusal(self, prior: FreezeRecordRefs) -> FreezeRecordRefs:
        """Only fresh ownership evidence can supersede an earlier binding."""
        tracked = self.tracked_basenames or prior.tracked_basenames
        other = prior.other_owners(self.owner_uuid)
        # A damaged sibling may be discoverable only by its stored basename.
        # Verified copies can be found again through the next UUID scan.
        tracked, overflow = merge_tracked_freeze_basenames(other.tracked_basenames, tracked)
        owners = dict(prior.tracked_owners)
        if self.owner_uuid is not None:
            owners.update(dict.fromkeys(self.owned_basenames, self.owner_uuid))
        for base, owner in self.observed_owners:
            if owner is None:
                owners.pop(base, None)
            else:
                owners[base] = owner
        return FreezeRecordRefs(
            self.confirmed_name if self.confirmed else prior.name,
            self.confirmed_basename if self.confirmed else prior.basename,
            tracked,
            filter_tracked_owners(owners.items(), tracked),
            self.overflow or overflow,
        )


def validate_freeze_record_basename(raw: object) -> str:
    """Validate a single-component freeze record filename (strictly for lookup, never dispatch)."""
    if (
        not isinstance(raw, str)
        or not raw
        or len(raw) > 255
        or not raw.endswith(".json")
        or raw in {".json", ".", "..", X86SIM_FREEZE_LOCK_NAME}
        or "/" in raw
        or "\\" in raw
        or "\x00" in raw
        or has_control_chars(raw)
        or has_surrogates(raw)
    ):
        raise FabricError(f"Invalid freeze_record_basename {raw!r}")
    return raw


def valid_freeze_record_basename(raw: object) -> str | None:
    """Return ``raw`` if it is a valid single-component freeze record basename, else None."""
    try:
        return validate_freeze_record_basename(raw)
    except FabricError:
        return None


def valid_freeze_record_name(raw: object) -> str | None:
    """Return ``raw`` if it is a valid warm-pool device name, else None."""
    if not isinstance(raw, str):
        return None
    try:
        return validate_driver_device_name(raw)
    except FabricError:
        return None


def merge_tracked_freeze_basenames(
    *groups: Iterable[str | None],
    max_items: int | None = MAX_TRACKED_FREEZE_BASENAMES,
) -> tuple[tuple[str, ...], bool]:
    """Deduplicate and optionally bound tracked freeze basenames, reporting overflow."""
    ordered: list[str] = []
    seen: set[str] = set()
    overflowed = False
    for group in groups:
        for raw in group:
            valid = valid_freeze_record_basename(raw)
            if valid is None or valid in seen:
                continue
            if max_items is not None and len(ordered) >= max_items:
                overflowed = True
                continue
            seen.add(valid)
            ordered.append(valid)
    return tuple(ordered), overflowed


def filter_tracked_basenames_for_uuids(
    prior_tracked: Iterable[str],
    prior_owners: Mapping[str, str],
    allowed_uuids: frozenset[str],
) -> tuple[str, ...]:
    """Return prior tracked basenames relevant to ``allowed_uuids`` (unscoped or matching owner)."""
    if not prior_owners:
        return tuple(prior_tracked)
    filtered: list[str] = []
    for base in prior_tracked:
        owner = prior_owners.get(base)
        if owner is None or owner in allowed_uuids:
            filtered.append(base)
    return tuple(filtered)


def filter_tracked_owners(
    owners: Iterable[tuple[str, str]],
    allowed_basenames: Iterable[str],
    *,
    allowed_uuids: frozenset[str] | None = None,
) -> tuple[tuple[str, str], ...]:
    """Keep valid ``(basename, uuid)`` owner entries present in ``allowed_basenames``."""
    allowed_base_set = set(allowed_basenames)
    dedup: dict[str, str] = {}
    for base, uid in owners:
        if base not in allowed_base_set:
            continue
        norm_uid = uid.strip().lower()
        if not is_uuid_identifier(norm_uid):
            continue
        if allowed_uuids is not None and norm_uid not in allowed_uuids:
            continue
        dedup[base] = norm_uid
    return tuple(sorted(dedup.items()))


def merge_tracked_freeze_owners(
    basenames: Iterable[str],
    *owner_maps: Mapping[str, str | None],
) -> tuple[tuple[str, str], ...]:
    """Merge per-basename UUID owners for ``basenames``; conflicting owners become unscoped."""
    allowed = set(basenames)
    merged: dict[str, str | None] = {}
    for mapping in owner_maps:
        for base, raw_uid in mapping.items():
            if base not in allowed:
                continue
            uid = (
                raw_uid.strip().lower()
                if isinstance(raw_uid, str) and is_uuid_identifier(raw_uid)
                else None
            )
            if base not in merged:
                merged[base] = uid
            elif merged[base] != uid:
                merged[base] = None
    return tuple(sorted((base, uid) for base, uid in merged.items() if uid is not None))


def override_tracked_freeze_owners(
    basenames: Iterable[str],
    prior_owners: Mapping[str, str | None],
    authoritative_owners: Mapping[str, str | None],
) -> tuple[tuple[str, str], ...]:
    """Overlay fresh authoritative basename owners onto stale prior owners."""
    allowed = set(basenames)
    resolved: dict[str, str] = {}
    for base in allowed:
        if base in authoritative_owners:
            raw_uid = authoritative_owners[base]
        else:
            raw_uid = prior_owners.get(base)
        if isinstance(raw_uid, str) and is_uuid_identifier(raw_uid):
            resolved[base] = raw_uid.strip().lower()
    return tuple(sorted(resolved.items()))

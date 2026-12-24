"""Match live inventory to stored identities and resolve per-candidate freeze state."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

import simbox.fabric.warm_pool_index as warm_pool_index
from simbox.errors import SimboxError
from simbox.fabric.models import (
    BackendKind,
    is_uuid_identifier,
)
from simbox.fabric.protocol import (
    sanitize_detail,
)
from simbox.fabric.warm_pool_freeze import (
    FreezeRecordRefs,
    X86SimFreezeCheckResult,
    merge_tracked_freeze_basenames,
    merge_tracked_freeze_owners,
    override_tracked_freeze_owners,
)
from simbox.fabric.warm_pool_identity import (
    NAME_ENTRY_KEYS,
    UUID_SIMULATOR_BACKENDS,
    extract_entry_identity,
    extract_live_android_serials,
    extract_uuid,
    merge_aliases,
    normalize_alias_key,
)
from simbox.fabric.warm_pool_index import (
    X86SimFreezeIndex,
    check_prior_freeze,
)
from simbox.fabric.warm_pool_models import LiveDeviceProbe, WarmPoolSlot
from simbox.fabric.warm_pool_transitions import COOLED_STATES, normalize_live_device_state
from simbox.native.models import (
    inspect_x86sim_device_udid_from_path,
    validate_x86sim_device_path,
)
from simbox.paths import SimboxPaths


def _collect_inline_boot_op_id(driver: Any, data: Mapping[str, Any], op_ids: set[str]) -> bool:
    """Record inline boot ``op_id`` (distinguishing mesh job IDs); return True on conflict."""
    if data.get("boot_op_id_conflict") is True:
        return True
    raw_mesh_op = data.get("mesh_op_id")
    is_remote_transport_op = (
        getattr(driver, "is_remote_mesh_driver", False) is True
        and isinstance(raw_mesh_op, str)
        and bool(raw_mesh_op)
        and data.get("op_id") == raw_mesh_op
    )
    if is_remote_transport_op:
        return False
    if "did_transition" in data:
        raw_op = data.get("op_id")
        if isinstance(raw_op, str) and raw_op.strip():
            op_ids.add(raw_op.strip())
    return False


def inspect_action_data_identity(
    data: Mapping[str, Any],
    *,
    backend: BackendKind,
    ambiguous_names: frozenset[str] = frozenset(),
    check_readiness: bool = False,
    driver: Any = None,
) -> tuple[tuple[str, ...], bool]:
    """Extract safe persistent aliases from action ``data``, reporting any identity conflict.

    For ``LINUX_X86SIM``, returns ``((), True)`` when any top-level or nested device/boot/
    transition mapping reports contradictory or malformed UUIDs, invalid/conflicting ``sim.env``
    or ``device_path`` evidence, conflicting boot operation IDs, or (when ``check_readiness``
    is True) explicit unready state (``reached_home=False``, ``home=False``, ``hung=True``, or
    non-running ``state``/``status``).
    """
    nested = [data.get(key) for key in ("device", "vm", "simulator")]
    reports: list[Mapping[str, Any]] = [data, *(m for m in nested if isinstance(m, Mapping))]
    claimed_uuids: set[str] = set()
    if backend is BackendKind.LINUX_X86SIM:
        op_ids: set[str] = set()
        if _collect_inline_boot_op_id(driver, data, op_ids):
            return (), True
        boots = [m for k in ("boot_transition", "boot") if isinstance(m := data.get(k), Mapping)]
        for raw_op in (data.get("boot_op_id"), *(boot.get("op_id") for boot in boots)):
            if isinstance(raw_op, str) and raw_op.strip():
                op_ids.add(raw_op.strip())
        if len(op_ids) > 1:
            return (), True
        for report in (*reports, *boots):
            claims = _claimed_uuids(report)
            if claims is None or (check_readiness and _reports_unready(report)):
                return (), True
            claimed_uuids |= claims

    collected: list[str] = []
    for report in reports:
        entry = inventory_entry(report, backend)
        if isinstance(entry, InventoryConflict):
            return (), True
        raw_uuid, norm_uuid, names = extract_entry_identity(entry, backend=backend)
        if raw_uuid is not None:
            collected.append(raw_uuid)
        if norm_uuid is not None:
            claimed_uuids.add(norm_uuid)
        collected.extend(
            name
            for name in names
            if normalize_alias_key(name, backend=backend) not in ambiguous_names
        )
    if backend is BackendKind.LINUX_X86SIM:
        if len(claimed_uuids) > 1:
            return (), True
        # A UUID proven only by the device folder still names this device.
        collected.extend(claimed_uuids - {extract_uuid(alias) for alias in collected})
    return merge_aliases(collected, backend=backend, max_items=None), False


def _claimed_uuids(report: Mapping[str, Any]) -> set[str] | None:
    """Every UUID one x86sim report names, or None when a field is malformed."""
    claims: set[str] = set()
    for key in ("udid", "device_uuid", "uuid"):
        value = report.get(key)
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        uid = extract_uuid(value.strip()) if isinstance(value, str) else None
        if uid is None:
            return None
        claims.add(uid)
    for key in ("id", "device_id"):
        value = report.get(key)
        if isinstance(value, str) and (uid := extract_uuid(value.strip())) is not None:
            claims.add(uid)
    raw_id = report.get("id")
    expected_id = raw_id if isinstance(raw_id, str) else None
    for key in ("device_path", "path"):
        raw_path = report.get(key)
        if raw_path is None or (isinstance(raw_path, str) and not raw_path.strip()):
            continue
        status, uid = inspect_x86sim_device_udid_from_path(raw_path, expected_id=expected_id)
        if status == "invalid":
            return None
        if status == "ok" and uid is not None:
            claims.add(uid)
    return claims


def _reports_unready(report: Mapping[str, Any]) -> bool:
    return (
        report.get("reached_home") is False
        or report.get("home") is False
        or report.get("hung") is True
        or any(
            normalize_live_device_state(report[key]) != "running"
            for key in ("state", "status")
            if report.get(key) is not None
        )
    )


@dataclass(frozen=True)
class InventoryConflict:
    """An inconsistent observation can block its claimants but cannot prove readiness."""

    aliases: frozenset[str]


type InventoryEntry = Mapping[str, Any] | InventoryConflict
type ParsedEntry = tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]


def inventory_entry(item: Mapping[str, Any], backend: BackendKind) -> InventoryEntry:
    # Capture folder evidence once per inventory snapshot, before taking pool/freeze locks.
    row = dict(item)
    if backend is not BackendKind.LINUX_X86SIM:
        return row
    claims = {
        uid
        for key in ("udid", "device_uuid", "uuid", "id", "device_id")
        if isinstance(value := row.get(key), str) and (uid := extract_uuid(value.strip()))
    }
    raw_id = row.get("id")
    expected_id = raw_id if isinstance(raw_id, str) else None
    env_status: str = "absent"
    folder_uid: str | None = None
    path_values = [
        val
        for key in ("path", "device_path")
        if (val := row.get(key)) is not None and (not isinstance(val, str) or val.strip())
    ]
    for raw_p in path_values:
        st_p, uid_p = inspect_x86sim_device_udid_from_path(raw_p, expected_id=expected_id)
        if st_p == "invalid":
            env_status = "invalid"
        elif st_p == "ok" and uid_p is not None:
            claims.add(uid_p)
            if env_status != "invalid":
                env_status = "ok"
                folder_uid = uid_p
    names = {
        normalize_alias_key(value.strip(), backend=backend)
        for key in NAME_ENTRY_KEYS
        if isinstance(value := row.get(key), str) and value.strip()
    }
    is_schema1_folder = isinstance(raw_id, str) and raw_id.startswith("device-a64-")
    primary_path = path_values[0] if path_values else None
    validated_folder = (
        validate_x86sim_device_path(primary_path, expected_id=raw_id) if is_schema1_folder else None
    )
    unverified_folder = is_schema1_folder and (
        validated_folder is None or (env_status != "ok" and bool(claims))
    )
    if (
        env_status == "invalid"
        or len(claims) > 1
        or unverified_folder
        or (not claims and any(extract_uuid(n) for n in names))
    ):
        return InventoryConflict(frozenset(claims | names))
    existing_dev_uuid = row.get("device_uuid")
    if (
        env_status == "ok"
        and folder_uid
        and not (
            isinstance(existing_dev_uuid, str)
            and extract_uuid(existing_dev_uuid.strip()) is not None
        )
    ):
        row["device_uuid"] = folder_uid
    return row


def inspect_live_device_entries(driver: Any, backend: BackendKind) -> list[InventoryEntry] | None:
    """Call ``driver.list_devices()`` and return normalized mapping entries."""
    list_fn = getattr(driver, "list_devices", None)
    if not callable(list_fn):
        return None
    raw_devices = list_fn()
    if not isinstance(raw_devices, Sequence) or isinstance(raw_devices, (str, bytes)):
        return None
    entries: list[InventoryEntry] = []
    for item in raw_devices:
        if isinstance(item, Mapping):
            entries.append(inventory_entry(item, backend))
        elif hasattr(item, "to_dict") and callable(item.to_dict):
            converted = item.to_dict()
            if isinstance(converted, Mapping):
                entries.append(inventory_entry(converted, backend))
    return entries


@dataclass(frozen=True)
class _FreezeView:
    """The x86sim freeze files as one probe sees them. Other backends have none."""

    paths: SimboxPaths
    backend: BackendKind
    index: X86SimFreezeIndex | None
    prior: FreezeRecordRefs

    def check(self, names: Iterable[str], uuids: frozenset[str]) -> X86SimFreezeCheckResult:
        if self.backend is not BackendKind.LINUX_X86SIM:
            return X86SimFreezeCheckResult(confirmed=False, unverified=False)
        return check_prior_freeze(self.paths, names, uuids, self.prior, index=self.index)

    def check_entry(
        self, entry: Mapping[str, Any], names: Iterable[str]
    ) -> tuple[str, X86SimFreezeCheckResult]:
        """The state of one inventory row, once its freeze files have been taken into account."""
        raw_state = entry.get("state") or entry.get("status")
        if raw_state is None and isinstance(entry.get("running"), bool):
            raw_state = "running" if entry["running"] else "stopped"
        state = normalize_live_device_state(raw_state, frozen=entry.get("frozen") is True)
        uid = extract_entry_identity(entry, backend=self.backend)[1]
        check = self.check(names, _only(uid))
        if self.backend is not BackendKind.LINUX_X86SIM or state == "cold":
            return state, check
        if check.confirmed:
            return "frozen", check
        if state == "frozen":
            # The driver says frozen, but no local record proves it for this UUID. That rules
            # out a cached lease, and a cooldown may not be retired on it either.
            return state, replace(check, unverified=uid is not None or check.unverified)
        # A live but unready process neither confirms a stopped device nor permits a cached
        # grant. Legacy adapters may omit both readiness fields.
        if state == "unknown" or (
            state == "running"
            and (entry.get("home", True) is not True or entry.get("hung", False) is not False)
        ):
            return "unready", check
        return ("unknown" if check.unverified else state), check


class _FreezeTally:
    """Freeze files found for several identities. Unresolved files come first at the size cap."""

    def __init__(self) -> None:
        self.unresolved: list[tuple[str, ...]] = []
        self.verified: list[tuple[str, ...]] = []
        self.owners: dict[str, str | None] = {}
        self.tracked: tuple[str, ...] = ()
        self.unverified = False
        self.overflow = False

    def add(self, check: X86SimFreezeCheckResult, uid: str | None) -> None:
        self._group(check.tracked_basenames, set(check.unresolved_basenames))
        self.unverified |= check.unverified
        self.overflow |= check.overflow
        if uid is not None:
            owned = check.owned_basenames
            self._own({base: uid if base in owned else None for base in check.tracked_basenames})

    def add_all(self, other: _FreezeTally) -> None:
        self._group(other.tracked, {base for group in other.unresolved for base in group})
        self.unverified |= other.unverified
        self.overflow |= other.overflow
        self._own(other.owners)

    def _group(self, tracked: tuple[str, ...], unresolved: set[str]) -> None:
        self.unresolved.append(tuple(base for base in tracked if base in unresolved))
        self.verified.append(tuple(base for base in tracked if base not in unresolved))

    def _own(self, owners: Mapping[str, str | None]) -> None:
        for base, owner in owners.items():
            if self.owners.setdefault(base, owner) != owner:
                self.owners[base] = None

    def close(self) -> None:
        self.tracked, cut = merge_tracked_freeze_basenames(*self.unresolved, *self.verified)
        self.unverified |= cut
        self.overflow |= cut

    def as_probe_fields(self) -> dict[str, Any]:
        return {
            "unverified_freeze_record": self.unverified,
            "tracked_freeze_record_basenames": self.tracked,
            "tracked_freeze_record_owners": merge_tracked_freeze_owners(self.tracked, self.owners),
            "tracked_freeze_records_overflow": self.overflow,
        }


def _only(uid: str | None) -> frozenset[str]:
    return frozenset() if uid is None else frozenset({uid})


def evaluate_all_stored_uuid_candidates(
    view: _FreezeView,
    tally: _FreezeTally,
    *,
    uuids: set[str],
    raw_uuids: Sequence[str],
    other_names: Sequence[str],
    rows: Sequence[ParsedEntry],
) -> tuple[bool, bool, tuple[str, ...]]:
    """Return ``(all_stored_uuids_cooled, any_unverified_freeze, tracked_basenames)``."""
    all_cooled = True
    for uid in sorted(uuids):
        names = [*(raw for raw in raw_uuids if extract_uuid(raw) == uid), uid, *other_names]
        found = [row for row in rows if row[2] == uid]
        for entry, raw_uuid, _uid, row_names in found:
            ids = [*([] if raw_uuid is None else [raw_uuid]), *row_names, *names]
            state, check = view.check_entry(entry, ids)
            tally.add(check, uid)
            all_cooled &= state in COOLED_STATES
        if not found:
            tally.add(view.check(names, _only(uid)), uid)
    tally.close()
    return all_cooled and not tally.unverified, tally.unverified, tally.tracked


def check_x86sim_cached_grant_freeze(
    paths: SimboxPaths,
    slot: WarmPoolSlot,
    *,
    clean_name: str,
    merged_guard: Sequence[str],
    lock_acquired: bool,
) -> X86SimFreezeCheckResult:
    """Check x86sim freeze evidence under ``.freeze.lock`` before granting a cached lease."""
    if not lock_acquired:
        return X86SimFreezeCheckResult(
            confirmed=False,
            unverified=True,
            tracked_basenames=slot.tracked_freeze_record_basenames,
            overflow=slot.tracked_freeze_records_overflow,
        )
    names = merge_aliases(
        (clean_name,),
        slot.all_aliases(),
        merged_guard,
        backend=BackendKind.LINUX_X86SIM,
        max_items=None,
    )
    uuids = _only(extract_uuid(clean_name)) or frozenset(
        uid for name in names if (uid := extract_uuid(name)) is not None
    )
    return check_prior_freeze(paths, names, uuids, slot.freeze_refs())


class InventoryIndex:
    """One inventory observation, indexed by durable aliases in source order."""

    def __init__(self, entries: Sequence[InventoryEntry], backend: BackendKind) -> None:
        self.rows: list[ParsedEntry] = []
        self.by_alias: dict[str, list[int]] = {}
        conflicts: set[str] = set()
        names_to_ids: dict[str, set[str]] = {}
        for entry in entries:
            if isinstance(entry, InventoryConflict):
                conflicts.update(entry.aliases)
                continue
            raw, uid, names = extract_entry_identity(entry, backend=backend)
            index = len(self.rows)
            self.rows.append((entry, raw, uid, names))
            if uid is not None:
                self.by_alias.setdefault(uid, []).append(index)
            for name in names:
                key = normalize_alias_key(name, backend=backend)
                self.by_alias.setdefault(key, []).append(index)
                names_to_ids.setdefault(key, set()).add(uid or f"__entry_{index}")
        self.conflicts = frozenset(conflicts)
        self.ambiguous_names = frozenset(k for k, ids in names_to_ids.items() if len(ids) > 1)

    def candidates(self, keys: set[str]) -> list[ParsedEntry]:
        indices = {i for key in keys for i in self.by_alias.get(key, ())}
        # Include duplicate UUID claims even if only one row matched by name.
        for uid in {self.rows[i][2] for i in indices}:
            if uid is not None:
                indices.update(self.by_alias[uid])
        return [self.rows[i] for i in sorted(indices)]


def match_parsed_inventory_entries(
    parsed_entries: Sequence[ParsedEntry],
    *,
    backend: BackendKind,
    direct_uuid: str | None,
    search_uuids: set[str],
    search_keys: set[str],
) -> list[ParsedEntry]:
    """Select inventory rows matching the requested UUID or display-name search terms."""
    wanted = {direct_uuid} if direct_uuid is not None else search_uuids
    if wanted:
        return [row for row in parsed_entries if row[2] in wanted]
    matched = [
        row
        for row in parsed_entries
        if row[2] in search_keys
        or any(normalize_alias_key(name, backend=backend) in search_keys for name in row[3])
    ]
    if len(matched) == 1 and (uid := matched[0][2]) is not None:
        return [row for row in parsed_entries if row[2] == uid]
    return matched


def probe_live_device(
    paths: SimboxPaths,
    backend: BackendKind,
    device_name: str,
    driver: Any,
    *,
    entries: Sequence[InventoryEntry] | InventoryIndex | None = None,
    match_aliases: Iterable[str] = (),
    evaluate_all_stored_uuids: bool = False,
    freeze_index: X86SimFreezeIndex | None = None,
    prior: FreezeRecordRefs | None = None,
) -> LiveDeviceProbe:
    """Probe live driver inventory with disambiguated display-name and Android-serial handling.

    A requested UUID alone decides readiness. Otherwise the UUIDs already stored for the slot
    do, so a reused display name never leads to another device. Names decide only when no UUID
    is known. ``evaluate_all_stored_uuids`` also reports whether every stored UUID has cooled.
    """

    def merged(*groups: Iterable[str], **limits: Any) -> tuple[str, ...]:
        return merge_aliases(*groups, backend=backend, preserve_primary=device_name, **limits)

    is_android = backend is BackendKind.ANDROID
    direct_uuid = None if is_android else extract_uuid(device_name)
    search_terms = merged((device_name,), match_aliases, max_items=None)
    raw_uuids = [] if is_android else [term for term in search_terms if is_uuid_identifier(term)]
    other_names = tuple(term for term in search_terms if not is_uuid_identifier(term))
    search_uuids = {term.lower() for term in raw_uuids}
    # A UUID the slot already proved stays known when live inventory cannot be read.
    unique = len(search_uuids) == 1
    known_uuid = direct_uuid or (next(iter(search_uuids)) if unique else None)
    known_raw_uuid = device_name if direct_uuid else (raw_uuids[0] if unique else None)

    def unmatched(state: str, guards: tuple[str, ...], **found: Any) -> LiveDeviceProbe:
        stored = merged(
            (device_name,), raw_uuids, preferred_uuid=known_uuid, strict_priority_limit=False
        )
        values: dict[str, Any] = {
            "canonical_uuid": known_uuid,
            "raw_canonical_uuid": known_raw_uuid,
            "ambiguous_display_name": False,
            **found,
        }
        return LiveDeviceProbe(state, None, stored, guards, **values)

    uuid_guards = merged((device_name,), raw_uuids, max_items=None)
    raw_entries = entries
    if raw_entries is None and driver is not None:
        try:
            raw_entries = inspect_live_device_entries(driver, backend)
        except (SimboxError, OSError) as exc:
            error = sanitize_detail(str(exc)) or type(exc).__name__
            return unmatched("unknown", uuid_guards, probe_error=error)

    if freeze_index is None and backend is BackendKind.LINUX_X86SIM:
        freeze_index = warm_pool_index.build_x86sim_freeze_index(paths)
    prior = prior or FreezeRecordRefs()
    view = _FreezeView(paths, backend, freeze_index, prior)
    primary_uuids = _only(direct_uuid) or frozenset(search_uuids)

    if raw_entries is None:
        check = view.check((device_name, *other_names), primary_uuids)
        # An unusable inventory is an error, so mac-native without a verified UUID fails closed
        # instead of being dispatched by display name.
        return unmatched(
            "frozen" if check.confirmed else "unknown",
            uuid_guards,
            unverified_freeze_record=check.unverified,
            verified_freeze_record_name=check.confirmed_name,
            verified_freeze_record_basename=check.confirmed_basename,
            tracked_freeze_record_basenames=check.tracked_basenames,
            tracked_freeze_record_owners=override_tracked_freeze_owners(
                check.tracked_basenames, dict(prior.tracked_owners), dict(check.observed_owners)
            ),
            tracked_freeze_records_overflow=check.overflow,
            probe_error="inventory unavailable (driver does not expose a usable list_devices())",
        )

    inventory = (
        raw_entries
        if isinstance(raw_entries, InventoryIndex)
        else InventoryIndex(raw_entries, backend)
    )
    search_keys = {normalize_alias_key(term, backend=backend) for term in search_terms}
    if not inventory.conflicts.isdisjoint(search_keys):
        return LiveDeviceProbe(
            live_state="unknown",
            entry=None,
            persistent_aliases=uuid_guards,
            guard_aliases=search_terms,
            canonical_uuid=None,
            ambiguous_display_name=True,
            identity_conflict=True,
            probe_error="conflicting or unverified x86sim inventory identity",
        )
    rows = inventory.candidates(search_keys)
    ambiguous_names = inventory.ambiguous_names
    matched = match_parsed_inventory_entries(
        rows,
        backend=backend,
        direct_uuid=direct_uuid,
        search_uuids=search_uuids,
        search_keys=search_keys,
    )
    # Rows that now carry the requested display name, although the slot is bound to a UUID.
    name_key = normalize_alias_key(device_name, backend=backend)
    bearers = [
        row
        for row in rows
        if direct_uuid is None
        and search_uuids
        and any(normalize_alias_key(name, backend=backend) == name_key for name in row[3])
    ]
    name_reassigned = any(row[2] is not None and row[2] not in search_uuids for row in bearers)

    # A display name alone never proves that a simulator cooled, and neither does one UUID
    # while the slot stores others that were not looked at.
    evaluate_all = evaluate_all_stored_uuids and bool(search_uuids)
    covered = bool(search_uuids) or backend not in UUID_SIMULATOR_BACKENDS
    if direct_uuid is not None and not evaluate_all:
        covered = search_uuids == {direct_uuid}
    stored = _FreezeTally()
    stored_cooled: bool | None = None
    if evaluate_all:
        stored_cooled = evaluate_all_stored_uuid_candidates(
            view,
            stored,
            uuids=search_uuids,
            raw_uuids=raw_uuids,
            other_names=other_names,
            rows=rows,
        )[0]
    tally = _FreezeTally()

    if not matched:
        if evaluate_all and direct_uuid is None and not unique:
            # Each stored UUID was already checked on its own. One UUID's verified file would
            # look unverified against all of them together.
            check = X86SimFreezeCheckResult(confirmed=False, unverified=False)
        else:
            own = raw_uuids
            if direct_uuid is not None:
                own = [*(raw for raw in raw_uuids if extract_uuid(raw) == direct_uuid), direct_uuid]
            check = view.check([device_name, *own, *other_names], primary_uuids)
        tally.add(check, next(iter(primary_uuids)) if len(primary_uuids) == 1 else None)
        tally.add_all(stored)
        tally.close()
        # Whoever reuses the name now is only guarded, so cooling by name still sees its lease.
        reused = [
            alias
            for _entry, raw_uuid, _uid, names in bearers
            for alias in (*(() if raw_uuid is None else (raw_uuid,)), *names)
        ]
        return unmatched(
            "frozen" if check.confirmed else "cold",
            merged(search_terms, reused, max_items=None),
            canonical_uuid=direct_uuid if reused else known_uuid,
            ambiguous_names=ambiguous_names,
            name_reassigned_to_other_uuid=name_reassigned,
            all_candidates_cooled=not tally.unverified
            and (covered if stored_cooled is None else stored_cooled),
            verified_freeze_record_name=check.confirmed_name,
            verified_freeze_record_basename=check.confirmed_basename,
            **tally.as_probe_fields(),
        )

    if len(matched) == 1:
        entry, raw_uuid, uid, names = matched[0]
        live_serials = extract_live_android_serials(entry) if is_android else ()
        # The Android driver reports several running copies of one AVD as a single row.
        ambiguous = is_android and (entry.get("ambiguous") is True or len(live_serials) > 1)
        if ambiguous:
            ambiguous_names |= {
                normalize_alias_key(name, backend=backend) for name in (device_name, *names)
            }
        own_names = [device_name, *([] if raw_uuid is None else [raw_uuid])]
        own_names.extend(
            name
            for name in names
            if normalize_alias_key(name, backend=backend) not in ambiguous_names
        )
        persistent = merged(own_names)
        guards = merged(own_names, names, max_items=None)
        state, check = view.check_entry(entry, merged(guards, other_names, max_items=None))
        tally.add(check, uid)
        tally.add_all(stored)
        tally.close()
        cooled = state in COOLED_STATES and not tally.unverified
        return LiveDeviceProbe(
            live_state=state,
            entry=entry,
            persistent_aliases=persistent,
            guard_aliases=guards,
            canonical_uuid=uid,
            ambiguous_display_name=ambiguous,
            ambiguous_names=ambiguous_names,
            live_ephemeral_aliases=live_serials,
            raw_canonical_uuid=raw_uuid,
            name_reassigned_to_other_uuid=name_reassigned,
            inventory_confirmed_uuid=uid,
            all_candidates_cooled=cooled
            and (covered and not ambiguous if stored_cooled is None else stored_cooled),
            verified_freeze_record_name=check.confirmed_name,
            verified_freeze_record_basename=check.confirmed_basename,
            **tally.as_probe_fields(),
        )

    # One name, several devices: their UUIDs never become aliases, but every identifier stays
    # guarded, so cooling and acquiring refuse if any of them is leased.
    tally.add_all(stored)
    guard_names = [device_name]
    serials: list[str] = []
    states: set[str] = set()
    for entry, raw_uuid, uid, names in matched:
        ids = [*([] if raw_uuid is None else [raw_uuid]), *names]
        guard_names.extend(ids)
        if is_android:
            serials.extend(extract_live_android_serials(entry))
        state, check = view.check_entry(entry, (*ids, *other_names))
        tally.add(check, uid)
        states.add(state)
    tally.close()
    marked = is_android and any(row[0].get("ambiguous") is True for row in matched)
    return LiveDeviceProbe(
        live_state=next(
            (s for s in ("unready", "running", "unknown", "frozen", "standby") if s in states),
            "cold",
        ),
        entry=matched[0][0],
        persistent_aliases=(device_name,),
        guard_aliases=merged(guard_names, max_items=None),
        canonical_uuid=None,
        ambiguous_display_name=True,
        ambiguous_names=ambiguous_names,
        live_ephemeral_aliases=tuple(dict.fromkeys(serials)),
        all_candidates_cooled=not tally.unverified
        and states <= COOLED_STATES
        and (covered and not marked if stored_cooled is None else stored_cooled),
        **tally.as_probe_fields(),
    )

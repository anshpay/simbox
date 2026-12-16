"""Match live inventory to stored identities and resolve per-candidate freeze state."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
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
    X86SimFreezeCheckResult,
    filter_tracked_basenames_for_uuids,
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
    check_x86sim_freeze_records,
)
from simbox.fabric.warm_pool_models import LiveDeviceProbe, WarmPoolSlot
from simbox.fabric.warm_pool_transitions import COOLED_STATES, normalize_live_device_state
from simbox.native import inspect_x86sim_device_udid_from_path, validate_x86sim_device_path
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
    collected: list[str] = []
    if backend is not BackendKind.LINUX_X86SIM:

        def _collect_simple(mapping: Mapping[str, Any]) -> None:
            raw_uuid, _norm_uuid, names = extract_entry_identity(mapping, backend=backend)
            if raw_uuid is not None:
                collected.append(raw_uuid)
            for name in names:
                if normalize_alias_key(name, backend=backend) not in ambiguous_names:
                    collected.append(name)

        _collect_simple(data)
        for nested_key in ("device", "vm", "simulator"):
            nested = data.get(nested_key)
            if isinstance(nested, Mapping):
                _collect_simple(nested)
        return merge_aliases(collected, backend=backend, max_items=None), False

    claimed_uuids: set[str] = set()
    op_ids: set[str] = set()

    def _record_op_id(raw_val: object) -> None:
        if isinstance(raw_val, str) and raw_val.strip():
            op_ids.add(raw_val.strip())

    def _collect_strict_uuid_fields(mapping: Mapping[str, Any]) -> bool:
        for uuid_key in ("udid", "device_uuid", "uuid"):
            val = mapping.get(uuid_key)
            if val is None or (isinstance(val, str) and not val.strip()):
                continue
            if not isinstance(val, str):
                return False
            uid = extract_uuid(val.strip())
            if uid is None:
                return False
            claimed_uuids.add(uid)
        for id_key in ("id", "device_id"):
            val = mapping.get(id_key)
            if isinstance(val, str) and (uid := extract_uuid(val.strip())) is not None:
                claimed_uuids.add(uid)
        return True

    def _has_unready_claim(mapping: Mapping[str, Any]) -> bool:
        if mapping.get("reached_home") is False:
            return True
        if mapping.get("home") is False or mapping.get("hung") is True:
            return True
        for st_key in ("state", "status"):
            raw_st = mapping.get(st_key)
            if raw_st is not None and normalize_live_device_state(raw_st) != "running":
                return True
        return False

    def _inspect_path_fields(mapping: Mapping[str, Any]) -> bool:
        raw_id = mapping.get("id")
        expected_id = raw_id if isinstance(raw_id, str) else None
        for path_key in ("device_path", "path"):
            raw_p = mapping.get(path_key)
            if raw_p is None or (isinstance(raw_p, str) and not raw_p.strip()):
                continue
            p_status, p_uid = inspect_x86sim_device_udid_from_path(raw_p, expected_id=expected_id)
            if p_status == "invalid":
                return False
            if p_status == "ok" and p_uid is not None:
                claimed_uuids.add(p_uid)
        return True

    _record_op_id(data.get("boot_op_id"))
    if _collect_inline_boot_op_id(driver, data, op_ids):
        return (), True
    if not _collect_strict_uuid_fields(data) or not _inspect_path_fields(data):
        return (), True
    if check_readiness and _has_unready_claim(data):
        return (), True

    raw_bt = data.get("boot_transition")
    if isinstance(raw_bt, Mapping):
        _record_op_id(raw_bt.get("op_id"))
        if not _collect_strict_uuid_fields(raw_bt) or not _inspect_path_fields(raw_bt):
            return (), True
        if check_readiness and _has_unready_claim(raw_bt):
            return (), True

    raw_boot = data.get("boot")
    if isinstance(raw_boot, Mapping):
        _record_op_id(raw_boot.get("op_id"))
        if not _collect_strict_uuid_fields(raw_boot) or not _inspect_path_fields(raw_boot):
            return (), True
        if check_readiness and _has_unready_claim(raw_boot):
            return (), True

    if len(op_ids) > 1:
        return (), True

    mappings_to_check: list[Mapping[str, Any]] = [data]
    for nested_key in ("device", "vm", "simulator"):
        nested = data.get(nested_key)
        if isinstance(nested, Mapping):
            if not _collect_strict_uuid_fields(nested) or not _inspect_path_fields(nested):
                return (), True
            if check_readiness and _has_unready_claim(nested):
                return (), True
            mappings_to_check.append(nested)

    for mapping in mappings_to_check:
        normalized = inventory_entry(mapping, backend)
        if isinstance(normalized, InventoryConflict):
            return (), True
        raw_uuid, norm_uuid, names = extract_entry_identity(normalized, backend=backend)
        if norm_uuid is not None:
            claimed_uuids.add(norm_uuid)
        if raw_uuid is not None:
            collected.append(raw_uuid)
        for name in names:
            if normalize_alias_key(name, backend=backend) not in ambiguous_names:
                collected.append(name)

    if len(claimed_uuids) > 1:
        return (), True
    if len(claimed_uuids) == 1:
        only_claimed = next(iter(claimed_uuids))
        if not any(extract_uuid(a) == only_claimed for a in collected):
            collected.append(only_claimed)
    return merge_aliases(collected, backend=backend, max_items=None), False


def extract_aliases_from_action_data(
    data: Mapping[str, Any],
    *,
    backend: BackendKind,
    ambiguous_names: frozenset[str] = frozenset(),
) -> tuple[str, ...]:
    """Extract safe persistent aliases from a driver action's ``data`` dict."""
    aliases, _conflict = inspect_action_data_identity(
        data, backend=backend, ambiguous_names=ambiguous_names
    )
    return aliases


@dataclass(frozen=True)
class InventoryConflict:
    """An inconsistent observation can block its claimants but cannot prove readiness."""

    aliases: frozenset[str]


type InventoryEntry = Mapping[str, Any] | InventoryConflict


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


def entry_live_state_with_freeze_info(
    paths: SimboxPaths,
    backend: BackendKind,
    entry: Mapping[str, Any],
    check_names: Iterable[str],
    *,
    freeze_index: X86SimFreezeIndex | None = None,
    prior_freeze_record_name: str | None = None,
    prior_freeze_record_basename: str | None = None,
    prior_tracked_freeze_basenames: Iterable[str] = (),
    prior_tracked_freeze_owners: Mapping[str, str] | None = None,
    prior_tracked_freeze_overflow: bool = False,
    owned_basenames_out: set[str] | None = None,
    unresolved_basenames_out: set[str] | None = None,
    overflow_out: list[bool] | None = None,
) -> tuple[str, bool, str | None, str | None, tuple[str, ...]]:
    is_frozen_entry = entry.get("frozen") is True
    raw_state = entry.get("state") or entry.get("status")
    if raw_state is None and isinstance(entry.get("running"), bool):
        raw_state = "running" if entry["running"] else "stopped"
    normalized = normalize_live_device_state(raw_state, frozen=is_frozen_entry)
    if backend is BackendKind.LINUX_X86SIM:
        entry_uuid = extract_entry_identity(entry, backend=backend)[1]
        expected_uuids = frozenset({entry_uuid}) if entry_uuid is not None else frozenset()
        check = check_x86sim_freeze_records(
            paths,
            check_names,
            expected_uuids,
            freeze_index=freeze_index,
            prior_freeze_record_name=prior_freeze_record_name,
            prior_freeze_record_basename=prior_freeze_record_basename,
            prior_tracked_freeze_basenames=prior_tracked_freeze_basenames,
            prior_tracked_freeze_owners=prior_tracked_freeze_owners,
            prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
        )
        if owned_basenames_out is not None and check.owned_basenames:
            owned_basenames_out.update(check.owned_basenames)
        if unresolved_basenames_out is not None and check.unresolved_basenames:
            unresolved_basenames_out.update(check.unresolved_basenames)
        if overflow_out is not None and check.overflow:
            overflow_out.append(True)
        if normalized == "cold":
            return (
                "cold",
                check.unverified,
                check.confirmed_name if check.confirmed else None,
                check.confirmed_basename if check.confirmed else None,
                check.tracked_basenames,
            )
        if normalized == "frozen":
            if check.confirmed:
                return (
                    "frozen",
                    check.unverified,
                    check.confirmed_name,
                    check.confirmed_basename,
                    check.tracked_basenames,
                )
            # CR R63 Outside #1: Driver-reported Frozen rules out a cached warm lease.
            # For a UUID-bound device without a matching local Turbo record, mark as
            # unverified so cooldowns cannot retire and reconciliation saves a non-cacheable state.
            return (
                "frozen",
                entry_uuid is not None or check.unverified,
                None,
                None,
                check.tracked_basenames,
            )
        if check.confirmed:
            return (
                "frozen",
                check.unverified,
                check.confirmed_name,
                check.confirmed_basename,
                check.tracked_basenames,
            )
        # A live but unready process neither confirms a stopped device nor
        # permits a cached grant. Legacy adapters may omit both readiness fields.
        if normalized == "unknown" or (
            normalized == "running"
            and (entry.get("home", True) is not True or entry.get("hung", False) is not False)
        ):
            return "unready", check.unverified, None, None, check.tracked_basenames
        if check.unverified:
            return "unknown", True, None, None, check.tracked_basenames
    return normalized, False, None, None, ()


def evaluate_all_stored_uuid_candidates(
    paths: SimboxPaths,
    backend: BackendKind,
    *,
    all_candidate_uuids: set[str],
    raw_search_uuids: Sequence[str],
    non_uuid_search_terms: Sequence[str],
    parsed_entries: Sequence[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]],
    has_stable_cool_identity: bool,
    freeze_index: X86SimFreezeIndex | None = None,
    prior_freeze_record_name: str | None = None,
    prior_freeze_record_basename: str | None = None,
    prior_tracked_freeze_basenames: Iterable[str] = (),
    prior_tracked_freeze_owners: Mapping[str, str] | None = None,
    prior_tracked_freeze_overflow: bool = False,
    candidate_owners_out: dict[str, str | None] | None = None,
    candidate_unresolved_out: set[str] | None = None,
    overflow_out: list[bool] | None = None,
) -> tuple[bool, bool, tuple[str, ...]]:
    """Return ``(all_stored_uuids_cooled, any_unverified_freeze, tracked_basenames)``."""
    uuid_to_entries: dict[
        str, list[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]]
    ] = {}
    for item in parsed_entries:
        if item[2] is not None and item[2] in all_candidate_uuids:
            uuid_to_entries.setdefault(item[2], []).append(item)
    raw_uuids_by_norm: dict[str, list[str]] = {}
    for raw_u in raw_search_uuids:
        norm_u = extract_uuid(raw_u)
        if norm_u is not None:
            raw_uuids_by_norm.setdefault(norm_u, []).append(raw_u)

    owners_map = dict(prior_tracked_freeze_owners) if prior_tracked_freeze_owners else {}
    all_cooled = has_stable_cool_identity
    any_unverified = False
    unresolved_groups: list[tuple[str, ...]] = []
    verified_groups: list[tuple[str, ...]] = []
    for cand_uuid in sorted(all_candidate_uuids):
        cand_allowed = frozenset({cand_uuid})
        cand_prior_tracked = filter_tracked_basenames_for_uuids(
            prior_tracked_freeze_basenames, owners_map, cand_allowed
        )
        cand_prior_name = (
            prior_freeze_record_name
            if (
                prior_freeze_record_name is not None
                and owners_map.get(f"{prior_freeze_record_name}.json") in (None, cand_uuid)
            )
            else None
        )
        cand_prior_basename = (
            prior_freeze_record_basename
            if (
                prior_freeze_record_basename is not None
                and owners_map.get(prior_freeze_record_basename) in (None, cand_uuid)
            )
            else None
        )
        cand_entries = uuid_to_entries.get(cand_uuid, ())
        if cand_entries:
            for entry_c, raw_u_c, _norm_u_c, names_c in cand_entries:
                entry_ids_c: list[str] = [*([] if raw_u_c is None else [raw_u_c]), *names_c]
                if backend is BackendKind.LINUX_X86SIM:
                    entry_ids_c.extend(raw_uuids_by_norm.get(cand_uuid, ()))
                    entry_ids_c.append(cand_uuid)
                    entry_ids_c.extend(non_uuid_search_terms)
                entry_owned_c: set[str] = set()
                entry_unres_c: set[str] = set()
                st_c, unv_c, _name_c, _base_c, tracked_c = entry_live_state_with_freeze_info(
                    paths,
                    backend,
                    entry_c,
                    entry_ids_c,
                    freeze_index=freeze_index,
                    prior_freeze_record_name=cand_prior_name,
                    prior_freeze_record_basename=cand_prior_basename,
                    prior_tracked_freeze_basenames=cand_prior_tracked,
                    prior_tracked_freeze_owners=owners_map,
                    prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
                    owned_basenames_out=entry_owned_c,
                    unresolved_basenames_out=entry_unres_c,
                    overflow_out=overflow_out,
                )
                if tracked_c:
                    if entry_unres_c:
                        unresolved_groups.append(tuple(b for b in tracked_c if b in entry_unres_c))
                        if candidate_unresolved_out is not None:
                            candidate_unresolved_out.update(entry_unres_c)
                    verified_groups.append(tuple(b for b in tracked_c if b not in entry_unres_c))
                    if candidate_owners_out is not None:
                        for base_c in tracked_c:
                            cand_owner = cand_uuid if base_c in entry_owned_c else None
                            if base_c not in candidate_owners_out:
                                candidate_owners_out[base_c] = cand_owner
                            elif candidate_owners_out[base_c] != cand_owner:
                                candidate_owners_out[base_c] = None
                if unv_c:
                    any_unverified = True
                if st_c not in COOLED_STATES:
                    all_cooled = False
        elif backend is BackendKind.LINUX_X86SIM:
            absent_names = [
                *raw_uuids_by_norm.get(cand_uuid, ()),
                cand_uuid,
                *non_uuid_search_terms,
            ]
            absent_check = check_x86sim_freeze_records(
                paths,
                absent_names,
                frozenset({cand_uuid}),
                freeze_index=freeze_index,
                prior_freeze_record_name=cand_prior_name,
                prior_freeze_record_basename=cand_prior_basename,
                prior_tracked_freeze_basenames=cand_prior_tracked,
                prior_tracked_freeze_owners=owners_map,
                prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            )
            if absent_check.overflow and overflow_out is not None:
                overflow_out.append(True)
            if absent_check.tracked_basenames:
                absent_unres = set(absent_check.unresolved_basenames)
                if absent_unres:
                    unresolved_groups.append(
                        tuple(b for b in absent_check.tracked_basenames if b in absent_unres)
                    )
                    if candidate_unresolved_out is not None:
                        candidate_unresolved_out.update(absent_unres)
                verified_groups.append(
                    tuple(b for b in absent_check.tracked_basenames if b not in absent_unres)
                )
                if candidate_owners_out is not None:
                    absent_owned = set(absent_check.owned_basenames)
                    for base_a in absent_check.tracked_basenames:
                        cand_owner = cand_uuid if base_a in absent_owned else None
                        if base_a not in candidate_owners_out:
                            candidate_owners_out[base_a] = cand_owner
                        elif candidate_owners_out[base_a] != cand_owner:
                            candidate_owners_out[base_a] = None
            if absent_check.unverified:
                any_unverified = True
                all_cooled = False
    merged_tracked, tracked_overflow = merge_tracked_freeze_basenames(
        *unresolved_groups,
        *verified_groups,
    )
    if tracked_overflow:
        any_unverified = True
        all_cooled = False
        if overflow_out is not None:
            overflow_out.append(True)
    return all_cooled and not any_unverified, any_unverified, merged_tracked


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
    idx = warm_pool_index.build_x86sim_freeze_index(paths)
    check_names = merge_aliases(
        (clean_name,),
        slot.all_aliases(),
        merged_guard,
        backend=BackendKind.LINUX_X86SIM,
        max_items=None,
    )
    direct_uuid = extract_uuid(clean_name)
    expected_uuids = (
        frozenset({direct_uuid})
        if direct_uuid is not None
        else frozenset(u for a in check_names if (u := extract_uuid(a)) is not None)
    )
    owners_map = dict(slot.tracked_freeze_record_owners)
    scoped_tracked = (
        filter_tracked_basenames_for_uuids(
            slot.tracked_freeze_record_basenames, owners_map, expected_uuids
        )
        if expected_uuids
        else slot.tracked_freeze_record_basenames
    )
    scoped_name = (
        slot.freeze_record_name
        if (
            slot.freeze_record_name is not None
            and (
                not expected_uuids
                or owners_map.get(f"{slot.freeze_record_name}.json") in (None, *expected_uuids)
            )
        )
        else None
    )
    scoped_basename = (
        slot.freeze_record_basename
        if (
            slot.freeze_record_basename is not None
            and (
                not expected_uuids
                or owners_map.get(slot.freeze_record_basename) in (None, *expected_uuids)
            )
        )
        else None
    )
    return check_x86sim_freeze_records(
        paths,
        check_names,
        expected_uuids,
        freeze_index=idx,
        prior_freeze_record_name=scoped_name,
        prior_freeze_record_basename=scoped_basename,
        prior_tracked_freeze_basenames=scoped_tracked,
        prior_tracked_freeze_owners=owners_map,
        prior_tracked_freeze_overflow=slot.tracked_freeze_records_overflow,
    )


type ParsedEntry = tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]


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
    parsed_entries: Sequence[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]],
    *,
    backend: BackendKind,
    direct_uuid: str | None,
    search_uuids: set[str | None],
    search_keys: set[str],
) -> list[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]]:
    """Select inventory rows matching the requested UUID or display-name search terms."""
    matched: list[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]] = []
    if direct_uuid is not None and backend is not BackendKind.ANDROID:
        for item in parsed_entries:
            if item[2] is not None and item[2] == direct_uuid:
                matched.append(item)
    elif search_uuids and backend is not BackendKind.ANDROID:
        for item in parsed_entries:
            if item[2] is not None and item[2] in search_uuids:
                matched.append(item)
    else:
        for item in parsed_entries:
            _entry, _ruuid, nuuid, names = item
            if nuuid is not None and nuuid in search_keys:
                matched.append(item)
                continue
            if any(normalize_alias_key(n, backend=backend) in search_keys for n in names):
                matched.append(item)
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
    prior_freeze_record_name: str | None = None,
    prior_freeze_record_basename: str | None = None,
    prior_tracked_freeze_basenames: Iterable[str] = (),
    prior_tracked_freeze_owners: Mapping[str, str] | None = None,
    prior_tracked_freeze_overflow: bool = False,
) -> LiveDeviceProbe:
    """Probe live driver inventory with disambiguated display-name and Android-serial handling."""
    direct_uuid = extract_uuid(device_name) if backend is not BackendKind.ANDROID else None
    raw_direct_uuid = device_name if direct_uuid is not None else None
    search_terms = merge_aliases(
        (device_name,),
        match_aliases,
        backend=backend,
        preserve_primary=device_name,
        max_items=None,
    )
    raw_search_uuids = (
        [t for t in search_terms if is_uuid_identifier(t)]
        if backend is not BackendKind.ANDROID
        else []
    )
    non_uuid_search_terms = (
        tuple(t for t in search_terms if not is_uuid_identifier(t))
        if backend is not BackendKind.ANDROID
        else ()
    )
    search_uuids = {extract_uuid(t) for t in raw_search_uuids}
    # CodeRabbit R5 #1: Retain a uniquely verified UUID from stored aliases even when live
    # inventory probing fails or driver omits list_devices().
    stored_unique_uuid = direct_uuid or (
        next(iter(search_uuids)) if len(search_uuids) == 1 else None
    )
    stored_raw_unique_uuid = raw_direct_uuid or (
        raw_search_uuids[0] if len(search_uuids) == 1 and raw_search_uuids else None
    )
    error_guard = merge_aliases(
        (device_name,),
        raw_search_uuids,
        backend=backend,
        preserve_primary=device_name,
        max_items=None,
    )

    raw_entries = entries
    if raw_entries is None and driver is not None:
        try:
            raw_entries = inspect_live_device_entries(driver, backend)
        except (SimboxError, OSError) as exc:
            error_persistent = merge_aliases(
                (device_name,),
                raw_search_uuids,
                backend=backend,
                preserve_primary=device_name,
                preferred_uuid=stored_unique_uuid,
                strict_priority_limit=False,
            )
            return LiveDeviceProbe(
                live_state="unknown",
                entry=None,
                persistent_aliases=error_persistent,
                guard_aliases=error_guard,
                canonical_uuid=stored_unique_uuid,
                ambiguous_display_name=False,
                raw_canonical_uuid=stored_raw_unique_uuid,
                probe_error=sanitize_detail(str(exc)) or type(exc).__name__,
            )

    x86_freeze_index = (
        freeze_index
        if freeze_index is not None
        else (
            warm_pool_index.build_x86sim_freeze_index(paths)
            if backend is BackendKind.LINUX_X86SIM
            else None
        )
    )

    if raw_entries is None:
        raw_owners_map = dict(prior_tracked_freeze_owners) if prior_tracked_freeze_owners else {}
        primary_expected_uuids = (
            frozenset({direct_uuid})
            if direct_uuid is not None
            else frozenset(u for u in search_uuids if u is not None)
        )
        raw_prior_tracked = (
            filter_tracked_basenames_for_uuids(
                prior_tracked_freeze_basenames, raw_owners_map, primary_expected_uuids
            )
            if primary_expected_uuids
            else prior_tracked_freeze_basenames
        )
        raw_prior_name = (
            prior_freeze_record_name
            if (
                prior_freeze_record_name is not None
                and (
                    not primary_expected_uuids
                    or raw_owners_map.get(f"{prior_freeze_record_name}.json")
                    in (None, *primary_expected_uuids)
                )
            )
            else None
        )
        raw_prior_basename = (
            prior_freeze_record_basename
            if (
                prior_freeze_record_basename is not None
                and (
                    not primary_expected_uuids
                    or raw_owners_map.get(prior_freeze_record_basename)
                    in (None, *primary_expected_uuids)
                )
            )
            else None
        )
        raw_check = (
            check_x86sim_freeze_records(
                paths,
                (device_name, *non_uuid_search_terms),
                primary_expected_uuids,
                freeze_index=x86_freeze_index,
                prior_freeze_record_name=raw_prior_name,
                prior_freeze_record_basename=raw_prior_basename,
                prior_tracked_freeze_basenames=raw_prior_tracked,
                prior_tracked_freeze_owners=raw_owners_map,
                prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            )
            if backend is BackendKind.LINUX_X86SIM
            else X86SimFreezeCheckResult(confirmed=False, unverified=False)
        )
        raw_owners_out = override_tracked_freeze_owners(
            raw_check.tracked_basenames,
            raw_owners_map,
            dict(raw_check.observed_owners),
        )
        frozen_state = "frozen" if raw_check.confirmed else "unknown"
        error_persistent = merge_aliases(
            (device_name,),
            raw_search_uuids,
            backend=backend,
            preserve_primary=device_name,
            preferred_uuid=stored_unique_uuid,
            strict_priority_limit=False,
        )
        # CodeRabbit R6 verification reply (PRRC_kwDOWLcHvc8AAAABJGjVSg): When list_devices() is
        # missing or returns a non-sequence, mark probe_error so mac-native fails closed without a
        # verified UUID instead of falling back to display-name dispatch!
        return LiveDeviceProbe(
            live_state=frozen_state,
            entry=None,
            persistent_aliases=error_persistent,
            guard_aliases=error_guard,
            canonical_uuid=stored_unique_uuid,
            ambiguous_display_name=False,
            raw_canonical_uuid=stored_raw_unique_uuid,
            unverified_freeze_record=raw_check.unverified,
            verified_freeze_record_name=raw_check.confirmed_name,
            verified_freeze_record_basename=raw_check.confirmed_basename,
            tracked_freeze_record_basenames=raw_check.tracked_basenames,
            tracked_freeze_record_owners=raw_owners_out,
            tracked_freeze_records_overflow=raw_check.overflow,
            probe_error="inventory unavailable (driver does not expose a usable list_devices())",
        )

    inventory = (
        raw_entries
        if isinstance(raw_entries, InventoryIndex)
        else InventoryIndex(raw_entries, backend)
    )
    search_keys = {normalize_alias_key(t, backend=backend) for t in search_terms}
    if not inventory.conflicts.isdisjoint(search_keys):
        return LiveDeviceProbe(
            live_state="unknown",
            entry=None,
            persistent_aliases=error_guard,
            guard_aliases=search_terms,
            canonical_uuid=None,
            ambiguous_display_name=True,
            identity_conflict=True,
            probe_error="conflicting or unverified x86sim inventory identity",
        )
    parsed_entries = inventory.candidates(search_keys)
    ambiguous_names = inventory.ambiguous_names

    # CodeRabbit R3 #1, R10 #1, R23 #3 & R24 #2:
    # - When the caller explicitly requests a UUID (direct_uuid is not None, non-Android), ALWAYS
    #   derive the row's primary live_state, entry, canonical_uuid, inventory_confirmed_uuid,
    #   persistent_aliases, and ambiguous_display_name strictly from direct_uuid ONLY! Never mix
    #   another stored candidate UUID B's state into A's readiness.
    # - SEPARATELY, when evaluate_all_stored_uuids=True (reconciliation only), compute
    #   all_candidates_cooled across EVERY stored candidate UUID (search_uuids | {direct_uuid})
    #   from the same inventory snapshot so pending/interrupted cooldowns clear iff ALL stored
    #   candidates are cooled.
    # - When a display-name slot already has stored UUID(s), search only those stored UUIDs so
    #   display-name reuse never hijacks a different UUID.
    all_candidate_uuids: set[str] = (
        {u for u in search_uuids if u is not None}
        | ({direct_uuid} if direct_uuid is not None else set())
        if backend is not BackendKind.ANDROID
        else set()
    )
    eval_all_uuids = (
        evaluate_all_stored_uuids
        and backend is not BackendKind.ANDROID
        and bool(all_candidate_uuids)
    )
    matched = match_parsed_inventory_entries(
        parsed_entries,
        backend=backend,
        direct_uuid=direct_uuid,
        search_uuids=search_uuids,
        search_keys=search_keys,
    )

    # Detect whether caller addressed a mutable display name that now belongs to a DIFFERENT
    # UUID in live inventory (CodeRabbit R4 #2).
    name_reassigned_to_other_uuid = False
    if direct_uuid is None and search_uuids and backend is not BackendKind.ANDROID:
        dev_key = normalize_alias_key(device_name, backend=backend)
        for _entry, _ruuid, nuuid, names in parsed_entries:
            if (
                nuuid is not None
                and nuuid not in search_uuids
                and any(normalize_alias_key(n, backend=backend) == dev_key for n in names)
            ):
                name_reassigned_to_other_uuid = True
                break

    # CodeRabbit R16 #6, R17 #4, R19 #6, R23 #3 & R24 #2:
    # - On UUID-capable simulator backends, a mutable display name alone (neither explicit UUID
    #   nor recorded slot UUID) CANNOT prove cooling completed.
    # - When an explicit-UUID slot ALSO stores additional candidate UUIDs and ONLY direct_uuid
    #   was probed (not eval_all_uuids), remaining stored candidates were unchecked and MUST NOT
    #   mark all_candidates_cooled=True!
    # - When eval_all_uuids is True, evaluate cooldown completion independently across ALL stored
    #   candidate UUIDs without altering primary direct_uuid readiness.
    has_stable_cool_identity = (
        backend not in UUID_SIMULATOR_BACKENDS or direct_uuid is not None or bool(search_uuids)
    )
    probe_missed_stored_uuids = (
        not eval_all_uuids
        and direct_uuid is not None
        and backend is not BackendKind.ANDROID
        and bool(search_uuids - {direct_uuid})
    )
    has_complete_cool_coverage = has_stable_cool_identity and not probe_missed_stored_uuids
    prior_owners_map = dict(prior_tracked_freeze_owners) if prior_tracked_freeze_owners else {}
    all_stored_uuids_cooled: bool | None = None
    any_candidate_unverified_freeze = False
    candidate_tracked_basenames: tuple[str, ...] = ()
    candidate_owners_out: dict[str, str | None] = {}
    candidate_unresolved_out: set[str] = set()
    candidate_overflow_flags: list[bool] = []
    if eval_all_uuids:
        (
            all_stored_uuids_cooled,
            any_candidate_unverified_freeze,
            candidate_tracked_basenames,
        ) = evaluate_all_stored_uuid_candidates(
            paths,
            backend,
            all_candidate_uuids=all_candidate_uuids,
            raw_search_uuids=raw_search_uuids,
            non_uuid_search_terms=non_uuid_search_terms,
            parsed_entries=parsed_entries,
            has_stable_cool_identity=has_stable_cool_identity,
            freeze_index=x86_freeze_index,
            prior_freeze_record_name=prior_freeze_record_name,
            prior_freeze_record_basename=prior_freeze_record_basename,
            prior_tracked_freeze_basenames=prior_tracked_freeze_basenames,
            prior_tracked_freeze_owners=prior_owners_map,
            prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            candidate_owners_out=candidate_owners_out,
            candidate_unresolved_out=candidate_unresolved_out,
            overflow_out=candidate_overflow_flags,
        )

    if not matched:
        absent_primary_owners: dict[str, str | None] = {}
        if eval_all_uuids and direct_uuid is None and len(all_candidate_uuids) > 1:
            # Every stored candidate UUID and display alias was already evaluated per-UUID in
            # _evaluate_all_stored_uuid_candidates; do not treat one candidate's verified freeze
            # file as unverified against the combined multi-UUID set.
            absent_primary_check = X86SimFreezeCheckResult(confirmed=False, unverified=False)
        else:
            primary_expected_uuids = (
                frozenset({direct_uuid})
                if direct_uuid is not None
                else frozenset(u for u in search_uuids if u is not None)
            )
            absent_prior_tracked = (
                filter_tracked_basenames_for_uuids(
                    prior_tracked_freeze_basenames, prior_owners_map, primary_expected_uuids
                )
                if primary_expected_uuids
                else prior_tracked_freeze_basenames
            )
            absent_prior_name = (
                prior_freeze_record_name
                if (
                    prior_freeze_record_name is not None
                    and (
                        not primary_expected_uuids
                        or prior_owners_map.get(f"{prior_freeze_record_name}.json")
                        in (None, *primary_expected_uuids)
                    )
                )
                else None
            )
            absent_prior_basename = (
                prior_freeze_record_basename
                if (
                    prior_freeze_record_basename is not None
                    and (
                        not primary_expected_uuids
                        or prior_owners_map.get(prior_freeze_record_basename)
                        in (None, *primary_expected_uuids)
                    )
                )
                else None
            )
            absent_primary_names: list[str] = [device_name]
            if direct_uuid is not None:
                absent_primary_names.extend(
                    u for u in raw_search_uuids if extract_uuid(u) == direct_uuid
                )
                absent_primary_names.append(direct_uuid)
            else:
                absent_primary_names.extend(raw_search_uuids)
            absent_primary_names.extend(non_uuid_search_terms)
            absent_primary_check = (
                check_x86sim_freeze_records(
                    paths,
                    absent_primary_names,
                    primary_expected_uuids,
                    freeze_index=x86_freeze_index,
                    prior_freeze_record_name=absent_prior_name,
                    prior_freeze_record_basename=absent_prior_basename,
                    prior_tracked_freeze_basenames=absent_prior_tracked,
                    prior_tracked_freeze_owners=prior_owners_map,
                    prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
                )
                if backend is BackendKind.LINUX_X86SIM
                else X86SimFreezeCheckResult(confirmed=False, unverified=False)
            )
            if len(primary_expected_uuids) == 1:
                only_primary_uid = next(iter(primary_expected_uuids))
                absent_owned = set(absent_primary_check.owned_basenames)
                for base_p in absent_primary_check.tracked_basenames:
                    absent_primary_owners[base_p] = (
                        only_primary_uid if base_p in absent_owned else None
                    )
        absent_primary_unres = set(absent_primary_check.unresolved_basenames)
        combined_absent_tracked, absent_tracked_overflow = merge_tracked_freeze_basenames(
            tuple(b for b in absent_primary_check.tracked_basenames if b in absent_primary_unres),
            tuple(b for b in candidate_tracked_basenames if b in candidate_unresolved_out),
            tuple(
                b for b in absent_primary_check.tracked_basenames if b not in absent_primary_unres
            ),
            tuple(b for b in candidate_tracked_basenames if b not in candidate_unresolved_out),
        )
        combined_absent_owners = merge_tracked_freeze_owners(
            combined_absent_tracked,
            absent_primary_owners,
            candidate_owners_out,
        )
        unverified_freeze = (
            absent_primary_check.unverified
            or any_candidate_unverified_freeze
            or absent_tracked_overflow
        )
        frozen_state = "frozen" if absent_primary_check.confirmed else "cold"
        preserved_uuids = raw_search_uuids if backend is not BackendKind.ANDROID else []
        fallback_persistent = merge_aliases(
            (device_name,),
            preserved_uuids,
            backend=backend,
            preserve_primary=device_name,
            preferred_uuid=stored_unique_uuid,
            strict_priority_limit=False,
        )
        # If caller addressed a display name (not a UUID) whose old UUID vanished, include any
        # live device currently reusing that display name ONLY in guard_aliases so cooling by
        # display name still checks leases on the current bearer without contaminating state!
        reused_name_ids: list[str] = []
        if direct_uuid is None and search_uuids and backend is not BackendKind.ANDROID:
            dev_key = normalize_alias_key(device_name, backend=backend)
            for _entry, ruuid, _nuuid, names in parsed_entries:
                if any(normalize_alias_key(n, backend=backend) == dev_key for n in names):
                    if ruuid is not None:
                        reused_name_ids.append(ruuid)
                    reused_name_ids.extend(names)
        fallback_guard = merge_aliases(
            (device_name,),
            search_terms,
            preserved_uuids,
            reused_name_ids,
            backend=backend,
            preserve_primary=device_name,
            max_items=None,
        )
        fallback_uuid = (
            direct_uuid
            if reused_name_ids
            else (direct_uuid or (next(iter(search_uuids)) if len(search_uuids) == 1 else None))
        )
        fallback_raw_uuid = raw_direct_uuid or (
            preserved_uuids[0] if len(search_uuids) == 1 and preserved_uuids else None
        )
        return LiveDeviceProbe(
            live_state=frozen_state,
            entry=None,
            persistent_aliases=fallback_persistent,
            guard_aliases=fallback_guard,
            canonical_uuid=fallback_uuid,
            ambiguous_display_name=False,
            ambiguous_names=ambiguous_names,
            raw_canonical_uuid=fallback_raw_uuid,
            name_reassigned_to_other_uuid=name_reassigned_to_other_uuid,
            all_candidates_cooled=(
                not unverified_freeze
                and (
                    all_stored_uuids_cooled
                    if all_stored_uuids_cooled is not None
                    else has_complete_cool_coverage
                )
            ),
            unverified_freeze_record=unverified_freeze,
            verified_freeze_record_name=absent_primary_check.confirmed_name,
            verified_freeze_record_basename=absent_primary_check.confirmed_basename,
            tracked_freeze_record_basenames=combined_absent_tracked,
            tracked_freeze_record_owners=combined_absent_owners,
            tracked_freeze_records_overflow=bool(
                absent_primary_check.overflow
                or absent_tracked_overflow
                or bool(candidate_overflow_flags)
            ),
        )

    if len(matched) == 1:
        _first_entry, _first_raw_uuid, _first_norm_uuid, _first_names = matched[0]
        if (
            _first_norm_uuid is not None
            and backend is not BackendKind.ANDROID
            and sum(1 for item in parsed_entries if item[2] == _first_norm_uuid) > 1
        ):
            matched = [item for item in parsed_entries if item[2] == _first_norm_uuid]

    if len(matched) == 1:
        entry, raw_uuid, norm_uuid, names = matched[0]
        canonical_uuid = norm_uuid or direct_uuid
        raw_canonical_uuid = raw_uuid or raw_direct_uuid
        live_ephemeral = (
            extract_live_android_serials(entry) if backend is BackendKind.ANDROID else ()
        )
        # CodeRabbit R19 #1: AndroidDriver.list_devices() reports multiple running instances of an
        # AVD in ONE row with ambiguous=True, state="offline", and serials=[...]. Recognize that
        # single-row ambiguity report while preserving ALL reported serials for lease checks!
        android_row_ambiguous = backend is BackendKind.ANDROID and (
            entry.get("ambiguous") is True or len(live_ephemeral) > 1
        )
        effective_ambiguous_names = (
            ambiguous_names
            | {
                normalize_alias_key(device_name, backend=backend),
                *(normalize_alias_key(n, backend=backend) for n in names),
            }
            if android_row_ambiguous
            else ambiguous_names
        )
        safe_persistent: list[str] = [device_name]
        if raw_uuid is not None:
            safe_persistent.append(raw_uuid)
        for name in names:
            if normalize_alias_key(name, backend=backend) not in effective_ambiguous_names:
                safe_persistent.append(name)
        persistent_aliases = merge_aliases(
            safe_persistent,
            backend=backend,
            preserve_primary=device_name,
        )
        guard_aliases = merge_aliases(
            safe_persistent,
            names,
            backend=backend,
            preserve_primary=device_name,
            max_items=None,
        )
        freeze_check_names: Iterable[str] = (
            merge_aliases(
                guard_aliases,
                non_uuid_search_terms,
                backend=backend,
                preserve_primary=device_name,
                max_items=None,
            )
            if backend is BackendKind.LINUX_X86SIM
            else guard_aliases
        )
        primary_allowed = frozenset({canonical_uuid}) if canonical_uuid is not None else frozenset()
        primary_prior_tracked = (
            filter_tracked_basenames_for_uuids(
                prior_tracked_freeze_basenames, prior_owners_map, primary_allowed
            )
            if primary_allowed
            else prior_tracked_freeze_basenames
        )
        primary_prior_name = (
            prior_freeze_record_name
            if (
                prior_freeze_record_name is not None
                and (
                    not primary_allowed
                    or prior_owners_map.get(f"{prior_freeze_record_name}.json")
                    in (None, canonical_uuid)
                )
            )
            else None
        )
        primary_prior_basename = (
            prior_freeze_record_basename
            if (
                prior_freeze_record_basename is not None
                and (
                    not primary_allowed
                    or prior_owners_map.get(prior_freeze_record_basename) in (None, canonical_uuid)
                )
            )
            else None
        )
        primary_owned_basenames: set[str] = set()
        primary_unresolved_basenames: set[str] = set()
        primary_overflow_flags: list[bool] = []
        (
            live_state,
            primary_unverified_freeze,
            confirmed_record_name,
            confirmed_record_basename,
            tracked_record_basenames,
        ) = entry_live_state_with_freeze_info(
            paths,
            backend,
            entry,
            freeze_check_names,
            freeze_index=x86_freeze_index,
            prior_freeze_record_name=primary_prior_name,
            prior_freeze_record_basename=primary_prior_basename,
            prior_tracked_freeze_basenames=primary_prior_tracked,
            prior_tracked_freeze_owners=prior_owners_map,
            prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            owned_basenames_out=primary_owned_basenames,
            unresolved_basenames_out=primary_unresolved_basenames,
            overflow_out=primary_overflow_flags,
        )
        primary_owners: dict[str, str | None] = {}
        if canonical_uuid is not None:
            for base_p in tracked_record_basenames:
                primary_owners[base_p] = (
                    canonical_uuid if base_p in primary_owned_basenames else None
                )
        combined_tracked_basenames, combined_tracked_overflow = merge_tracked_freeze_basenames(
            tuple(b for b in tracked_record_basenames if b in primary_unresolved_basenames),
            tuple(b for b in candidate_tracked_basenames if b in candidate_unresolved_out),
            tuple(b for b in tracked_record_basenames if b not in primary_unresolved_basenames),
            tuple(b for b in candidate_tracked_basenames if b not in candidate_unresolved_out),
        )
        combined_tracked_owners = merge_tracked_freeze_owners(
            combined_tracked_basenames,
            primary_owners,
            candidate_owners_out,
        )
        unverified_freeze = (
            primary_unverified_freeze
            or any_candidate_unverified_freeze
            or combined_tracked_overflow
        )
        return LiveDeviceProbe(
            live_state=live_state,
            entry=entry,
            persistent_aliases=persistent_aliases,
            guard_aliases=guard_aliases,
            canonical_uuid=canonical_uuid,
            ambiguous_display_name=android_row_ambiguous,
            ambiguous_names=effective_ambiguous_names,
            live_ephemeral_aliases=live_ephemeral,
            raw_canonical_uuid=raw_canonical_uuid,
            name_reassigned_to_other_uuid=name_reassigned_to_other_uuid,
            inventory_confirmed_uuid=norm_uuid,
            all_candidates_cooled=(
                not unverified_freeze
                and (
                    all_stored_uuids_cooled
                    if all_stored_uuids_cooled is not None and live_state in COOLED_STATES
                    else (
                        not android_row_ambiguous
                        and has_complete_cool_coverage
                        and live_state in COOLED_STATES
                    )
                )
            ),
            unverified_freeze_record=unverified_freeze,
            verified_freeze_record_name=confirmed_record_name,
            verified_freeze_record_basename=confirmed_record_basename,
            tracked_freeze_record_basenames=combined_tracked_basenames,
            tracked_freeze_record_owners=combined_tracked_owners,
            tracked_freeze_records_overflow=bool(
                bool(primary_overflow_flags)
                or combined_tracked_overflow
                or bool(candidate_overflow_flags)
            ),
        )

    # Ambiguous display name matching multiple distinct devices: NEVER merge their UUIDs into
    # persistent_aliases, while keeping ALL candidate identifiers in guard_aliases (untruncated)
    # so cool / acquire fail closed if any candidate is leased!
    all_guard: list[str] = [device_name]
    all_ephemeral: list[str] = []
    observed_states: list[str] = []
    any_row_marked_ambiguous = False
    ambig_unverified_freeze = any_candidate_unverified_freeze
    ambig_unresolved_groups: list[tuple[str, ...]] = (
        [tuple(b for b in candidate_tracked_basenames if b in candidate_unresolved_out)]
        if candidate_unresolved_out
        else []
    )
    ambig_verified_groups: list[tuple[str, ...]] = (
        [tuple(b for b in candidate_tracked_basenames if b not in candidate_unresolved_out)]
        if candidate_tracked_basenames
        else []
    )
    ambig_owner_maps: list[Mapping[str, str | None]] = [candidate_owners_out]
    for entry, raw_uuid, norm_uuid, names in matched:
        entry_ids = [*([] if raw_uuid is None else [raw_uuid]), *names]
        all_guard.extend(entry_ids)
        if backend is BackendKind.ANDROID:
            if entry.get("ambiguous") is True:
                any_row_marked_ambiguous = True
            all_ephemeral.extend(extract_live_android_serials(entry))
        entry_allowed = frozenset({norm_uuid}) if norm_uuid is not None else frozenset()
        entry_prior_tracked = (
            filter_tracked_basenames_for_uuids(
                prior_tracked_freeze_basenames, prior_owners_map, entry_allowed
            )
            if entry_allowed
            else prior_tracked_freeze_basenames
        )
        entry_prior_name = (
            prior_freeze_record_name
            if (
                prior_freeze_record_name is not None
                and (
                    not entry_allowed
                    or prior_owners_map.get(f"{prior_freeze_record_name}.json") in (None, norm_uuid)
                )
            )
            else None
        )
        entry_prior_basename = (
            prior_freeze_record_basename
            if (
                prior_freeze_record_basename is not None
                and (
                    not entry_allowed
                    or prior_owners_map.get(prior_freeze_record_basename) in (None, norm_uuid)
                )
            )
            else None
        )
        entry_owned_m: set[str] = set()
        entry_unres_m: set[str] = set()
        entry_overflow_m: list[bool] = []
        st_m, unv_m, _name_m, _base_m, tracked_m = entry_live_state_with_freeze_info(
            paths,
            backend,
            entry,
            (*entry_ids, *non_uuid_search_terms)
            if backend is BackendKind.LINUX_X86SIM
            else entry_ids,
            freeze_index=x86_freeze_index,
            prior_freeze_record_name=entry_prior_name,
            prior_freeze_record_basename=entry_prior_basename,
            prior_tracked_freeze_basenames=entry_prior_tracked,
            prior_tracked_freeze_owners=prior_owners_map,
            prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            owned_basenames_out=entry_owned_m,
            unresolved_basenames_out=entry_unres_m,
            overflow_out=entry_overflow_m,
        )
        if entry_overflow_m:
            candidate_overflow_flags.append(True)
        if tracked_m:
            if entry_unres_m:
                ambig_unresolved_groups.append(tuple(b for b in tracked_m if b in entry_unres_m))
            ambig_verified_groups.append(tuple(b for b in tracked_m if b not in entry_unres_m))
            if norm_uuid is not None:
                ambig_owner_maps.append(
                    {b: norm_uuid if b in entry_owned_m else None for b in tracked_m}
                )
        if unv_m:
            ambig_unverified_freeze = True
        observed_states.append(st_m)

    ambig_tracked_basenames, ambig_tracked_overflow = merge_tracked_freeze_basenames(
        *ambig_unresolved_groups,
        *ambig_verified_groups,
    )
    ambig_tracked_owners = merge_tracked_freeze_owners(
        ambig_tracked_basenames,
        *ambig_owner_maps,
    )
    if ambig_tracked_overflow:
        ambig_unverified_freeze = True
    all_cooled = not ambig_unverified_freeze and (
        all_stored_uuids_cooled
        if (
            all_stored_uuids_cooled is not None
            and bool(observed_states)
            and all(st in COOLED_STATES for st in observed_states)
        )
        else (
            has_complete_cool_coverage
            and not any_row_marked_ambiguous
            and bool(observed_states)
            and all(st in COOLED_STATES for st in observed_states)
        )
    )
    if "unready" in observed_states:
        agg_state = "unready"
    elif "running" in observed_states:
        agg_state = "running"
    elif "unknown" in observed_states:
        agg_state = "unknown"
    elif "frozen" in observed_states:
        agg_state = "frozen"
    elif "standby" in observed_states:
        agg_state = "standby"
    else:
        agg_state = "cold"

    return LiveDeviceProbe(
        live_state=agg_state,
        entry=matched[0][0],
        persistent_aliases=(device_name,),
        guard_aliases=merge_aliases(
            all_guard,
            backend=backend,
            preserve_primary=device_name,
            max_items=None,
        ),
        canonical_uuid=None,
        ambiguous_display_name=True,
        ambiguous_names=ambiguous_names,
        live_ephemeral_aliases=tuple(dict.fromkeys(all_ephemeral)),
        all_candidates_cooled=all_cooled,
        unverified_freeze_record=ambig_unverified_freeze,
        tracked_freeze_record_basenames=ambig_tracked_basenames,
        tracked_freeze_record_owners=ambig_tracked_owners,
        tracked_freeze_records_overflow=bool(
            ambig_tracked_overflow or bool(candidate_overflow_flags)
        ),
    )

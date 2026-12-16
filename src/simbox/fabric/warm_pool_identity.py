"""Normalize durable device identities and transient inventory aliases."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
)
from simbox.errors import FabricError
from simbox.fabric.models import (
    BackendKind,
    is_android_transient_serial,
    is_uuid_identifier,
)

MAX_ALIAS_LENGTH = 256


MAX_ALIASES_PER_SLOT = 32


NAME_ENTRY_KEYS: tuple[str, ...] = ("name", "device", "device_name", "device_id")


ALIAS_CAPABLE_BACKENDS: frozenset[BackendKind] = frozenset(
    {BackendKind.MAC_NATIVE, BackendKind.LINUX_X86SIM, BackendKind.PHYSICAL_IOS}
)


UUID_SIMULATOR_BACKENDS: frozenset[BackendKind] = frozenset(
    {BackendKind.MAC_NATIVE, BackendKind.PHYSICAL_IOS}
)


def validate_alias(value: object, field_name: str = "alias") -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise FabricError(f"{field_name} must be a non-empty string without outer whitespace")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if len(value) > MAX_ALIAS_LENGTH:
        raise FabricError(f"{field_name} exceeds maximum length of {MAX_ALIAS_LENGTH}")
    return value


def extract_uuid(value: str) -> str | None:
    return value.lower() if is_uuid_identifier(value) else None


def normalize_alias_key(alias: str, *, backend: BackendKind | None = None) -> str:
    if is_uuid_identifier(alias):
        return alias.lower()
    if backend is BackendKind.ANDROID and is_android_transient_serial(alias):
        return alias.lower()
    return alias


def merge_aliases(
    *groups: Iterable[str],
    backend: BackendKind | None = None,
    preserve_primary: str | None = None,
    exclude_keys: frozenset[str] = frozenset(),
    max_items: int | None = MAX_ALIASES_PER_SLOT,
    preferred_uuid: str | None = None,
    strict_priority_limit: bool = True,
    prune_other_uuids: bool = False,
) -> tuple[str, ...]:
    merged: list[str] = []
    seen: set[str] = set()
    primary_key = (
        normalize_alias_key(preserve_primary, backend=backend) if preserve_primary else None
    )
    for group in groups:
        for item in group:
            if not isinstance(item, str):
                continue
            cleaned = item.strip()
            if (
                not cleaned
                or "\x00" in cleaned
                or has_control_chars(cleaned)
                or has_surrogates(cleaned)
                or len(cleaned) > MAX_ALIAS_LENGTH
            ):
                continue
            key = normalize_alias_key(cleaned, backend=backend)
            if (
                backend is BackendKind.ANDROID
                and is_android_transient_serial(cleaned)
                and key != primary_key
            ):
                continue
            if exclude_keys and key in exclude_keys and key != primary_key:
                continue
            if key not in seen:
                seen.add(key)
                merged.append(cleaned)
    norm_pref = extract_uuid(preferred_uuid) if preferred_uuid else None
    if (
        prune_other_uuids
        and norm_pref is not None
        and backend is not BackendKind.ANDROID
        and any(extract_uuid(val) == norm_pref for val in merged)
    ):
        merged = [
            val
            for val in merged
            if (
                primary_key is not None and normalize_alias_key(val, backend=backend) == primary_key
            )
            or not is_uuid_identifier(val)
            or extract_uuid(val) == norm_pref
        ]
    if max_items is None or len(merged) <= max_items:
        return tuple(merged)

    # CodeRabbit R5 #2 & R6 #2: Reserve space for preserve_primary and canonical UUID(s) BEFORE
    # trimming secondary aliases to the 32-entry storage limit. If the required priority set
    # itself exceeds max_items, narrow to the verified preferred_uuid when known, or refuse the
    # mutation with FabricError instead of silently discarding a UUID alias!
    priority_indices: set[int] = set()
    for idx, val in enumerate(merged):
        key = normalize_alias_key(val, backend=backend)
        if (primary_key is not None and key == primary_key) or (
            backend is not BackendKind.ANDROID and is_uuid_identifier(val)
        ):
            priority_indices.add(idx)

    discarded_indices: set[int] = set()
    if len(priority_indices) > max_items:
        norm_pref = extract_uuid(preferred_uuid) if preferred_uuid else None
        has_pref_in_merged = (
            norm_pref is not None
            and backend is not BackendKind.ANDROID
            and any(extract_uuid(val) == norm_pref for val in merged)
        )
        if has_pref_in_merged:
            narrowed: set[int] = set()
            for idx, val in enumerate(merged):
                key = normalize_alias_key(val, backend=backend)
                if (primary_key is not None and key == primary_key) or (
                    extract_uuid(val) == norm_pref
                ):
                    narrowed.add(idx)
                elif is_uuid_identifier(val):
                    # CodeRabbit R7 #1: Exclude discarded UUIDs from secondary fill so the saved
                    # slot retains a single canonical UUID while unbounded guards keep all UUIDs.
                    discarded_indices.add(idx)
            priority_indices = narrowed
        elif strict_priority_limit:
            raise FabricError(
                f"Cannot persist warm pool aliases for {preserve_primary or 'slot'!r}: "
                f"{len(priority_indices)} required identifiers exceed maximum of {max_items} "
                "stored aliases without a resolved canonical UUID.",
                hint="Resolve live device inventory or prune stale UUID aliases before retrying.",
            )

    selected: list[str] = []
    remaining_secondary = max(0, max_items - len(priority_indices))
    for idx, val in enumerate(merged):
        if idx in discarded_indices:
            continue
        if idx in priority_indices:
            selected.append(val)
        elif remaining_secondary > 0:
            selected.append(val)
            remaining_secondary -= 1
        if len(selected) >= max_items:
            break
    return tuple(selected)


def extract_entry_identity(
    entry: Mapping[str, Any],
    *,
    backend: BackendKind,
) -> tuple[str | None, str | None, tuple[str, ...]]:
    """Return ``(raw_uuid, normalized_uuid, non_uuid_names)`` for an inventory entry."""
    raw_uuid: str | None = None
    norm_uuid: str | None = None
    names: list[str] = []

    if backend is not BackendKind.ANDROID:
        for uuid_key in ("udid", "device_uuid", "uuid", "id", "device_id"):
            val = entry.get(uuid_key)
            if isinstance(val, str) and val.strip() and is_uuid_identifier(val.strip()):
                raw_uuid = val.strip()
                norm_uuid = raw_uuid.lower()
                break

    for key in NAME_ENTRY_KEYS:
        val = entry.get(key)
        if not isinstance(val, str):
            continue
        cleaned = val.strip()
        if not cleaned:
            continue
        if (
            backend is BackendKind.ANDROID
            and key == "device_id"
            and is_android_transient_serial(cleaned)
        ):
            continue
        if backend is not BackendKind.ANDROID and is_uuid_identifier(cleaned):
            if raw_uuid is None and backend is not BackendKind.LINUX_X86SIM:
                raw_uuid = cleaned
                norm_uuid = cleaned.lower()
            continue
        names.append(cleaned)

    # A serial-shaped name in an AVD name field is still a durable name.
    return (
        raw_uuid,
        norm_uuid,
        merge_aliases(
            names, backend=backend, max_items=None, preserve_primary=names[0] if names else None
        ),
    )


def extract_live_android_serials(mapping: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract live transient Android serials (e.g. ``emulator-5554``) for current-op guarding."""
    serials: list[str] = []
    seen: set[str] = set()

    def _add(val: object) -> None:
        if not isinstance(val, str):
            return
        cleaned = val.strip()
        if not cleaned or not is_android_transient_serial(cleaned):
            return
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            serials.append(cleaned)

    for key in ("serial", "id", "device_id", "adb_serial"):
        if key not in ("device_id", "id") or mapping.get(key) != mapping.get("name"):
            _add(mapping.get(key))
    raw_serials = mapping.get("serials")
    if isinstance(raw_serials, Sequence) and not isinstance(raw_serials, (str, bytes)):
        for item in raw_serials:
            _add(item)
    for nested_key in ("device", "vm", "simulator"):
        nested = mapping.get(nested_key)
        if isinstance(nested, Mapping):
            for key in ("serial", "id", "device_id", "adb_serial"):
                if key not in ("device_id", "id") or nested.get(key) != nested.get("name"):
                    _add(nested.get(key))
            nested_serials = nested.get("serials")
            if isinstance(nested_serials, Sequence) and not isinstance(
                nested_serials, (str, bytes)
            ):
                for item in nested_serials:
                    _add(item)
    return tuple(serials)


def simlock_resource_is_android_serial(resource: str) -> bool:
    suffix = resource.split(":", 1)[1] if ":" in resource else resource
    return is_android_transient_serial(suffix)


def slot_aliases_have_multiple_uuids(
    backend: BackendKind,
    aliases: Iterable[str],
) -> bool:
    """Return True when a non-Android alias set contains more than one distinct UUID."""
    if backend is BackendKind.ANDROID:
        return False
    return len({extract_uuid(a) for a in aliases if is_uuid_identifier(a)}) > 1


def slot_aliases_uniquely_identify_uuid(
    backend: BackendKind,
    aliases: Iterable[str],
    confirmed_uuid: str | None,
    *,
    ambiguous_display_name: bool = False,
) -> bool:
    """Return True iff ``aliases`` uniquely identify ``confirmed_uuid`` (never >1 UUID)."""
    if ambiguous_display_name or confirmed_uuid is None or backend is BackendKind.ANDROID:
        return False
    norm_confirmed = extract_uuid(confirmed_uuid)
    if norm_confirmed is None:
        return False
    stored_uuids = {extract_uuid(a) for a in aliases if is_uuid_identifier(a)}
    return stored_uuids == {norm_confirmed}


def probe_uniquely_confirms_android_running(
    backend: BackendKind,
    *,
    probe_error: str | None = None,
    ambiguous_display_name: bool = False,
    live_state: str | None = None,
    live_ephemeral_aliases: Iterable[str] = (),
) -> bool:
    """Return True iff live inventory confirmed one running Android AVD with one serial (R14 #4)."""
    if backend is not BackendKind.ANDROID:
        return False
    if probe_error is not None or ambiguous_display_name or live_state != "running":
        return False
    serials = {s.lower() for s in live_ephemeral_aliases if is_android_transient_serial(s)}
    return len(serials) == 1

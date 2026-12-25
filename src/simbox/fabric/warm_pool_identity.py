"""Normalize durable device identities and transient inventory aliases."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from itertools import chain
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


def uuids_in(values: Iterable[str]) -> set[str]:
    """Return the distinct lowercase UUIDs among ``values``."""
    return {value.lower() for value in values if is_uuid_identifier(value)}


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
    merged: dict[str, str] = {}
    android = backend is BackendKind.ANDROID
    primary = normalize_alias_key(preserve_primary, backend=backend) if preserve_primary else None
    for item in chain.from_iterable(groups):
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if (
            not cleaned
            or has_control_chars(cleaned)
            or has_surrogates(cleaned)
            or len(cleaned) > MAX_ALIAS_LENGTH
        ):
            continue
        key = normalize_alias_key(cleaned, backend=backend)
        if key == primary or not (
            key in exclude_keys or (android and is_android_transient_serial(cleaned))
        ):
            merged.setdefault(key, cleaned)

    def is_uuid(key: str) -> bool:
        return not android and is_uuid_identifier(key)

    preferred = extract_uuid(preferred_uuid) if preferred_uuid else None
    if android or preferred not in merged:
        preferred = None

    def keep_preferred() -> dict[str, str]:
        return {k: v for k, v in merged.items() if k in (primary, preferred) or not is_uuid(k)}

    if prune_other_uuids and preferred is not None:
        merged = keep_preferred()
    if max_items is None or len(merged) <= max_items:
        return tuple(merged.values())

    # The primary name and every UUID are identities. Never trim one silently: keep only the
    # verified UUID when it is known, else refuse.
    required = {key for key in merged if key == primary or is_uuid(key)}
    if len(required) > max_items:
        if preferred is not None:
            merged = keep_preferred()
            required &= merged.keys()
        elif strict_priority_limit:
            raise FabricError(
                f"Cannot persist warm pool aliases for {preserve_primary or 'slot'!r}: "
                f"{len(required)} required identifiers exceed maximum of {max_items} "
                "stored aliases without a resolved canonical UUID.",
                hint="Resolve live device inventory or prune stale UUID aliases before retrying.",
            )
    spare = max(0, max_items - len(required))
    extras = [key for key in merged if key not in required][:spare]
    required.update(extras)
    return tuple(value for key, value in merged.items() if key in required)[:max_items]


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
    serials: dict[str, str] = {}
    for source in (mapping, *(mapping.get(key) for key in ("device", "vm", "simulator"))):
        if not isinstance(source, Mapping):
            continue
        found: list[object] = [
            source.get(key)
            for key in ("serial", "id", "device_id", "adb_serial")
            # An id that repeats the name is a stored AVD name, not a serial.
            if key not in ("device_id", "id") or source.get(key) != source.get("name")
        ]
        listed = source.get("serials")
        if isinstance(listed, Sequence) and not isinstance(listed, (str, bytes)):
            found.extend(listed)
        for value in found:
            if isinstance(value, str) and is_android_transient_serial(value.strip()):
                serials.setdefault(value.strip().lower(), value.strip())
    return tuple(serials.values())


def simlock_resource_is_android_serial(resource: str) -> bool:
    suffix = resource.split(":", 1)[1] if ":" in resource else resource
    return is_android_transient_serial(suffix)


def slot_aliases_have_multiple_uuids(
    backend: BackendKind,
    aliases: Iterable[str],
) -> bool:
    """Return True when a non-Android alias set contains more than one distinct UUID."""
    return backend is not BackendKind.ANDROID and len(uuids_in(aliases)) > 1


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
    return uuids_in(aliases) == {extract_uuid(confirmed_uuid)}


def probe_uniquely_confirms_android_running(
    backend: BackendKind,
    *,
    probe_error: str | None = None,
    ambiguous_display_name: bool = False,
    live_state: str | None = None,
    live_ephemeral_aliases: Iterable[str] = (),
) -> bool:
    """Return True iff live inventory confirmed one running Android AVD with one serial (R14 #4)."""
    if (
        backend is not BackendKind.ANDROID
        or probe_error is not None
        or ambiguous_display_name
        or live_state != "running"
    ):
        return False
    serials = {s.lower() for s in live_ephemeral_aliases if is_android_transient_serial(s)}
    return len(serials) == 1

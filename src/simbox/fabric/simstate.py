"""Portable, deterministic, tamper-evident ``.simstate`` app-state fixture manager."""

from __future__ import annotations

import contextlib
import errno
import gzip
import hashlib
import hmac
import io
import json
import os
import plistlib
import re
import secrets
import shutil
import stat
import tarfile
import tempfile
import xml.parsers.expat
import zlib
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, Protocol, runtime_checkable

from simbox import get_version
from simbox.core.fs import (
    fsync_dir,
    remove_path_force,
    try_atomic_dir_exchange,
    try_rename_noreplace,
)
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    validate_int_range,
)
from simbox.errors import FabricError, SimboxError
from simbox.fabric.archive_publish import (
    path_contains_source,
    publish_with_backup,
    rename_exclusive,
)
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient
from simbox.fabric.mesh_protocol import validate_mesh_timeout
from simbox.fabric.models import (
    BackendKind,
    DriverActionResult,
    NodeCapabilityManifest,
    PolicyConfig,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    DYNAMIC_TYPE_TO_SIMCTL,
    MAX_SIMSTATE_DATA_BYTES,
    MAX_SIMSTATE_FILES,
    MAX_SIMSTATE_JSON_BYTES,
    SIMSTATE_ALLOWED_SUBDIRS,
    DriverRegistry,
    SimboxDriver,
    StateCapableDriver,
    encode_plist_defaults,
    is_keychain_artifact,
    sanitize_detail,
    sanitize_warning,
    serialize_plist_defaults,
    utc_now_iso,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_path,
    validate_encoded_plist_defaults,
    validate_tcc_permissions,
    validate_ui_locale,
)
from simbox.fabric.router import PolicyRouter
from simbox.fabric.runner import (
    apply_spec_policies_to_manifests,
    discover_fabric_executors,
    validate_executor_binding,
)
from simbox.fabric.simtrace import redact_sensitive_data, redact_sensitive_text
from simbox.paths import SimboxPaths

SIMSTATE_SCHEMA_VERSION = 1
MAX_SIMSTATE_WIRE_BYTES = MAX_SIMSTATE_DATA_BYTES  # 64 MiB
MAX_SIMSTATE_UNCOMPRESSED_BYTES = MAX_SIMSTATE_DATA_BYTES  # 64 MiB
MAX_SIMSTATE_MEMBERS = MAX_SIMSTATE_FILES

_STREAM_CHUNK_BYTES = 64 * 1024
_TAR_HEADER_OVERHEAD_PER_MEMBER = 4096
_TAR_TRAILER_OVERHEAD = 65536
_MAX_NOTES_LEN = 4096
_MAX_JSON_DEPTH = 32
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")

_SIMSTATE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "parent_state_id",
        "parent_sha256",
        "state_id",
        "name",
        "bundle_id",
        "platform",
        "created_at",
        "simbox_version",
        "redacted",
        "source_backend",
        "source_device",
        "defaults",
        "permissions",
        "keychain_stubs",
        "member_hashes",
        "notes",
    }
)


class _StateLimitError(FabricError):
    """Internal sentinel raised when a streamed ``.simstate`` exceeds size caps."""


class _BoundedStateStream(io.BufferedIOBase):
    """Read-only bounded stream wrapper with Python 3.14 GC-safe flush/close semantics."""

    def __init__(self, wrapped: Any, max_bytes: int, *, label: str) -> None:
        self._wrapped = wrapped
        self._max_bytes = max_bytes
        self._label = label
        self._total_read = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int | None = -1) -> bytes:
        req = -1 if size is None else size
        remaining = self._max_bytes - self._total_read
        to_read = remaining + 1 if req < 0 or req > remaining + 1 else req
        chunk = self._wrapped.read(to_read)
        if not isinstance(chunk, bytes):
            chunk = bytes(chunk)
        self._total_read += len(chunk)
        if self._total_read > self._max_bytes:
            raise _StateLimitError(
                f"Simstate {self._label} exceeds maximum limit of {self._max_bytes} bytes"
            )
        return chunk

    def read1(self, size: int = -1) -> bytes:
        return self.read(size)

    def flush(self) -> None:
        return None

    def close(self) -> None:
        if not self.closed:
            super().close()


def _validate_iso_timestamp(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FabricError(f"{label} must be a non-empty ISO-8601 timestamp")
    raw = value.strip()
    if has_control_chars(raw) or has_surrogates(raw):
        raise FabricError(f"{label} contains invalid characters")
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FabricError(f"{label} is not a valid ISO-8601 timestamp: {raw!r}") from exc
    if parsed.tzinfo is None:
        raise FabricError(f"{label} must include a timezone offset or 'Z'")
    return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _validate_sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise FabricError(f"{label} must be a 64-character lowercase hex SHA-256 digest")
    return value


def _validate_json_depth(value: Any, *, label: str, depth: int = 0) -> None:
    if depth > _MAX_JSON_DEPTH:
        raise FabricError(f"{label} exceeds maximum JSON nesting depth of {_MAX_JSON_DEPTH}")
    if isinstance(value, Mapping):
        for k, v in value.items():
            if not isinstance(k, str):
                raise FabricError(f"{label} mapping keys must be strings, got {type(k).__name__}")
            _validate_json_depth(v, label=label, depth=depth + 1)
    elif isinstance(value, list):
        for item in value:
            _validate_json_depth(item, label=label, depth=depth + 1)


def _validate_files_relpath(raw: object, label: str, *, allow_state_json: bool = False) -> str:
    """Validate a member path inside a ``.simstate`` archive."""
    if not isinstance(raw, str) or not raw:
        raise FabricError(f"{label} must be a non-empty string")
    if "\x00" in raw or "\\" in raw or has_control_chars(raw) or has_surrogates(raw):
        raise FabricError(f"{label} contains disallowed characters: {raw!r}")
    if raw.startswith("/") or raw.endswith("/"):
        raise FabricError(f"{label} must be a normalized relative file path: {raw!r}")
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise FabricError(f"{label} contains traversal or empty segment: {raw!r}")
    if allow_state_json and raw == "state.json":
        return raw
    if not raw.startswith("files/"):
        raise FabricError(f"{label} must reside under 'files/': {raw!r}")
    inner = raw[len("files/") :]
    if not any(inner.startswith(f"{subdir}/") for subdir in SIMSTATE_ALLOWED_SUBDIRS):
        allowed = ", ".join(SIMSTATE_ALLOWED_SUBDIRS)
        raise FabricError(
            f"{label} {raw!r} is outside allowed app-container subdirs ({allowed})",
            hint=f"Store state files under one of: {allowed}.",
        )
    return raw


def _normalize_tar_member_path(raw_name: str) -> str:
    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if cleaned in _FIXTURE_MEMBERS:
        return cleaned
    return _validate_files_relpath(cleaned, "simstate member", allow_state_json=True)


def _fold_member_path(norm_path: str) -> str:
    """Return a component-wise casefolded key for case-insensitive volume safety (e.g. APFS)."""
    return "/".join(part.casefold() for part in norm_path.split("/"))


def _register_member_path_no_conflict(
    norm_path: str,
    seen_paths: dict[str, str],
    seen_dirs: dict[str, str],
    *,
    label: str,
) -> None:
    """Reject duplicate/case-colliding paths and file-vs-directory conflicts in either order."""
    parts = norm_path.split("/")
    folded_parts = [part.casefold() for part in parts]
    folded_path = "/".join(folded_parts)
    if folded_path in seen_paths:
        existing = seen_paths[folded_path]
        if existing == norm_path:
            raise FabricError(f"{label} contains duplicate normalized path: {norm_path!r}")
        raise FabricError(
            f"{label} contains case-insensitive path collision between "
            f"{existing!r} and {norm_path!r}"
        )
    if folded_path in seen_dirs:
        existing_dir = seen_dirs[folded_path]
        raise FabricError(
            f"{label} contains file/directory path conflict between "
            f"{existing_dir!r} and {norm_path!r}"
        )
    for idx in range(1, len(parts)):
        parent = "/".join(parts[:idx])
        folded_parent = "/".join(folded_parts[:idx])
        if folded_parent in seen_paths:
            existing_file = seen_paths[folded_parent]
            raise FabricError(
                f"{label} contains file/directory path conflict between "
                f"{existing_file!r} and {norm_path!r}"
            )
        existing_parent = seen_dirs.get(folded_parent)
        if existing_parent is not None and existing_parent != parent:
            raise FabricError(
                f"{label} contains case-insensitive directory path collision between "
                f"{existing_parent!r} and {parent!r} (via {norm_path!r})"
            )
    for idx in range(1, len(parts)):
        folded_parent = "/".join(folded_parts[:idx])
        seen_dirs.setdefault(folded_parent, "/".join(parts[:idx]))
    seen_paths[folded_path] = norm_path


def _validate_no_path_tree_conflicts(paths: Iterable[str], *, label: str) -> None:
    """Validate that no member paths collide case-insensitively or conflict as file vs directory."""
    seen_paths: dict[str, str] = {}
    seen_dirs: dict[str, str] = {}
    for rel in paths:
        _register_member_path_no_conflict(rel, seen_paths, seen_dirs, label=label)


def _validate_generated_prefs_plist_path(
    bundle_id: str,
    member_paths: Iterable[str],
    *,
    label: str,
) -> None:
    """Validate that generated ``Library/Preferences/<bundle_id>.plist`` does not collide with dirs.

    An existing regular file at the exact or case-equivalent preferences plist path is allowed
    because restore explicitly replaces it with the generated preferences plist.
    """
    prefs_member = f"files/Library/Preferences/{bundle_id}.plist"
    prefs_folded = _fold_member_path(prefs_member)
    seen_paths: dict[str, str] = {}
    seen_dirs: dict[str, str] = {}
    for rel in member_paths:
        _register_member_path_no_conflict(rel, seen_paths, seen_dirs, label=label)
    if prefs_folded in seen_paths:
        return
    _register_member_path_no_conflict(prefs_member, seen_paths, seen_dirs, label=label)


def _check_serialized_defaults_size(encoded: dict[str, Any]) -> dict[str, Any]:
    try:
        serialized = json.dumps(encoded, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise FabricError(
            f"SimstateFixture.defaults is not strict JSON-serializable: {exc}"
        ) from exc
    if len(serialized.encode("utf-8")) > MAX_SIMSTATE_JSON_BYTES:
        raise FabricError("SimstateFixture.defaults exceeds maximum JSON size")
    return encoded


def _validate_encoded_defaults_mapping(raw: object) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise FabricError(f"SimstateFixture.defaults must be a mapping, got {type(raw).__name__}")
    _validate_json_depth(raw, label="SimstateFixture.defaults")
    validated = validate_encoded_plist_defaults(raw, max_depth=_MAX_JSON_DEPTH)
    return _check_serialized_defaults_size(validated)


def _validate_raw_defaults_mapping(raw: object) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise FabricError(f"SimstateFixture.defaults must be a mapping, got {type(raw).__name__}")
    _validate_json_depth(raw, label="SimstateFixture.defaults")
    encoded = encode_plist_defaults(raw, max_depth=_MAX_JSON_DEPTH)
    return _check_serialized_defaults_size(encoded)


def _validate_keychain_stubs(raw: object) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise FabricError(
            f"SimstateFixture.keychain_stubs must be a mapping, got {type(raw).__name__}"
        )
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip() or has_control_chars(k) or has_surrogates(k):
            raise FabricError(f"Invalid keychain_stubs key {k!r}")
        if not isinstance(v, str) or has_control_chars(v) or has_surrogates(v):
            raise FabricError(f"Invalid keychain_stubs value for {k!r}: expected string")
        out[k.strip()] = v
    return out


_KEYCHAIN_MEMBER = "synthetic_keychain.json"
_ENVIRONMENT_MEMBER = "environment.json"
_FIXTURE_MEMBERS = frozenset({_KEYCHAIN_MEMBER, _ENVIRONMENT_MEMBER})
_CREDENTIAL = re.compile(
    r"-----BEGIN [^-]*PRIVATE KEY|(?:bearer|basic)\s+|(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"(?:gh[pousr]_|github_pat_|sk[-_]|xox[baprs]-|AIza)[\w-]{10,}|"
    r"eyJ[\w-]+\.[\w-]+\.[\w-]+",
    re.IGNORECASE,
)


def _fixture_text(value: object, limit: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > limit
        or not value.isprintable()
        or len(value.encode()) > limit
    ):
        raise FabricError("Invalid or oversized fixture string")
    return value


@dataclass(frozen=True)
class SyntheticKeychainItem:
    """Explicit test data only. The archive contains the value in cleartext."""

    service: str
    account: str
    value: str = field(repr=False)
    accessibility: str = "after-first-unlock"
    item_class: str = "generic-password"
    synthetic: bool = True

    def __post_init__(self) -> None:
        if self.synthetic is not True:
            raise FabricError("Keychain fixtures must be explicitly synthetic")
        for label in (self.service, self.account):
            if _fixture_text(label, 256).strip() != label:
                raise FabricError("Invalid synthetic Keychain identity")
        _fixture_text(self.value, 4096)
        for text in (self.service, self.account, self.value):
            if _CREDENTIAL.search(text) or redact_sensitive_text(text) != text:
                raise FabricError(
                    "Credential-like data is forbidden in synthetic Keychain fixtures"
                )
        if self.item_class not in ("generic-password", "internet-password"):
            raise FabricError("Invalid synthetic Keychain item_class")
        if self.accessibility not in (
            "after-first-unlock",
            "when-unlocked",
            "after-first-unlock-this-device-only",
            "when-unlocked-this-device-only",
        ):
            raise FabricError("Invalid synthetic Keychain accessibility")

    @property
    def key(self) -> tuple[str, str]:
        return self.service, self.account

    def to_dict(self) -> dict[str, Any]:
        return dict(
            service=self.service,
            account=self.account,
            item_class=self.item_class,
            accessibility=self.accessibility,
            synthetic=True,
            value_sha256=hashlib.sha256(self.value.encode()).hexdigest(),
        )


def _validated_items(items: Sequence[SyntheticKeychainItem]) -> tuple[SyntheticKeychainItem, ...]:
    if (
        not isinstance(items, Sequence)
        or isinstance(items, (str, bytes, bytearray))
        or len(items) > 64
        or not all(isinstance(item, SyntheticKeychainItem) for item in items)
    ):
        raise FabricError("Expected at most 64 synthetic Keychain items")
    if len({item.key for item in items}) != len(items):
        raise FabricError("Duplicate synthetic Keychain identity")
    return tuple(sorted(items, key=lambda item: item.key))


@dataclass(frozen=True)
class SimstateEnvironment:
    """Portable overrides for the test app only. Never merge into the host environment."""

    locale: str | None = None
    languages: tuple[str, ...] = ()
    timezone: str | None = None
    appearance: Literal["light", "dark"] | None = None
    content_size_category: str | None = None
    launch_env: Mapping[str, str] = field(default_factory=dict, repr=False)
    feature_flags: Mapping[str, bool] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.languages, tuple) or len(self.languages) > 16:
            raise FabricError("Expected at most 16 languages")
        tags = self.languages if self.locale is None else (self.locale, *self.languages)
        for tag in tags:
            if validate_ui_locale(_fixture_text(tag, 32)) != tag:
                raise FabricError("Invalid environment language or locale")
        if self.timezone is not None and not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z][A-Za-z0-9_+-]*){0,3}",
            _fixture_text(self.timezone, 128),
        ):
            raise FabricError("Invalid environment timezone")
        if self.appearance not in (None, "light", "dark"):
            raise FabricError("Invalid environment appearance")
        category = self.content_size_category
        if (
            category is not None
            and _fixture_text(category, 64) not in DYNAMIC_TYPE_TO_SIMCTL
            and category not in DYNAMIC_TYPE_TO_SIMCTL.values()
        ):
            raise FabricError("Invalid content_size_category")
        for mapping in (self.launch_env, self.feature_flags):
            if not isinstance(mapping, Mapping) or len(mapping) > 64:
                raise FabricError("Expected at most 64 environment entries per mapping")
            for key in mapping:
                if not isinstance(key, str) or not re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]{0,63}", key
                ):
                    raise FabricError("Invalid environment key")
        if not all(isinstance(flag, bool) for flag in self.feature_flags.values()):
            raise FabricError("Feature flags must be booleans")
        env: dict[str, str] = {}
        for key, value in self.launch_env.items():
            if key.upper().startswith(("DYLD_", "LD_", "SIMCTL_CHILD_")) or key.upper() in (
                "PATH",
                "HOME",
            ):
                raise FabricError("Unsafe launch environment key")
            if value != "":
                _fixture_text(value, 4096)
            env[key] = "[REDACTED]" if _CREDENTIAL.search(value) else value
        clean_env = redact_sensitive_data(env)
        for key, value in clean_env.items():
            # Redaction can expand a short value many times. Keep the archive
            # loadable without truncating a partially redacted credential.
            if len(value.encode()) > 4096:
                clean_env[key] = "[REDACTED]"
        object.__setattr__(self, "launch_env", MappingProxyType(clean_env))
        object.__setattr__(self, "feature_flags", MappingProxyType(dict(self.feature_flags)))

    def to_dict(self) -> dict[str, Any]:
        return dict(
            locale=self.locale,
            languages=list(self.languages),
            timezone=self.timezone,
            appearance=self.appearance,
            content_size_category=self.content_size_category,
            launch_env=dict(self.launch_env),
            feature_flags=dict(self.feature_flags),
        )


@runtime_checkable
class SyntheticKeychainDriver(Protocol):
    """Optional test-stub hook. Never write these items to an OS Keychain."""

    def restore_synthetic_keychain(
        self,
        device_name: str,
        bundle_id: str,
        items: tuple[SyntheticKeychainItem, ...],
        *,
        timeout: float,
    ) -> DriverActionResult: ...


@runtime_checkable
class EnvironmentOverridesDriver(Protocol):
    """Optional hook scoped to the target test app."""

    def restore_environment_overrides(
        self, device_name: str, bundle_id: str, environment: SimstateEnvironment, *, timeout: float
    ) -> DriverActionResult: ...


def _fixture_members(
    items: tuple[SyntheticKeychainItem, ...], environment: SimstateEnvironment | None
) -> dict[str, bytes]:
    payloads: dict[str, Any] = {}
    if items:
        payloads[_KEYCHAIN_MEMBER] = [asdict(item) for item in items]
    if environment is not None:
        payloads[_ENVIRONMENT_MEMBER] = environment.to_dict()
    return {
        key: json.dumps(value, sort_keys=True, allow_nan=False).encode()
        for key, value in payloads.items()
    }


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise FabricError("Duplicate key in simstate JSON")
    return result


def _reject_constant(token: str) -> None:
    raise FabricError("Non-finite JSON constant in simstate")


def _read_json(payload: bytes, name: str) -> Any:
    try:
        return json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise FabricError(f"Invalid JSON in simstate {name}") from None


def _decode_overrides(
    hashes: object, members: Mapping[str, bytes]
) -> tuple[tuple[SyntheticKeychainItem, ...], SimstateEnvironment | None]:
    if (
        not isinstance(hashes, dict)
        or not hashes
        or hashes.keys() != members.keys()
        or not _FIXTURE_MEMBERS.issuperset(members)
    ):
        raise FabricError("Simstate fixture_hashes do not match optional members")
    items: list[SyntheticKeychainItem] = []
    environment = None
    for name, payload in members.items():
        if not hmac.compare_digest(
            _validate_sha256(hashes[name], name), hashlib.sha256(payload).hexdigest()
        ):
            raise FabricError(f"SHA-256 tamper verification failed for {name}")
        try:
            data = _read_json(payload, name)
            if name == _KEYCHAIN_MEMBER:
                if not isinstance(data, list) or not 1 <= len(data) <= 64:
                    raise FabricError("Invalid synthetic Keychain item count")
                for row in data:
                    if not isinstance(row, dict) or row.get("synthetic") is not True:
                        raise FabricError("Missing explicit synthetic Keychain opt-in")
                    items.append(SyntheticKeychainItem(**row))
            else:
                if not isinstance(data, dict) or not isinstance(data.get("languages", []), list):
                    raise FabricError("Invalid environment overrides")
                data["languages"] = tuple(data.get("languages", []))
                environment = SimstateEnvironment(**data)
        except (TypeError, ValueError, RecursionError, FabricError):
            raise FabricError(f"Invalid fixture payload in {name}") from None
    return tuple(items), environment


@dataclass(frozen=True)
class SimstateFixture:
    """Manifest stored as ``state.json`` inside a tamper-evident ``.simstate`` archive."""

    schema_version: int
    state_id: str
    name: str
    bundle_id: str
    platform: str
    created_at: str
    simbox_version: str
    redacted: bool
    source_backend: str | None = None
    source_device: str | None = None
    defaults: dict[str, Any] = field(default_factory=dict)
    permissions: dict[str, str] = field(default_factory=dict)
    keychain_stubs: dict[str, str] = field(default_factory=dict)
    member_hashes: dict[str, str] = field(default_factory=dict)
    notes: str = ""
    synthetic_keychain: tuple[SyntheticKeychainItem, ...] = ()
    environment: SimstateEnvironment | None = None

    parent_state_id: str | None = None
    parent_sha256: str | None = None

    def __post_init__(self) -> None:
        if self.parent_state_id is not None or self.parent_sha256 is not None:
            validate_fabric_slug(self.parent_state_id, "parent_state_id")
            _validate_sha256(self.parent_sha256, "parent_sha256")
        object.__setattr__(self, "synthetic_keychain", _validated_items(self.synthetic_keychain))
        if self.environment is not None and not isinstance(self.environment, SimstateEnvironment):
            raise FabricError("Invalid SimstateEnvironment")
        version = validate_int_range(
            self.schema_version,
            label="SimstateFixture.schema_version",
            minimum=SIMSTATE_SCHEMA_VERSION,
            maximum=SIMSTATE_SCHEMA_VERSION,
            error_cls=FabricError,
        )
        clean_id = validate_fabric_slug(self.state_id, "SimstateFixture.state_id")
        clean_name = validate_fabric_slug(self.name, "SimstateFixture.name")
        clean_bundle = validate_driver_bundle_id(self.bundle_id)
        clean_plat = validate_fabric_slug(self.platform, "SimstateFixture.platform")
        clean_created = _validate_iso_timestamp(self.created_at, "SimstateFixture.created_at")
        if (
            not isinstance(self.simbox_version, str)
            or not self.simbox_version.strip()
            or len(self.simbox_version) > 64
            or has_control_chars(self.simbox_version)
            or has_surrogates(self.simbox_version)
        ):
            raise FabricError(f"Invalid SimstateFixture.simbox_version {self.simbox_version!r}")
        if not isinstance(self.redacted, bool):
            raise FabricError("SimstateFixture.redacted must be a bool")
        clean_backend = (
            validate_fabric_slug(self.source_backend, "SimstateFixture.source_backend")
            if self.source_backend is not None
            else None
        )
        clean_device = (
            validate_driver_device_name(self.source_device)
            if self.source_device is not None
            else None
        )
        clean_defaults = _validate_encoded_defaults_mapping(self.defaults)
        clean_perms = validate_tcc_permissions(self.permissions)
        clean_stubs = _validate_keychain_stubs(self.keychain_stubs)
        if not isinstance(self.member_hashes, Mapping):
            raise FabricError(
                "SimstateFixture.member_hashes must be a mapping, "
                f"got {type(self.member_hashes).__name__}"
            )
        cloned_hashes: dict[str, str] = {}
        for raw_member, raw_digest in sorted(self.member_hashes.items()):
            member = _validate_files_relpath(
                raw_member, "SimstateFixture.member_hashes key", allow_state_json=False
            )
            digest = _validate_sha256(raw_digest, f"SimstateFixture.member_hashes[{member!r}]")
            cloned_hashes[member] = digest
        _validate_no_path_tree_conflicts(
            cloned_hashes.keys(), label="SimstateFixture.member_hashes"
        )
        if clean_defaults:
            _validate_generated_prefs_plist_path(
                clean_bundle,
                cloned_hashes.keys(),
                label="SimstateFixture",
            )
        if (
            not isinstance(self.notes, str)
            or "\x00" in self.notes
            or has_surrogates(self.notes)
            or len(self.notes) > _MAX_NOTES_LEN
        ):
            raise FabricError("Invalid SimstateFixture.notes")

        object.__setattr__(self, "schema_version", version)
        object.__setattr__(self, "state_id", clean_id)
        object.__setattr__(self, "name", clean_name)
        object.__setattr__(self, "bundle_id", clean_bundle)
        object.__setattr__(self, "platform", clean_plat)
        object.__setattr__(self, "created_at", clean_created)
        object.__setattr__(self, "simbox_version", self.simbox_version.strip())
        object.__setattr__(self, "source_backend", clean_backend)
        object.__setattr__(self, "source_device", clean_device)
        object.__setattr__(self, "defaults", clean_defaults)
        object.__setattr__(self, "permissions", clean_perms)
        object.__setattr__(self, "keychain_stubs", clean_stubs)
        object.__setattr__(self, "member_hashes", cloned_hashes)

    def _manifest(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            **(
                {"parent_state_id": self.parent_state_id, "parent_sha256": self.parent_sha256}
                if self.parent_state_id is not None
                else {}
            ),
            "state_id": self.state_id,
            "name": self.name,
            "bundle_id": self.bundle_id,
            "platform": self.platform,
            "created_at": self.created_at,
            "simbox_version": self.simbox_version,
            "redacted": self.redacted,
            "source_backend": self.source_backend,
            "source_device": self.source_device,
            "defaults": dict(self.defaults),
            "permissions": dict(self.permissions),
            "keychain_stubs": dict(self.keychain_stubs),
            "member_hashes": dict(self.member_hashes),
            "notes": self.notes,
        }

    def to_dict(self) -> dict[str, Any]:
        """Inspection view. Synthetic values are never included, even with redact=False."""
        result = self._manifest()
        if self.synthetic_keychain:
            result["synthetic_keychain"] = [item.to_dict() for item in self.synthetic_keychain]
        if self.environment is not None:
            result["environment"] = self.environment.to_dict()
        return result

    @classmethod
    def from_dict(
        cls, data: Mapping[str, Any], *, fixture_members: Mapping[str, bytes] | None = None
    ) -> SimstateFixture:
        if not isinstance(data, Mapping):
            raise FabricError(f"Simstate manifest must be a JSON object, got {type(data).__name__}")
        items: tuple[SyntheticKeychainItem, ...] = ()
        environment = None
        if "fixture_hashes" in data or fixture_members:
            data = dict(data)
            items, environment = _decode_overrides(
                data.pop("fixture_hashes", None), fixture_members or {}
            )
        for key in ("parent_state_id", "parent_sha256"):
            if key in data and data[key] is None:
                raise FabricError(f"Invalid null {key} in state.json")
        unknown = sorted(set(data.keys()) - _SIMSTATE_ALLOWED_KEYS)
        if unknown:
            raise FabricError(f"Unknown keys in state.json: {', '.join(unknown)}")
        for required in (
            "schema_version",
            "state_id",
            "name",
            "bundle_id",
            "platform",
            "created_at",
            "simbox_version",
            "redacted",
            "member_hashes",
        ):
            if required not in data:
                raise FabricError(f"Missing required field {required!r} in state.json")
        return cls(
            schema_version=data["schema_version"],
            state_id=data["state_id"],
            parent_state_id=data.get("parent_state_id"),
            parent_sha256=data.get("parent_sha256"),
            name=data["name"],
            bundle_id=data["bundle_id"],
            platform=data["platform"],
            created_at=data["created_at"],
            simbox_version=data["simbox_version"],
            redacted=data["redacted"],
            source_backend=data.get("source_backend"),
            source_device=data.get("source_device"),
            defaults=data.get("defaults", {}),
            permissions=data.get("permissions", {}),
            keychain_stubs=data.get("keychain_stubs", {}),
            member_hashes=data["member_hashes"],
            notes=data.get("notes", ""),
            synthetic_keychain=items,
            environment=environment,
        )


@dataclass(frozen=True)
class SimstateDiff:
    """Structured difference between two verified ``.simstate`` fixtures."""

    left_state_id: str
    right_state_id: str
    left_bundle_id: str
    right_bundle_id: str
    bundle_id_changed: bool
    platform_changed: bool
    added_files: tuple[str, ...]
    removed_files: tuple[str, ...]
    modified_files: tuple[str, ...]
    unchanged_file_count: int
    defaults_added: tuple[str, ...]
    defaults_removed: tuple[str, ...]
    defaults_changed: tuple[str, ...]
    permissions_changed: dict[str, tuple[str | None, str | None]]
    keychain_stubs_changed: tuple[str, ...]
    identical: bool
    synthetic_keychain_added: tuple[tuple[str, str], ...] = ()
    synthetic_keychain_removed: tuple[tuple[str, str], ...] = ()
    synthetic_keychain_changed: tuple[tuple[str, str], ...] = ()
    environment_changed: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "left_state_id": self.left_state_id,
            "right_state_id": self.right_state_id,
            "left_bundle_id": self.left_bundle_id,
            "right_bundle_id": self.right_bundle_id,
            "bundle_id_changed": self.bundle_id_changed,
            "platform_changed": self.platform_changed,
            "added_files": list(self.added_files),
            "removed_files": list(self.removed_files),
            "modified_files": list(self.modified_files),
            "unchanged_file_count": self.unchanged_file_count,
            "defaults_added": list(self.defaults_added),
            "defaults_removed": list(self.defaults_removed),
            "defaults_changed": list(self.defaults_changed),
            "permissions_changed": {
                k: [v[0], v[1]] for k, v in sorted(self.permissions_changed.items())
            },
            "keychain_stubs_changed": list(self.keychain_stubs_changed),
            "identical": self.identical,
            **{
                name: [list(k) for k in keys]
                for name, keys in (
                    ("synthetic_keychain_added", self.synthetic_keychain_added),
                    ("synthetic_keychain_removed", self.synthetic_keychain_removed),
                    ("synthetic_keychain_changed", self.synthetic_keychain_changed),
                )
                if keys
            },
            **(
                {"environment_changed": list(self.environment_changed)}
                if self.environment_changed
                else {}
            ),
        }


@dataclass(frozen=True)
class SimstateTransferResult:
    """Result of capturing or restoring a ``.simstate`` fixture on a fabric node."""

    ok: bool
    action: str
    node_id: str
    backend: BackendKind
    device: str
    bundle_id: str
    state_path: str
    fixture: SimstateFixture
    detail: str
    warnings: tuple[str, ...] = ()
    applied: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "action": self.action,
            "node_id": self.node_id,
            "backend": self.backend.value,
            "device": self.device,
            "bundle_id": self.bundle_id,
            "state_path": self.state_path,
            "fixture": self.fixture.to_dict(),
            "detail": self.detail,
            "warnings": list(self.warnings),
            **(
                {"applied": list(self.applied), "skipped": list(self.skipped)}
                if self.applied or self.skipped
                else {}
            ),
        }


def _raise_collect_walk_error(err: OSError) -> None:
    target = err.filename if err.filename is not None else "<unknown>"
    raise FabricError(f"Failed to traverse state directory {target}: {err}") from err


def collect_simstate_files(files_dir: Path | str) -> dict[str, bytes]:
    """Collect a bounded snapshot of allowed app files before preference redaction."""
    files_dir = validate_driver_path(files_dir, "files_dir")
    if os.path.lexists(files_dir) and files_dir.is_symlink():
        raise FabricError(f"Refusing to pack symlink directory: {files_dir}")
    if not files_dir.is_dir():
        raise FabricError(f"files_dir does not exist or is not a directory: {files_dir}")
    root_resolved = files_dir.resolve(strict=True)

    collected: dict[str, bytes] = {}
    total_bytes = 0
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )

    for subdir in SIMSTATE_ALLOWED_SUBDIRS:
        cur = root_resolved
        missing = False
        for seg in subdir.split("/"):
            cur = cur / seg
            if not os.path.lexists(cur):
                missing = True
                break
            if cur.is_symlink():
                raise FabricError(f"Refusing to pack symlink subdirectory: {cur}")
            if not cur.is_dir():
                raise FabricError(f"Expected directory at {cur}, found non-directory")
        if missing:
            continue
        sub_path = cur
        if not sub_path.resolve(strict=True).is_relative_to(root_resolved):
            raise FabricError(f"State subdirectory escapes files_dir: {sub_path}")
        for cur_root, dirs, files in os.walk(
            sub_path, followlinks=False, onerror=_raise_collect_walk_error
        ):
            dirs.sort()
            files.sort()
            cur_path = Path(cur_root)
            for dname in list(dirs):
                dpath = cur_path / dname
                if dpath.is_symlink():
                    raise FabricError(f"Refusing to pack symlink inside state tree: {dpath}")
                if is_keychain_artifact(dname):
                    dirs.remove(dname)
            for fname in files:
                fpath = cur_path / fname
                if fpath.is_symlink():
                    raise FabricError(f"Refusing to pack symlink inside state tree: {fpath}")
                if is_keychain_artifact(fname):
                    continue
                rel_posix = fpath.relative_to(root_resolved).as_posix()
                member_path = _validate_files_relpath(
                    f"files/{rel_posix}", "state file path", allow_state_json=False
                )
                if len(collected) + 1 >= MAX_SIMSTATE_MEMBERS:
                    raise FabricError(
                        f"Simstate exceeds MAX_SIMSTATE_MEMBERS ({MAX_SIMSTATE_MEMBERS})"
                    )
                try:
                    fd = os.open(fpath, open_flags)
                except OSError as exc:
                    raise FabricError(f"Failed to read state file {fpath}: {exc}") from exc
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise FabricError(f"Refusing to pack non-regular file: {fpath}")
                    if total_bytes + st.st_size > MAX_SIMSTATE_UNCOMPRESSED_BYTES:
                        raise FabricError(
                            "Simstate uncompressed payload exceeds "
                            f"MAX_SIMSTATE_UNCOMPRESSED_BYTES ({MAX_SIMSTATE_UNCOMPRESSED_BYTES})"
                        )
                    with os.fdopen(fd, "rb") as fh:
                        fd = -1
                        data = fh.read(MAX_SIMSTATE_UNCOMPRESSED_BYTES - total_bytes + 1)
                finally:
                    if fd >= 0:
                        os.close(fd)
                total_bytes += len(data)
                if total_bytes > MAX_SIMSTATE_UNCOMPRESSED_BYTES:
                    raise FabricError(
                        "Simstate uncompressed payload exceeds "
                        f"MAX_SIMSTATE_UNCOMPRESSED_BYTES ({MAX_SIMSTATE_UNCOMPRESSED_BYTES})"
                    )
                collected[member_path] = data
    return collected


def _archive_destination(dest_path: Path | str) -> Path:
    dest = validate_driver_path(dest_path, "dest_path")
    if os.path.lexists(dest):
        if dest.is_symlink():
            raise FabricError(f"Refusing to overwrite symlink destination: {dest}")
        if dest.is_dir():
            raise FabricError(f"Destination path is a directory: {dest}")
    return dest


def create_handoff_counter_v1(dest_path: Path) -> SimstateFixture:
    """Reproduce the original v1 wire fixture, including its release metadata."""
    member = "files/Documents/count.txt"
    payload = b"7"
    fixture = SimstateFixture(
        schema_version=1,
        state_id="counter-v1",
        name="Counter",
        bundle_id="org.simbox.counter",
        platform="ios",
        created_at="2026-01-01T00:00:00Z",
        simbox_version="0.1.5",
        redacted=True,
        member_hashes={member: hashlib.sha256(payload).hexdigest()},
    )
    return _write_simstate(_archive_destination(dest_path), fixture, {member: payload})


def create_simstate(
    dest_path: Path | str,
    *,
    name: str,
    bundle_id: str,
    platform: str = "ios",
    files_dir: Path | str | None = None,
    files_map: Mapping[str, bytes] | None = None,
    defaults: Mapping[str, Any] | None = None,
    defaults_encoded: bool = False,
    permissions: Mapping[str, str] | None = None,
    synthetic_keychain: Sequence[SyntheticKeychainItem] = (),
    environment: SimstateEnvironment | None = None,
    keychain_stubs: Mapping[str, str] | None = None,
    notes: str = "",
    redact: bool = True,
    parent_state_id: str | None = None,
    parent_sha256: str | None = None,
    state_id: str | None = None,
    created_at: str | None = None,
    source_backend: str | None = None,
    source_device: str | None = None,
) -> SimstateFixture:
    """Create a deterministic, tamper-evident ``.simstate`` archive.

    Only supply invented test values. Synthetic Keychain payloads are replayable
    cleartext even with redact=True. Sensitive environment entries are always
    redacted. Neither section is part of the app file tree.
    """
    dest = _archive_destination(dest_path)
    clean_bundle = validate_driver_bundle_id(bundle_id)
    if not isinstance(redact, bool):
        raise FabricError("redact must be a bool")
    if not isinstance(defaults_encoded, bool):
        raise FabricError("defaults_encoded must be a bool")

    embedded: dict[str, bytes] = {}
    if files_dir is not None:
        embedded.update(collect_simstate_files(files_dir))

    if files_map is not None:
        if not isinstance(files_map, Mapping):
            raise FabricError(f"files_map must be a mapping, got {type(files_map).__name__}")
        for raw_rel, raw_bytes in files_map.items():
            if not isinstance(raw_bytes, bytes):
                raise FabricError(
                    f"files_map[{raw_rel!r}] must be bytes, got {type(raw_bytes).__name__}"
                )
            rel_str = str(raw_rel)
            member_path = rel_str if rel_str.startswith("files/") else f"files/{rel_str}"
            clean_member = _validate_files_relpath(
                member_path, "files_map key", allow_state_json=False
            )
            if any(is_keychain_artifact(part) for part in clean_member.split("/")):
                continue
            embedded[clean_member] = raw_bytes

    _validate_no_path_tree_conflicts(embedded.keys(), label="Simstate files")

    prefs_member = f"files/Library/Preferences/{clean_bundle}.plist"
    prefs_member_cf = _fold_member_path(prefs_member)
    if redact:
        matching_prefs = sorted(
            key for key in embedded if _fold_member_path(key) == prefs_member_cf
        )
        if len(matching_prefs) > 1:
            raise FabricError(
                f"Ambiguous preferences plist entries for {clean_bundle!r}: "
                f"{', '.join(matching_prefs)}",
                hint="Include at most one preferences plist matching the bundle_id.",
            )
        if len(matching_prefs) == 1:
            actual_prefs_member = matching_prefs[0]
            raw_plist = embedded[actual_prefs_member]
            try:
                parsed_plist = plistlib.loads(raw_plist)
            except RecursionError as exc:
                raise FabricError(
                    f"Preferences plist exceeds maximum nesting depth: {actual_prefs_member!r}",
                    hint=(
                        "Reduce nesting depth in the preferences plist or pass --no-redact "
                        "only for non-sensitive fixtures."
                    ),
                ) from exc
            except (
                plistlib.InvalidFileException,
                ValueError,
                TypeError,
                AttributeError,
                IndexError,
                LookupError,
                xml.parsers.expat.ExpatError,
            ) as exc:
                raise FabricError(
                    f"Cannot redact unparseable preferences plist {actual_prefs_member!r}: {exc}",
                    hint=(
                        "Fix the preferences plist or pass --no-redact only for "
                        "non-sensitive fixtures."
                    ),
                ) from exc
            if not isinstance(parsed_plist, Mapping):
                raise FabricError(
                    f"Cannot redact non-dictionary preferences plist {actual_prefs_member!r}",
                    hint="Ensure the preferences plist root is a dictionary.",
                )
            encoded_plist = encode_plist_defaults(dict(parsed_plist), max_depth=_MAX_JSON_DEPTH)
            redacted_plist = redact_sensitive_data(encoded_plist)
            embedded[actual_prefs_member] = serialize_plist_defaults(
                redacted_plist, max_depth=_MAX_JSON_DEPTH
            )

    effective_defaults: dict[str, Any] = (
        _validate_encoded_defaults_mapping(defaults)
        if defaults_encoded
        else _validate_raw_defaults_mapping(defaults)
    )
    effective_stubs: dict[str, str] = dict(keychain_stubs) if keychain_stubs is not None else {}
    effective_notes = notes
    if redact:
        effective_defaults = redact_sensitive_data(effective_defaults)
        effective_stubs = {
            k: ("[REDACTED]" if v else "")
            for k, v in _validate_keychain_stubs(effective_stubs).items()
        }
        effective_notes = redact_sensitive_text(effective_notes) if effective_notes else ""

    member_hashes = {
        member: hashlib.sha256(payload).hexdigest() for member, payload in sorted(embedded.items())
    }
    effective_state_id = (
        f"state-{secrets.token_hex(12)}"
        if state_id is None
        else validate_fabric_slug(state_id, "state_id")
    )
    effective_created_at = utc_now_iso() if created_at is None else created_at

    fixture = SimstateFixture(
        schema_version=SIMSTATE_SCHEMA_VERSION,
        state_id=effective_state_id,
        parent_state_id=parent_state_id,
        parent_sha256=parent_sha256,
        name=name,
        bundle_id=clean_bundle,
        platform=platform,
        created_at=effective_created_at,
        simbox_version=get_version(),
        redacted=redact,
        source_backend=source_backend,
        source_device=source_device,
        defaults=effective_defaults,
        permissions=dict(permissions) if permissions is not None else {},
        keychain_stubs=effective_stubs,
        synthetic_keychain=_validated_items(synthetic_keychain),
        environment=environment,
        member_hashes=member_hashes,
        notes=effective_notes,
    )

    if fixture.defaults:
        _validate_generated_prefs_plist_path(
            clean_bundle,
            embedded.keys(),
            label="Simstate files",
        )
        generated_plist_bytes = len(
            serialize_plist_defaults(fixture.defaults, max_depth=_MAX_JSON_DEPTH)
        )
        restore_bytes = (
            sum(
                len(payload)
                for key, payload in embedded.items()
                if _fold_member_path(key) != prefs_member_cf
            )
            + generated_plist_bytes
        )
        if restore_bytes > MAX_SIMSTATE_DATA_BYTES:
            raise FabricError(
                f"Simstate restored payload ({restore_bytes} bytes including generated preferences "
                f"plist) exceeds MAX_SIMSTATE_DATA_BYTES ({MAX_SIMSTATE_DATA_BYTES})"
            )

    return _write_simstate(dest, fixture, embedded)


def _write_simstate(
    dest: Path, fixture: SimstateFixture, embedded: Mapping[str, bytes]
) -> SimstateFixture:
    overrides = _fixture_members(fixture.synthetic_keychain, fixture.environment)
    manifest = fixture._manifest()
    if overrides:
        if any(len(payload) > MAX_SIMSTATE_JSON_BYTES for payload in overrides.values()):
            raise FabricError("Fixture payload exceeds MAX_SIMSTATE_JSON_BYTES")
        manifest["fixture_hashes"] = {
            name: hashlib.sha256(payload).hexdigest() for name, payload in overrides.items()
        }
    state_json_bytes = (
        json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(state_json_bytes) > MAX_SIMSTATE_JSON_BYTES:
        raise FabricError(
            f"state.json ({len(state_json_bytes)} bytes) exceeds "
            f"MAX_SIMSTATE_JSON_BYTES ({MAX_SIMSTATE_JSON_BYTES})"
        )

    archive_entries: dict[str, bytes] = {"state.json": state_json_bytes, **embedded, **overrides}
    if len(archive_entries) > MAX_SIMSTATE_MEMBERS:
        raise FabricError(
            f"Simstate member count ({len(archive_entries)}) exceeds "
            f"MAX_SIMSTATE_MEMBERS ({MAX_SIMSTATE_MEMBERS})"
        )
    total_uncompressed = sum(len(payload) for payload in archive_entries.values())
    if total_uncompressed > MAX_SIMSTATE_UNCOMPRESSED_BYTES:
        raise FabricError(
            f"Simstate uncompressed payload ({total_uncompressed} bytes) exceeds "
            f"MAX_SIMSTATE_UNCOMPRESSED_BYTES ({MAX_SIMSTATE_UNCOMPRESSED_BYTES})"
        )
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FabricError(f"Failed to create parent directory {dest.parent}: {exc}") from exc

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest.parent,
            prefix=".simstate-",
            suffix=".tmp",
            delete=False,
        ) as raw_fh:
            tmp_path = Path(raw_fh.name)
            with (
                gzip.GzipFile(
                    filename="",
                    mode="wb",
                    fileobj=raw_fh,
                    compresslevel=6,
                    mtime=0,
                ) as gz_fh,
                tarfile.open(fileobj=gz_fh, mode="w|", format=tarfile.PAX_FORMAT) as tf,
            ):
                for member_name, payload in sorted(archive_entries.items()):
                    info = tarfile.TarInfo(name=member_name)
                    info.size = len(payload)
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mode = 0o600 if member_name in _FIXTURE_MEMBERS else 0o644
                    info.type = tarfile.REGTYPE
                    info.pax_headers = {}
                    tf.addfile(info, io.BytesIO(payload))
            raw_fh.flush()
            wire_size = raw_fh.tell()
            if wire_size > MAX_SIMSTATE_WIRE_BYTES:
                raise FabricError(
                    f"Compressed simstate archive ({wire_size} bytes) exceeds "
                    f"MAX_SIMSTATE_WIRE_BYTES ({MAX_SIMSTATE_WIRE_BYTES})"
                )
            os.fsync(raw_fh.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest)
        tmp_path = None
        fsync_dir(dest.parent)
    except FabricError:
        raise
    except (OSError, tarfile.TarError, zlib.error) as exc:
        raise FabricError(f"Failed to write simstate archive {dest}: {exc}") from exc
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)

    return fixture


def _open_staged_file(stage_dir: Path, rel_path: str) -> int:
    parts = rel_path.split("/")
    cur = stage_dir
    for dirname in parts[:-1]:
        cur = cur / dirname
        if os.path.lexists(cur):
            if cur.is_symlink() or not cur.is_dir():
                raise FabricError(f"Unsafe staged parent path in simstate extraction: {cur}")
        else:
            os.mkdir(cur, 0o755)
    target = cur / parts[-1]
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    return os.open(target, flags, 0o600 if rel_path in _FIXTURE_MEMBERS else 0o644)


def _stream_verify_simstate(
    bundle_path: Path,
    *,
    stage_dir: Path | None = None,
    extract_overrides: bool = True,
) -> SimstateFixture:
    """Stream-verify a ``.simstate`` tar.gz bundle without ever calling ``tar.getmembers()``."""
    wire_limit = MAX_SIMSTATE_WIRE_BYTES
    uncompressed_limit = MAX_SIMSTATE_UNCOMPRESSED_BYTES
    member_limit = MAX_SIMSTATE_MEMBERS
    json_limit = MAX_SIMSTATE_JSON_BYTES
    decompressed_stream_limit = (
        uncompressed_limit + member_limit * _TAR_HEADER_OVERHEAD_PER_MEMBER + _TAR_TRAILER_OVERHEAD
    )

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(bundle_path, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing to read simstate through symlink: {bundle_path}",
                hint="Pass the real path to a regular .simstate file.",
            ) from exc
        raise FabricError(f"Failed to open simstate archive {bundle_path}: {exc}") from exc

    state_json_bytes: bytes | None = None
    overrides: dict[str, bytes] = {}
    actual_hashes: dict[str, str] = {}
    actual_sizes: dict[str, int] = {}
    seen_paths: dict[str, str] = {}
    seen_dirs: dict[str, str] = {}
    member_count = 0
    total_uncompressed = 0

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(f"Simstate archive is not a regular file: {bundle_path}")
        if st.st_size > wire_limit:
            raise FabricError(
                f"Simstate archive wire size ({st.st_size} bytes) exceeds "
                f"MAX_SIMSTATE_WIRE_BYTES ({wire_limit})"
            )

        with os.fdopen(fd, "rb") as raw_fh:
            fd = -1
            with (
                _BoundedStateStream(raw_fh, wire_limit, label="wire archive") as bounded_wire,
                gzip.GzipFile(fileobj=bounded_wire, mode="rb") as gz_fh,
                _BoundedStateStream(
                    gz_fh, decompressed_stream_limit, label="decompressed stream"
                ) as bounded_decomp,
            ):
                with tarfile.open(fileobj=bounded_decomp, mode="r|") as tf:
                    while True:
                        member = tf.next()
                        if member is None:
                            break
                        member_count += 1
                        if member_count > member_limit:
                            raise FabricError(
                                f"Simstate archive exceeds MAX_SIMSTATE_MEMBERS ({member_limit})"
                            )
                        if member.issym():
                            raise FabricError(
                                f"Simstate archive contains disallowed symlink: {member.name!r}"
                            )
                        if member.islnk():
                            raise FabricError(
                                f"Simstate archive contains disallowed hardlink: {member.name!r}"
                            )
                        if member.ischr() or member.isblk() or member.isfifo():
                            raise FabricError(
                                "Simstate archive contains disallowed special node: "
                                f"{member.name!r}"
                            )
                        if not member.isreg():
                            raise FabricError(
                                "Simstate archive contains disallowed non-regular member "
                                f"{member.name!r} (type={member.type!r})"
                            )
                        if member.size < 0:
                            raise FabricError(
                                f"Simstate archive member {member.name!r} has negative size"
                            )

                        norm_path = _normalize_tar_member_path(member.name)
                        _register_member_path_no_conflict(
                            norm_path,
                            seen_paths,
                            seen_dirs,
                            label="Simstate archive",
                        )

                        total_uncompressed += member.size
                        if total_uncompressed > uncompressed_limit:
                            raise FabricError(
                                "Simstate uncompressed payload exceeds "
                                f"MAX_SIMSTATE_UNCOMPRESSED_BYTES ({uncompressed_limit})"
                            )

                        is_override = norm_path in _FIXTURE_MEMBERS
                        is_json = is_override or norm_path == "state.json"
                        if is_json and member.size > json_limit:
                            raise FabricError(
                                f"Simstate {norm_path} ({member.size} bytes) exceeds "
                                f"MAX_SIMSTATE_JSON_BYTES ({json_limit})"
                            )

                        extracted = tf.extractfile(member)
                        if extracted is None:
                            raise FabricError(f"Failed to read member {norm_path!r} from simstate")

                        hasher = hashlib.sha256()
                        buf = bytearray() if is_json else None
                        out_fd = (
                            _open_staged_file(stage_dir, norm_path)
                            if stage_dir is not None and (not is_override or extract_overrides)
                            else -1
                        )
                        bytes_read = 0
                        try:
                            while True:
                                chunk = extracted.read(_STREAM_CHUNK_BYTES)
                                if not chunk:
                                    break
                                bytes_read += len(chunk)
                                if bytes_read > member.size:
                                    raise FabricError(
                                        f"Simstate member {norm_path!r} exceeded declared size"
                                    )
                                hasher.update(chunk)
                                if buf is not None:
                                    buf.extend(chunk)
                                if out_fd >= 0:
                                    view = memoryview(chunk)
                                    written = 0
                                    while written < len(view):
                                        written += os.write(out_fd, view[written:])
                            if bytes_read != member.size:
                                raise FabricError(
                                    f"Truncated simstate member {norm_path!r}: "
                                    f"expected {member.size} bytes, got {bytes_read}"
                                )
                            if out_fd >= 0:
                                os.fsync(out_fd)
                        finally:
                            extracted.close()
                            if out_fd >= 0:
                                os.close(out_fd)

                        if norm_path == "state.json" and buf is not None:
                            state_json_bytes = bytes(buf)
                        elif buf is not None:
                            overrides[norm_path] = bytes(buf)
                        else:
                            actual_hashes[norm_path] = hasher.hexdigest()
                            actual_sizes[norm_path] = member.size

                # Drain trailing tar/gzip blocks so CRC32/ISIZE and EOF are verified.
                while bounded_decomp.read(_STREAM_CHUNK_BYTES):
                    pass
    except _StateLimitError:
        raise
    except FabricError:
        raise
    except (OSError, tarfile.TarError, zlib.error, EOFError) as exc:
        raise FabricError(f"Corrupt or unreadable simstate archive {bundle_path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)

    if state_json_bytes is None:
        raise FabricError(f"Simstate archive {bundle_path} is missing required state.json manifest")
    parsed = _read_json(state_json_bytes, "state.json")
    if not isinstance(parsed, Mapping):
        raise FabricError("Simstate state.json root must be a JSON object")

    fixture = SimstateFixture.from_dict(parsed, fixture_members=overrides)

    declared_keys = set(fixture.member_hashes.keys())
    actual_keys = set(actual_hashes.keys())
    unlisted = sorted(actual_keys - declared_keys)
    if unlisted:
        raise FabricError(
            f"Simstate archive contains unlisted member(s) not covered by member_hashes: "
            f"{', '.join(unlisted[:5])}"
        )
    missing = sorted(declared_keys - actual_keys)
    if missing:
        raise FabricError(
            f"Simstate archive is missing manifest-listed member(s): {', '.join(missing[:5])}"
        )
    for member_name, expected_digest in sorted(fixture.member_hashes.items()):
        actual_digest = actual_hashes[member_name]
        if not hmac.compare_digest(actual_digest, expected_digest):
            raise FabricError(
                f"SHA-256 tamper verification failed for simstate member {member_name!r}: "
                f"expected {expected_digest}, got {actual_digest}"
            )

    if fixture.defaults:
        _validate_generated_prefs_plist_path(
            fixture.bundle_id,
            actual_hashes.keys(),
            label="Simstate archive",
        )
        prefs_member = f"files/Library/Preferences/{fixture.bundle_id}.plist"
        prefs_member_cf = _fold_member_path(prefs_member)
        generated_plist_bytes = len(
            serialize_plist_defaults(fixture.defaults, max_depth=_MAX_JSON_DEPTH)
        )
        restore_bytes = (
            sum(
                size
                for path, size in actual_sizes.items()
                if _fold_member_path(path) != prefs_member_cf
            )
            + generated_plist_bytes
        )
        if restore_bytes > MAX_SIMSTATE_DATA_BYTES:
            raise FabricError(
                f"Simstate restored payload ({restore_bytes} bytes including generated preferences "
                f"plist) exceeds MAX_SIMSTATE_DATA_BYTES ({MAX_SIMSTATE_DATA_BYTES})"
            )

    return fixture


def load_simstate(bundle_path: Path | str) -> SimstateFixture:
    """Verify and load a ``.simstate`` archive without extracting files to disk."""
    path = validate_driver_path(bundle_path, "bundle_path")
    return _stream_verify_simstate(path, stage_dir=None)


def extract_simstate(
    bundle_path: Path | str,
    dest_dir: Path | str,
    *,
    overwrite: bool = False,
) -> SimstateFixture:
    """Verify and atomically extract a ``.simstate`` archive into ``dest_dir``."""
    src = validate_driver_path(bundle_path, "bundle_path")
    dest = validate_driver_path(dest_dir, "dest_dir")
    if not isinstance(overwrite, bool):
        raise FabricError("overwrite must be a bool")

    try:
        if path_contains_source(dest, src):
            raise FabricError(f"Refusing to replace directory containing source archive: {dest}")
    except (OSError, RuntimeError) as exc:
        raise FabricError(f"Failed to resolve simstate extraction paths: {exc}") from exc

    if os.path.lexists(dest):
        if dest.is_symlink():
            raise FabricError(f"Refusing to extract simstate into symlink: {dest}")
        if not overwrite:
            raise FabricError(
                f"Destination directory already exists: {dest}",
                hint="Pass --overwrite (or choose a new output directory).",
            )
        if not dest.is_dir():
            raise FabricError(f"Destination exists and is not a directory: {dest}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix=".simstate-extract-", dir=dest.parent))
    published = False
    try:
        fixture = _stream_verify_simstate(src, stage_dir=stage_dir)
        fsync_dir(stage_dir)
        if not overwrite:
            noreplace_res = try_rename_noreplace(stage_dir, dest)
            if noreplace_res is True:
                published = True
                fsync_dir(dest.parent)
                return fixture
            if noreplace_res is False:
                raise FabricError(
                    f"Destination directory already exists: {dest}",
                    hint="Pass --overwrite (or choose a new output directory).",
                )
            raise FabricError(
                f"Atomic no-replace rename is unsupported on destination filesystem for {dest}; "
                "refusing non-atomic rename when overwrite=False",
                hint=(
                    "Pass --overwrite to explicitly replace the destination, or extract onto a "
                    "filesystem supporting atomic no-replace rename."
                ),
            )

        if os.path.lexists(dest):
            if dest.is_symlink():
                raise FabricError(f"Refusing to extract simstate into symlink: {dest}")
            if not dest.is_dir():
                raise FabricError(f"Destination exists and is not a directory: {dest}")
            if try_atomic_dir_exchange(stage_dir, dest):
                published = True
                # stage_dir now contains previous dest contents; remove only after publish.
                remove_path_force(stage_dir)
                fsync_dir(dest.parent)
                return fixture
            publish_with_backup(stage_dir, dest, kind="simstate", prefix=".simstate-backup-")
        else:
            rename_exclusive(stage_dir, dest)
        published = True
        fsync_dir(dest.parent)
        return fixture
    except OSError as exc:
        raise FabricError(f"Failed to extract simstate into {dest}: {exc}") from exc
    finally:
        if not published:
            with contextlib.suppress(OSError):
                remove_path_force(stage_dir)


def _strict_value_equal(left: Any, right: Any) -> bool:
    """Type-aware recursive JSON equality so bool ``True`` != int ``1`` != float ``1.0``."""
    if type(left) is not type(right):
        return False
    if isinstance(left, Mapping):
        if set(left.keys()) != set(right.keys()):
            return False
        return all(_strict_value_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(_strict_value_equal(a, b) for a, b in zip(left, right, strict=True))
    return bool(left == right)


def diff_simstates(left_path: Path | str, right_path: Path | str) -> SimstateDiff:
    """Verify and compute a type-aware semantic diff between two ``.simstate`` archives."""
    left = load_simstate(left_path)
    right = load_simstate(right_path)

    left_files = left.member_hashes
    right_files = right.member_hashes
    added_files = tuple(sorted(set(right_files) - set(left_files)))
    removed_files = tuple(sorted(set(left_files) - set(right_files)))
    common_files = sorted(set(left_files) & set(right_files))
    modified_files = tuple(
        k for k in common_files if not hmac.compare_digest(left_files[k], right_files[k])
    )
    unchanged_count = len(common_files) - len(modified_files)

    left_defs = left.defaults
    right_defs = right.defaults
    defs_added = tuple(sorted(set(right_defs) - set(left_defs)))
    defs_removed = tuple(sorted(set(left_defs) - set(right_defs)))
    defs_changed = tuple(
        sorted(
            k
            for k in set(left_defs) & set(right_defs)
            if not _strict_value_equal(left_defs[k], right_defs[k])
        )
    )

    perms_changed: dict[str, tuple[str | None, str | None]] = {}
    for svc in sorted(set(left.permissions) | set(right.permissions)):
        lv = left.permissions.get(svc)
        rv = right.permissions.get(svc)
        if lv != rv:
            perms_changed[svc] = (lv, rv)

    stubs_changed = tuple(
        sorted(
            k
            for k in set(left.keychain_stubs) | set(right.keychain_stubs)
            if left.keychain_stubs.get(k) != right.keychain_stubs.get(k)
        )
    )

    before = {item.key: item.to_dict() for item in left.synthetic_keychain}
    after = {item.key: item.to_dict() for item in right.synthetic_keychain}
    added = tuple(sorted(after.keys() - before.keys()))
    removed = tuple(sorted(before.keys() - after.keys()))
    changed = tuple(sorted(k for k in before.keys() & after.keys() if before[k] != after[k]))
    left_env = (left.environment or SimstateEnvironment()).to_dict()
    right_env = (right.environment or SimstateEnvironment()).to_dict()
    env_changed = tuple(sorted(k for k in left_env if left_env[k] != right_env[k]))

    if not env_changed and (left.environment is None) != (right.environment is None):
        # An explicit empty section still invokes the environment restore hook.
        env_changed = ("environment_overrides",)

    bundle_changed = left.bundle_id != right.bundle_id
    platform_changed = left.platform != right.platform
    identical = (
        not bundle_changed
        and not platform_changed
        and not added_files
        and not removed_files
        and not modified_files
        and not defs_added
        and not defs_removed
        and not defs_changed
        and not perms_changed
        and not stubs_changed
        and not (added or removed or changed or env_changed)
    )
    return SimstateDiff(
        left_state_id=left.state_id,
        right_state_id=right.state_id,
        left_bundle_id=left.bundle_id,
        right_bundle_id=right.bundle_id,
        bundle_id_changed=bundle_changed,
        platform_changed=platform_changed,
        added_files=added_files,
        removed_files=removed_files,
        modified_files=modified_files,
        unchanged_file_count=unchanged_count,
        defaults_added=defs_added,
        defaults_removed=defs_removed,
        defaults_changed=defs_changed,
        permissions_changed=perms_changed,
        keychain_stubs_changed=stubs_changed,
        identical=identical,
        synthetic_keychain_added=added,
        synthetic_keychain_removed=removed,
        synthetic_keychain_changed=changed,
        environment_changed=env_changed,
    )


def _select_state_driver(
    paths: SimboxPaths,
    *,
    platform: str,
    spec: SimboxProjectSpec | None,
    policy: PolicyConfig | None,
    remote_client: RemoteMeshClient | None,
    registry: DriverRegistry | None,
    executors: Mapping[str, tuple[NodeCapabilityManifest, SimboxDriver]] | None,
    nodes: Sequence[NodeCapabilityManifest] | None,
    target_node_id: str | None,
    preferred_backends: tuple[BackendKind, ...],
) -> tuple[NodeCapabilityManifest, StateCapableDriver]:
    router = PolicyRouter(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )

    if executors is not None:
        executor_map: dict[str, SimboxDriver] = {nid: drv for nid, (_, drv) in executors.items()}
        raw_manifests = list(nodes) if nodes is not None else [m for m, _ in executors.values()]
        manifests = apply_spec_policies_to_manifests(spec, raw_manifests)
    else:
        executor_map, discovered_manifests = discover_fabric_executors(
            paths,
            registry=registry,
            remote_client=remote_client,
            spec=spec,
        )
        manifests = (
            apply_spec_policies_to_manifests(spec, nodes)
            if nodes is not None
            else discovered_manifests
        )
    manifests_by_id = {m.node_id: m for m in manifests}

    route_manifests = manifests
    if target_node_id is not None:
        clean_target = validate_fabric_slug(target_node_id, "target_node_id")
        route_manifests = [m for m in manifests if m.node_id == clean_target]
        if not route_manifests:
            raise FabricError(
                f"Target node {clean_target!r} not found among discovered fabric nodes",
                hint="Inspect nodes with 'simbox fabric nodes' or 'simbox mesh nodes'.",
            )
    else:
        # Filter to StateCapableDriver nodes before policy ranking so an ineligible remote/KVM
        # node does not shadow a healthy local mac-native or linux-x86sim state-capable node.
        capable_manifests = [
            m for m in manifests if isinstance(executor_map.get(m.node_id), StateCapableDriver)
        ]
        if capable_manifests:
            route_manifests = capable_manifests

    decision = router.select_node(
        route_manifests,
        RouteRequirements(
            step=StepKind.DEV_RUN,
            platform=validate_fabric_slug(platform, "platform"),
            preferred_backends=preferred_backends,
        ),
    )
    selected = decision.selected_node
    if selected is None or selected.node_id not in manifests_by_id:
        raise FabricError("No eligible node found for app-state capture/restore")
    manifest = manifests_by_id[selected.node_id]
    driver = validate_executor_binding(manifest, executor_map.get(selected.node_id))
    if not isinstance(driver, StateCapableDriver):
        raise FabricError(
            f"Backend {manifest.backend.value!r} on node {manifest.node_id!r} does not "
            "support portable .simstate capture/restore",
            hint="Use a mac-native or linux-x86sim node for app-state capture/restore.",
        )
    return manifest, driver


@contextlib.contextmanager
def _state_workspace(paths: SimboxPaths, operation: str) -> Iterator[Path]:
    """Keep transfer staging and cleanup anchored to a private directory."""
    root = (paths.home / "state-work").absolute()
    name = f"{operation}-{secrets.token_hex(12)}"
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise FabricError(f"Cannot open state-work directory {root}: {exc}") from exc
    try:
        try:
            if os.fstat(fd).st_uid != os.geteuid():
                raise FabricError(f"Not the owner of state-work directory {root}")
            os.fchmod(fd, 0o700)
            os.mkdir(name, mode=0o700, dir_fd=fd)
        except OSError as exc:
            raise FabricError(f"Cannot prepare state-work directory {root}: {exc}") from exc
        try:
            try:
                if not os.path.samestat(root.lstat(), os.fstat(fd)):
                    raise FabricError(f"Replaced state-work directory {root}")
            except OSError as exc:
                raise FabricError(f"Cannot verify state-work directory {root}: {exc}") from exc
            yield root / name
        finally:
            try:
                shutil.rmtree(name, dir_fd=fd)
            except OSError as exc:
                raise FabricError(
                    f"Cannot remove state-work directory {root / name}: {exc}"
                ) from exc
    finally:
        os.close(fd)


def capture_device_state(
    paths: SimboxPaths,
    *,
    device_name: str,
    bundle_id: str,
    dest_path: Path | str,
    name: str | None = None,
    platform: str = "ios",
    permissions: Mapping[str, str] | None = None,
    synthetic_keychain: Sequence[SyntheticKeychainItem] = (),
    environment: SimstateEnvironment | None = None,
    notes: str = "",
    redact: bool = True,
    spec: SimboxProjectSpec | None = None,
    policy: PolicyConfig | None = None,
    remote_client: RemoteMeshClient | None = None,
    registry: DriverRegistry | None = None,
    executors: Mapping[str, tuple[NodeCapabilityManifest, SimboxDriver]] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
    target_node_id: str | None = None,
    preferred_backends: tuple[BackendKind, ...] = (),
    timeout_seconds: float = 120.0,
) -> SimstateTransferResult:
    """Capture app files and preferences with optional caller-supplied test overrides.

    Never infer synthetic items or environment overrides from a driver response.
    """
    clean_dev = validate_driver_device_name(device_name)
    clean_bundle = validate_driver_bundle_id(bundle_id)
    clean_dest = validate_driver_path(dest_path, "dest_path")
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    clean_name = validate_fabric_slug(name or clean_dev, "name")

    manifest, driver = _select_state_driver(
        paths,
        platform=platform,
        spec=spec,
        policy=policy,
        remote_client=remote_client,
        registry=registry,
        executors=executors,
        nodes=nodes,
        target_node_id=target_node_id,
        preferred_backends=preferred_backends,
    )

    with _state_workspace(paths, "capture") as stage_dir:
        cap_res = driver.capture_app_state(
            clean_dev, clean_bundle, stage_dir, timeout=clean_timeout
        )
        if not cap_res.ok:
            raise FabricError(
                sanitize_detail(
                    cap_res.detail
                    or f"capture_app_state failed for {clean_bundle!r} on {clean_dev!r}"
                ),
                hint="Ensure the simulator exists and the app is installed on the target node.",
            )
        captured_defaults = cap_res.data.get("defaults")
        defaults_map = captured_defaults if isinstance(captured_defaults, Mapping) else {}
        captured_perms = cap_res.data.get("permissions")
        merged_perms: dict[str, str] = {}
        if isinstance(captured_perms, Mapping):
            merged_perms.update({str(k): str(v) for k, v in captured_perms.items()})
        if permissions is not None:
            merged_perms.update({str(k): str(v) for k, v in permissions.items()})

        files_stage = (
            stage_dir / "files"
            if (stage_dir / "files").is_dir() and not (stage_dir / "files").is_symlink()
            else stage_dir
        )
        fixture = create_simstate(
            clean_dest,
            name=clean_name,
            bundle_id=clean_bundle,
            platform=platform,
            files_dir=files_stage,
            defaults=defaults_map,
            defaults_encoded=True,
            permissions=merged_perms,
            synthetic_keychain=synthetic_keychain,
            environment=environment,
            notes=notes,
            redact=redact,
            source_backend=manifest.backend.value,
            source_device=clean_dev,
        )

        capture_warnings: list[str] = []
        if cap_res.data.get("permissions_observed") is False and not merged_perms:
            capture_warnings.append(
                sanitize_warning(
                    f"Backend {manifest.backend.value!r} does not automatically observe TCC "
                    "permissions; pass --permission SERVICE=ACTION to declare them explicitly."
                )
            )

    return SimstateTransferResult(
        ok=True,
        action="capture",
        node_id=manifest.node_id,
        backend=manifest.backend,
        device=clean_dev,
        bundle_id=clean_bundle,
        state_path=str(clean_dest),
        fixture=fixture,
        detail=(
            f"Captured {len(fixture.member_hashes)} file(s) and {len(fixture.defaults)} "
            f"default(s) for {clean_bundle} from {clean_dev} into {clean_dest}."
        ),
        warnings=tuple(capture_warnings),
    )


def restore_device_state(
    paths: SimboxPaths,
    *,
    state_path: Path | str,
    device_name: str,
    bundle_id: str | None = None,
    strict_permissions: bool = False,
    spec: SimboxProjectSpec | None = None,
    policy: PolicyConfig | None = None,
    remote_client: RemoteMeshClient | None = None,
    registry: DriverRegistry | None = None,
    executors: Mapping[str, tuple[NodeCapabilityManifest, SimboxDriver]] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
    target_node_id: str | None = None,
    preferred_backends: tuple[BackendKind, ...] = (),
    timeout_seconds: float = 120.0,
) -> SimstateTransferResult:
    """Verify and restore a portable ``.simstate`` fixture onto a target simulator/device."""
    clean_src = validate_driver_path(state_path, "state_path")
    clean_dev = validate_driver_device_name(device_name)
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    if not isinstance(strict_permissions, bool):
        raise FabricError("strict_permissions must be a bool")
    requested_bundle = validate_driver_bundle_id(bundle_id) if bundle_id is not None else None

    with _state_workspace(paths, "restore") as stage_dir:
        extracted_dir = stage_dir / "extracted"
        extracted_dir.mkdir(mode=0o700)
        with contextlib.suppress(OSError):
            os.chmod(extracted_dir, 0o700)
        fixture = _stream_verify_simstate(
            clean_src, stage_dir=extracted_dir, extract_overrides=False
        )
        effective_bundle = requested_bundle if requested_bundle is not None else fixture.bundle_id
        if requested_bundle is not None and requested_bundle != fixture.bundle_id:
            raise FabricError(
                f"Fixture bundle_id {fixture.bundle_id!r} does not match requested "
                f"bundle_id {requested_bundle!r}",
                hint="Omit --bundle-id to restore using the fixture's recorded bundle_id.",
            )

        manifest, driver = _select_state_driver(
            paths,
            platform=fixture.platform,
            spec=spec,
            policy=policy,
            remote_client=remote_client,
            registry=registry,
            executors=executors,
            nodes=nodes,
            target_node_id=target_node_id,
            preferred_backends=preferred_backends,
        )

        if (
            strict_permissions
            and fixture.permissions
            and manifest.backend == BackendKind.LINUX_X86SIM
        ):
            raise FabricError(
                f"Backend {manifest.backend.value!r} could not apply TCC permissions: "
                + ", ".join(f"{k}={v}" for k, v in sorted(fixture.permissions.items())),
                hint="Target a mac-native node or omit --strict-permissions.",
            )

        (extracted_dir / "files").mkdir(parents=True, exist_ok=True)
        try:
            rest_res = driver.restore_app_state(
                clean_dev,
                effective_bundle,
                extracted_dir,
                defaults=fixture.defaults,
                permissions=fixture.permissions,
                strict_permissions=strict_permissions,
                timeout=clean_timeout,
            )
        except (SimboxError, OSError, ValueError) as exc:
            msg = exc.message if isinstance(exc, SimboxError) else (str(exc) or type(exc).__name__)
            raise FabricError(sanitize_detail(msg)) from exc

        raw_applied = rest_res.data.get("permissions_applied")
        raw_unsup = rest_res.data.get("permissions_unsupported")
        if raw_unsup is None:
            raw_unsup = rest_res.data.get("unsupported_permissions")
        raw_failed = rest_res.data.get("permissions_failed")

        applied_map = dict(raw_applied) if isinstance(raw_applied, Mapping) else {}
        unsup_map = dict(raw_unsup) if isinstance(raw_unsup, Mapping) else {}
        failed_map = dict(raw_failed) if isinstance(raw_failed, Mapping) else {}

        confirmed_files_written: int | None = None
        raw_file_count = rest_res.data.get("restored_file_count")
        if (
            isinstance(raw_file_count, int)
            and not isinstance(raw_file_count, bool)
            and raw_file_count >= 0
        ):
            confirmed_files_written = raw_file_count
        else:
            for files_key in ("files_restored", "restored_files", "files"):
                raw_files = rest_res.data.get(files_key)
                if (
                    isinstance(raw_files, int)
                    and not isinstance(raw_files, bool)
                    and raw_files >= 0
                ):
                    confirmed_files_written = raw_files
                    break
                if isinstance(raw_files, Sequence) and not isinstance(raw_files, (str, bytes)):
                    confirmed_files_written = len(raw_files)
                    break

        if failed_map:
            applied_parts: list[str] = []
            if confirmed_files_written is not None and confirmed_files_written > 0:
                applied_parts.append(f"{confirmed_files_written} container file(s) restored")
            if rest_res.data.get("defaults_written") is True:
                applied_parts.append("defaults written")
            if applied_map:
                applied_summary = ", ".join(f"{k}={v}" for k, v in sorted(applied_map.items()))
                applied_parts.append(f"permissions applied: {applied_summary}")
            file_outcome_note = (
                "app container state may have been modified "
                "(driver did not confirm file write outcome)"
                if confirmed_files_written is None
                else ""
            )
            failed_summary = ", ".join(f"{k} ({v})" for k, v in sorted(failed_map.items()))
            if applied_parts:
                summary_parts = list(applied_parts)
                if file_outcome_note:
                    summary_parts.append(file_outcome_note)
                prefix = (
                    f"Partially restored {effective_bundle!r} on {clean_dev!r} "
                    f"({'; '.join(summary_parts)}), but failed to apply TCC permissions: "
                )
            elif file_outcome_note:
                prefix = (
                    f"Failed to apply TCC permissions for {effective_bundle!r} on {clean_dev!r} "
                    f"({file_outcome_note}): "
                )
            else:
                prefix = (
                    f"Failed to apply TCC permissions for {effective_bundle!r} on {clean_dev!r}: "
                )
            raise FabricError(
                sanitize_detail(prefix + failed_summary),
                hint=(
                    "App container state and earlier permissions may already be modified on the "
                    "simulator; inspect or retry the failed TCC services with xcrun simctl privacy."
                ),
            )

        if not rest_res.ok:
            raise FabricError(
                sanitize_detail(
                    rest_res.detail
                    or f"restore_app_state failed for {effective_bundle!r} on {clean_dev!r}"
                ),
                hint="Ensure the target simulator exists and the app is installed.",
            )

        warnings_list: list[str] = []
        raw_warnings = rest_res.data.get("warnings")
        if isinstance(raw_warnings, Sequence) and not isinstance(raw_warnings, (str, bytes)):
            warnings_list.extend(sanitize_warning(str(w)) for w in raw_warnings)

        applied_count = (
            len(applied_map)
            if isinstance(raw_applied, Mapping)
            else (0 if unsup_map else len(fixture.permissions))
        )
        if unsup_map:
            unsup_msg = sanitize_warning(
                f"Backend {manifest.backend.value!r} could not apply TCC permissions: "
                + ", ".join(f"{k}={v}" for k, v in sorted(unsup_map.items()))
            )
            if unsup_msg not in warnings_list:
                warnings_list.append(unsup_msg)
            if strict_permissions:
                raise FabricError(
                    unsup_msg,
                    hint="Target a mac-native node or omit --strict-permissions.",
                )

        applied: list[str] = []
        skipped: list[str] = []
        # Hooks receive only their own validated payload. Never relay driver text or
        # chained exceptions here, as they may echo cleartext test values.
        for section, present in (
            ("synthetic_keychain", bool(fixture.synthetic_keychain)),
            ("environment_overrides", fixture.environment is not None),
        ):
            if not present:
                continue
            try:
                if section == "synthetic_keychain" and isinstance(driver, SyntheticKeychainDriver):
                    outcome = driver.restore_synthetic_keychain(
                        clean_dev,
                        effective_bundle,
                        fixture.synthetic_keychain,
                        timeout=clean_timeout,
                    )
                elif (
                    section == "environment_overrides"
                    and isinstance(driver, EnvironmentOverridesDriver)
                    and fixture.environment is not None
                ):
                    outcome = driver.restore_environment_overrides(
                        clean_dev, effective_bundle, fixture.environment, timeout=clean_timeout
                    )
                else:
                    skipped.append(section)
                    warnings_list.append(f"{section}_unsupported")
                    continue
                success = outcome.ok is True
            except Exception:
                success = False
            if not success:
                raise FabricError(f"Failed to restore {section} after app state was restored")
            applied.append(section)

    return SimstateTransferResult(
        ok=True,
        action="restore",
        node_id=manifest.node_id,
        backend=manifest.backend,
        device=clean_dev,
        bundle_id=effective_bundle,
        state_path=str(clean_src),
        fixture=fixture,
        detail=(
            f"Restored {len(fixture.member_hashes)} file(s), {len(fixture.defaults)} default(s), "
            f"and {applied_count}/{len(fixture.permissions)} permission(s) for "
            f"{effective_bundle} on {clean_dev}"
            + (f" ({len(unsup_map)} unsupported permission(s) skipped)." if unsup_map else ".")
        ),
        warnings=tuple(warnings_list),
        applied=tuple(applied),
        skipped=tuple(skipped),
    )


__all__ = [
    "MAX_SIMSTATE_JSON_BYTES",
    "MAX_SIMSTATE_MEMBERS",
    "MAX_SIMSTATE_UNCOMPRESSED_BYTES",
    "MAX_SIMSTATE_WIRE_BYTES",
    "SIMSTATE_SCHEMA_VERSION",
    "EnvironmentOverridesDriver",
    "SimstateDiff",
    "SimstateEnvironment",
    "SimstateFixture",
    "SimstateTransferResult",
    "SyntheticKeychainDriver",
    "SyntheticKeychainItem",
    "capture_device_state",
    "collect_simstate_files",
    "create_handoff_counter_v1",
    "create_simstate",
    "diff_simstates",
    "extract_simstate",
    "load_simstate",
    "restore_device_state",
]

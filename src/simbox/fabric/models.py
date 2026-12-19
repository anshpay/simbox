"""Immutable data models, enums, and validators for Simbox's Open Execution Fabric."""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any

from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    validate_finite_float,
    validate_int_range,
    validate_port,
    validate_positive_timeout,
    validate_ssh_user,
)
from simbox.errors import FabricError

MAX_SLUG_LENGTH = 128
MAX_LABEL_LENGTH = 128
MAX_ARTIFACT_NAME_LENGTH = 255
MAX_PATH_LENGTH = 4096
MAX_DETAIL_LENGTH = 16384
MAX_JSON_DEPTH = 32
MAX_POSIX_MODE = 0o177777

_FABRIC_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_TART_OCI_REF_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?::[0-9]{1,5})?(?:/[A-Za-z0-9._-]+)+(?::[A-Za-z0-9._-]+)?(?:@sha256:[0-9a-f]{64})?\Z",
    re.ASCII,
)
_FABRIC_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:=/-]{0,127}\Z")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
_SSH_HOST_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}\Z")
_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z",
    re.ASCII,
)
ADB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}\Z", re.ASCII)
_ANDROID_TRANSIENT_SERIAL_RE = re.compile(r"^emulator-[0-9]+\Z", re.ASCII | re.IGNORECASE)

VALID_ARTIFACT_KINDS: frozenset[str] = frozenset(
    {
        "app-bundle",
        "xctestrun",
        "apk",
        "ipa",
        "file",
        "directory",
    }
)

VALID_ARTIFACT_ROOT_TYPES: frozenset[str] = frozenset({"file", "directory"})
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

VALID_TOPOLOGY_ACTIONS: frozenset[str] = frozenset(
    {
        "create",
        "boot",
        "configure",
        "pair",
        "noop",
        "stop",
        "destroy",
    }
)


class BackendKind(StrEnum):
    """Execution backend driver identifier."""

    LINUX_X86SIM = "linux-x86sim"
    LINUX_KVM_VM = "linux-kvm-vm"
    MAC_NATIVE = "mac-native"
    MAC_TART_VM = "mac-tart-vm"
    PHYSICAL_IOS = "physical-ios"
    ANDROID = "android"
    EXTERNAL_INTEROP = "external-interop"


class HardwareProvenance(StrEnum):
    """Hardware and virtualization provenance of a fabric node."""

    APPLE_HARDWARE = "apple-hardware"
    LINUX_EMULATED = "linux-emulated"
    LINUX_KVM = "linux-kvm"
    PHYSICAL_DEVICE = "physical-device"
    ANDROID_HOST = "android-host"
    EXTERNAL_PROVIDER = "external-provider"


class StepKind(StrEnum):
    """Canonical execution fabric workflow step kinds."""

    PREFLIGHT = "preflight"
    DEV_RUN = "dev-run"
    BUILD = "build"
    TEST = "test"
    XCTEST = "xctest"
    KMP_LINK = "kmp-link"
    XCODE_ASSET = "xcode-asset"
    SIGN = "sign"
    ARCHIVE = "archive"
    RELEASE = "release"
    VERIFY = "verify"
    SWEEP = "sweep"
    BOOT = "boot"


class PolicyRule(StrEnum):
    """Hardware-provenance and placement policy rules."""

    ANY = "any"
    APPLE_HARDWARE_ONLY = "apple-hardware-only"
    LINUX_ONLY = "linux-only"
    LOCAL_ONLY = "local-only"
    DENY = "deny"


class DivergenceKind(StrEnum):
    """Classification of verification/comparison divergence outcomes."""

    PASS = "pass"  # noqa: S105  # verification status enum, not a password
    APP_FAILURE = "app-failure"
    ENV_MISMATCH = "env-mismatch"
    RUNTIME_DIVERGENCE = "runtime-divergence"
    INFRA_ERROR = "infra-error"


class NodeStatus(StrEnum):
    """Health/readiness status of a probed fabric node."""

    READY = "ready"
    DEGRADED = "degraded"
    OFFLINE = "offline"
    UNSUPPORTED = "unsupported"


_APPLE_HARDWARE_PROVENANCES: frozenset[HardwareProvenance] = frozenset(
    {
        HardwareProvenance.APPLE_HARDWARE,
        HardwareProvenance.PHYSICAL_DEVICE,
    }
)


def is_apple_hardware_provenance(provenance: HardwareProvenance) -> bool:
    """Return True if ``provenance`` represents genuine Apple hardware.

    Both Apple Mac hosts/Tart VMs (``apple-hardware``) and physical Apple devices
    (``physical-device``) satisfy Apple-hardware provenance checks.
    """
    if not isinstance(provenance, HardwareProvenance):
        raise FabricError(
            f"provenance must be a HardwareProvenance, got {type(provenance).__name__}"
        )
    return provenance in _APPLE_HARDWARE_PROVENANCES


def validate_fabric_slug(value: object, field_name: str) -> str:
    """Validate a fabric identifier slug against option injection, traversal, and control chars."""
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string, got {type(value).__name__}")
    if not value:
        raise FabricError(f"{field_name} must not be empty")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if value.startswith("-"):
        raise FabricError(f"{field_name} must not start with '-'")
    if ".." in value or "/" in value or "\\" in value:
        raise FabricError(f"{field_name} must not contain path traversal or path separators")
    if len(value) > MAX_SLUG_LENGTH:
        raise FabricError(f"{field_name} exceeds maximum length of {MAX_SLUG_LENGTH} characters")
    if not _FABRIC_SLUG_RE.match(value):
        raise FabricError(
            f"Invalid {field_name} {value!r}: must start with ASCII alphanumeric "
            f"and contain only ASCII letters, digits, '.', '_', '-'"
        )
    return value


def is_uuid_identifier(value: str) -> bool:
    """Return True if ``value`` is a canonical 36-character ASCII UUID string."""
    return isinstance(value, str) and _UUID_RE.match(value) is not None


def validate_android_serials(expected_serials: object) -> frozenset[str] | None:
    """Validate optional ``expected_serials`` collection for bound Android stop operations."""
    if expected_serials is None:
        return None
    if isinstance(expected_serials, (str, bytes, bytearray, Mapping)) or not isinstance(
        expected_serials, Collection
    ):
        raise FabricError(
            "expected_serials must be a collection of non-empty ADB serial strings or None, "
            f"got {type(expected_serials).__name__}"
        )
    normalized: set[str] = set()
    for item in expected_serials:
        if not isinstance(item, str):
            raise FabricError(f"expected_serials items must be strings, got {type(item).__name__}")
        clean = item.strip()
        if not clean or not ADB_SERIAL_RE.match(clean):
            raise FabricError(
                f"Invalid ADB serial {item!r} in expected_serials",
                hint="Provide valid ADB serial tokens such as 'emulator-5554'.",
            )
        normalized.add(clean.lower())
    return frozenset(normalized)


def is_android_transient_serial(value: str) -> bool:
    """Return True if ``value`` is an Android emulator port serial (``emulator-<digits>``)."""
    return isinstance(value, str) and _ANDROID_TRANSIENT_SERIAL_RE.match(value) is not None


def is_case_insensitive_simlock_key(resource: str) -> bool:
    """Return True for bare simlock keys that fold case (UUIDs and Android port serials)."""
    return is_uuid_identifier(resource) or is_android_transient_serial(resource)


def canonical_simlock_resource_key(resource: str) -> str:
    """Return the canonical bare built-in simlock key for ``resource``.

    UUIDs and Android ``emulator-<digits>`` serials fold to lowercase so alternate spellings
    (e.g. ``emulator-5556`` vs ``EMULATOR-5556`` or mixed-case UUIDs) share one canonical
    storage key. Ordinary slugs (``Pixel9`` vs ``pixel9``) stay exact case-sensitive.
    """
    if is_case_insensitive_simlock_key(resource):
        return resource.lower()
    return resource


def _has_disallowed_multiline_control_chars(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code in (0x09, 0x0A, 0x0D):
            continue
        if code < 0x20 or code == 0x7F:
            return True
    return False


def _validate_str(
    value: object,
    field_name: str,
    *,
    allow_empty: bool = False,
    allow_newlines: bool = False,
    max_len: int = 256,
) -> str:
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string, got {type(value).__name__}")
    if not allow_empty and not value:
        raise FabricError(f"{field_name} must not be empty")
    if "\x00" in value or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain NUL or surrogate characters")
    if allow_newlines:
        if _has_disallowed_multiline_control_chars(value):
            raise FabricError(f"{field_name} contains disallowed control characters")
    elif has_control_chars(value):
        raise FabricError(f"{field_name} must not contain control characters")
    if len(value) > max_len:
        raise FabricError(f"{field_name} exceeds maximum length of {max_len} characters")
    return value


def _validate_optional_str(
    value: object,
    field_name: str,
    *,
    allow_empty: bool = False,
    allow_newlines: bool = False,
    max_len: int = 256,
) -> str | None:
    if value is None:
        return None
    return _validate_str(
        value,
        field_name,
        allow_empty=allow_empty,
        allow_newlines=allow_newlines,
        max_len=max_len,
    )


_BUNDLE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")


def validate_bundle_identifier(value: object, field_name: str = "bundle_id") -> str:
    """Validate an Apple/mobile bundle identifier (2..255 ASCII chars, matching driver checks)."""
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string, got {type(value).__name__}")
    if (
        not value
        or ".." in value
        or has_control_chars(value)
        or has_surrogates(value)
        or not _BUNDLE_IDENTIFIER_RE.match(value)
    ):
        raise FabricError(f"Invalid {field_name} {value!r}")
    return value


def _validate_safe_token(
    value: object,
    field_name: str,
    *,
    max_len: int = 128,
) -> str:
    """Validate a safe non-empty single-line token (allows internal spaces, blocks traversal)."""
    text = _validate_str(value, field_name, allow_empty=False, max_len=max_len)
    if text != text.strip():
        raise FabricError(f"{field_name} must not have leading or trailing whitespace")
    if text.startswith("-"):
        raise FabricError(f"{field_name} must not start with '-'")
    if ".." in text or "/" in text or "\\" in text:
        raise FabricError(f"{field_name} must not contain path traversal or path separators")
    return text


def _validate_label(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string, got {type(value).__name__}")
    if not value:
        raise FabricError(f"{field_name} must not be empty")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if value.startswith("-"):
        raise FabricError(f"{field_name} must not start with '-'")
    if ".." in value or "//" in value or "\\" in value:
        raise FabricError(f"{field_name} must not contain path traversal")
    if len(value) > MAX_LABEL_LENGTH:
        raise FabricError(f"{field_name} exceeds maximum length of {MAX_LABEL_LENGTH} characters")
    if not _FABRIC_LABEL_RE.match(value):
        raise FabricError(f"Invalid {field_name} {value!r}")
    return value


def _validate_ssh_host(value: object, field_name: str) -> str:
    text = _validate_str(value, field_name, allow_empty=False, max_len=253)
    if text.startswith("-"):
        raise FabricError(f"{field_name} must not start with '-'")
    if not _SSH_HOST_RE.match(text):
        raise FabricError(f"Invalid {field_name} {text!r}")
    return text


def _validate_sha256(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise FabricError(
            f"{field_name} must be a 64-hex SHA-256 string, got {type(value).__name__}"
        )
    if not _SHA256_HEX_RE.match(value):
        raise FabricError(f"{field_name} must be a 64-character lowercase hex SHA-256 digest")
    return value


def validate_tart_identity(value: object) -> str:
    """Validate an opaque binding to a Tart store and VM instance."""
    return _validate_sha256(value, "tart_identity")


def _validate_rel_path(value: object, field_name: str) -> str:
    text = _validate_str(value, field_name, allow_empty=False, max_len=MAX_PATH_LENGTH)
    if "\\" in text:
        raise FabricError(f"{field_name} must not contain backslashes")
    if text.startswith("/"):
        raise FabricError(f"{field_name} must be a relative path")
    parts = text.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise FabricError(f"{field_name} must not contain empty, '.', or '..' path segments")
    return text


def _validate_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise FabricError(f"{field_name} must be a bool, got {type(value).__name__}")
    return value


def _validate_int(
    value: object,
    field_name: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise FabricError(f"{field_name} must be an integer, got {type(value).__name__}")
    return validate_int_range(
        value,
        label=field_name,
        minimum=minimum,
        maximum=maximum,
        error_cls=FabricError,
    )


def _validate_float(
    value: object,
    field_name: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FabricError(f"{field_name} must be a finite number, got {type(value).__name__}")
    if strictly_positive:
        return validate_positive_timeout(
            value,
            field_name,
            max_value=maximum,
            error_cls=FabricError,
        )
    return validate_finite_float(
        value,
        label=field_name,
        minimum=minimum,
        maximum=maximum,
        error_cls=FabricError,
    )


def _parse_enum[E: StrEnum](enum_cls: type[E], value: object, field_name: str) -> E:
    if isinstance(value, enum_cls):
        return value
    if not isinstance(value, str):
        raise FabricError(
            f"{field_name} must be a {enum_cls.__name__} string, got {type(value).__name__}"
        )
    try:
        return enum_cls(value)
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_cls)
        raise FabricError(f"Invalid {field_name} {value!r}; expected one of: {allowed}") from exc


def _parse_optional_enum[E: StrEnum](enum_cls: type[E], value: object, field_name: str) -> E | None:
    if value is None:
        return None
    return _parse_enum(enum_cls, value, field_name)


def _require_enum[E: StrEnum](enum_cls: type[E], value: object, field_name: str) -> E:
    if not isinstance(value, enum_cls):
        raise FabricError(f"{field_name} must be a {enum_cls.__name__}, got {type(value).__name__}")
    return value


def _require_mapping(data: object, model_name: str) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise FabricError(f"{model_name} data must be a mapping, got {type(data).__name__}")
    return data


def _require_field(data: Mapping[str, Any], key: str, model_name: str) -> Any:
    if key not in data:
        raise FabricError(f"Missing required field {key!r} in {model_name}")
    return data[key]


def _require_tuple(value: object, field_name: str) -> tuple[Any, ...]:
    if not isinstance(value, tuple):
        raise FabricError(f"{field_name} must be a tuple, got {type(value).__name__}")
    return value


def _require_sequence_items(value: object, field_name: str) -> tuple[Any, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(value)
    raise FabricError(f"{field_name} must be a list or tuple, got {type(value).__name__}")


def _parse_validated_tuple[T](
    value: object,
    field_name: str,
    item_parser: Callable[[object, str], T],
) -> tuple[T, ...]:
    raw_items = _require_sequence_items(value, field_name)
    return tuple(item_parser(item, f"{field_name}[{idx}]") for idx, item in enumerate(raw_items))


def _parse_model[M](
    value: object,
    field_name: str,
    model_cls: type[M],
    from_dict_fn: Callable[[Mapping[str, Any]], M],
) -> M:
    if isinstance(value, model_cls):
        return value
    return from_dict_fn(_require_mapping(value, field_name))


def _validate_env_tuple(value: object, field_name: str) -> tuple[tuple[str, str], ...]:
    raw_items = _require_tuple(value, field_name)
    seen: set[str] = set()
    for idx, pair in enumerate(raw_items):
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise FabricError(f"{field_name}[{idx}] must be a (key, value) 2-tuple")
        k, v = pair
        key = _validate_str(k, f"{field_name}[{idx}][0]", allow_empty=False, max_len=256)
        if "=" in key:
            raise FabricError(f"{field_name}[{idx}][0] must not contain '='")
        if key in seen:
            raise FabricError(f"Duplicate environment key {key!r} in {field_name}")
        seen.add(key)
        _validate_str(
            v,
            f"{field_name}[{idx}][1]",
            allow_empty=True,
            allow_newlines=True,
            max_len=MAX_DETAIL_LENGTH,
        )
    return raw_items


def _parse_env_pairs(value: object, field_name: str) -> tuple[tuple[str, str], ...]:
    if isinstance(value, Mapping):
        pairs: list[tuple[str, str]] = []
        for idx, (k, v) in enumerate(value.items()):
            key = _validate_str(k, f"{field_name}[{idx}].key", allow_empty=False, max_len=256)
            val = _validate_str(
                v,
                f"{field_name}[{idx}].value",
                allow_empty=True,
                allow_newlines=True,
                max_len=MAX_DETAIL_LENGTH,
            )
            pairs.append((key, val))
        return tuple(pairs)
    raw_items = _require_sequence_items(value, field_name)
    pairs = []
    for idx, item in enumerate(raw_items):
        pair_items = _require_sequence_items(item, f"{field_name}[{idx}]")
        if len(pair_items) != 2:
            raise FabricError(f"{field_name}[{idx}] must have exactly 2 elements")
        key = _validate_str(
            pair_items[0], f"{field_name}[{idx}][0]", allow_empty=False, max_len=256
        )
        val = _validate_str(
            pair_items[1],
            f"{field_name}[{idx}][1]",
            allow_empty=True,
            allow_newlines=True,
            max_len=MAX_DETAIL_LENGTH,
        )
        pairs.append((key, val))
    return tuple(pairs)


def _clone_json_value(value: object, field_name: str, *, _depth: int = 0) -> Any:
    if _depth > MAX_JSON_DEPTH:
        raise FabricError(f"{field_name} exceeds maximum nesting depth of {MAX_JSON_DEPTH}")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise FabricError(f"{field_name} must not contain non-finite float {value!r}")
        return value
    if isinstance(value, str):
        if "\x00" in value or has_surrogates(value):
            raise FabricError(f"{field_name} must not contain NUL or surrogate characters")
        return value
    if isinstance(value, (list, tuple)):
        return [
            _clone_json_value(item, f"{field_name}[{idx}]", _depth=_depth + 1)
            for idx, item in enumerate(value)
        ]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise FabricError(f"{field_name} keys must be strings, got {type(k).__name__}")
            if "\x00" in k or has_surrogates(k):
                raise FabricError(f"{field_name} key must not contain NUL or surrogate characters")
            out[k] = _clone_json_value(v, f"{field_name}.{k}", _depth=_depth + 1)
        return out
    raise FabricError(f"{field_name} contains unsupported JSON value type {type(value).__name__}")


def _validate_unique_names(names: tuple[str, ...], field_name: str) -> None:
    seen: set[str] = set()
    for name in names:
        if name in seen:
            raise FabricError(f"Duplicate name {name!r} in {field_name}")
        seen.add(name)


def validate_tart_oci_ref(value: object, field_name: str = "preset") -> str:
    """Validate a Tart OCI image reference (e.g. ``ghcr.io/cirruslabs/macos-tahoe-base:latest``)."""
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string, got {type(value).__name__}")
    if not value or len(value) > 256:
        raise FabricError(f"{field_name} OCI reference length must be between 1 and 256 chars")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if value.startswith("-") or ".." in value or "//" in value or "\\" in value or "://" in value:
        raise FabricError(f"Invalid {field_name} OCI reference: {value!r}")
    if not _TART_OCI_REF_RE.match(value):
        raise FabricError(
            f"Invalid {field_name} Tart OCI reference: {value!r}",
            hint=(
                "Use a valid OCI image reference such as "
                "'ghcr.io/cirruslabs/macos-tahoe-base:latest'."
            ),
        )
    return value


def _validate_device_preset(
    value: object,
    field_name: str,
    *,
    backend: BackendKind | None,
) -> str:
    """Validate ``DeviceSpec.preset`` (allowing OCI refs strictly for ``mac-tart-vm``)."""
    if backend is BackendKind.MAC_TART_VM and isinstance(value, str) and "/" in value:
        return validate_tart_oci_ref(value, field_name)
    return _validate_safe_token(value, field_name, max_len=128)


@dataclass(frozen=True)
class DeviceSpec:
    """Declarative specification for a target simulator, VM, or physical device."""

    name: str
    platform: str
    preset: str
    runtime: str | None = None
    backend: BackendKind | None = None
    paired_with: str | None = None
    env: tuple[tuple[str, str], ...] = ()
    permissions: tuple[str, ...] = ()
    locale: str | None = None
    appearance: str | None = None
    postures: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_fabric_slug(self.name, "DeviceSpec.name")
        validate_fabric_slug(self.platform, "DeviceSpec.platform")
        if self.backend is not None:
            _require_enum(BackendKind, self.backend, "DeviceSpec.backend")
        _validate_device_preset(self.preset, "DeviceSpec.preset", backend=self.backend)
        if self.runtime is not None:
            _validate_safe_token(self.runtime, "DeviceSpec.runtime", max_len=128)
        if self.paired_with is not None:
            validate_fabric_slug(self.paired_with, "DeviceSpec.paired_with")
            if self.paired_with == self.name:
                raise FabricError(f"DeviceSpec.paired_with cannot reference itself ({self.name!r})")
        _validate_env_tuple(self.env, "DeviceSpec.env")
        for idx, perm in enumerate(_require_tuple(self.permissions, "DeviceSpec.permissions")):
            validate_fabric_slug(perm, f"DeviceSpec.permissions[{idx}]")
        if self.locale is not None:
            validate_fabric_slug(self.locale, "DeviceSpec.locale")
        if self.appearance is not None:
            validate_fabric_slug(self.appearance, "DeviceSpec.appearance")
        for idx, posture in enumerate(_require_tuple(self.postures, "DeviceSpec.postures")):
            validate_fabric_slug(posture, f"DeviceSpec.postures[{idx}]")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "platform": self.platform,
            "preset": self.preset,
            "runtime": self.runtime,
            "backend": self.backend.value if self.backend is not None else None,
            "paired_with": self.paired_with,
            "env": dict(self.env),
            "permissions": list(self.permissions),
            "locale": self.locale,
            "appearance": self.appearance,
            "postures": list(self.postures),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DeviceSpec:
        mapping = _require_mapping(data, "DeviceSpec")
        raw_env = mapping.get("env", ())
        backend = _parse_optional_enum(BackendKind, mapping.get("backend"), "DeviceSpec.backend")
        return cls(
            name=validate_fabric_slug(
                _require_field(mapping, "name", "DeviceSpec"), "DeviceSpec.name"
            ),
            platform=validate_fabric_slug(
                _require_field(mapping, "platform", "DeviceSpec"), "DeviceSpec.platform"
            ),
            preset=_validate_device_preset(
                _require_field(mapping, "preset", "DeviceSpec"),
                "DeviceSpec.preset",
                backend=backend,
            ),
            runtime=(
                None
                if mapping.get("runtime") is None
                else _validate_safe_token(mapping.get("runtime"), "DeviceSpec.runtime")
            ),
            backend=backend,
            paired_with=(
                None
                if mapping.get("paired_with") is None
                else validate_fabric_slug(mapping.get("paired_with"), "DeviceSpec.paired_with")
            ),
            env=_parse_env_pairs(raw_env, "DeviceSpec.env"),
            permissions=_parse_validated_tuple(
                mapping.get("permissions", ()), "DeviceSpec.permissions", validate_fabric_slug
            ),
            locale=(
                None
                if mapping.get("locale") is None
                else validate_fabric_slug(mapping.get("locale"), "DeviceSpec.locale")
            ),
            appearance=(
                None
                if mapping.get("appearance") is None
                else validate_fabric_slug(mapping.get("appearance"), "DeviceSpec.appearance")
            ),
            postures=_parse_validated_tuple(
                mapping.get("postures", ()), "DeviceSpec.postures", validate_fabric_slug
            ),
        )


DEFAULT_APPLE_HARDWARE_STEPS: tuple[StepKind, ...] = (
    StepKind.SIGN,
    StepKind.ARCHIVE,
    StepKind.RELEASE,
    StepKind.KMP_LINK,
    StepKind.XCODE_ASSET,
)


@dataclass(frozen=True)
class PolicyConfig:
    """Hardware-provenance and placement compliance policy."""

    default_rule: PolicyRule = PolicyRule.ANY
    require_apple_hardware_for: tuple[StepKind, ...] = DEFAULT_APPLE_HARDWARE_STEPS
    step_rules: tuple[tuple[StepKind, PolicyRule], ...] = ()
    allow_linux_emulation: bool = True
    allow_linux_kvm: bool = True
    require_provenance_audit: bool = True

    def __post_init__(self) -> None:
        _require_enum(PolicyRule, self.default_rule, "PolicyConfig.default_rule")
        for idx, step in enumerate(
            _require_tuple(
                self.require_apple_hardware_for, "PolicyConfig.require_apple_hardware_for"
            )
        ):
            _require_enum(StepKind, step, f"PolicyConfig.require_apple_hardware_for[{idx}]")
        seen_steps: set[StepKind] = set()
        for idx, entry in enumerate(_require_tuple(self.step_rules, "PolicyConfig.step_rules")):
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise FabricError(
                    f"PolicyConfig.step_rules[{idx}] must be a (StepKind, PolicyRule) tuple"
                )
            step, rule = entry
            _require_enum(StepKind, step, f"PolicyConfig.step_rules[{idx}][0]")
            _require_enum(PolicyRule, rule, f"PolicyConfig.step_rules[{idx}][1]")
            if step in seen_steps:
                raise FabricError(
                    f"Duplicate step rule for {step.value!r} in PolicyConfig.step_rules"
                )
            seen_steps.add(step)
        _validate_bool(self.allow_linux_emulation, "PolicyConfig.allow_linux_emulation")
        _validate_bool(self.allow_linux_kvm, "PolicyConfig.allow_linux_kvm")
        _validate_bool(self.require_provenance_audit, "PolicyConfig.require_provenance_audit")

    def to_dict(self) -> dict[str, Any]:
        return {
            "default_rule": self.default_rule.value,
            "require_apple_hardware_for": [step.value for step in self.require_apple_hardware_for],
            "step_rules": {step.value: rule.value for step, rule in self.step_rules},
            "allow_linux_emulation": self.allow_linux_emulation,
            "allow_linux_kvm": self.allow_linux_kvm,
            "require_provenance_audit": self.require_provenance_audit,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PolicyConfig:
        mapping = _require_mapping(data, "PolicyConfig")
        default_rule = _parse_enum(
            PolicyRule, mapping.get("default_rule", PolicyRule.ANY), "PolicyConfig.default_rule"
        )
        raw_req_apple = mapping.get("require_apple_hardware_for", DEFAULT_APPLE_HARDWARE_STEPS)
        require_apple = _parse_validated_tuple(
            raw_req_apple,
            "PolicyConfig.require_apple_hardware_for",
            lambda v, name: _parse_enum(StepKind, v, name),
        )
        raw_rules = mapping.get("step_rules", ())
        parsed_rules: list[tuple[StepKind, PolicyRule]] = []
        if isinstance(raw_rules, Mapping):
            for idx, (k, v) in enumerate(raw_rules.items()):
                step = _parse_enum(StepKind, k, f"PolicyConfig.step_rules[{idx}].key")
                rule = _parse_enum(PolicyRule, v, f"PolicyConfig.step_rules[{idx}].value")
                parsed_rules.append((step, rule))
        else:
            for idx, item in enumerate(
                _require_sequence_items(raw_rules, "PolicyConfig.step_rules")
            ):
                pair = _require_sequence_items(item, f"PolicyConfig.step_rules[{idx}]")
                if len(pair) != 2:
                    raise FabricError(
                        f"PolicyConfig.step_rules[{idx}] must have exactly 2 elements"
                    )
                step = _parse_enum(StepKind, pair[0], f"PolicyConfig.step_rules[{idx}][0]")
                rule = _parse_enum(PolicyRule, pair[1], f"PolicyConfig.step_rules[{idx}][1]")
                parsed_rules.append((step, rule))
        return cls(
            default_rule=default_rule,
            require_apple_hardware_for=require_apple,
            step_rules=tuple(parsed_rules),
            allow_linux_emulation=_validate_bool(
                mapping.get("allow_linux_emulation", True), "PolicyConfig.allow_linux_emulation"
            ),
            allow_linux_kvm=_validate_bool(
                mapping.get("allow_linux_kvm", True), "PolicyConfig.allow_linux_kvm"
            ),
            require_provenance_audit=_validate_bool(
                mapping.get("require_provenance_audit", True),
                "PolicyConfig.require_provenance_audit",
            ),
        )


def enforce_mandatory_policy(policy: PolicyConfig | None) -> PolicyConfig:
    """Return a ``PolicyConfig`` that ALWAYS enforces Apple hardware for protected Apple steps.

    ``simbox.toml`` may add stricter restrictions (additional Apple-hardware steps, ``DENY``,
    ``LOCAL_ONLY``), but can never weaken ``DEFAULT_APPLE_HARDWARE_STEPS`` (``sign``,
    ``archive``, ``release``, ``kmp-link``, ``xcode-asset``).
    """
    base = PolicyConfig() if policy is None else policy
    if not isinstance(base, PolicyConfig):
        raise FabricError(f"policy must be a PolicyConfig or None, got {type(base).__name__}")
    steps = tuple(dict.fromkeys((*DEFAULT_APPLE_HARDWARE_STEPS, *base.require_apple_hardware_for)))
    if steps == base.require_apple_hardware_for:
        return base
    return replace(base, require_apple_hardware_for=steps)


@dataclass(frozen=True)
class NodeSpec:
    """Declarative execution node definition."""

    name: str
    backend: BackendKind
    endpoint: str | None = None
    ssh_host: str | None = None
    ssh_port: int | None = None
    ssh_user: str | None = None
    labels: tuple[str, ...] = ()
    enabled: bool = True

    def __post_init__(self) -> None:
        validate_fabric_slug(self.name, "NodeSpec.name")
        _require_enum(BackendKind, self.backend, "NodeSpec.backend")
        _validate_optional_str(self.endpoint, "NodeSpec.endpoint", max_len=2048)
        if self.ssh_host is not None:
            _validate_ssh_host(self.ssh_host, "NodeSpec.ssh_host")
        if self.ssh_port is not None:
            validate_port(self.ssh_port, "NodeSpec.ssh_port", error_cls=FabricError)
        if self.ssh_user is not None:
            validate_ssh_user(self.ssh_user, error_cls=FabricError)
        for idx, label in enumerate(_require_tuple(self.labels, "NodeSpec.labels")):
            _validate_label(label, f"NodeSpec.labels[{idx}]")
        _validate_bool(self.enabled, "NodeSpec.enabled")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "backend": self.backend.value,
            "endpoint": self.endpoint,
            "ssh_host": self.ssh_host,
            "ssh_port": self.ssh_port,
            "ssh_user": self.ssh_user,
            "labels": list(self.labels),
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NodeSpec:
        mapping = _require_mapping(data, "NodeSpec")
        raw_port = mapping.get("ssh_port")
        ssh_port = (
            None
            if raw_port is None
            else validate_port(raw_port, "NodeSpec.ssh_port", error_cls=FabricError)
        )
        raw_user = mapping.get("ssh_user")
        ssh_user = None if raw_user is None else validate_ssh_user(raw_user, error_cls=FabricError)
        return cls(
            name=validate_fabric_slug(_require_field(mapping, "name", "NodeSpec"), "NodeSpec.name"),
            backend=_parse_enum(
                BackendKind, _require_field(mapping, "backend", "NodeSpec"), "NodeSpec.backend"
            ),
            endpoint=_validate_optional_str(
                mapping.get("endpoint"), "NodeSpec.endpoint", max_len=2048
            ),
            ssh_host=(
                None
                if mapping.get("ssh_host") is None
                else _validate_ssh_host(mapping.get("ssh_host"), "NodeSpec.ssh_host")
            ),
            ssh_port=ssh_port,
            ssh_user=ssh_user,
            labels=_parse_validated_tuple(
                mapping.get("labels", ()), "NodeSpec.labels", _validate_label
            ),
            enabled=_validate_bool(mapping.get("enabled", True), "NodeSpec.enabled"),
        )


@dataclass(frozen=True)
class SweepAxisSpec:
    """Declarative visual/UI verification matrix sweep configuration."""

    name: str
    devices: tuple[str, ...] = ()
    postures: tuple[str, ...] = ("default",)
    appearances: tuple[str, ...] = ("light", "dark")
    dynamic_types: tuple[str, ...] = ("L",)
    locales: tuple[str, ...] = ("en_US",)
    max_diff_ratio: float = 0.01
    launch_budget_ms: int | None = None
    memory_budget_mb: int | None = None

    def __post_init__(self) -> None:
        validate_fabric_slug(self.name, "SweepAxisSpec.name")
        for idx, device in enumerate(_require_tuple(self.devices, "SweepAxisSpec.devices")):
            validate_fabric_slug(device, f"SweepAxisSpec.devices[{idx}]")
        for idx, posture in enumerate(_require_tuple(self.postures, "SweepAxisSpec.postures")):
            validate_fabric_slug(posture, f"SweepAxisSpec.postures[{idx}]")
        for idx, app in enumerate(_require_tuple(self.appearances, "SweepAxisSpec.appearances")):
            validate_fabric_slug(app, f"SweepAxisSpec.appearances[{idx}]")
        for idx, dt in enumerate(_require_tuple(self.dynamic_types, "SweepAxisSpec.dynamic_types")):
            validate_fabric_slug(dt, f"SweepAxisSpec.dynamic_types[{idx}]")
        for idx, loc in enumerate(_require_tuple(self.locales, "SweepAxisSpec.locales")):
            validate_fabric_slug(loc, f"SweepAxisSpec.locales[{idx}]")
        _validate_float(
            self.max_diff_ratio, "SweepAxisSpec.max_diff_ratio", minimum=0.0, maximum=1.0
        )
        if self.launch_budget_ms is not None:
            _validate_int(self.launch_budget_ms, "SweepAxisSpec.launch_budget_ms", minimum=1)
        if self.memory_budget_mb is not None:
            _validate_int(self.memory_budget_mb, "SweepAxisSpec.memory_budget_mb", minimum=1)

    @property
    def empty_axes(self) -> tuple[str, ...]:
        """Return empty matrix axes. An omitted device list selects the project devices."""
        return tuple(
            name
            for name, values in (
                ("postures", self.postures),
                ("appearances", self.appearances),
                ("dynamic_types", self.dynamic_types),
                ("locales", self.locales),
            )
            if not values
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "devices": list(self.devices),
            "postures": list(self.postures),
            "appearances": list(self.appearances),
            "dynamic_types": list(self.dynamic_types),
            "locales": list(self.locales),
            "max_diff_ratio": float(self.max_diff_ratio),
            "launch_budget_ms": self.launch_budget_ms,
            "memory_budget_mb": self.memory_budget_mb,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SweepAxisSpec:
        mapping = _require_mapping(data, "SweepAxisSpec")
        raw_launch = mapping.get("launch_budget_ms")
        raw_mem = mapping.get("memory_budget_mb")
        return cls(
            name=validate_fabric_slug(
                _require_field(mapping, "name", "SweepAxisSpec"), "SweepAxisSpec.name"
            ),
            devices=_parse_validated_tuple(
                mapping.get("devices", ()), "SweepAxisSpec.devices", validate_fabric_slug
            ),
            postures=_parse_validated_tuple(
                mapping.get("postures", ("default",)),
                "SweepAxisSpec.postures",
                validate_fabric_slug,
            ),
            appearances=_parse_validated_tuple(
                mapping.get("appearances", ("light", "dark")),
                "SweepAxisSpec.appearances",
                validate_fabric_slug,
            ),
            dynamic_types=_parse_validated_tuple(
                mapping.get("dynamic_types", ("L",)),
                "SweepAxisSpec.dynamic_types",
                validate_fabric_slug,
            ),
            locales=_parse_validated_tuple(
                mapping.get("locales", ("en_US",)),
                "SweepAxisSpec.locales",
                validate_fabric_slug,
            ),
            max_diff_ratio=_validate_float(
                mapping.get("max_diff_ratio", 0.01),
                "SweepAxisSpec.max_diff_ratio",
                minimum=0.0,
                maximum=1.0,
            ),
            launch_budget_ms=(
                None
                if raw_launch is None
                else _validate_int(raw_launch, "SweepAxisSpec.launch_budget_ms", minimum=1)
            ),
            memory_budget_mb=(
                None
                if raw_mem is None
                else _validate_int(raw_mem, "SweepAxisSpec.memory_budget_mb", minimum=1)
            ),
        )


@dataclass(frozen=True)
class WorkflowStepSpec:
    """Declarative workflow step bound to a step kind and placement preferences."""

    name: str
    kind: StepKind
    command: tuple[str, ...] = ()
    device: str | None = None
    preferred_backends: tuple[BackendKind, ...] = ()
    required_labels: tuple[str, ...] = ()
    timeout_seconds: float = 300.0

    def __post_init__(self) -> None:
        validate_fabric_slug(self.name, "WorkflowStepSpec.name")
        _require_enum(StepKind, self.kind, "WorkflowStepSpec.kind")
        if self.kind is StepKind.PREFLIGHT and (
            self.command or self.device or self.preferred_backends or self.required_labels
        ):
            raise FabricError("Offline preflight workflows cannot specify commands or placement")
        for idx, arg in enumerate(_require_tuple(self.command, "WorkflowStepSpec.command")):
            _validate_str(
                arg,
                f"WorkflowStepSpec.command[{idx}]",
                allow_empty=True,
                allow_newlines=True,
                max_len=MAX_DETAIL_LENGTH,
            )
        if self.device is not None:
            validate_fabric_slug(self.device, "WorkflowStepSpec.device")
        for idx, backend in enumerate(
            _require_tuple(self.preferred_backends, "WorkflowStepSpec.preferred_backends")
        ):
            _require_enum(BackendKind, backend, f"WorkflowStepSpec.preferred_backends[{idx}]")
        for idx, label in enumerate(
            _require_tuple(self.required_labels, "WorkflowStepSpec.required_labels")
        ):
            _validate_label(label, f"WorkflowStepSpec.required_labels[{idx}]")
        _validate_float(
            self.timeout_seconds, "WorkflowStepSpec.timeout_seconds", strictly_positive=True
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind.value,
            "command": list(self.command),
            "device": self.device,
            "preferred_backends": [b.value for b in self.preferred_backends],
            "required_labels": list(self.required_labels),
            "timeout_seconds": float(self.timeout_seconds),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WorkflowStepSpec:
        mapping = _require_mapping(data, "WorkflowStepSpec")
        return cls(
            name=validate_fabric_slug(
                _require_field(mapping, "name", "WorkflowStepSpec"), "WorkflowStepSpec.name"
            ),
            kind=_parse_enum(
                StepKind,
                _require_field(mapping, "kind", "WorkflowStepSpec"),
                "WorkflowStepSpec.kind",
            ),
            command=_parse_validated_tuple(
                mapping.get("command", ()),
                "WorkflowStepSpec.command",
                lambda v, name: _validate_str(
                    v, name, allow_empty=True, allow_newlines=True, max_len=MAX_DETAIL_LENGTH
                ),
            ),
            device=(
                None
                if mapping.get("device") is None
                else validate_fabric_slug(mapping.get("device"), "WorkflowStepSpec.device")
            ),
            preferred_backends=_parse_validated_tuple(
                mapping.get("preferred_backends", ()),
                "WorkflowStepSpec.preferred_backends",
                lambda v, name: _parse_enum(BackendKind, v, name),
            ),
            required_labels=_parse_validated_tuple(
                mapping.get("required_labels", ()),
                "WorkflowStepSpec.required_labels",
                _validate_label,
            ),
            timeout_seconds=_validate_float(
                mapping.get("timeout_seconds", 300.0),
                "WorkflowStepSpec.timeout_seconds",
                strictly_positive=True,
            ),
        )


@dataclass(frozen=True)
class SimboxProjectSpec:
    """Top-level declarative ``simbox.toml`` project specification."""

    schema_version: int = 1
    project_name: str = "simbox-app"
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    devices: tuple[DeviceSpec, ...] = ()
    nodes: tuple[NodeSpec, ...] = ()
    sweeps: tuple[SweepAxisSpec, ...] = ()
    workflows: tuple[WorkflowStepSpec, ...] = ()
    source_path: str | None = None

    def __post_init__(self) -> None:
        _validate_int(self.schema_version, "SimboxProjectSpec.schema_version", minimum=1)
        validate_fabric_slug(self.project_name, "SimboxProjectSpec.project_name")
        if not isinstance(self.policy, PolicyConfig):
            raise FabricError(
                f"SimboxProjectSpec.policy must be a PolicyConfig, got {type(self.policy).__name__}"
            )
        devices = _require_tuple(self.devices, "SimboxProjectSpec.devices")
        for idx, dev in enumerate(devices):
            if not isinstance(dev, DeviceSpec):
                raise FabricError(
                    f"SimboxProjectSpec.devices[{idx}] must be a DeviceSpec, "
                    f"got {type(dev).__name__}"
                )
        _validate_unique_names(tuple(d.name for d in devices), "SimboxProjectSpec.devices")

        nodes = _require_tuple(self.nodes, "SimboxProjectSpec.nodes")
        for idx, node in enumerate(nodes):
            if not isinstance(node, NodeSpec):
                raise FabricError(
                    f"SimboxProjectSpec.nodes[{idx}] must be a NodeSpec, got {type(node).__name__}"
                )
        _validate_unique_names(tuple(n.name for n in nodes), "SimboxProjectSpec.nodes")

        sweeps = _require_tuple(self.sweeps, "SimboxProjectSpec.sweeps")
        for idx, sweep in enumerate(sweeps):
            if not isinstance(sweep, SweepAxisSpec):
                raise FabricError(
                    f"SimboxProjectSpec.sweeps[{idx}] must be a SweepAxisSpec, "
                    f"got {type(sweep).__name__}"
                )
        _validate_unique_names(tuple(s.name for s in sweeps), "SimboxProjectSpec.sweeps")

        workflows = _require_tuple(self.workflows, "SimboxProjectSpec.workflows")
        for idx, wf in enumerate(workflows):
            if not isinstance(wf, WorkflowStepSpec):
                raise FabricError(
                    f"SimboxProjectSpec.workflows[{idx}] must be a WorkflowStepSpec, "
                    f"got {type(wf).__name__}"
                )
        _validate_unique_names(tuple(w.name for w in workflows), "SimboxProjectSpec.workflows")

        _validate_optional_str(
            self.source_path, "SimboxProjectSpec.source_path", max_len=MAX_PATH_LENGTH
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "project_name": self.project_name,
            "policy": self.policy.to_dict(),
            "devices": [d.to_dict() for d in self.devices],
            "nodes": [n.to_dict() for n in self.nodes],
            "sweeps": [s.to_dict() for s in self.sweeps],
            "workflows": [w.to_dict() for w in self.workflows],
            "source_path": self.source_path,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SimboxProjectSpec:
        mapping = _require_mapping(data, "SimboxProjectSpec")
        raw_policy = mapping.get("policy")
        policy = (
            PolicyConfig()
            if raw_policy is None
            else (
                raw_policy
                if isinstance(raw_policy, PolicyConfig)
                else PolicyConfig.from_dict(raw_policy)
            )
        )
        return cls(
            schema_version=_validate_int(
                mapping.get("schema_version", 1), "SimboxProjectSpec.schema_version", minimum=1
            ),
            project_name=validate_fabric_slug(
                mapping.get("project_name", "simbox-app"), "SimboxProjectSpec.project_name"
            ),
            policy=policy,
            devices=_parse_validated_tuple(
                mapping.get("devices", ()),
                "SimboxProjectSpec.devices",
                lambda v, name: _parse_model(v, name, DeviceSpec, DeviceSpec.from_dict),
            ),
            nodes=_parse_validated_tuple(
                mapping.get("nodes", ()),
                "SimboxProjectSpec.nodes",
                lambda v, name: _parse_model(v, name, NodeSpec, NodeSpec.from_dict),
            ),
            sweeps=_parse_validated_tuple(
                mapping.get("sweeps", ()),
                "SimboxProjectSpec.sweeps",
                lambda v, name: _parse_model(v, name, SweepAxisSpec, SweepAxisSpec.from_dict),
            ),
            workflows=_parse_validated_tuple(
                mapping.get("workflows", ()),
                "SimboxProjectSpec.workflows",
                lambda v, name: _parse_model(v, name, WorkflowStepSpec, WorkflowStepSpec.from_dict),
            ),
            source_path=_validate_optional_str(
                mapping.get("source_path"), "SimboxProjectSpec.source_path", max_len=MAX_PATH_LENGTH
            ),
        )


@dataclass(frozen=True)
class NodeCapabilityManifest:
    """Probed hardware, runtime, and step capabilities advertised by a fabric node."""

    node_id: str
    backend: BackendKind
    provenance: HardwareProvenance
    status: NodeStatus
    host_os: str
    host_arch: str
    cpu_cores: int
    memory_gb: float
    gpu_available: bool = False
    gpu_name: str | None = None
    kvm_available: bool = False
    xcode_version: str | None = None
    engine_version: str | None = None
    supported_platforms: tuple[str, ...] = ()
    supported_runtimes: tuple[str, ...] = ()
    supported_steps: tuple[StepKind, ...] = ()
    labels: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    probed_at: str = ""
    qemu_accelerators: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_fabric_slug(self.node_id, "NodeCapabilityManifest.node_id")
        _require_enum(BackendKind, self.backend, "NodeCapabilityManifest.backend")
        _require_enum(HardwareProvenance, self.provenance, "NodeCapabilityManifest.provenance")
        _require_enum(NodeStatus, self.status, "NodeCapabilityManifest.status")
        _validate_str(
            self.host_os, "NodeCapabilityManifest.host_os", allow_empty=False, max_len=128
        )
        validate_fabric_slug(self.host_arch, "NodeCapabilityManifest.host_arch")
        _validate_int(self.cpu_cores, "NodeCapabilityManifest.cpu_cores", minimum=0)
        _validate_float(self.memory_gb, "NodeCapabilityManifest.memory_gb", minimum=0.0)
        _validate_bool(self.gpu_available, "NodeCapabilityManifest.gpu_available")
        _validate_optional_str(self.gpu_name, "NodeCapabilityManifest.gpu_name", max_len=256)
        _validate_bool(self.kvm_available, "NodeCapabilityManifest.kvm_available")
        _validate_optional_str(
            self.xcode_version, "NodeCapabilityManifest.xcode_version", max_len=128
        )
        _validate_optional_str(
            self.engine_version, "NodeCapabilityManifest.engine_version", max_len=128
        )
        for idx, plat in enumerate(
            _require_tuple(self.supported_platforms, "NodeCapabilityManifest.supported_platforms")
        ):
            validate_fabric_slug(plat, f"NodeCapabilityManifest.supported_platforms[{idx}]")
        for accelerator in _require_tuple(
            self.qemu_accelerators, "NodeCapabilityManifest.qemu_accelerators"
        ):
            validate_fabric_slug(accelerator, "NodeCapabilityManifest.qemu_accelerators")
        for idx, rt in enumerate(
            _require_tuple(self.supported_runtimes, "NodeCapabilityManifest.supported_runtimes")
        ):
            _validate_safe_token(rt, f"NodeCapabilityManifest.supported_runtimes[{idx}]")
        for idx, step in enumerate(
            _require_tuple(self.supported_steps, "NodeCapabilityManifest.supported_steps")
        ):
            _require_enum(StepKind, step, f"NodeCapabilityManifest.supported_steps[{idx}]")
        for idx, label in enumerate(_require_tuple(self.labels, "NodeCapabilityManifest.labels")):
            _validate_label(label, f"NodeCapabilityManifest.labels[{idx}]")
        for idx, warn in enumerate(
            _require_tuple(self.warnings, "NodeCapabilityManifest.warnings")
        ):
            _validate_str(
                warn, f"NodeCapabilityManifest.warnings[{idx}]", allow_empty=False, max_len=1024
            )
        _validate_str(
            self.probed_at, "NodeCapabilityManifest.probed_at", allow_empty=True, max_len=64
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "backend": self.backend.value,
            "provenance": self.provenance.value,
            "status": self.status.value,
            "host_os": self.host_os,
            "host_arch": self.host_arch,
            "cpu_cores": self.cpu_cores,
            "memory_gb": float(self.memory_gb),
            "gpu_available": self.gpu_available,
            "gpu_name": self.gpu_name,
            "kvm_available": self.kvm_available,
            **(
                {"qemu_accelerators": list(self.qemu_accelerators)}
                if self.qemu_accelerators
                else {}
            ),
            "xcode_version": self.xcode_version,
            "engine_version": self.engine_version,
            "supported_platforms": list(self.supported_platforms),
            "supported_runtimes": list(self.supported_runtimes),
            "supported_steps": [s.value for s in self.supported_steps],
            "labels": list(self.labels),
            "warnings": list(self.warnings),
            "probed_at": self.probed_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NodeCapabilityManifest:
        mapping = _require_mapping(data, "NodeCapabilityManifest")
        return cls(
            node_id=validate_fabric_slug(
                _require_field(mapping, "node_id", "NodeCapabilityManifest"),
                "NodeCapabilityManifest.node_id",
            ),
            backend=_parse_enum(
                BackendKind,
                _require_field(mapping, "backend", "NodeCapabilityManifest"),
                "NodeCapabilityManifest.backend",
            ),
            provenance=_parse_enum(
                HardwareProvenance,
                _require_field(mapping, "provenance", "NodeCapabilityManifest"),
                "NodeCapabilityManifest.provenance",
            ),
            status=_parse_enum(
                NodeStatus,
                _require_field(mapping, "status", "NodeCapabilityManifest"),
                "NodeCapabilityManifest.status",
            ),
            host_os=_validate_str(
                _require_field(mapping, "host_os", "NodeCapabilityManifest"),
                "NodeCapabilityManifest.host_os",
                allow_empty=False,
                max_len=128,
            ),
            host_arch=validate_fabric_slug(
                _require_field(mapping, "host_arch", "NodeCapabilityManifest"),
                "NodeCapabilityManifest.host_arch",
            ),
            cpu_cores=_validate_int(
                _require_field(mapping, "cpu_cores", "NodeCapabilityManifest"),
                "NodeCapabilityManifest.cpu_cores",
                minimum=0,
            ),
            memory_gb=_validate_float(
                _require_field(mapping, "memory_gb", "NodeCapabilityManifest"),
                "NodeCapabilityManifest.memory_gb",
                minimum=0.0,
            ),
            gpu_available=_validate_bool(
                mapping.get("gpu_available", False), "NodeCapabilityManifest.gpu_available"
            ),
            gpu_name=_validate_optional_str(
                mapping.get("gpu_name"), "NodeCapabilityManifest.gpu_name", max_len=256
            ),
            qemu_accelerators=_parse_validated_tuple(
                mapping.get("qemu_accelerators", ()),
                "NodeCapabilityManifest.qemu_accelerators",
                validate_fabric_slug,
            ),
            kvm_available=_validate_bool(
                mapping.get("kvm_available", False), "NodeCapabilityManifest.kvm_available"
            ),
            xcode_version=_validate_optional_str(
                mapping.get("xcode_version"), "NodeCapabilityManifest.xcode_version", max_len=128
            ),
            engine_version=_validate_optional_str(
                mapping.get("engine_version"), "NodeCapabilityManifest.engine_version", max_len=128
            ),
            supported_platforms=_parse_validated_tuple(
                mapping.get("supported_platforms", ()),
                "NodeCapabilityManifest.supported_platforms",
                validate_fabric_slug,
            ),
            supported_runtimes=_parse_validated_tuple(
                mapping.get("supported_runtimes", ()),
                "NodeCapabilityManifest.supported_runtimes",
                _validate_safe_token,
            ),
            supported_steps=_parse_validated_tuple(
                mapping.get("supported_steps", ()),
                "NodeCapabilityManifest.supported_steps",
                lambda v, name: _parse_enum(StepKind, v, name),
            ),
            labels=_parse_validated_tuple(
                mapping.get("labels", ()), "NodeCapabilityManifest.labels", _validate_label
            ),
            warnings=_parse_validated_tuple(
                mapping.get("warnings", ()),
                "NodeCapabilityManifest.warnings",
                lambda v, name: _validate_str(v, name, allow_empty=False, max_len=1024),
            ),
            probed_at=_validate_str(
                mapping.get("probed_at", ""),
                "NodeCapabilityManifest.probed_at",
                allow_empty=True,
                max_len=64,
            ),
        )


@dataclass(frozen=True)
class ArtifactEntry:
    """Single canonical file, directory, or symlink entry inside a content-addressed artifact."""

    rel_path: str
    sha256: str
    size_bytes: int
    mode: int
    is_symlink: bool = False
    link_target: str | None = None
    is_dir: bool = False

    def __post_init__(self) -> None:
        _validate_rel_path(self.rel_path, "ArtifactEntry.rel_path")
        _validate_sha256(self.sha256, "ArtifactEntry.sha256")
        _validate_int(self.size_bytes, "ArtifactEntry.size_bytes", minimum=0)
        _validate_int(self.mode, "ArtifactEntry.mode", minimum=0, maximum=MAX_POSIX_MODE)
        _validate_bool(self.is_symlink, "ArtifactEntry.is_symlink")
        _validate_bool(self.is_dir, "ArtifactEntry.is_dir")
        if self.is_dir and self.is_symlink:
            raise FabricError("ArtifactEntry cannot be both a directory and a symlink")
        if self.link_target is not None:
            target = _validate_str(
                self.link_target,
                "ArtifactEntry.link_target",
                allow_empty=False,
                max_len=MAX_PATH_LENGTH,
            )
            if "\\" in target:
                raise FabricError("ArtifactEntry.link_target must not contain backslashes")
        if self.is_symlink and self.link_target is None:
            raise FabricError("ArtifactEntry.link_target is required when is_symlink is True")
        if not self.is_symlink and self.link_target is not None:
            raise FabricError("ArtifactEntry.link_target must be None when is_symlink is False")
        if self.is_dir:
            if self.size_bytes != 0:
                raise FabricError("ArtifactEntry.size_bytes must be 0 when is_dir is True")
            if self.sha256 != EMPTY_SHA256:
                raise FabricError(
                    f"ArtifactEntry.sha256 must be the empty SHA-256 ({EMPTY_SHA256}) "
                    "when is_dir is True"
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "mode": self.mode,
            "is_symlink": self.is_symlink,
            "link_target": self.link_target,
            "is_dir": self.is_dir,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArtifactEntry:
        mapping = _require_mapping(data, "ArtifactEntry")
        return cls(
            rel_path=_validate_rel_path(
                _require_field(mapping, "rel_path", "ArtifactEntry"), "ArtifactEntry.rel_path"
            ),
            sha256=_validate_sha256(
                _require_field(mapping, "sha256", "ArtifactEntry"), "ArtifactEntry.sha256"
            ),
            size_bytes=_validate_int(
                _require_field(mapping, "size_bytes", "ArtifactEntry"),
                "ArtifactEntry.size_bytes",
                minimum=0,
            ),
            mode=_validate_int(
                _require_field(mapping, "mode", "ArtifactEntry"),
                "ArtifactEntry.mode",
                minimum=0,
                maximum=MAX_POSIX_MODE,
            ),
            is_symlink=_validate_bool(mapping.get("is_symlink", False), "ArtifactEntry.is_symlink"),
            link_target=_validate_optional_str(
                mapping.get("link_target"),
                "ArtifactEntry.link_target",
                max_len=MAX_PATH_LENGTH,
            ),
            is_dir=_validate_bool(mapping.get("is_dir", False), "ArtifactEntry.is_dir"),
        )


@dataclass(frozen=True)
class ArtifactManifest:
    """Content-addressed manifest describing a packaged build or test artifact."""

    schema_version: int
    artifact_id: str
    kind: str
    name: str
    bundle_id: str | None
    arch: str | None
    total_bytes: int
    file_count: int
    entries: tuple[ArtifactEntry, ...]
    created_at: str
    root_type: str = "file"

    def __post_init__(self) -> None:
        _validate_int(self.schema_version, "ArtifactManifest.schema_version", minimum=1)
        _validate_sha256(self.artifact_id, "ArtifactManifest.artifact_id")
        if not isinstance(self.kind, str) or self.kind not in VALID_ARTIFACT_KINDS:
            allowed = ", ".join(sorted(VALID_ARTIFACT_KINDS))
            raise FabricError(
                f"Invalid ArtifactManifest.kind {self.kind!r}; expected one of: {allowed}"
            )
        if not isinstance(self.root_type, str) or self.root_type not in VALID_ARTIFACT_ROOT_TYPES:
            allowed_roots = ", ".join(sorted(VALID_ARTIFACT_ROOT_TYPES))
            raise FabricError(
                f"Invalid ArtifactManifest.root_type {self.root_type!r}; "
                f"expected one of: {allowed_roots}"
            )
        _validate_safe_token(self.name, "ArtifactManifest.name", max_len=MAX_ARTIFACT_NAME_LENGTH)
        if self.bundle_id is not None:
            validate_bundle_identifier(self.bundle_id, "ArtifactManifest.bundle_id")
        if self.arch is not None:
            validate_fabric_slug(self.arch, "ArtifactManifest.arch")
        _validate_int(self.total_bytes, "ArtifactManifest.total_bytes", minimum=0)
        _validate_int(self.file_count, "ArtifactManifest.file_count", minimum=0)
        for idx, entry in enumerate(_require_tuple(self.entries, "ArtifactManifest.entries")):
            if not isinstance(entry, ArtifactEntry):
                raise FabricError(
                    f"ArtifactManifest.entries[{idx}] must be an ArtifactEntry, "
                    f"got {type(entry).__name__}"
                )
        expected_file_count = len(self.entries)
        if self.file_count != expected_file_count:
            raise FabricError(
                f"ArtifactManifest.file_count ({self.file_count}) does not match "
                f"entry count ({expected_file_count})"
            )
        expected_total_bytes = sum(entry.size_bytes for entry in self.entries)
        if self.total_bytes != expected_total_bytes:
            raise FabricError("ArtifactManifest.total_bytes does not match sum of entry sizes")
        _validate_str(self.created_at, "ArtifactManifest.created_at", allow_empty=True, max_len=64)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "artifact_id": self.artifact_id,
            "kind": self.kind,
            "root_type": self.root_type,
            "name": self.name,
            "bundle_id": self.bundle_id,
            "arch": self.arch,
            "total_bytes": self.total_bytes,
            "file_count": self.file_count,
            "entries": [entry.to_dict() for entry in self.entries],
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArtifactManifest:
        mapping = _require_mapping(data, "ArtifactManifest")
        raw_kind = _require_field(mapping, "kind", "ArtifactManifest")
        if not isinstance(raw_kind, str) or raw_kind not in VALID_ARTIFACT_KINDS:
            allowed = ", ".join(sorted(VALID_ARTIFACT_KINDS))
            raise FabricError(
                f"Invalid ArtifactManifest.kind {raw_kind!r}; expected one of: {allowed}"
            )
        raw_root_type = mapping.get("root_type", "file")
        if not isinstance(raw_root_type, str) or raw_root_type not in VALID_ARTIFACT_ROOT_TYPES:
            allowed_roots = ", ".join(sorted(VALID_ARTIFACT_ROOT_TYPES))
            raise FabricError(
                f"Invalid ArtifactManifest.root_type {raw_root_type!r}; "
                f"expected one of: {allowed_roots}"
            )
        return cls(
            schema_version=_validate_int(
                _require_field(mapping, "schema_version", "ArtifactManifest"),
                "ArtifactManifest.schema_version",
                minimum=1,
            ),
            artifact_id=_validate_sha256(
                _require_field(mapping, "artifact_id", "ArtifactManifest"),
                "ArtifactManifest.artifact_id",
            ),
            kind=raw_kind,
            name=_validate_safe_token(
                _require_field(mapping, "name", "ArtifactManifest"),
                "ArtifactManifest.name",
                max_len=MAX_ARTIFACT_NAME_LENGTH,
            ),
            bundle_id=(
                None
                if mapping.get("bundle_id") is None
                else validate_bundle_identifier(
                    mapping.get("bundle_id"), "ArtifactManifest.bundle_id"
                )
            ),
            arch=(
                None
                if mapping.get("arch") is None
                else validate_fabric_slug(mapping.get("arch"), "ArtifactManifest.arch")
            ),
            total_bytes=_validate_int(
                _require_field(mapping, "total_bytes", "ArtifactManifest"),
                "ArtifactManifest.total_bytes",
                minimum=0,
            ),
            file_count=_validate_int(
                _require_field(mapping, "file_count", "ArtifactManifest"),
                "ArtifactManifest.file_count",
                minimum=0,
            ),
            entries=_parse_validated_tuple(
                _require_field(mapping, "entries", "ArtifactManifest"),
                "ArtifactManifest.entries",
                lambda v, name: _parse_model(v, name, ArtifactEntry, ArtifactEntry.from_dict),
            ),
            created_at=_validate_str(
                _require_field(mapping, "created_at", "ArtifactManifest"),
                "ArtifactManifest.created_at",
                allow_empty=True,
                max_len=64,
            ),
            root_type=raw_root_type,
        )


@dataclass(frozen=True)
class RouteRequirements:
    """Constraints and preferences supplied to the fabric router."""

    step: StepKind
    platform: str | None = None
    runtime: str | None = None
    required_arch: str | None = None
    require_gpu: bool = False
    preferred_backends: tuple[BackendKind, ...] = ()
    required_labels: tuple[str, ...] = ()
    exclude_nodes: tuple[str, ...] = ()
    required_backends: tuple[BackendKind, ...] = ()
    source_preset: str | None = None

    def __post_init__(self) -> None:
        _require_enum(StepKind, self.step, "RouteRequirements.step")
        if self.platform is not None:
            validate_fabric_slug(self.platform, "RouteRequirements.platform")
        if self.runtime is not None:
            _validate_safe_token(self.runtime, "RouteRequirements.runtime")
        if self.required_arch is not None:
            validate_fabric_slug(self.required_arch, "RouteRequirements.required_arch")
        _validate_bool(self.require_gpu, "RouteRequirements.require_gpu")
        for idx, backend in enumerate(
            _require_tuple(self.preferred_backends, "RouteRequirements.preferred_backends")
        ):
            _require_enum(BackendKind, backend, f"RouteRequirements.preferred_backends[{idx}]")
        for idx, backend in enumerate(
            _require_tuple(self.required_backends, "RouteRequirements.required_backends")
        ):
            _require_enum(BackendKind, backend, f"RouteRequirements.required_backends[{idx}]")
        for idx, label in enumerate(
            _require_tuple(self.required_labels, "RouteRequirements.required_labels")
        ):
            _validate_label(label, f"RouteRequirements.required_labels[{idx}]")
        for idx, node_id in enumerate(
            _require_tuple(self.exclude_nodes, "RouteRequirements.exclude_nodes")
        ):
            validate_fabric_slug(node_id, f"RouteRequirements.exclude_nodes[{idx}]")
        if self.source_preset is not None:
            if isinstance(self.source_preset, str) and "/" in self.source_preset:
                validate_tart_oci_ref(self.source_preset, "RouteRequirements.source_preset")
            else:
                _validate_safe_token(
                    self.source_preset, "RouteRequirements.source_preset", max_len=128
                )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "step": self.step.value,
            "platform": self.platform,
            "runtime": self.runtime,
            "required_arch": self.required_arch,
            "require_gpu": self.require_gpu,
            "preferred_backends": [b.value for b in self.preferred_backends],
            "required_backends": [b.value for b in self.required_backends],
            "required_labels": list(self.required_labels),
            "exclude_nodes": list(self.exclude_nodes),
        }
        if self.source_preset is not None:
            payload["source_preset"] = self.source_preset
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RouteRequirements:
        mapping = _require_mapping(data, "RouteRequirements")
        raw_source_preset = mapping.get("source_preset")
        if raw_source_preset is None:
            clean_source_preset: str | None = None
        elif isinstance(raw_source_preset, str) and "/" in raw_source_preset:
            clean_source_preset = validate_tart_oci_ref(
                raw_source_preset, "RouteRequirements.source_preset"
            )
        else:
            clean_source_preset = _validate_safe_token(
                raw_source_preset, "RouteRequirements.source_preset", max_len=128
            )
        return cls(
            step=_parse_enum(
                StepKind,
                _require_field(mapping, "step", "RouteRequirements"),
                "RouteRequirements.step",
            ),
            platform=(
                None
                if mapping.get("platform") is None
                else validate_fabric_slug(mapping.get("platform"), "RouteRequirements.platform")
            ),
            runtime=(
                None
                if mapping.get("runtime") is None
                else _validate_safe_token(mapping.get("runtime"), "RouteRequirements.runtime")
            ),
            required_arch=(
                None
                if mapping.get("required_arch") is None
                else validate_fabric_slug(
                    mapping.get("required_arch"), "RouteRequirements.required_arch"
                )
            ),
            require_gpu=_validate_bool(
                mapping.get("require_gpu", False), "RouteRequirements.require_gpu"
            ),
            preferred_backends=_parse_validated_tuple(
                mapping.get("preferred_backends", ()),
                "RouteRequirements.preferred_backends",
                lambda v, name: _parse_enum(BackendKind, v, name),
            ),
            required_backends=_parse_validated_tuple(
                mapping.get("required_backends", ()),
                "RouteRequirements.required_backends",
                lambda v, name: _parse_enum(BackendKind, v, name),
            ),
            required_labels=_parse_validated_tuple(
                mapping.get("required_labels", ()),
                "RouteRequirements.required_labels",
                _validate_label,
            ),
            exclude_nodes=_parse_validated_tuple(
                mapping.get("exclude_nodes", ()),
                "RouteRequirements.exclude_nodes",
                validate_fabric_slug,
            ),
            source_preset=clean_source_preset,
        )


@dataclass(frozen=True)
class ProvenanceRecord:
    """Immutable audit record proving where and under what policy a step ran."""

    step: StepKind
    node_id: str
    backend: BackendKind
    provenance: HardwareProvenance
    policy_rule_applied: PolicyRule
    compliant: bool
    artifact_id: str | None = None
    recorded_at: str = ""
    host_os: str = ""
    host_arch: str = ""
    engine_version: str | None = None
    xcode_version: str | None = None

    def __post_init__(self) -> None:
        _require_enum(StepKind, self.step, "ProvenanceRecord.step")
        validate_fabric_slug(self.node_id, "ProvenanceRecord.node_id")
        _require_enum(BackendKind, self.backend, "ProvenanceRecord.backend")
        _require_enum(HardwareProvenance, self.provenance, "ProvenanceRecord.provenance")
        _require_enum(PolicyRule, self.policy_rule_applied, "ProvenanceRecord.policy_rule_applied")
        _validate_bool(self.compliant, "ProvenanceRecord.compliant")
        if self.artifact_id is not None:
            _validate_sha256(self.artifact_id, "ProvenanceRecord.artifact_id")
        _validate_str(
            self.recorded_at, "ProvenanceRecord.recorded_at", allow_empty=True, max_len=64
        )
        _validate_str(self.host_os, "ProvenanceRecord.host_os", allow_empty=True, max_len=128)
        if self.host_arch != "":
            validate_fabric_slug(self.host_arch, "ProvenanceRecord.host_arch")
        _validate_optional_str(self.engine_version, "ProvenanceRecord.engine_version", max_len=128)
        _validate_optional_str(self.xcode_version, "ProvenanceRecord.xcode_version", max_len=128)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step.value,
            "node_id": self.node_id,
            "backend": self.backend.value,
            "provenance": self.provenance.value,
            "policy_rule_applied": self.policy_rule_applied.value,
            "compliant": self.compliant,
            "artifact_id": self.artifact_id,
            "recorded_at": self.recorded_at,
            "host_os": self.host_os,
            "host_arch": self.host_arch,
            "engine_version": self.engine_version,
            "xcode_version": self.xcode_version,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProvenanceRecord:
        mapping = _require_mapping(data, "ProvenanceRecord")
        raw_arch = mapping.get("host_arch", "")
        host_arch = _validate_str(
            raw_arch, "ProvenanceRecord.host_arch", allow_empty=True, max_len=MAX_SLUG_LENGTH
        )
        if host_arch != "":
            validate_fabric_slug(host_arch, "ProvenanceRecord.host_arch")
        return cls(
            step=_parse_enum(
                StepKind,
                _require_field(mapping, "step", "ProvenanceRecord"),
                "ProvenanceRecord.step",
            ),
            node_id=validate_fabric_slug(
                _require_field(mapping, "node_id", "ProvenanceRecord"),
                "ProvenanceRecord.node_id",
            ),
            backend=_parse_enum(
                BackendKind,
                _require_field(mapping, "backend", "ProvenanceRecord"),
                "ProvenanceRecord.backend",
            ),
            provenance=_parse_enum(
                HardwareProvenance,
                _require_field(mapping, "provenance", "ProvenanceRecord"),
                "ProvenanceRecord.provenance",
            ),
            policy_rule_applied=_parse_enum(
                PolicyRule,
                _require_field(mapping, "policy_rule_applied", "ProvenanceRecord"),
                "ProvenanceRecord.policy_rule_applied",
            ),
            compliant=_validate_bool(
                _require_field(mapping, "compliant", "ProvenanceRecord"),
                "ProvenanceRecord.compliant",
            ),
            artifact_id=(
                None
                if mapping.get("artifact_id") is None
                else _validate_sha256(mapping.get("artifact_id"), "ProvenanceRecord.artifact_id")
            ),
            recorded_at=_validate_str(
                mapping.get("recorded_at", ""),
                "ProvenanceRecord.recorded_at",
                allow_empty=True,
                max_len=64,
            ),
            host_os=_validate_str(
                mapping.get("host_os", ""),
                "ProvenanceRecord.host_os",
                allow_empty=True,
                max_len=128,
            ),
            host_arch=host_arch,
            engine_version=_validate_optional_str(
                mapping.get("engine_version"), "ProvenanceRecord.engine_version", max_len=128
            ),
            xcode_version=_validate_optional_str(
                mapping.get("xcode_version"), "ProvenanceRecord.xcode_version", max_len=128
            ),
        )


@dataclass(frozen=True)
class RouteDecision:
    """Result of policy-aware node routing for a step."""

    selected_node: NodeCapabilityManifest
    policy_rule: PolicyRule
    score: int
    reasons: tuple[str, ...]
    rejected_nodes: tuple[tuple[str, str], ...]
    provenance: ProvenanceRecord

    def __post_init__(self) -> None:
        if not isinstance(self.selected_node, NodeCapabilityManifest):
            raise FabricError(
                "RouteDecision.selected_node must be a NodeCapabilityManifest, "
                f"got {type(self.selected_node).__name__}"
            )
        _require_enum(PolicyRule, self.policy_rule, "RouteDecision.policy_rule")
        _validate_int(self.score, "RouteDecision.score")
        for idx, reason in enumerate(_require_tuple(self.reasons, "RouteDecision.reasons")):
            _validate_str(reason, f"RouteDecision.reasons[{idx}]", allow_empty=False, max_len=512)
        for idx, item in enumerate(
            _require_tuple(self.rejected_nodes, "RouteDecision.rejected_nodes")
        ):
            if not isinstance(item, tuple) or len(item) != 2:
                raise FabricError(
                    f"RouteDecision.rejected_nodes[{idx}] must be a (node_id, reason) 2-tuple"
                )
            validate_fabric_slug(item[0], f"RouteDecision.rejected_nodes[{idx}][0]")
            _validate_str(
                item[1],
                f"RouteDecision.rejected_nodes[{idx}][1]",
                allow_empty=False,
                max_len=512,
            )
        if not isinstance(self.provenance, ProvenanceRecord):
            raise FabricError(
                "RouteDecision.provenance must be a ProvenanceRecord, "
                f"got {type(self.provenance).__name__}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "selected_node": self.selected_node.to_dict(),
            "policy_rule": self.policy_rule.value,
            "score": self.score,
            "reasons": list(self.reasons),
            "rejected_nodes": [[node_id, reason] for node_id, reason in self.rejected_nodes],
            "provenance": self.provenance.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RouteDecision:
        mapping = _require_mapping(data, "RouteDecision")
        raw_node = _require_field(mapping, "selected_node", "RouteDecision")
        selected_node = (
            raw_node
            if isinstance(raw_node, NodeCapabilityManifest)
            else NodeCapabilityManifest.from_dict(raw_node)
        )
        raw_prov = _require_field(mapping, "provenance", "RouteDecision")
        provenance = (
            raw_prov
            if isinstance(raw_prov, ProvenanceRecord)
            else ProvenanceRecord.from_dict(raw_prov)
        )
        raw_rejected = _require_field(mapping, "rejected_nodes", "RouteDecision")
        rejected: list[tuple[str, str]] = []
        if isinstance(raw_rejected, Mapping):
            for idx, (k, v) in enumerate(raw_rejected.items()):
                node_id = validate_fabric_slug(k, f"RouteDecision.rejected_nodes[{idx}].key")
                reason = _validate_str(
                    v, f"RouteDecision.rejected_nodes[{idx}].value", allow_empty=False, max_len=512
                )
                rejected.append((node_id, reason))
        else:
            for idx, item in enumerate(
                _require_sequence_items(raw_rejected, "RouteDecision.rejected_nodes")
            ):
                pair = _require_sequence_items(item, f"RouteDecision.rejected_nodes[{idx}]")
                if len(pair) != 2:
                    raise FabricError(
                        f"RouteDecision.rejected_nodes[{idx}] must have exactly 2 elements"
                    )
                node_id = validate_fabric_slug(pair[0], f"RouteDecision.rejected_nodes[{idx}][0]")
                reason = _validate_str(
                    pair[1],
                    f"RouteDecision.rejected_nodes[{idx}][1]",
                    allow_empty=False,
                    max_len=512,
                )
                rejected.append((node_id, reason))
        return cls(
            selected_node=selected_node,
            policy_rule=_parse_enum(
                PolicyRule,
                _require_field(mapping, "policy_rule", "RouteDecision"),
                "RouteDecision.policy_rule",
            ),
            score=_validate_int(
                _require_field(mapping, "score", "RouteDecision"), "RouteDecision.score"
            ),
            reasons=_parse_validated_tuple(
                _require_field(mapping, "reasons", "RouteDecision"),
                "RouteDecision.reasons",
                lambda v, name: _validate_str(v, name, allow_empty=False, max_len=512),
            ),
            rejected_nodes=tuple(rejected),
            provenance=provenance,
        )


@dataclass(frozen=True)
class DriverActionResult:
    """Structured outcome of a single execution driver action."""

    ok: bool
    backend: BackendKind
    node_id: str
    action: str
    device: str | None = None
    detail: str = ""
    duration_ms: float = 0.0
    artifacts: tuple[str, ...] = ()
    data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _validate_bool(self.ok, "DriverActionResult.ok")
        _require_enum(BackendKind, self.backend, "DriverActionResult.backend")
        validate_fabric_slug(self.node_id, "DriverActionResult.node_id")
        validate_fabric_slug(self.action, "DriverActionResult.action")
        if self.device is not None:
            validate_fabric_slug(self.device, "DriverActionResult.device")
        _validate_str(
            self.detail,
            "DriverActionResult.detail",
            allow_empty=True,
            allow_newlines=True,
            max_len=MAX_DETAIL_LENGTH,
        )
        _validate_float(self.duration_ms, "DriverActionResult.duration_ms", minimum=0.0)
        for idx, artifact in enumerate(
            _require_tuple(self.artifacts, "DriverActionResult.artifacts")
        ):
            _validate_str(
                artifact,
                f"DriverActionResult.artifacts[{idx}]",
                allow_empty=False,
                max_len=MAX_PATH_LENGTH,
            )
        if not isinstance(self.data, dict):
            raise FabricError(
                f"DriverActionResult.data must be a dict, got {type(self.data).__name__}"
            )
        cloned_data = _clone_json_value(self.data, "DriverActionResult.data")
        object.__setattr__(self, "data", cloned_data)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "backend": self.backend.value,
            "node_id": self.node_id,
            "action": self.action,
            "device": self.device,
            "detail": self.detail,
            "duration_ms": float(self.duration_ms),
            "artifacts": list(self.artifacts),
            "data": _clone_json_value(self.data, "DriverActionResult.data"),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DriverActionResult:
        mapping = _require_mapping(data, "DriverActionResult")
        raw_extra = mapping.get("data", {})
        if not isinstance(raw_extra, Mapping):
            raise FabricError(
                f"DriverActionResult.data must be a mapping, got {type(raw_extra).__name__}"
            )
        cloned_data: dict[str, Any] = _clone_json_value(raw_extra, "DriverActionResult.data")
        return cls(
            ok=_validate_bool(
                _require_field(mapping, "ok", "DriverActionResult"), "DriverActionResult.ok"
            ),
            backend=_parse_enum(
                BackendKind,
                _require_field(mapping, "backend", "DriverActionResult"),
                "DriverActionResult.backend",
            ),
            node_id=validate_fabric_slug(
                _require_field(mapping, "node_id", "DriverActionResult"),
                "DriverActionResult.node_id",
            ),
            action=validate_fabric_slug(
                _require_field(mapping, "action", "DriverActionResult"),
                "DriverActionResult.action",
            ),
            device=(
                None
                if mapping.get("device") is None
                else validate_fabric_slug(mapping.get("device"), "DriverActionResult.device")
            ),
            detail=_validate_str(
                mapping.get("detail", ""),
                "DriverActionResult.detail",
                allow_empty=True,
                allow_newlines=True,
                max_len=MAX_DETAIL_LENGTH,
            ),
            duration_ms=_validate_float(
                mapping.get("duration_ms", 0.0), "DriverActionResult.duration_ms", minimum=0.0
            ),
            artifacts=_parse_validated_tuple(
                mapping.get("artifacts", ()),
                "DriverActionResult.artifacts",
                lambda v, name: _validate_str(v, name, allow_empty=False, max_len=MAX_PATH_LENGTH),
            ),
            data=cloned_data,
        )


@dataclass(frozen=True)
class TopologyAction:
    """Single planned reconciliation action for a device in a topology plan."""

    device_name: str
    action: str
    node_id: str
    backend: BackendKind
    reason: str

    def __post_init__(self) -> None:
        validate_fabric_slug(self.device_name, "TopologyAction.device_name")
        if not isinstance(self.action, str) or self.action not in VALID_TOPOLOGY_ACTIONS:
            allowed = ", ".join(sorted(VALID_TOPOLOGY_ACTIONS))
            raise FabricError(
                f"Invalid TopologyAction.action {self.action!r}; expected one of: {allowed}"
            )
        validate_fabric_slug(self.node_id, "TopologyAction.node_id")
        _require_enum(BackendKind, self.backend, "TopologyAction.backend")
        _validate_str(self.reason, "TopologyAction.reason", allow_empty=False, max_len=512)

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_name": self.device_name,
            "action": self.action,
            "node_id": self.node_id,
            "backend": self.backend.value,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TopologyAction:
        mapping = _require_mapping(data, "TopologyAction")
        raw_action = _require_field(mapping, "action", "TopologyAction")
        if not isinstance(raw_action, str) or raw_action not in VALID_TOPOLOGY_ACTIONS:
            allowed = ", ".join(sorted(VALID_TOPOLOGY_ACTIONS))
            raise FabricError(
                f"Invalid TopologyAction.action {raw_action!r}; expected one of: {allowed}"
            )
        return cls(
            device_name=validate_fabric_slug(
                _require_field(mapping, "device_name", "TopologyAction"),
                "TopologyAction.device_name",
            ),
            action=raw_action,
            node_id=validate_fabric_slug(
                _require_field(mapping, "node_id", "TopologyAction"),
                "TopologyAction.node_id",
            ),
            backend=_parse_enum(
                BackendKind,
                _require_field(mapping, "backend", "TopologyAction"),
                "TopologyAction.backend",
            ),
            reason=_validate_str(
                _require_field(mapping, "reason", "TopologyAction"),
                "TopologyAction.reason",
                allow_empty=False,
                max_len=512,
            ),
        )


@dataclass(frozen=True)
class TopologyPlan:
    """Dry-run or executable plan reconciling desired devices against live nodes."""

    project_name: str
    actions: tuple[TopologyAction, ...]
    routes: tuple[RouteDecision, ...]
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_fabric_slug(self.project_name, "TopologyPlan.project_name")
        for idx, action in enumerate(_require_tuple(self.actions, "TopologyPlan.actions")):
            if not isinstance(action, TopologyAction):
                raise FabricError(
                    f"TopologyPlan.actions[{idx}] must be a TopologyAction, "
                    f"got {type(action).__name__}"
                )
        for idx, route in enumerate(_require_tuple(self.routes, "TopologyPlan.routes")):
            if not isinstance(route, RouteDecision):
                raise FabricError(
                    f"TopologyPlan.routes[{idx}] must be a RouteDecision, "
                    f"got {type(route).__name__}"
                )
        for idx, warn in enumerate(_require_tuple(self.warnings, "TopologyPlan.warnings")):
            _validate_str(warn, f"TopologyPlan.warnings[{idx}]", allow_empty=False, max_len=1024)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_name": self.project_name,
            "actions": [a.to_dict() for a in self.actions],
            "routes": [r.to_dict() for r in self.routes],
            "warnings": list(self.warnings),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TopologyPlan:
        mapping = _require_mapping(data, "TopologyPlan")
        return cls(
            project_name=validate_fabric_slug(
                _require_field(mapping, "project_name", "TopologyPlan"),
                "TopologyPlan.project_name",
            ),
            actions=_parse_validated_tuple(
                _require_field(mapping, "actions", "TopologyPlan"),
                "TopologyPlan.actions",
                lambda v, name: _parse_model(v, name, TopologyAction, TopologyAction.from_dict),
            ),
            routes=_parse_validated_tuple(
                _require_field(mapping, "routes", "TopologyPlan"),
                "TopologyPlan.routes",
                lambda v, name: _parse_model(v, name, RouteDecision, RouteDecision.from_dict),
            ),
            warnings=_parse_validated_tuple(
                mapping.get("warnings", ()),
                "TopologyPlan.warnings",
                lambda v, name: _validate_str(v, name, allow_empty=False, max_len=1024),
            ),
        )


@dataclass(frozen=True)
class TopologyApplyResult:
    """Outcome of executing (or dry-running) a :class:`TopologyPlan`."""

    ok: bool
    dry_run: bool
    project_name: str
    plan: TopologyPlan
    results: tuple[DriverActionResult, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_bool(self.ok, "TopologyApplyResult.ok")
        _validate_bool(self.dry_run, "TopologyApplyResult.dry_run")
        validate_fabric_slug(self.project_name, "TopologyApplyResult.project_name")
        if not isinstance(self.plan, TopologyPlan):
            raise FabricError(
                f"TopologyApplyResult.plan must be a TopologyPlan, got {type(self.plan).__name__}"
            )
        for idx, res in enumerate(_require_tuple(self.results, "TopologyApplyResult.results")):
            if not isinstance(res, DriverActionResult):
                raise FabricError(
                    f"TopologyApplyResult.results[{idx}] must be a DriverActionResult, "
                    f"got {type(res).__name__}"
                )
        for idx, err in enumerate(_require_tuple(self.errors, "TopologyApplyResult.errors")):
            _validate_str(
                err,
                f"TopologyApplyResult.errors[{idx}]",
                allow_empty=False,
                allow_newlines=True,
                max_len=MAX_PATH_LENGTH,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "dry_run": self.dry_run,
            "project_name": self.project_name,
            "plan": self.plan.to_dict(),
            "results": [r.to_dict() for r in self.results],
            "errors": list(self.errors),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TopologyApplyResult:
        mapping = _require_mapping(data, "TopologyApplyResult")
        raw_plan = _require_field(mapping, "plan", "TopologyApplyResult")
        plan = raw_plan if isinstance(raw_plan, TopologyPlan) else TopologyPlan.from_dict(raw_plan)
        return cls(
            ok=_validate_bool(
                _require_field(mapping, "ok", "TopologyApplyResult"), "TopologyApplyResult.ok"
            ),
            dry_run=_validate_bool(
                _require_field(mapping, "dry_run", "TopologyApplyResult"),
                "TopologyApplyResult.dry_run",
            ),
            project_name=validate_fabric_slug(
                _require_field(mapping, "project_name", "TopologyApplyResult"),
                "TopologyApplyResult.project_name",
            ),
            plan=plan,
            results=_parse_validated_tuple(
                mapping.get("results", ()),
                "TopologyApplyResult.results",
                lambda v, name: _parse_model(
                    v, name, DriverActionResult, DriverActionResult.from_dict
                ),
            ),
            errors=_parse_validated_tuple(
                mapping.get("errors", ()),
                "TopologyApplyResult.errors",
                lambda v, name: _validate_str(
                    v, name, allow_empty=False, allow_newlines=True, max_len=MAX_PATH_LENGTH
                ),
            ),
        )


__all__ = [
    "ADB_SERIAL_RE",
    "DEFAULT_APPLE_HARDWARE_STEPS",
    "EMPTY_SHA256",
    "VALID_ARTIFACT_KINDS",
    "VALID_ARTIFACT_ROOT_TYPES",
    "VALID_TOPOLOGY_ACTIONS",
    "ArtifactEntry",
    "ArtifactManifest",
    "BackendKind",
    "DeviceSpec",
    "DivergenceKind",
    "DriverActionResult",
    "HardwareProvenance",
    "NodeCapabilityManifest",
    "NodeSpec",
    "NodeStatus",
    "PolicyConfig",
    "PolicyRule",
    "ProvenanceRecord",
    "RouteDecision",
    "RouteRequirements",
    "SimboxProjectSpec",
    "StepKind",
    "SweepAxisSpec",
    "TopologyAction",
    "TopologyApplyResult",
    "TopologyPlan",
    "WorkflowStepSpec",
    "canonical_simlock_resource_key",
    "enforce_mandatory_policy",
    "is_android_transient_serial",
    "is_apple_hardware_provenance",
    "is_case_insensitive_simlock_key",
    "is_uuid_identifier",
    "validate_android_serials",
    "validate_bundle_identifier",
    "validate_fabric_slug",
    "validate_tart_identity",
    "validate_tart_oci_ref",
]

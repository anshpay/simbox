"""Immutable data models, enums, and validators for Simbox's Open Execution Fabric."""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Collection, Mapping
from dataclasses import MISSING, dataclass, field, fields, replace
from enum import StrEnum
from functools import partial
from typing import Any, ClassVar, Self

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
_FABRIC_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:=/-]{0,127}\Z")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
_MULTILINE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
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
    PHYSICAL_IOS = "physical-ios"
    ANDROID = "android"
    EXTERNAL_INTEROP = "external-interop"

    @classmethod
    def _missing_(cls, value: object) -> None:
        if value == "mac-tart-vm":
            raise FabricError(
                "The mac-tart-vm backend was removed. Simbox 0.5.0 was the last version with it.",
                hint=(
                    "Take mac-tart-vm out of simbox.toml. If Simbox still has it on record, "
                    "install Simbox 0.5.0 and run 'simbox down' in that project, or "
                    "'simbox mesh revoke NODE' for a mesh worker. If the record is a warm pool "
                    "slot, remove fabric/warm_pool.json from the Simbox data folder once no "
                    "device is in use. Your Tart virtual machines are not touched: manage them "
                    "with the tart command."
                ),
            )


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

    Both Apple Mac hosts (``apple-hardware``) and physical Apple devices
    (``physical-device``) satisfy Apple-hardware provenance checks.
    """
    if not isinstance(provenance, HardwareProvenance):
        raise FabricError(
            f"provenance must be a HardwareProvenance, got {type(provenance).__name__}"
        )
    return provenance in _APPLE_HARDWARE_PROVENANCES


def _reject_unsafe_name(
    value: object, field_name: str, banned: tuple[str, ...], reason: str, max_len: int
) -> str:
    """Raise the most specific reason a name is unsafe; return it when only its pattern is wrong."""
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string, got {type(value).__name__}")
    if not value:
        raise FabricError(f"{field_name} must not be empty")
    if has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if value.startswith("-"):
        raise FabricError(f"{field_name} must not start with '-'")
    if any(part in value for part in banned):
        raise FabricError(f"{field_name} must not contain {reason}")
    if len(value) > max_len:
        raise FabricError(f"{field_name} exceeds maximum length of {max_len} characters")
    return value


def validate_fabric_slug(value: object, field_name: str) -> str:
    """Validate a fabric identifier slug against option injection, traversal, and control chars."""
    if isinstance(value, str) and _FABRIC_SLUG_RE.match(value) and ".." not in value:
        return value
    text = _reject_unsafe_name(
        value, field_name, ("..", "/", "\\"), "path traversal or path separators", MAX_SLUG_LENGTH
    )
    raise FabricError(
        f"Invalid {field_name} {text!r}: must start with ASCII alphanumeric "
        f"and contain only ASCII letters, digits, '.', '_', '-'"
    )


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
        if _MULTILINE_CONTROL_RE.search(value):
            raise FabricError(f"{field_name} contains disallowed control characters")
    elif has_control_chars(value):
        raise FabricError(f"{field_name} must not contain control characters")
    if len(value) > max_len:
        raise FabricError(f"{field_name} exceeds maximum length of {max_len} characters")
    return value


_BUNDLE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")


def validate_bundle_identifier(value: object, field_name: str = "bundle_id") -> str:
    """Validate an Apple/mobile bundle identifier (2..255 ASCII chars, matching driver checks)."""
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string, got {type(value).__name__}")
    if ".." in value or not _BUNDLE_IDENTIFIER_RE.match(value):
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
    if (
        isinstance(value, str)
        and _FABRIC_LABEL_RE.match(value)
        and ".." not in value
        and "//" not in value
    ):
        return value
    text = _reject_unsafe_name(
        value, field_name, ("..", "//", "\\"), "path traversal", MAX_LABEL_LENGTH
    )
    raise FabricError(f"Invalid {field_name} {text!r}")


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


def _require_enum[E: StrEnum](enum_cls: type[E], value: object, field_name: str) -> E:
    if not isinstance(value, enum_cls):
        raise FabricError(f"{field_name} must be a {enum_cls.__name__}, got {type(value).__name__}")
    return value


def _require_mapping(data: object, model_name: str) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise FabricError(f"{model_name} data must be a mapping, got {type(data).__name__}")
    return data


def _require_tuple(value: object, field_name: str) -> tuple[Any, ...]:
    if not isinstance(value, tuple):
        raise FabricError(f"{field_name} must be a tuple, got {type(value).__name__}")
    return value


def _require_sequence_items(value: object, field_name: str) -> tuple[Any, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(value)
    raise FabricError(f"{field_name} must be a list or tuple, got {type(value).__name__}")


def _clone_json_value(value: object, field_name: str, *, _depth: int = 0) -> Any:
    if _depth > MAX_JSON_DEPTH:
        raise FabricError(f"{field_name} exceeds maximum nesting depth of {MAX_JSON_DEPTH}")
    if value is None or isinstance(value, int):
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


@dataclass(frozen=True)
class _Rule:
    """How one model field is checked, read from JSON and written to JSON."""

    check: Callable[[Any, str], object]
    # Only for JSON values whose type differs from the field's; ``check`` still runs afterwards.
    parse: Callable[[Any, str], Any] | None = None
    dump: Callable[[Any], Any] | None = None


type _FieldRule = dict[str, _Rule]


def _rule(
    check: Callable[[Any, str], object],
    parse: Callable[[Any, str], Any] | None = None,
    dump: Callable[[Any], Any] | None = None,
) -> _FieldRule:
    return {"rule": _Rule(check, parse, dump)}


_MODEL_RULES: dict[type[_Model], tuple[tuple[str, str, _Rule, bool], ...]] = {}


def _model_rules(model: type[_Model]) -> tuple[tuple[str, str, _Rule, bool], ...]:
    """Return ``(name, error label, rule, required)`` for each field of ``model``."""
    rules = _MODEL_RULES.get(model)
    if rules is None:
        ordered = [
            (
                f.name,
                f"{model.__name__}.{f.name}",
                f.metadata["rule"],
                f.default is MISSING and f.default_factory is MISSING,
            )
            for f in fields(model)
        ]
        if model._last_field_saved_after is not None:
            names = [f.name for f in fields(model)]
            ordered.insert(names.index(model._last_field_saved_after) + 1, ordered.pop())
        rules = _MODEL_RULES[model] = tuple(ordered)
    return rules


@dataclass(frozen=True)
class _Model:
    """Immutable record whose fields each carry their own ``_Rule``."""

    # Set where the saved JSON has the last constructor argument earlier.
    _last_field_saved_after: ClassVar[str | None] = None

    def __post_init__(self) -> None:
        for name, label, rule, _ in _model_rules(type(self)):
            rule.check(getattr(self, name), label)

    def to_dict(self) -> dict[str, Any]:
        return {
            name: getattr(self, name) if rule.dump is None else rule.dump(getattr(self, name))
            for name, _, rule, _ in _model_rules(type(self))
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        mapping = _require_mapping(data, cls.__name__)
        values: dict[str, Any] = {}
        for name, label, rule, required in _model_rules(cls):
            if name in mapping:
                value = mapping[name]
                values[name] = value if rule.parse is None else rule.parse(value, label)
            elif required:
                raise FabricError(f"Missing required field {name!r} in {cls.__name__}")
        return cls(**values)


def _optional(inner: _FieldRule) -> _FieldRule:
    rule = inner["rule"]
    parse, dump = rule.parse, rule.dump
    return _rule(
        lambda v, label: None if v is None else rule.check(v, label),
        parse and (lambda v, label: None if v is None else parse(v, label)),
        dump and (lambda v: None if v is None else dump(v)),
    )


def _tuple_of(inner: _FieldRule) -> _FieldRule:
    rule = inner["rule"]
    parse, dump = rule.parse, rule.dump

    def check(value: object, label: str) -> None:
        for idx, item in enumerate(_require_tuple(value, label)):
            rule.check(item, f"{label}[{idx}]")

    def read(value: object, label: str) -> tuple[Any, ...]:
        items = _require_sequence_items(value, label)
        if parse is None:
            return items
        return tuple(parse(item, f"{label}[{idx}]") for idx, item in enumerate(items))

    return _rule(check, read, list if dump is None else lambda v: [dump(item) for item in v])


def _pairs(
    key: _FieldRule,
    value: _FieldRule,
    shape: str,
    dump: Callable[[Any], Any],
    duplicate: Callable[[Any, str], str] | None = None,
) -> _FieldRule:
    """Rule for pairs, written in JSON as a mapping or as a list of two-element lists."""
    key_rule, value_rule = key["rule"], value["rule"]
    read_key, read_value = key_rule.parse or key_rule.check, value_rule.parse or value_rule.check

    def check(pairs: object, label: str) -> None:
        seen: set[Any] = set()
        for idx, pair in enumerate(_require_tuple(pairs, label)):
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise FabricError(f"{label}[{idx}] must be a {shape}")
            key_rule.check(pair[0], f"{label}[{idx}][0]")
            value_rule.check(pair[1], f"{label}[{idx}][1]")
            if duplicate is not None and pair[0] in seen:
                raise FabricError(duplicate(pair[0], label))
            seen.add(pair[0])

    def parse(raw: object, label: str) -> tuple[tuple[Any, Any], ...]:
        if isinstance(raw, Mapping):
            return tuple(
                (read_key(k, f"{label}[{idx}].key"), read_value(v, f"{label}[{idx}].value"))
                for idx, (k, v) in enumerate(raw.items())
            )
        pairs = []
        for idx, item in enumerate(_require_sequence_items(raw, label)):
            pair = _require_sequence_items(item, f"{label}[{idx}]")
            if len(pair) != 2:
                raise FabricError(f"{label}[{idx}] must have exactly 2 elements")
            pairs.append(
                (read_key(pair[0], f"{label}[{idx}][0]"), read_value(pair[1], f"{label}[{idx}][1]"))
            )
        return tuple(pairs)

    return _rule(check, parse, dump)


def _text(max_len: int, *, allow_empty: bool = False, allow_newlines: bool = False) -> _FieldRule:
    return _rule(
        partial(
            _validate_str, max_len=max_len, allow_empty=allow_empty, allow_newlines=allow_newlines
        )
    )


def _integer(minimum: int | None = None, maximum: int | None = None) -> _FieldRule:
    return _rule(
        lambda v, label: validate_int_range(
            v, label=label, minimum=minimum, maximum=maximum, error_cls=FabricError
        )
    )


def _number(check: Callable[[object, str], float]) -> _FieldRule:
    return _rule(check, check, float)


def _enum(enum_cls: type[StrEnum]) -> _FieldRule:
    return _rule(
        partial(_require_enum, enum_cls),
        partial(_parse_enum, enum_cls),
        lambda member: member.value,
    )


def _one_of(allowed: frozenset[str]) -> _FieldRule:
    def check(value: object, label: str) -> None:
        if not isinstance(value, str) or value not in allowed:
            names = ", ".join(sorted(allowed))
            raise FabricError(f"Invalid {label} {value!r}; expected one of: {names}")

    return _rule(check)


def _model(model: type[_Model]) -> _FieldRule:
    article = "an" if model.__name__[0] in "AEIOU" else "a"

    def check(value: object, label: str) -> None:
        if not isinstance(value, model):
            raise FabricError(
                f"{label} must be {article} {model.__name__}, got {type(value).__name__}"
            )

    return _rule(
        check,
        lambda v, _: v if isinstance(v, model) else model.from_dict(v),
        lambda v: v.to_dict(),
    )


def _models(model: type[_Model]) -> _FieldRule:
    item = _model(model)["rule"]
    return _tuple_of(
        _rule(
            item.check,
            lambda v, label: (
                v if isinstance(v, model) else model.from_dict(_require_mapping(v, label))
            ),
            item.dump,
        )
    )


def _env_key(value: object, label: str) -> None:
    if "=" in _validate_str(value, label):
        raise FabricError(f"{label} must not contain '='")


def _link_target(value: object, label: str) -> None:
    if "\\" in _validate_str(value, label, max_len=MAX_PATH_LENGTH):
        raise FabricError(f"{label} must not contain backslashes")


def _require_dict(value: object, label: str) -> None:
    if not isinstance(value, dict):
        raise FabricError(f"{label} must be a dict, got {type(value).__name__}")


def _parse_data(value: object, label: str) -> dict[Any, Any]:
    if not isinstance(value, Mapping):
        raise FabricError(f"{label} must be a mapping, got {type(value).__name__}")
    return dict(value)


_SLUG = _rule(validate_fabric_slug)
_TOKEN = _rule(_validate_safe_token)
_BOOL = _rule(_validate_bool)
_SHA256 = _rule(_validate_sha256)
_OPTIONAL_SLUG = _optional(_SLUG)
_OPTIONAL_TOKEN = _optional(_TOKEN)
_OPTIONAL_TEXT_128 = _optional(_text(128))
_SLUGS = _tuple_of(_SLUG)
_LABELS = _tuple_of(_rule(_validate_label))
_WARNINGS = _tuple_of(_text(1024))
_LONG_TEXT = _text(MAX_DETAIL_LENGTH, allow_empty=True, allow_newlines=True)
_BACKEND = _enum(BackendKind)
_BACKENDS = _tuple_of(_BACKEND)
_STEP = _enum(StepKind)
_STEPS = _tuple_of(_STEP)
_POLICY_RULE = _enum(PolicyRule)
_PROVENANCE = _enum(HardwareProvenance)
_NON_NEGATIVE_INT = _integer(0)
_POSITIVE_INT = _integer(1)
_NON_NEGATIVE_NUMBER = _number(partial(_validate_float, minimum=0.0))
_TIMESTAMP = _text(64, allow_empty=True)
_ENV = _pairs(
    _rule(_env_key, _validate_str),
    _LONG_TEXT,
    "(key, value) 2-tuple",
    dict,
    lambda key, label: f"Duplicate environment key {key!r} in {label}",
)
_STEP_RULES = _pairs(
    _STEP,
    _POLICY_RULE,
    "(StepKind, PolicyRule) tuple",
    lambda pairs: {step.value: rule.value for step, rule in pairs},
    lambda step, label: f"Duplicate step rule for {step.value!r} in {label}",
)
_REJECTED_NODES = _pairs(
    _SLUG, _text(512), "(node_id, reason) 2-tuple", lambda pairs: [list(pair) for pair in pairs]
)


@dataclass(frozen=True)
class DeviceSpec(_Model):
    """Declarative specification for a target simulator, VM, or physical device."""

    name: str = field(metadata=_SLUG)
    platform: str = field(metadata=_SLUG)
    preset: str = field(metadata=_TOKEN)
    runtime: str | None = field(default=None, metadata=_OPTIONAL_TOKEN)
    backend: BackendKind | None = field(default=None, metadata=_optional(_BACKEND))
    paired_with: str | None = field(default=None, metadata=_OPTIONAL_SLUG)
    env: tuple[tuple[str, str], ...] = field(default=(), metadata=_ENV)
    permissions: tuple[str, ...] = field(default=(), metadata=_SLUGS)
    locale: str | None = field(default=None, metadata=_OPTIONAL_SLUG)
    appearance: str | None = field(default=None, metadata=_OPTIONAL_SLUG)
    postures: tuple[str, ...] = field(default=(), metadata=_SLUGS)

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.paired_with == self.name:
            raise FabricError(f"DeviceSpec.paired_with cannot reference itself ({self.name!r})")


DEFAULT_APPLE_HARDWARE_STEPS: tuple[StepKind, ...] = (
    StepKind.SIGN,
    StepKind.ARCHIVE,
    StepKind.RELEASE,
    StepKind.KMP_LINK,
    StepKind.XCODE_ASSET,
)


@dataclass(frozen=True)
class PolicyConfig(_Model):
    """Hardware-provenance and placement compliance policy."""

    default_rule: PolicyRule = field(default=PolicyRule.ANY, metadata=_POLICY_RULE)
    require_apple_hardware_for: tuple[StepKind, ...] = field(
        default=DEFAULT_APPLE_HARDWARE_STEPS, metadata=_STEPS
    )
    step_rules: tuple[tuple[StepKind, PolicyRule], ...] = field(default=(), metadata=_STEP_RULES)
    allow_linux_emulation: bool = field(default=True, metadata=_BOOL)
    allow_linux_kvm: bool = field(default=True, metadata=_BOOL)
    require_provenance_audit: bool = field(default=True, metadata=_BOOL)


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
class NodeSpec(_Model):
    """Declarative execution node definition."""

    name: str = field(metadata=_SLUG)
    backend: BackendKind = field(metadata=_BACKEND)
    endpoint: str | None = field(default=None, metadata=_optional(_text(2048)))
    ssh_host: str | None = field(default=None, metadata=_optional(_rule(_validate_ssh_host)))
    ssh_port: int | None = field(
        default=None, metadata=_optional(_rule(partial(validate_port, error_cls=FabricError)))
    )
    ssh_user: str | None = field(
        default=None,
        metadata=_optional(_rule(lambda v, _: validate_ssh_user(v, error_cls=FabricError))),
    )
    labels: tuple[str, ...] = field(default=(), metadata=_LABELS)
    enabled: bool = field(default=True, metadata=_BOOL)


@dataclass(frozen=True)
class SweepAxisSpec(_Model):
    """Declarative visual/UI verification matrix sweep configuration."""

    name: str = field(metadata=_SLUG)
    devices: tuple[str, ...] = field(default=(), metadata=_SLUGS)
    postures: tuple[str, ...] = field(default=("default",), metadata=_SLUGS)
    appearances: tuple[str, ...] = field(default=("light", "dark"), metadata=_SLUGS)
    dynamic_types: tuple[str, ...] = field(default=("L",), metadata=_SLUGS)
    locales: tuple[str, ...] = field(default=("en_US",), metadata=_SLUGS)
    max_diff_ratio: float = field(
        default=0.01, metadata=_number(partial(_validate_float, minimum=0.0, maximum=1.0))
    )
    launch_budget_ms: int | None = field(default=None, metadata=_optional(_POSITIVE_INT))
    memory_budget_mb: int | None = field(default=None, metadata=_optional(_POSITIVE_INT))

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


@dataclass(frozen=True)
class WorkflowStepSpec(_Model):
    """Declarative workflow step bound to a step kind and placement preferences."""

    name: str = field(metadata=_SLUG)
    kind: StepKind = field(metadata=_STEP)
    command: tuple[str, ...] = field(default=(), metadata=_tuple_of(_LONG_TEXT))
    device: str | None = field(default=None, metadata=_OPTIONAL_SLUG)
    preferred_backends: tuple[BackendKind, ...] = field(default=(), metadata=_BACKENDS)
    required_labels: tuple[str, ...] = field(default=(), metadata=_LABELS)
    timeout_seconds: float = field(
        default=300.0, metadata=_number(partial(_validate_float, strictly_positive=True))
    )

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.kind is StepKind.PREFLIGHT and (
            self.command or self.device or self.preferred_backends or self.required_labels
        ):
            raise FabricError("Offline preflight workflows cannot specify commands or placement")


@dataclass(frozen=True)
class SimboxProjectSpec(_Model):
    """Top-level declarative ``simbox.toml`` project specification."""

    schema_version: int = field(default=1, metadata=_POSITIVE_INT)
    project_name: str = field(default="simbox-app", metadata=_SLUG)
    policy: PolicyConfig = field(default_factory=PolicyConfig, metadata=_model(PolicyConfig))
    devices: tuple[DeviceSpec, ...] = field(default=(), metadata=_models(DeviceSpec))
    nodes: tuple[NodeSpec, ...] = field(default=(), metadata=_models(NodeSpec))
    sweeps: tuple[SweepAxisSpec, ...] = field(default=(), metadata=_models(SweepAxisSpec))
    workflows: tuple[WorkflowStepSpec, ...] = field(default=(), metadata=_models(WorkflowStepSpec))
    source_path: str | None = field(default=None, metadata=_optional(_text(MAX_PATH_LENGTH)))

    def __post_init__(self) -> None:
        super().__post_init__()
        for group in ("devices", "nodes", "sweeps", "workflows"):
            seen: set[str] = set()
            for item in getattr(self, group):
                if item.name in seen:
                    raise FabricError(f"Duplicate name {item.name!r} in SimboxProjectSpec.{group}")
                seen.add(item.name)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        mapping = _require_mapping(data, cls.__name__)
        if "policy" in mapping and mapping["policy"] is None:
            mapping = {**mapping, "policy": PolicyConfig()}
        return super().from_dict(mapping)


@dataclass(frozen=True)
class NodeCapabilityManifest(_Model):
    """Probed hardware, runtime, and step capabilities advertised by a fabric node."""

    node_id: str = field(metadata=_SLUG)
    backend: BackendKind = field(metadata=_BACKEND)
    provenance: HardwareProvenance = field(metadata=_PROVENANCE)
    status: NodeStatus = field(metadata=_enum(NodeStatus))
    host_os: str = field(metadata=_text(128))
    host_arch: str = field(metadata=_SLUG)
    cpu_cores: int = field(metadata=_NON_NEGATIVE_INT)
    memory_gb: float = field(metadata=_NON_NEGATIVE_NUMBER)
    gpu_available: bool = field(default=False, metadata=_BOOL)
    gpu_name: str | None = field(default=None, metadata=_optional(_text(256)))
    kvm_available: bool = field(default=False, metadata=_BOOL)
    xcode_version: str | None = field(default=None, metadata=_OPTIONAL_TEXT_128)
    engine_version: str | None = field(default=None, metadata=_OPTIONAL_TEXT_128)
    supported_platforms: tuple[str, ...] = field(default=(), metadata=_SLUGS)
    supported_runtimes: tuple[str, ...] = field(default=(), metadata=_tuple_of(_TOKEN))
    supported_steps: tuple[StepKind, ...] = field(default=(), metadata=_STEPS)
    labels: tuple[str, ...] = field(default=(), metadata=_LABELS)
    warnings: tuple[str, ...] = field(default=(), metadata=_WARNINGS)
    probed_at: str = field(default="", metadata=_TIMESTAMP)


@dataclass(frozen=True)
class ArtifactEntry(_Model):
    """Single canonical file, directory, or symlink entry inside a content-addressed artifact."""

    rel_path: str = field(metadata=_rule(_validate_rel_path))
    sha256: str = field(metadata=_SHA256)
    size_bytes: int = field(metadata=_NON_NEGATIVE_INT)
    mode: int = field(metadata=_integer(0, MAX_POSIX_MODE))
    is_symlink: bool = field(default=False, metadata=_BOOL)
    link_target: str | None = field(default=None, metadata=_optional(_rule(_link_target)))
    is_dir: bool = field(default=False, metadata=_BOOL)

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.is_dir and self.is_symlink:
            raise FabricError("ArtifactEntry cannot be both a directory and a symlink")
        if self.is_symlink and self.link_target is None:
            raise FabricError("ArtifactEntry.link_target is required when is_symlink is True")
        if not self.is_symlink and self.link_target is not None:
            raise FabricError("ArtifactEntry.link_target must be None when is_symlink is False")
        if self.is_dir and self.size_bytes != 0:
            raise FabricError("ArtifactEntry.size_bytes must be 0 when is_dir is True")
        if self.is_dir and self.sha256 != EMPTY_SHA256:
            raise FabricError(
                f"ArtifactEntry.sha256 must be the empty SHA-256 ({EMPTY_SHA256}) "
                "when is_dir is True"
            )


@dataclass(frozen=True)
class ArtifactManifest(_Model):
    """Content-addressed manifest describing a packaged build or test artifact."""

    _last_field_saved_after = "kind"

    schema_version: int = field(metadata=_POSITIVE_INT)
    artifact_id: str = field(metadata=_SHA256)
    kind: str = field(metadata=_one_of(VALID_ARTIFACT_KINDS))
    name: str = field(
        metadata=_rule(partial(_validate_safe_token, max_len=MAX_ARTIFACT_NAME_LENGTH))
    )
    bundle_id: str | None = field(metadata=_optional(_rule(validate_bundle_identifier)))
    arch: str | None = field(metadata=_OPTIONAL_SLUG)
    total_bytes: int = field(metadata=_NON_NEGATIVE_INT)
    file_count: int = field(metadata=_NON_NEGATIVE_INT)
    entries: tuple[ArtifactEntry, ...] = field(metadata=_models(ArtifactEntry))
    created_at: str = field(metadata=_TIMESTAMP)
    root_type: str = field(default="file", metadata=_one_of(VALID_ARTIFACT_ROOT_TYPES))

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.file_count != len(self.entries):
            raise FabricError(
                f"ArtifactManifest.file_count ({self.file_count}) does not match "
                f"entry count ({len(self.entries)})"
            )
        if self.total_bytes != sum(entry.size_bytes for entry in self.entries):
            raise FabricError("ArtifactManifest.total_bytes does not match sum of entry sizes")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        # Manifests written without these two keys mean "none"; new code must still name them.
        return super().from_dict(
            {"bundle_id": None, "arch": None, **_require_mapping(data, cls.__name__)}
        )


@dataclass(frozen=True)
class RouteRequirements(_Model):
    """Constraints and preferences supplied to the fabric router."""

    _last_field_saved_after = "preferred_backends"

    step: StepKind = field(metadata=_STEP)
    platform: str | None = field(default=None, metadata=_OPTIONAL_SLUG)
    runtime: str | None = field(default=None, metadata=_OPTIONAL_TOKEN)
    required_arch: str | None = field(default=None, metadata=_OPTIONAL_SLUG)
    require_gpu: bool = field(default=False, metadata=_BOOL)
    preferred_backends: tuple[BackendKind, ...] = field(default=(), metadata=_BACKENDS)
    required_labels: tuple[str, ...] = field(default=(), metadata=_LABELS)
    exclude_nodes: tuple[str, ...] = field(default=(), metadata=_SLUGS)
    required_backends: tuple[BackendKind, ...] = field(default=(), metadata=_BACKENDS)


@dataclass(frozen=True)
class ProvenanceRecord(_Model):
    """Immutable audit record proving where and under what policy a step ran."""

    step: StepKind = field(metadata=_STEP)
    node_id: str = field(metadata=_SLUG)
    backend: BackendKind = field(metadata=_BACKEND)
    provenance: HardwareProvenance = field(metadata=_PROVENANCE)
    policy_rule_applied: PolicyRule = field(metadata=_POLICY_RULE)
    compliant: bool = field(metadata=_BOOL)
    artifact_id: str | None = field(default=None, metadata=_optional(_SHA256))
    recorded_at: str = field(default="", metadata=_TIMESTAMP)
    host_os: str = field(default="", metadata=_text(128, allow_empty=True))
    host_arch: str = field(
        default="",
        metadata=_rule(
            lambda v, label: v if v == "" else validate_fabric_slug(v, label),
            partial(_validate_str, allow_empty=True, max_len=MAX_SLUG_LENGTH),
        ),
    )
    engine_version: str | None = field(default=None, metadata=_OPTIONAL_TEXT_128)
    xcode_version: str | None = field(default=None, metadata=_OPTIONAL_TEXT_128)


@dataclass(frozen=True)
class RouteDecision(_Model):
    """Result of policy-aware node routing for a step."""

    selected_node: NodeCapabilityManifest = field(metadata=_model(NodeCapabilityManifest))
    policy_rule: PolicyRule = field(metadata=_POLICY_RULE)
    score: int = field(metadata=_integer())
    reasons: tuple[str, ...] = field(metadata=_tuple_of(_text(512)))
    rejected_nodes: tuple[tuple[str, str], ...] = field(metadata=_REJECTED_NODES)
    provenance: ProvenanceRecord = field(metadata=_model(ProvenanceRecord))


@dataclass(frozen=True)
class DriverActionResult(_Model):
    """Structured outcome of a single execution driver action."""

    ok: bool = field(metadata=_BOOL)
    backend: BackendKind = field(metadata=_BACKEND)
    node_id: str = field(metadata=_SLUG)
    action: str = field(metadata=_SLUG)
    device: str | None = field(default=None, metadata=_OPTIONAL_SLUG)
    detail: str = field(default="", metadata=_LONG_TEXT)
    duration_ms: float = field(default=0.0, metadata=_NON_NEGATIVE_NUMBER)
    artifacts: tuple[str, ...] = field(default=(), metadata=_tuple_of(_text(MAX_PATH_LENGTH)))
    data: dict[str, Any] = field(
        default_factory=dict,
        metadata=_rule(
            _require_dict,
            _parse_data,
            partial(_clone_json_value, field_name="DriverActionResult.data"),
        ),
    )

    def __post_init__(self) -> None:
        super().__post_init__()
        object.__setattr__(self, "data", _clone_json_value(self.data, "DriverActionResult.data"))


@dataclass(frozen=True)
class TopologyAction(_Model):
    """Single planned reconciliation action for a device in a topology plan."""

    device_name: str = field(metadata=_SLUG)
    action: str = field(metadata=_one_of(VALID_TOPOLOGY_ACTIONS))
    node_id: str = field(metadata=_SLUG)
    backend: BackendKind = field(metadata=_BACKEND)
    reason: str = field(metadata=_text(512))


@dataclass(frozen=True)
class TopologyPlan(_Model):
    """Dry-run or executable plan reconciling desired devices against live nodes."""

    project_name: str = field(metadata=_SLUG)
    actions: tuple[TopologyAction, ...] = field(metadata=_models(TopologyAction))
    routes: tuple[RouteDecision, ...] = field(metadata=_models(RouteDecision))
    warnings: tuple[str, ...] = field(default=(), metadata=_WARNINGS)


@dataclass(frozen=True)
class TopologyApplyResult(_Model):
    """Outcome of executing (or dry-running) a :class:`TopologyPlan`."""

    ok: bool = field(metadata=_BOOL)
    dry_run: bool = field(metadata=_BOOL)
    project_name: str = field(metadata=_SLUG)
    plan: TopologyPlan = field(metadata=_model(TopologyPlan))
    results: tuple[DriverActionResult, ...] = field(
        default=(), metadata=_models(DriverActionResult)
    )
    errors: tuple[str, ...] = field(
        default=(), metadata=_tuple_of(_text(MAX_PATH_LENGTH, allow_newlines=True))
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
]

"""Declarative ``simbox.toml`` parser, schema validator, discovery helper, and scaffolder."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import tempfile
import tomllib
from collections.abc import Callable, Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any

from simbox.core.fs import atomic_write_text, fsync_dir, read_bounded_regular_bytes
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    safe_num_repr,
    validate_finite_float,
    validate_int_range,
    validate_port,
    validate_positive_timeout,
    validate_ssh_user,
)
from simbox.errors import FabricError
from simbox.fabric.models import (
    DEFAULT_APPLE_HARDWARE_STEPS,
    BackendKind,
    DeviceSpec,
    NodeSpec,
    PolicyConfig,
    PolicyRule,
    SimboxProjectSpec,
    StepKind,
    SweepAxisSpec,
    WorkflowStepSpec,
    validate_fabric_slug,
)

DEFAULT_SPEC_FILENAME = "simbox.toml"
MAX_SPEC_BYTES = 1024 * 1024
SUPPORTED_SCHEMA_VERSION = 1

_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "project",
        "policy",
        "devices",
        "nodes",
        "sweeps",
        "workflows",
    }
)
_PROJECT_KEYS: frozenset[str] = frozenset({"name"})
_POLICY_KEYS: frozenset[str] = frozenset(
    {
        "default_rule",
        "require_apple_hardware_for",
        "step_rules",
        "allow_linux_emulation",
        "allow_linux_kvm",
        "require_provenance_audit",
    }
)
_DEVICE_KEYS: frozenset[str] = frozenset(
    {
        "platform",
        "preset",
        "runtime",
        "backend",
        "paired_with",
        "env",
        "permissions",
        "locale",
        "appearance",
        "postures",
    }
)
_NODE_KEYS: frozenset[str] = frozenset(
    {
        "backend",
        "endpoint",
        "ssh_host",
        "ssh_port",
        "ssh_user",
        "labels",
        "enabled",
    }
)
_SWEEP_KEYS: frozenset[str] = frozenset(
    {
        "devices",
        "postures",
        "appearances",
        "dynamic_types",
        "locales",
        "max_diff_ratio",
        "launch_budget_ms",
        "memory_budget_mb",
    }
)
_WORKFLOW_KEYS: frozenset[str] = frozenset(
    {
        "kind",
        "command",
        "device",
        "preferred_backends",
        "required_labels",
        "timeout_seconds",
    }
)
_APPLE_HARDWARE_BACKENDS: frozenset[BackendKind] = frozenset(
    {
        BackendKind.MAC_NATIVE,
        BackendKind.MAC_TART_VM,
        BackendKind.PHYSICAL_IOS,
    }
)


def _with_hint(exc: FabricError, hint: str) -> FabricError:
    if exc.hint:
        return exc
    return FabricError(exc.message, hint=hint)


def _validate_fs_path(path: object, label: str) -> Path:
    """Validate a filesystem path against NUL/control/surrogate chars before Path.resolve()."""
    if not isinstance(path, (Path, str)):
        raise FabricError(
            f"{label} must be a Path or str, got {type(path).__name__}",
            hint=f"Pass a valid local filesystem path for {label}.",
        )
    raw = os.fspath(path)
    if not raw:
        raise FabricError(
            f"{label} must not be empty",
            hint=f"Provide a non-empty filesystem path for {label}.",
        )
    if "\x00" in raw or has_control_chars(raw) or has_surrogates(raw):
        raise FabricError(
            f"{label} contains disallowed control or surrogate characters",
            hint="Remove NUL, newline, control, or surrogate characters from the path.",
        )
    try:
        return Path(raw).expanduser()
    except (RuntimeError, ValueError, OSError) as exc:
        raise FabricError(
            f"Invalid {label} {raw!r}: {exc}",
            hint=f"Provide a valid local filesystem path for {label}.",
        ) from exc


def _validate_spec_filename(filename: object) -> str:
    if not isinstance(filename, str) or not filename:
        raise FabricError(
            "Spec filename must be a non-empty string",
            hint=f"Use a plain filename such as {DEFAULT_SPEC_FILENAME!r}.",
        )
    if "\x00" in filename or has_control_chars(filename) or has_surrogates(filename):
        raise FabricError(
            "Spec filename contains disallowed control or surrogate characters",
            hint=f"Use a plain filename such as {DEFAULT_SPEC_FILENAME!r}.",
        )
    if "/" in filename or "\\" in filename or filename in {".", ".."}:
        raise FabricError(
            f"Spec filename {filename!r} must be a single filename without path separators",
            hint=f"Pass a bare filename such as {DEFAULT_SPEC_FILENAME!r}.",
        )
    return filename


def _reject_unknown_keys(
    table: Mapping[str, Any],
    allowed: frozenset[str],
    section: str,
) -> None:
    unknown = sorted(set(table.keys()) - allowed)
    if unknown:
        unknown_list = ", ".join(repr(key) for key in unknown)
        allowed_list = ", ".join(sorted(allowed))
        raise FabricError(
            f"Unknown key(s) in {section}: {unknown_list}",
            hint=f"Allowed keys in {section}: {allowed_list}.",
        )


def _require_table(value: object, section: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise FabricError(
            f"Invalid {section}: expected a TOML table, got {type(value).__name__}",
            hint=f"Define {section} as a TOML table in {DEFAULT_SPEC_FILENAME}.",
        )
    return value


def _require_list(value: object, field_name: str) -> list[Any]:
    if not isinstance(value, list):
        raise FabricError(
            f"Invalid {field_name}: expected a TOML array, got {type(value).__name__}",
            hint=f"Set {field_name} to an array (for example: [...]).",
        )
    return value


def _require_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise FabricError(
            f"Invalid {field_name}: expected a boolean (true/false), got {type(value).__name__}",
            hint=f"Set {field_name} to true or false.",
        )
    return value


def _require_str(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise FabricError(
            f"Invalid {field_name}: expected a string, got {type(value).__name__}",
            hint=f"Set {field_name} to a valid string value.",
        )
    return value


def _require_enum[E: StrEnum](enum_cls: type[E], value: object, field_name: str) -> E:
    if not isinstance(value, str):
        allowed = ", ".join(member.value for member in enum_cls)
        raise FabricError(
            f"Invalid {field_name}: expected a string ({allowed}), got {type(value).__name__}",
            hint=f"Choose one of: {allowed}.",
        )
    try:
        return enum_cls(value)
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_cls)
        raise FabricError(
            f"Invalid {field_name} {value!r}; expected one of: {allowed}",
            hint=f"Choose one of: {allowed}.",
        ) from exc


def _parse_str_list(
    value: object,
    field_name: str,
    item_validator: Callable[[object, str], str] | None = None,
) -> tuple[str, ...]:
    items = _require_list(value, field_name)
    out: list[str] = []
    for idx, item in enumerate(items):
        item_label = f"{field_name}[{idx}]"
        raw = _require_str(item, item_label)
        if item_validator is not None:
            try:
                raw = item_validator(raw, item_label)
            except FabricError as exc:
                raise _with_hint(exc, f"Fix {item_label} in {DEFAULT_SPEC_FILENAME}.") from exc
        out.append(raw)
    return tuple(out)


def _parse_schema_version(raw: object) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise FabricError(
            f"Invalid schema_version: expected integer {SUPPORTED_SCHEMA_VERSION}, "
            f"got {type(raw).__name__}",
            hint=f"Set schema_version = {SUPPORTED_SCHEMA_VERSION} in {DEFAULT_SPEC_FILENAME}.",
        )
    try:
        version = validate_int_range(
            raw,
            label="schema_version",
            minimum=1,
            error_cls=FabricError,
        )
    except FabricError as exc:
        raise _with_hint(
            exc,
            f"Set schema_version = {SUPPORTED_SCHEMA_VERSION} in {DEFAULT_SPEC_FILENAME}.",
        ) from exc
    if version != SUPPORTED_SCHEMA_VERSION:
        raise FabricError(
            f"Unsupported schema_version {safe_num_repr(version)}; supported version is "
            f"{SUPPORTED_SCHEMA_VERSION}",
            hint=f"Set schema_version = {SUPPORTED_SCHEMA_VERSION} in {DEFAULT_SPEC_FILENAME}.",
        )
    return version


def _parse_project_section(doc: Mapping[str, Any]) -> str:
    if "project" not in doc:
        return "simbox-app"
    table = _require_table(doc["project"], "[project]")
    _reject_unknown_keys(table, _PROJECT_KEYS, "[project]")
    if "name" not in table:
        return "simbox-app"
    raw_name = _require_str(table["name"], "[project].name")
    try:
        return validate_fabric_slug(raw_name, "[project].name")
    except FabricError as exc:
        raise _with_hint(
            exc,
            "Use an ASCII identifier slug for [project].name (e.g. 'my-apple-app').",
        ) from exc


def _parse_policy_section(doc: Mapping[str, Any]) -> PolicyConfig:
    if "policy" not in doc:
        return PolicyConfig()
    table = _require_table(doc["policy"], "[policy]")
    _reject_unknown_keys(table, _POLICY_KEYS, "[policy]")

    default_rule = (
        _require_enum(PolicyRule, table["default_rule"], "[policy].default_rule")
        if "default_rule" in table
        else PolicyRule.ANY
    )

    if "require_apple_hardware_for" in table:
        raw_req = _require_list(
            table["require_apple_hardware_for"],
            "[policy].require_apple_hardware_for",
        )
        require_apple = tuple(
            _require_enum(
                StepKind,
                item,
                f"[policy].require_apple_hardware_for[{idx}]",
            )
            for idx, item in enumerate(raw_req)
        )
    else:
        require_apple = DEFAULT_APPLE_HARDWARE_STEPS

    step_rules: tuple[tuple[StepKind, PolicyRule], ...] = ()
    if "step_rules" in table:
        raw_rules = _require_table(table["step_rules"], "[policy.step_rules]")
        parsed_rules: list[tuple[StepKind, PolicyRule]] = []
        for raw_step, raw_rule in raw_rules.items():
            step = _require_enum(StepKind, raw_step, f"[policy.step_rules].{raw_step}")
            rule = _require_enum(PolicyRule, raw_rule, f"[policy.step_rules].{raw_step}")
            parsed_rules.append((step, rule))
        step_rules = tuple(parsed_rules)

    allow_linux_emulation = (
        _require_bool(table["allow_linux_emulation"], "[policy].allow_linux_emulation")
        if "allow_linux_emulation" in table
        else True
    )
    allow_linux_kvm = (
        _require_bool(table["allow_linux_kvm"], "[policy].allow_linux_kvm")
        if "allow_linux_kvm" in table
        else True
    )
    require_provenance_audit = (
        _require_bool(table["require_provenance_audit"], "[policy].require_provenance_audit")
        if "require_provenance_audit" in table
        else True
    )

    try:
        return PolicyConfig(
            default_rule=default_rule,
            require_apple_hardware_for=require_apple,
            step_rules=step_rules,
            allow_linux_emulation=allow_linux_emulation,
            allow_linux_kvm=allow_linux_kvm,
            require_provenance_audit=require_provenance_audit,
        )
    except FabricError as exc:
        raise _with_hint(exc, f"Fix [policy] settings in {DEFAULT_SPEC_FILENAME}.") from exc


def _parse_device_env(raw_env: object, section: str) -> tuple[tuple[str, str], ...]:
    env_table = _require_table(raw_env, f"{section}.env")
    pairs: list[tuple[str, str]] = []
    for key, val in env_table.items():
        if not isinstance(key, str) or not key:
            raise FabricError(
                f"Invalid environment variable name in {section}.env: {key!r}",
                hint="Environment variable names must be non-empty strings without '='.",
            )
        if not isinstance(val, str):
            raise FabricError(
                f"Invalid {section}.env.{key}: expected a string, got {type(val).__name__}",
                hint="Quote all environment variable values as strings in simbox.toml.",
            )
        pairs.append((key, val))
    return tuple(pairs)


def _parse_devices_section(doc: Mapping[str, Any]) -> tuple[DeviceSpec, ...]:
    if "devices" not in doc:
        return ()
    devices_table = _require_table(doc["devices"], "[devices]")
    devices: list[DeviceSpec] = []
    seen: set[str] = set()
    for raw_name, raw_entry in devices_table.items():
        try:
            name = validate_fabric_slug(raw_name, "[devices] key")
        except FabricError as exc:
            raise _with_hint(
                exc,
                "Device names under [devices.<name>] must be valid ASCII identifier slugs.",
            ) from exc
        if name in seen:
            raise FabricError(
                f"Duplicate device name {name!r} in [devices]",
                hint="Use unique names for each [devices.<name>] table.",
            )
        seen.add(name)
        section = f"[devices.{name}]"
        entry = _require_table(raw_entry, section)
        _reject_unknown_keys(entry, _DEVICE_KEYS, section)

        if "platform" not in entry:
            raise FabricError(
                f"Missing required key 'platform' in {section}",
                hint=f'Add platform = "ios" (or another target platform) to {section}.',
            )
        if "preset" not in entry:
            raise FabricError(
                f"Missing required key 'preset' in {section}",
                hint=f'Add preset = "iphone-18-pro" (or another device preset) to {section}.',
            )

        platform = _require_str(entry["platform"], f"{section}.platform")
        preset = _require_str(entry["preset"], f"{section}.preset")
        runtime = (
            _require_str(entry["runtime"], f"{section}.runtime") if "runtime" in entry else None
        )
        backend = (
            _require_enum(BackendKind, entry["backend"], f"{section}.backend")
            if "backend" in entry
            else None
        )
        paired_with = (
            _require_str(entry["paired_with"], f"{section}.paired_with")
            if "paired_with" in entry
            else None
        )
        env = _parse_device_env(entry["env"], section) if "env" in entry else ()
        permissions = (
            _parse_str_list(entry["permissions"], f"{section}.permissions", validate_fabric_slug)
            if "permissions" in entry
            else ()
        )
        locale = _require_str(entry["locale"], f"{section}.locale") if "locale" in entry else None
        appearance = (
            _require_str(entry["appearance"], f"{section}.appearance")
            if "appearance" in entry
            else None
        )
        postures = (
            _parse_str_list(entry["postures"], f"{section}.postures", validate_fabric_slug)
            if "postures" in entry
            else ()
        )

        try:
            devices.append(
                DeviceSpec(
                    name=name,
                    platform=platform,
                    preset=preset,
                    runtime=runtime,
                    backend=backend,
                    paired_with=paired_with,
                    env=env,
                    permissions=permissions,
                    locale=locale,
                    appearance=appearance,
                    postures=postures,
                )
            )
        except FabricError as exc:
            raise _with_hint(exc, f"Fix configuration in {section}.") from exc
    return tuple(devices)


def _parse_nodes_section(doc: Mapping[str, Any]) -> tuple[NodeSpec, ...]:
    if "nodes" not in doc:
        return ()
    nodes_table = _require_table(doc["nodes"], "[nodes]")
    nodes: list[NodeSpec] = []
    seen: set[str] = set()
    for raw_name, raw_entry in nodes_table.items():
        try:
            name = validate_fabric_slug(raw_name, "[nodes] key")
        except FabricError as exc:
            raise _with_hint(
                exc,
                "Node names under [nodes.<name>] must be valid ASCII identifier slugs.",
            ) from exc
        if name in seen:
            raise FabricError(
                f"Duplicate node name {name!r} in [nodes]",
                hint="Use unique names for each [nodes.<name>] table.",
            )
        seen.add(name)
        section = f"[nodes.{name}]"
        entry = _require_table(raw_entry, section)
        _reject_unknown_keys(entry, _NODE_KEYS, section)

        if "backend" not in entry:
            raise FabricError(
                f"Missing required key 'backend' in {section}",
                hint=f"Set backend (e.g. 'mac-native' or 'linux-x86sim') in {section}.",
            )
        backend = _require_enum(BackendKind, entry["backend"], f"{section}.backend")
        endpoint = (
            _require_str(entry["endpoint"], f"{section}.endpoint") if "endpoint" in entry else None
        )
        ssh_host = (
            _require_str(entry["ssh_host"], f"{section}.ssh_host") if "ssh_host" in entry else None
        )
        ssh_port: int | None = None
        if "ssh_port" in entry:
            try:
                ssh_port = validate_port(
                    entry["ssh_port"],
                    f"{section}.ssh_port",
                    error_cls=FabricError,
                )
            except FabricError as exc:
                raise _with_hint(
                    exc,
                    f"Set {section}.ssh_port to an integer between 1 and 65535.",
                ) from exc
        ssh_user: str | None = None
        if "ssh_user" in entry:
            raw_user = _require_str(entry["ssh_user"], f"{section}.ssh_user")
            try:
                ssh_user = validate_ssh_user(raw_user, error_cls=FabricError)
            except FabricError as exc:
                raise _with_hint(
                    exc,
                    f"Set {section}.ssh_user to a valid POSIX SSH username.",
                ) from exc
        labels = _parse_str_list(entry["labels"], f"{section}.labels") if "labels" in entry else ()
        enabled = (
            _require_bool(entry["enabled"], f"{section}.enabled") if "enabled" in entry else True
        )

        try:
            nodes.append(
                NodeSpec(
                    name=name,
                    backend=backend,
                    endpoint=endpoint,
                    ssh_host=ssh_host,
                    ssh_port=ssh_port,
                    ssh_user=ssh_user,
                    labels=labels,
                    enabled=enabled,
                )
            )
        except FabricError as exc:
            raise _with_hint(exc, f"Fix configuration in {section}.") from exc
    return tuple(nodes)


def _parse_sweeps_section(doc: Mapping[str, Any]) -> tuple[SweepAxisSpec, ...]:
    if "sweeps" not in doc:
        return ()
    sweeps_table = _require_table(doc["sweeps"], "[sweeps]")
    sweeps: list[SweepAxisSpec] = []
    seen: set[str] = set()
    for raw_name, raw_entry in sweeps_table.items():
        try:
            name = validate_fabric_slug(raw_name, "[sweeps] key")
        except FabricError as exc:
            raise _with_hint(
                exc,
                "Sweep names under [sweeps.<name>] must be valid ASCII identifier slugs.",
            ) from exc
        if name in seen:
            raise FabricError(
                f"Duplicate sweep name {name!r} in [sweeps]",
                hint="Use unique names for each [sweeps.<name>] table.",
            )
        seen.add(name)
        section = f"[sweeps.{name}]"
        entry = _require_table(raw_entry, section)
        _reject_unknown_keys(entry, _SWEEP_KEYS, section)

        devices = (
            _parse_str_list(entry["devices"], f"{section}.devices", validate_fabric_slug)
            if "devices" in entry
            else ()
        )
        postures = (
            _parse_str_list(entry["postures"], f"{section}.postures", validate_fabric_slug)
            if "postures" in entry
            else ("default",)
        )
        appearances = (
            _parse_str_list(entry["appearances"], f"{section}.appearances", validate_fabric_slug)
            if "appearances" in entry
            else ("light", "dark")
        )
        dynamic_types = (
            _parse_str_list(
                entry["dynamic_types"],
                f"{section}.dynamic_types",
                validate_fabric_slug,
            )
            if "dynamic_types" in entry
            else ("L",)
        )
        locales = (
            _parse_str_list(entry["locales"], f"{section}.locales", validate_fabric_slug)
            if "locales" in entry
            else ("en_US",)
        )

        max_diff_ratio = 0.01
        if "max_diff_ratio" in entry:
            try:
                max_diff_ratio = validate_finite_float(
                    entry["max_diff_ratio"],
                    label=f"{section}.max_diff_ratio",
                    minimum=0.0,
                    maximum=1.0,
                    error_cls=FabricError,
                )
            except FabricError as exc:
                raise _with_hint(
                    exc,
                    f"Set {section}.max_diff_ratio to a finite number between 0.0 and 1.0.",
                ) from exc

        launch_budget_ms: int | None = None
        if "launch_budget_ms" in entry:
            try:
                launch_budget_ms = validate_int_range(
                    entry["launch_budget_ms"],
                    label=f"{section}.launch_budget_ms",
                    minimum=1,
                    error_cls=FabricError,
                )
            except FabricError as exc:
                raise _with_hint(
                    exc,
                    f"Set {section}.launch_budget_ms to a positive integer.",
                ) from exc

        memory_budget_mb: int | None = None
        if "memory_budget_mb" in entry:
            try:
                memory_budget_mb = validate_int_range(
                    entry["memory_budget_mb"],
                    label=f"{section}.memory_budget_mb",
                    minimum=1,
                    error_cls=FabricError,
                )
            except FabricError as exc:
                raise _with_hint(
                    exc,
                    f"Set {section}.memory_budget_mb to a positive integer.",
                ) from exc

        try:
            sweeps.append(
                SweepAxisSpec(
                    name=name,
                    devices=devices,
                    postures=postures,
                    appearances=appearances,
                    dynamic_types=dynamic_types,
                    locales=locales,
                    max_diff_ratio=max_diff_ratio,
                    launch_budget_ms=launch_budget_ms,
                    memory_budget_mb=memory_budget_mb,
                )
            )
        except FabricError as exc:
            raise _with_hint(exc, f"Fix configuration in {section}.") from exc
    return tuple(sweeps)


def _parse_workflows_section(doc: Mapping[str, Any]) -> tuple[WorkflowStepSpec, ...]:
    if "workflows" not in doc:
        return ()
    workflows_table = _require_table(doc["workflows"], "[workflows]")
    workflows: list[WorkflowStepSpec] = []
    seen: set[str] = set()
    for raw_name, raw_entry in workflows_table.items():
        try:
            name = validate_fabric_slug(raw_name, "[workflows] key")
        except FabricError as exc:
            raise _with_hint(
                exc,
                "Workflow names under [workflows.<name>] must be valid ASCII identifier slugs.",
            ) from exc
        if name in seen:
            raise FabricError(
                f"Duplicate workflow name {name!r} in [workflows]",
                hint="Use unique names for each [workflows.<name>] table.",
            )
        seen.add(name)
        section = f"[workflows.{name}]"
        entry = _require_table(raw_entry, section)
        _reject_unknown_keys(entry, _WORKFLOW_KEYS, section)

        if "kind" not in entry:
            raise FabricError(
                f"Missing required key 'kind' in {section}",
                hint=f"Set kind (e.g. 'xctest', 'verify', 'build') in {section}.",
            )
        kind = _require_enum(StepKind, entry["kind"], f"{section}.kind")
        command = (
            _parse_str_list(entry["command"], f"{section}.command") if "command" in entry else ()
        )
        device = _require_str(entry["device"], f"{section}.device") if "device" in entry else None

        preferred_backends: tuple[BackendKind, ...] = ()
        if "preferred_backends" in entry:
            raw_backends = _require_list(
                entry["preferred_backends"],
                f"{section}.preferred_backends",
            )
            preferred_backends = tuple(
                _require_enum(
                    BackendKind,
                    item,
                    f"{section}.preferred_backends[{idx}]",
                )
                for idx, item in enumerate(raw_backends)
            )

        required_labels = (
            _parse_str_list(entry["required_labels"], f"{section}.required_labels")
            if "required_labels" in entry
            else ()
        )

        timeout_seconds = 300.0
        if "timeout_seconds" in entry:
            try:
                timeout_seconds = validate_positive_timeout(
                    entry["timeout_seconds"],
                    f"{section}.timeout_seconds",
                    error_cls=FabricError,
                )
            except FabricError as exc:
                raise _with_hint(
                    exc,
                    f"Set {section}.timeout_seconds to a finite number > 0.",
                ) from exc

        try:
            workflows.append(
                WorkflowStepSpec(
                    name=name,
                    kind=kind,
                    command=command,
                    device=device,
                    preferred_backends=preferred_backends,
                    required_labels=required_labels,
                    timeout_seconds=timeout_seconds,
                )
            )
        except FabricError as exc:
            raise _with_hint(exc, f"Fix configuration in {section}.") from exc
    return tuple(workflows)


def _check_unique_names(names: tuple[str, ...], section: str) -> None:
    seen: set[str] = set()
    for name in names:
        if name in seen:
            raise FabricError(
                f"Duplicate name {name!r} in {section}",
                hint=f"Ensure all entries in {section} have unique names.",
            )
        seen.add(name)


def _validate_spec_structure(spec: SimboxProjectSpec) -> dict[str, DeviceSpec]:
    if not isinstance(spec, SimboxProjectSpec):
        raise FabricError(
            f"spec must be a SimboxProjectSpec, got {type(spec).__name__}",
            hint="Load or parse a SimboxProjectSpec before validating.",
        )
    if spec.schema_version != SUPPORTED_SCHEMA_VERSION:
        raise FabricError(
            f"Unsupported schema_version {safe_num_repr(spec.schema_version)}; supported version "
            f"is {SUPPORTED_SCHEMA_VERSION}",
            hint=f"Set schema_version = {SUPPORTED_SCHEMA_VERSION} in {DEFAULT_SPEC_FILENAME}.",
        )

    _check_unique_names(tuple(d.name for d in spec.devices), "[devices]")
    _check_unique_names(tuple(n.name for n in spec.nodes), "[nodes]")
    _check_unique_names(tuple(s.name for s in spec.sweeps), "[sweeps]")
    _check_unique_names(tuple(w.name for w in spec.workflows), "[workflows]")

    device_map = {device.name: device for device in spec.devices}
    known_devices = ", ".join(sorted(device_map)) or "(none defined)"

    for device in spec.devices:
        if device.paired_with is not None:
            if device.paired_with == device.name:
                raise FabricError(
                    f"Device {device.name!r} cannot be paired with itself",
                    hint=f"Set [devices.{device.name}].paired_with to another device name.",
                )
            if device.paired_with not in device_map:
                raise FabricError(
                    f"Device {device.name!r} references unknown paired_with device "
                    f"{device.paired_with!r}",
                    hint=(
                        f"Define [devices.{device.paired_with}] or choose one of: {known_devices}."
                    ),
                )

    for sweep in spec.sweeps:
        for dev_name in sweep.devices:
            if dev_name not in device_map:
                raise FabricError(
                    f"Sweep {sweep.name!r} references unknown device {dev_name!r}",
                    hint=(
                        f"Define [devices.{dev_name}] or choose from defined devices: "
                        f"{known_devices}."
                    ),
                )

    for workflow in spec.workflows:
        if workflow.device is not None and workflow.device not in device_map:
            raise FabricError(
                f"Workflow {workflow.name!r} references unknown device {workflow.device!r}",
                hint=(
                    f"Define [devices.{workflow.device}] or choose from defined devices: "
                    f"{known_devices}."
                ),
            )

    return device_map


def validate_project_spec(spec: SimboxProjectSpec) -> list[str]:
    """Validate cross-references and return non-fatal configuration warnings.

    Raises :class:`FabricError` on fatal structural or cross-reference errors.
    """
    device_map = _validate_spec_structure(spec)
    warnings: list[str] = []

    if not spec.devices:
        warnings.append("No devices defined in [devices]; add at least one target device.")

    for device in spec.devices:
        if device.paired_with is not None:
            partner = device_map[device.paired_with]
            if device.platform.lower() == "watchos":
                if partner.platform.lower() != "ios":
                    warnings.append(
                        f"Watch device {device.name!r} is paired with {partner.name!r} "
                        f"(platform={partner.platform!r}); watchOS devices should pair with an "
                        "iOS iPhone device."
                    )
                elif "ipad" in partner.preset.lower():
                    warnings.append(
                        f"Watch device {device.name!r} is paired with non-iPhone device "
                        f"{partner.name!r} (preset={partner.preset!r})."
                    )

    apple_only_steps: list[str] = [step.value for step in spec.policy.require_apple_hardware_for]
    for step, rule in spec.policy.step_rules:
        if rule == PolicyRule.APPLE_HARDWARE_ONLY and step.value not in apple_only_steps:
            apple_only_steps.append(step.value)
    requires_apple_hw = spec.policy.default_rule == PolicyRule.APPLE_HARDWARE_ONLY or bool(
        apple_only_steps
    )
    has_enabled_apple_node = any(
        node.enabled and node.backend in _APPLE_HARDWARE_BACKENDS for node in spec.nodes
    )
    if requires_apple_hw and not has_enabled_apple_node:
        step_summary = (
            ", ".join(apple_only_steps) if apple_only_steps else "default_rule=apple-hardware-only"
        )
        warnings.append(
            f"Apple-hardware-only steps configured ({step_summary}) but no enabled Apple "
            "hardware node (mac-native, mac-tart-vm, physical-ios) is declared in [nodes]."
        )

    if not spec.policy.allow_linux_emulation and any(
        node.enabled and node.backend == BackendKind.LINUX_X86SIM for node in spec.nodes
    ):
        warnings.append(
            "An enabled linux-x86sim node is declared while policy.allow_linux_emulation is false."
        )

    if not spec.policy.allow_linux_kvm and any(
        node.enabled and node.backend == BackendKind.LINUX_KVM_VM for node in spec.nodes
    ):
        warnings.append(
            "An enabled linux-kvm-vm node is declared while policy.allow_linux_kvm is false."
        )

    for sweep in spec.sweeps:
        empty_axes = [
            axis_name
            for axis_name, values in (
                ("postures", sweep.postures),
                ("appearances", sweep.appearances),
                ("dynamic_types", sweep.dynamic_types),
                ("locales", sweep.locales),
            )
            if not values
        ]
        if empty_axes:
            warnings.append(
                f"Sweep {sweep.name!r} has empty matrix axis/axes ({', '.join(empty_axes)}); "
                "it will produce zero sweep cases."
            )

    return warnings


def discover_project_spec(
    start_dir: Path | None = None,
    *,
    filename: str = DEFAULT_SPEC_FILENAME,
) -> Path | None:
    """Walk upward from ``start_dir`` (or CWD) to filesystem root looking for ``filename``."""
    clean_filename = _validate_spec_filename(filename)
    if start_dir is None:
        try:
            current = Path.cwd().resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            raise FabricError(
                f"Failed to determine current working directory: {exc}",
                hint="Pass an explicit start_dir or spec path.",
            ) from exc
    else:
        validated = _validate_fs_path(start_dir, "start_dir")
        try:
            current = validated.resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            raise FabricError(
                f"Failed to resolve start_dir {validated}: {exc}",
                hint="Pass an accessible directory path.",
            ) from exc

    try:
        if current.is_file():
            current = current.parent
    except OSError:
        pass

    for directory in (current, *current.parents):
        candidate = directory / clean_filename
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def parse_project_spec_toml(
    text: str,
    *,
    source_path: str | None = None,
) -> SimboxProjectSpec:
    """Parse and strictly validate a ``simbox.toml`` document string."""
    if not isinstance(text, str):
        raise FabricError(
            f"TOML spec content must be a string, got {type(text).__name__}",
            hint="Decode simbox.toml bytes as UTF-8 before parsing.",
        )
    if has_surrogates(text):
        raise FabricError(
            "TOML spec content contains invalid UTF-16 surrogate characters",
            hint="Save simbox.toml as valid UTF-8 text.",
        )
    if len(text.encode("utf-8")) > MAX_SPEC_BYTES:
        raise FabricError(
            f"TOML spec content exceeds maximum allowed size of {MAX_SPEC_BYTES} bytes",
            hint="Keep simbox.toml under 1 MiB.",
        )

    validated_source: str | None = None
    if source_path is not None:
        if not isinstance(source_path, str):
            raise FabricError(
                f"source_path must be a string or None, got {type(source_path).__name__}",
                hint="Pass a valid string path for source_path.",
            )
        if "\x00" in source_path or has_control_chars(source_path) or has_surrogates(source_path):
            raise FabricError(
                "source_path contains disallowed control or surrogate characters",
                hint="Provide a clean filesystem path string without control characters.",
            )
        validated_source = source_path

    try:
        raw_doc = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        location = f" ({validated_source})" if validated_source else ""
        raise FabricError(
            f"Failed to parse {DEFAULT_SPEC_FILENAME}{location}: {exc}",
            hint="Fix the TOML syntax error near the reported line and column.",
        ) from exc

    doc = _require_table(raw_doc, DEFAULT_SPEC_FILENAME)
    _reject_unknown_keys(doc, _TOP_LEVEL_KEYS, f"top-level {DEFAULT_SPEC_FILENAME}")

    schema_version = _parse_schema_version(doc.get("schema_version", SUPPORTED_SCHEMA_VERSION))
    project_name = _parse_project_section(doc)
    policy = _parse_policy_section(doc)
    devices = _parse_devices_section(doc)
    nodes = _parse_nodes_section(doc)
    sweeps = _parse_sweeps_section(doc)
    workflows = _parse_workflows_section(doc)

    try:
        spec = SimboxProjectSpec(
            schema_version=schema_version,
            project_name=project_name,
            policy=policy,
            devices=devices,
            nodes=nodes,
            sweeps=sweeps,
            workflows=workflows,
            source_path=validated_source,
        )
    except FabricError as exc:
        raise _with_hint(exc, f"Fix invalid values in {DEFAULT_SPEC_FILENAME}.") from exc

    _validate_spec_structure(spec)
    return spec


def load_project_spec(
    path: Path | None = None,
    *,
    start_dir: Path | None = None,
) -> SimboxProjectSpec:
    """Load, parse, and validate ``simbox.toml`` from ``path`` or via upward discovery."""
    if path is None:
        discovered = discover_project_spec(start_dir=start_dir)
        if discovered is None:
            origin = str(start_dir) if start_dir is not None else "current working directory"
            raise FabricError(
                f"Could not find {DEFAULT_SPEC_FILENAME} starting from {origin}",
                hint=(
                    f"Run 'simbox fabric init' to scaffold a {DEFAULT_SPEC_FILENAME} "
                    "or pass an explicit path."
                ),
            )
        spec_path = discovered
    else:
        validated = _validate_fs_path(path, "spec_path")
        try:
            spec_path = validated.resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            raise FabricError(
                f"Failed to resolve spec path {validated}: {exc}",
                hint=f"Check that {validated} is a valid accessible path.",
            ) from exc

    try:
        raw_bytes = read_bounded_regular_bytes(
            spec_path,
            MAX_SPEC_BYTES,
            follow_symlinks=True,
        )
        text = raw_bytes.decode("utf-8")
    except FileNotFoundError as exc:
        raise FabricError(
            f"Spec file not found: {spec_path}",
            hint=(
                f"Create {DEFAULT_SPEC_FILENAME} with 'simbox fabric init' or verify the file path."
            ),
        ) from exc
    except IsADirectoryError as exc:
        raise FabricError(
            f"Spec path is a directory, not a regular file: {spec_path}",
            hint=f"Pass a path to a {DEFAULT_SPEC_FILENAME} file.",
        ) from exc
    except UnicodeDecodeError as exc:
        raise FabricError(
            f"Spec file {spec_path} is not valid UTF-8: {exc}",
            hint=f"Re-save {DEFAULT_SPEC_FILENAME} using UTF-8 encoding.",
        ) from exc
    except OSError as exc:
        if exc.errno == errno.EFBIG:
            raise FabricError(
                f"Spec file {spec_path} exceeds maximum allowed size of {MAX_SPEC_BYTES} bytes",
                hint=f"Keep {DEFAULT_SPEC_FILENAME} under 1 MiB.",
            ) from exc
        if exc.errno == errno.EINVAL:
            raise FabricError(
                f"Spec path is not a regular file: {spec_path}",
                hint=f"Point to a regular {DEFAULT_SPEC_FILENAME} file (not a FIFO or device).",
            ) from exc
        raise FabricError(
            f"Failed to read spec file {spec_path}: {exc}",
            hint=f"Check file permissions and readability for {spec_path}.",
        ) from exc
    except ValueError as exc:
        raise FabricError(
            f"Invalid spec file {spec_path}: {exc}",
            hint=f"Verify {DEFAULT_SPEC_FILENAME} path and contents.",
        ) from exc

    return parse_project_spec_toml(text, source_path=str(spec_path))


def render_default_simbox_toml(
    project_name: str = "my-apple-app",
    *,
    include_mac_node: bool = True,
    include_duo: bool = True,
) -> str:
    """Render a clean, commented ``simbox.toml`` starter template that round-trips cleanly."""
    try:
        clean_name = validate_fabric_slug(project_name, "project_name")
    except FabricError as exc:
        raise _with_hint(
            exc,
            "Use an ASCII identifier slug for project_name (e.g. 'my-apple-app').",
        ) from exc
    _require_bool(include_mac_node, "include_mac_node")
    _require_bool(include_duo, "include_duo")

    apple_steps = ", ".join(json.dumps(step.value) for step in DEFAULT_APPLE_HARDWARE_STEPS)
    lines: list[str] = [
        "# Simbox Open Execution Fabric project specification",
        f"schema_version = {SUPPORTED_SCHEMA_VERSION}",
        "",
        "[project]",
        f"name = {json.dumps(clean_name)}",
        "",
        "# Hardware-provenance compliance policy.",
        "# Signing, archiving, release, KMP linking, and Xcode asset compilation",
        "# require genuine Apple hardware nodes by default.",
        "[policy]",
        'default_rule = "any"',
        f"require_apple_hardware_for = [{apple_steps}]",
        "allow_linux_emulation = true",
        "allow_linux_kvm = true",
        "require_provenance_audit = true",
        "",
        "# Declarative target devices",
        "[devices.iphone18]",
        'platform = "ios"',
        'preset = "iphone-18-pro"',
        'appearance = "dark"',
        'locale = "en_US"',
        'permissions = ["camera", "notifications"]',
    ]

    if include_duo:
        lines.extend(
            [
                "",
                "# Foldable dual-screen device target with posture angles (degrees)",
                "[devices.duo]",
                'platform = "ios"',
                'preset = "iphone-duo"',
                'appearance = "light"',
                'locale = "en_US"',
                'postures = ["0", "90", "180"]',
            ]
        )

    lines.extend(
        [
            "",
            "# Declared execution fabric nodes.",
            "# [nodes.*] entries are declared targets only; they remain offline until",
            "# probed locally or joined via a live worker before routing or executing.",
        ]
    )
    if include_mac_node:
        lines.extend(
            [
                "[nodes.local-mac]",
                'backend = "mac-native"',
                'labels = ["apple-silicon", "signing"]',
                "enabled = true",
                "",
            ]
        )

    lines.extend(
        [
            "[nodes.local-linux]",
            'backend = "linux-x86sim"',
            'labels = ["linux", "fast-loop"]',
            "enabled = true",
            "",
            "# Visual and performance regression sweep matrix",
            "[sweeps.pr-visual]",
        ]
    )
    if include_duo:
        lines.extend(
            [
                'devices = ["iphone18", "duo"]',
                'postures = ["0", "90", "180"]',
            ]
        )
    else:
        lines.extend(
            [
                'devices = ["iphone18"]',
                'postures = ["default"]',
            ]
        )
    lines.extend(
        [
            'appearances = ["light", "dark"]',
            'dynamic_types = ["L", "AX3"]',
            'locales = ["en_US", "ar_SA"]',
            "max_diff_ratio = 0.01",
            "launch_budget_ms = 2500",
            "memory_budget_mb = 512",
            "",
            "# Declarative PR verification workflow",
            "[workflows.verify-pr]",
            'kind = "verify"',
            'device = "iphone18"',
            'command = ["xcodebuild", "test-without-building"]',
            (
                'preferred_backends = ["linux-x86sim", "mac-native"]'
                if include_mac_node
                else 'preferred_backends = ["linux-x86sim"]'
            ),
            "timeout_seconds = 300",
            "",
        ]
    )
    return "\n".join(lines)


def init_project_spec(
    target_path: Path,
    *,
    project_name: str = "my-apple-app",
    force: bool = False,
    include_mac_node: bool = True,
    include_duo: bool = True,
) -> Path:
    """Atomically scaffold a starter ``simbox.toml`` at ``target_path``."""
    validated_target = _validate_fs_path(target_path, "target_path")
    _require_bool(force, "force")

    content = render_default_simbox_toml(
        project_name=project_name,
        include_mac_node=include_mac_node,
        include_duo=include_duo,
    )

    try:
        exists = os.path.lexists(validated_target)
    except (OSError, ValueError) as exc:
        raise FabricError(
            f"Failed to inspect target path {validated_target}: {exc}",
            hint="Verify parent directory permissions and path validity.",
        ) from exc

    if exists and not force:
        raise FabricError(
            f"Spec file already exists at {validated_target}",
            hint="Pass force=True (or --force) to overwrite the existing file.",
        )

    try:
        is_symlink = validated_target.is_symlink()
        if validated_target.is_dir() and not is_symlink:
            raise FabricError(
                f"Target path is a directory: {validated_target}",
                hint=f"Pass a file path such as {validated_target / DEFAULT_SPEC_FILENAME}.",
            )
    except OSError as exc:
        raise FabricError(
            f"Failed to inspect target path {validated_target}: {exc}",
            hint="Verify directory permissions and path validity.",
        ) from exc

    if force:
        try:
            atomic_write_text(validated_target, content, mode=0o644 if is_symlink else None)
        except OSError as exc:
            raise FabricError(
                f"Failed to write {validated_target}: {exc}",
                hint="Check directory permissions and available disk space.",
            ) from exc
    else:
        tmp_path: Path | None = None
        linked = False
        try:
            validated_target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=validated_target.parent,
                prefix=".simbox-",
                suffix=".tmp",
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(tmp_path, validated_target)
            except FileExistsError as exc:
                raise FabricError(
                    f"Spec file already exists at {validated_target}",
                    hint="Pass force=True (or --force) to overwrite the existing file.",
                ) from exc
            linked = True
        except OSError as exc:
            raise FabricError(
                f"Failed to write {validated_target}: {exc}",
                hint="Check directory permissions and available disk space.",
            ) from exc
        finally:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
        if linked:
            fsync_dir(validated_target.parent)

    try:
        return validated_target.resolve()
    except OSError:
        return validated_target


__all__ = [
    "DEFAULT_SPEC_FILENAME",
    "MAX_SPEC_BYTES",
    "discover_project_spec",
    "init_project_spec",
    "load_project_spec",
    "parse_project_spec_toml",
    "render_default_simbox_toml",
    "validate_project_spec",
]

"""Read, check, find and scaffold ``simbox.toml``."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import tempfile
import tomllib
from collections.abc import Callable, Iterator, Mapping
from enum import StrEnum
from functools import partial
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
    validate_ssh_user,
)
from simbox.errors import FabricError
from simbox.fabric.mesh_protocol import validate_exec_timeout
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
    enforce_mandatory_policy,
    validate_fabric_slug,
)

DEFAULT_SPEC_FILENAME = "simbox.toml"
MAX_SPEC_BYTES = 1024 * 1024
SUPPORTED_SCHEMA_VERSION = 1

_PATH_ERRORS = (OSError, RuntimeError, ValueError)
_VERSION_HINT = f"Set schema_version = {SUPPORTED_SCHEMA_VERSION} in {DEFAULT_SPEC_FILENAME}."

type _Parser = Callable[[Any, str], Any]


@contextlib.contextmanager
def _hint(hint: str) -> Iterator[None]:
    """Add ``hint`` to a FabricError that has none."""
    try:
        yield
    except FabricError as exc:
        if exc.hint:
            raise
        raise FabricError(exc.message, hint=hint) from exc


@contextlib.contextmanager
def _wrap(
    message: str, hint: str, errors: tuple[type[Exception], ...] = (OSError,)
) -> Iterator[None]:
    try:
        yield
    except errors as exc:
        raise FabricError(f"{message}: {exc}", hint=hint) from exc


def _typed(kind: type, expected: str, hint: str) -> _Parser:
    def parse(value: Any, label: str) -> Any:
        if not isinstance(value, kind):
            raise FabricError(
                f"Invalid {label}: expected {expected}, got {type(value).__name__}",
                hint=hint.format(label),
            )
        return value

    return parse


_table = _typed(dict, "a TOML table", f"Define {{}} as a TOML table in {DEFAULT_SPEC_FILENAME}.")
_list = _typed(list, "a TOML array", "Set {} to an array (for example: [...]).")
_bool = _typed(bool, "a boolean (true/false)", "Set {} to true or false.")
_str = _typed(str, "a string", "Set {} to a valid string value.")


def _enum(cls: type[StrEnum], value: Any, label: str) -> Any:
    allowed = ", ".join(cls)
    hint = f"Choose one of: {allowed}."
    if not isinstance(value, str):
        got = type(value).__name__
        raise FabricError(f"Invalid {label}: expected a string ({allowed}), got {got}", hint=hint)
    try:
        return cls(value)  # BackendKind explains a removed backend itself
    except ValueError as exc:
        message = f"Invalid {label} {value!r}; expected one of: {allowed}"
        raise FabricError(message, hint=hint) from exc


def _each(parse: _Parser, value: Any, label: str) -> tuple[Any, ...]:
    return tuple(parse(item, f"{label}[{i}]") for i, item in enumerate(_list(value, label)))


def _slug(value: Any, label: str) -> str:
    with _hint(f"Fix {label} in {DEFAULT_SPEC_FILENAME}."):
        return validate_fabric_slug(_str(value, label), label)


def _hinted(parse: _Parser, hint: str) -> _Parser:
    def run(value: Any, label: str) -> Any:
        with _hint(f"Set {label} to {hint}."):
            return parse(value, label)

    return run


def _env(value: Any, label: str) -> tuple[tuple[str, str], ...]:
    for key, val in _table(value, label).items():
        if not key:
            raise FabricError(
                f"Invalid environment variable name in {label}: {key!r}",
                hint="Environment variable names must be non-empty strings without '='.",
            )
        if not isinstance(val, str):
            raise FabricError(
                f"Invalid {label}.{key}: expected a string, got {type(val).__name__}",
                hint="Quote all environment variable values as strings in simbox.toml.",
            )
    return tuple(value.items())


def _step_rules(value: Any, _label: str) -> tuple[tuple[Any, Any], ...]:
    section = "[policy.step_rules]"
    return tuple(
        (_enum(StepKind, step, f"{section}.{step}"), _enum(PolicyRule, rule, f"{section}.{step}"))
        for step, rule in _table(value, section).items()
    )


_strs, _slugs = partial(_each, _str), partial(_each, _slug)
_backend = partial(_enum, BackendKind)
_positive = _hinted(
    lambda v, label: validate_int_range(v, label=label, minimum=1, error_cls=FabricError),
    "a positive integer",
)
_ratio = _hinted(
    lambda v, label: validate_finite_float(
        v, label=label, minimum=0.0, maximum=1.0, error_cls=FabricError
    ),
    "a finite number between 0.0 and 1.0",
)
_port = _hinted(
    lambda v, label: validate_port(v, label, error_cls=FabricError),
    "an integer between 1 and 65535",
)
_ssh_user = _hinted(
    lambda v, label: validate_ssh_user(_str(v, label), error_cls=FabricError),
    "a valid POSIX SSH username",
)
_timeout = _hinted(
    lambda v, label: validate_exec_timeout(v, field_name=label),
    "a finite number between 1 and 1800",
)

# Every key allowed in each section, in the order problems are reported.
_POLICY: dict[str, _Parser] = {
    "default_rule": partial(_enum, PolicyRule),
    "require_apple_hardware_for": partial(_each, partial(_enum, StepKind)),
    "step_rules": _step_rules,
    "allow_linux_emulation": _bool,
    "allow_linux_kvm": _bool,
    "require_provenance_audit": _bool,
}
_DEVICE: dict[str, _Parser] = {
    "platform": _str,
    "preset": _str,
    "runtime": _str,
    "backend": _backend,
    "paired_with": _str,
    "env": _env,
    "permissions": _slugs,
    "locale": _str,
    "appearance": _str,
    "postures": _slugs,
}
_NODE: dict[str, _Parser] = {
    "backend": _backend,
    "endpoint": _str,
    "ssh_host": _str,
    "ssh_port": _port,
    "ssh_user": _ssh_user,
    "labels": _strs,
    "enabled": _bool,
}
_SWEEP: dict[str, _Parser] = {
    "devices": _slugs,
    "postures": _slugs,
    "appearances": _slugs,
    "dynamic_types": _slugs,
    "locales": _slugs,
    "max_diff_ratio": _ratio,
    "launch_budget_ms": _positive,
    "memory_budget_mb": _positive,
}
_WORKFLOW: dict[str, _Parser] = {
    "kind": partial(_enum, StepKind),
    "command": _strs,
    "device": _str,
    "preferred_backends": partial(_each, _backend),
    "required_labels": _strs,
    "timeout_seconds": _timeout,
}
_REQUIRED = {
    "devices": {
        "platform": 'Add platform = "ios" (or another target platform) to {}.',
        "preset": 'Add preset = "iphone-18-pro" (or another device preset) to {}.',
    },
    "nodes": {"backend": "Set backend (e.g. 'mac-native' or 'linux-x86sim') in {}."},
    "sweeps": {},
    "workflows": {"kind": "Set kind (e.g. 'xctest', 'verify', 'build') in {}."},
}


def _reject_unknown_keys(
    table: Mapping[str, Any], allowed: Mapping[str, Any], section: str
) -> None:
    if unknown := sorted(set(table) - set(allowed)):
        raise FabricError(
            f"Unknown key(s) in {section}: {', '.join(map(repr, unknown))}",
            hint=f"Allowed keys in {section}: {', '.join(sorted(allowed))}.",
        )


def _fields(table: Any, parsers: Mapping[str, _Parser], section: str) -> dict[str, Any]:
    _reject_unknown_keys(_table(table, section), parsers, section)
    return {k: parse(table[k], f"{section}.{k}") for k, parse in parsers.items() if k in table}


def _entries[T](
    doc: Mapping[str, Any], key: str, cls: Callable[..., T], parsers: Mapping[str, _Parser]
) -> tuple[T, ...]:
    """Read every ``[key.<name>]`` table into ``cls``."""
    out = []
    for raw_name, entry in _table(doc.get(key, {}), f"[{key}]").items():
        noun = key[:-1].capitalize()
        with _hint(f"{noun} names under [{key}.<name>] must be valid ASCII identifier slugs."):
            name = validate_fabric_slug(raw_name, f"[{key}] key")
        section = f"[{key}.{name}]"
        _reject_unknown_keys(_table(entry, section), parsers, section)
        for field, hint in _REQUIRED[key].items():
            if field not in entry:
                raise FabricError(
                    f"Missing required key {field!r} in {section}", hint=hint.format(section)
                )
        if key == "workflows" and entry["kind"] == StepKind.PREFLIGHT and len(entry) > 1:
            raise FabricError(f"{section} offline preflight accepts only kind")
        values = _fields(entry, parsers, section)
        with _hint(f"Fix configuration in {section}."):
            out.append(cls(name=name, **values))
    return tuple(out)


def _check_version(version: int) -> None:
    if version != SUPPORTED_SCHEMA_VERSION:
        raise FabricError(
            f"Unsupported schema_version {safe_num_repr(version)}; supported version is "
            f"{SUPPORTED_SCHEMA_VERSION}",
            hint=_VERSION_HINT,
        )


def _parse_schema_version(raw: Any) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise FabricError(
            f"Invalid schema_version: expected integer {SUPPORTED_SCHEMA_VERSION}, "
            f"got {type(raw).__name__}",
            hint=_VERSION_HINT,
        )
    with _hint(_VERSION_HINT):
        validate_int_range(raw, label="schema_version", minimum=1, error_cls=FabricError)
    _check_version(raw)
    return raw


def _parse_project_name(value: Any, label: str) -> str:
    with _hint(f"Use an ASCII identifier slug for {label} (e.g. 'my-apple-app')."):
        return validate_fabric_slug(_str(value, label), label)


def _check_references(spec: SimboxProjectSpec) -> dict[str, DeviceSpec]:
    _check_version(spec.schema_version)
    for section in ("devices", "nodes", "sweeps", "workflows"):
        seen: set[str] = set()
        for item in getattr(spec, section):
            if item.name in seen:
                raise FabricError(
                    f"Duplicate name {item.name!r} in [{section}]",
                    hint=f"Ensure all entries in [{section}] have unique names.",
                )
            seen.add(item.name)

    devices = {device.name: device for device in spec.devices}
    known = ", ".join(sorted(devices)) or "(none defined)"

    def check(owner: str, name: str | None, what: str, choose: str) -> None:
        if name is not None and name not in devices:
            raise FabricError(
                f"{owner} references unknown {what} {name!r}",
                hint=f"Define [devices.{name}] or choose {choose}: {known}.",
            )

    for device in spec.devices:
        if device.paired_with == device.name:
            raise FabricError(
                f"Device {device.name!r} cannot be paired with itself",
                hint=f"Set [devices.{device.name}].paired_with to another device name.",
            )
        check(f"Device {device.name!r}", device.paired_with, "paired_with device", "one of")
    for sweep in spec.sweeps:
        for name in sweep.devices:
            check(f"Sweep {sweep.name!r}", name, "device", "from defined devices")
    for flow in spec.workflows:
        check(f"Workflow {flow.name!r}", flow.device, "device", "from defined devices")
    return devices


def validate_project_spec(spec: SimboxProjectSpec) -> list[str]:
    """Return non-fatal configuration warnings; raise FabricError on a broken reference."""
    devices = _check_references(spec)
    warnings: list[str] = []
    if not devices:
        warnings.append("No devices defined in [devices]; add at least one target device.")

    for device in spec.devices:
        if device.paired_with is None or device.platform.lower() != "watchos":
            continue
        partner = devices[device.paired_with]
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

    policy = enforce_mandatory_policy(spec.policy)
    enabled = {node.backend for node in spec.nodes if node.enabled}
    if not enabled & {BackendKind.MAC_NATIVE, BackendKind.PHYSICAL_IOS}:
        steps = dict.fromkeys(step.value for step in policy.require_apple_hardware_for)
        steps |= dict.fromkeys(
            step.value for step, rule in policy.step_rules if rule == PolicyRule.APPLE_HARDWARE_ONLY
        )
        warnings.append(
            f"Apple-hardware-only steps configured ({', '.join(steps)}) but no enabled Apple "
            "hardware node (mac-native, physical-ios) is declared in [nodes]."
        )
    for backend, allowed, key in (
        (BackendKind.LINUX_X86SIM, policy.allow_linux_emulation, "allow_linux_emulation"),
        (BackendKind.LINUX_KVM_VM, policy.allow_linux_kvm, "allow_linux_kvm"),
    ):
        if backend in enabled and not allowed:
            warnings.append(
                f"An enabled {backend.value} node is declared while policy.{key} is false."
            )
    for sweep in spec.sweeps:
        if sweep.empty_axes:
            warnings.append(
                f"Sweep {sweep.name!r} has empty matrix axis/axes ({', '.join(sweep.empty_axes)}); "
                "it will produce zero sweep cases."
            )
    return warnings


def _clean_path(path: Path | str, label: str) -> Path:
    raw = os.fspath(path)
    if not raw:
        raise FabricError(
            f"{label} must not be empty", hint=f"Provide a non-empty filesystem path for {label}."
        )
    if has_control_chars(raw) or has_surrogates(raw):
        raise FabricError(
            f"{label} contains disallowed control or surrogate characters",
            hint="Remove NUL, newline, control, or surrogate characters from the path.",
        )
    hint = f"Provide a valid local filesystem path for {label}."
    with _wrap(f"Invalid {label} {raw!r}", hint, _PATH_ERRORS):
        return Path(raw).expanduser()


def discover_project_spec(
    start_dir: Path | None = None, *, filename: str = DEFAULT_SPEC_FILENAME
) -> Path | None:
    """Walk upward from ``start_dir`` (or the current folder) looking for ``filename``."""
    if not filename or has_control_chars(filename) or has_surrogates(filename):
        raise FabricError(
            "Spec filename contains disallowed control or surrogate characters"
            if filename
            else "Spec filename must be a non-empty string",
            hint=f"Use a plain filename such as {DEFAULT_SPEC_FILENAME!r}.",
        )
    if filename in {".", ".."} or "/" in filename or "\\" in filename:
        raise FabricError(
            f"Spec filename {filename!r} must be a single filename without path separators",
            hint=f"Pass a bare filename such as {DEFAULT_SPEC_FILENAME!r}.",
        )
    if start_dir is None:
        hint = "Pass an explicit start_dir or spec path."
        with _wrap("Failed to determine current working directory", hint, _PATH_ERRORS):
            current = Path.cwd().resolve()
    else:
        clean = _clean_path(start_dir, "start_dir")
        hint = "Pass an accessible directory path."
        with _wrap(f"Failed to resolve start_dir {clean}", hint, _PATH_ERRORS):
            current = clean.resolve()
    # A start_dir that is a file is harmless: nothing can exist below it.
    for directory in (current, *current.parents):
        with contextlib.suppress(OSError):
            if (directory / filename).is_file():
                return directory / filename
    return None


def parse_project_spec_toml(text: str, *, source_path: str | None = None) -> SimboxProjectSpec:
    """Parse and strictly validate a ``simbox.toml`` document string."""
    if has_surrogates(text):
        raise FabricError(
            "TOML spec content contains invalid UTF-16 surrogate characters",
            hint="Save simbox.toml as valid UTF-8 text.",
        )
    if len(text.encode()) > MAX_SPEC_BYTES:
        raise FabricError(
            f"TOML spec content exceeds maximum allowed size of {MAX_SPEC_BYTES} bytes",
            hint="Keep simbox.toml under 1 MiB.",
        )
    if source_path is not None and (has_control_chars(source_path) or has_surrogates(source_path)):
        raise FabricError(
            "source_path contains disallowed control or surrogate characters",
            hint="Provide a clean filesystem path string without control characters.",
        )
    where = f" ({source_path})" if source_path else ""
    hint = "Fix the TOML syntax error near the reported line and column."
    with _wrap(
        f"Failed to parse {DEFAULT_SPEC_FILENAME}{where}", hint, (ValueError, RecursionError)
    ):
        doc = tomllib.loads(text)

    allowed = dict.fromkeys(("schema_version", "project", "policy", *_REQUIRED))
    _reject_unknown_keys(doc, allowed, f"top-level {DEFAULT_SPEC_FILENAME}")
    version = _parse_schema_version(doc.get("schema_version", SUPPORTED_SCHEMA_VERSION))
    project = _fields(doc.get("project", {}), {"name": _parse_project_name}, "[project]")
    policy = _fields(doc.get("policy", {}), _POLICY, "[policy]")
    with _hint(f"Fix [policy] settings in {DEFAULT_SPEC_FILENAME}."):
        policy_config = PolicyConfig(**policy)
    tables = {
        "devices": _entries(doc, "devices", DeviceSpec, _DEVICE),
        "nodes": _entries(doc, "nodes", NodeSpec, _NODE),
        "sweeps": _entries(doc, "sweeps", SweepAxisSpec, _SWEEP),
        "workflows": _entries(doc, "workflows", WorkflowStepSpec, _WORKFLOW),
    }
    with _hint(f"Fix invalid values in {DEFAULT_SPEC_FILENAME}."):
        spec = SimboxProjectSpec(
            schema_version=version,
            project_name=project.get("name", "simbox-app"),
            policy=policy_config,
            source_path=source_path,
            **tables,  # type: ignore[arg-type]
        )
    _check_references(spec)
    return spec


def _read_error(path: Path, exc: Exception) -> FabricError:
    name = DEFAULT_SPEC_FILENAME
    code = exc.errno if isinstance(exc, OSError) else None
    if isinstance(exc, FileNotFoundError):
        message = f"Spec file not found: {path}"
        hint = f"Create {name} with 'simbox fabric init' or verify the file path."
    elif isinstance(exc, IsADirectoryError):
        message = f"Spec path is a directory, not a regular file: {path}"
        hint = f"Pass a path to a {name} file."
    elif isinstance(exc, UnicodeDecodeError):
        message = f"Spec file {path} is not valid UTF-8: {exc}"
        hint = f"Re-save {name} using UTF-8 encoding."
    elif code == errno.EFBIG:
        message = f"Spec file {path} exceeds maximum allowed size of {MAX_SPEC_BYTES} bytes"
        hint = f"Keep {name} under 1 MiB."
    elif code == errno.EINVAL:
        message = f"Spec path is not a regular file: {path}"
        hint = f"Point to a regular {name} file (not a FIFO or device)."
    elif isinstance(exc, OSError):
        message = f"Failed to read spec file {path}: {exc}"
        hint = f"Check file permissions and readability for {path}."
    else:
        message = f"Invalid spec file {path}: {exc}"
        hint = f"Verify {name} path and contents."
    return FabricError(message, hint=hint)


def load_project_spec(
    path: Path | None = None, *, start_dir: Path | None = None
) -> SimboxProjectSpec:
    """Load ``simbox.toml`` from ``path``, or find it from ``start_dir`` upward."""
    if path is None:
        found = discover_project_spec(start_dir=start_dir)
        if found is None:
            origin = "current working directory" if start_dir is None else start_dir
            raise FabricError(
                f"Could not find {DEFAULT_SPEC_FILENAME} starting from {origin}",
                hint=f"Run 'simbox fabric init' to scaffold a {DEFAULT_SPEC_FILENAME} "
                "or pass an explicit path.",
            )
    else:
        clean = _clean_path(path, "spec_path")
        hint = f"Check that {clean} is a valid accessible path."
        with _wrap(f"Failed to resolve spec path {clean}", hint, _PATH_ERRORS):
            found = clean.resolve()
    try:
        text = read_bounded_regular_bytes(found, MAX_SPEC_BYTES, follow_symlinks=True).decode()
    except (OSError, ValueError) as exc:
        raise _read_error(found, exc) from exc
    return parse_project_spec_toml(text, source_path=str(found))


_TEMPLATE = """\
# Simbox Open Execution Fabric project specification
schema_version = {version}

[project]
name = {name}

# Hardware-provenance compliance policy.
# Signing, archiving, release, KMP linking, and Xcode asset compilation
# always require genuine Apple hardware. Add other steps below.
[policy]
default_rule = "any"
require_apple_hardware_for = [{apple_steps}]
allow_linux_emulation = true
allow_linux_kvm = true
require_provenance_audit = true

# Declarative target devices
[devices.iphone18]
platform = "ios"
preset = "iphone-18-pro"
appearance = "dark"
locale = "en_US"
permissions = ["camera", "notifications"]
{duo}
# Declared execution fabric nodes.
# [nodes.*] entries are declared targets only; they remain offline until
# probed locally or joined via a live worker before routing or executing.
{mac}[nodes.local-linux]
backend = "linux-x86sim"
labels = ["linux", "fast-loop"]
enabled = true

# Visual and performance regression sweep matrix
[sweeps.pr-visual]
{matrix}
appearances = ["light", "dark"]
dynamic_types = ["L", "AX3"]
locales = ["en_US", "ar_SA"]
max_diff_ratio = 0.01
launch_budget_ms = 2500
memory_budget_mb = 512

# Validate this project and count planned sweep cases offline.
# Use simbox verify with an app and two live nodes for actual comparison.
[workflows.verify-pr]
kind = "preflight"
"""
_DUO = """
# Foldable dual-screen device target with posture angles (degrees)
[devices.duo]
platform = "ios"
preset = "iphone-duo"
appearance = "light"
locale = "en_US"
postures = ["0", "90", "180"]
"""
_MAC = """\
[nodes.local-mac]
backend = "mac-native"
labels = ["apple-silicon", "signing"]
enabled = true

"""


def render_default_simbox_toml(
    project_name: str = "my-apple-app", *, include_mac_node: bool = True, include_duo: bool = True
) -> str:
    """Render a commented starter ``simbox.toml``."""
    return _TEMPLATE.format(
        version=SUPPORTED_SCHEMA_VERSION,
        name=json.dumps(_parse_project_name(project_name, "project_name")),
        apple_steps=", ".join(json.dumps(step.value) for step in DEFAULT_APPLE_HARDWARE_STEPS),
        duo=_DUO if include_duo else "",
        mac=_MAC if include_mac_node else "",
        matrix='devices = ["iphone18", "duo"]\npostures = ["0", "90", "180"]'
        if include_duo
        else 'devices = ["iphone18"]\npostures = ["default"]',
    )


def init_project_spec(
    target_path: Path,
    *,
    project_name: str = "my-apple-app",
    force: bool = False,
    include_mac_node: bool = True,
    include_duo: bool = True,
) -> Path:
    """Atomically write a starter ``simbox.toml``; replace an existing file only with ``force``."""
    if not isinstance(force, bool):  # force="false" must never replace a file
        raise FabricError(
            f"Invalid force: expected a boolean (true/false), got {type(force).__name__}"
        )
    target = _clean_path(target_path, "target_path")
    content = render_default_simbox_toml(
        project_name, include_mac_node=include_mac_node, include_duo=include_duo
    )
    exists_error = FabricError(
        f"Spec file already exists at {target}",
        hint="Pass force=True (or --force) to overwrite the existing file.",
    )
    hint = "Verify parent directory permissions and path validity."
    with _wrap(f"Failed to inspect target path {target}", hint):
        if os.path.lexists(target) and not force:
            raise exists_error
        symlink = target.is_symlink()
        if target.is_dir() and not symlink:
            raise FabricError(
                f"Target path is a directory: {target}",
                hint=f"Pass a file path such as {target / DEFAULT_SPEC_FILENAME}.",
            )

    with _wrap(
        f"Failed to write {target}", "Check directory permissions and available disk space."
    ):
        if force:
            atomic_write_text(target, content, mode=0o644 if symlink else None)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=target.parent, prefix=".simbox-", suffix=".tmp"
            ) as staged:
                staged.write(content)
                staged.flush()
                os.fsync(staged.fileno())
                try:
                    os.link(staged.name, target)  # refuses to replace a file made meanwhile
                except FileExistsError as exc:
                    raise exists_error from exc
            fsync_dir(target.parent)
    with contextlib.suppress(OSError):
        return target.resolve()
    return target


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

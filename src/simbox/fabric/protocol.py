"""Pluggable SimboxDriver structural protocol, DriverRegistry, and host probes."""

from __future__ import annotations

import errno
import math
import os
import platform
import re
import subprocess
import sys
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from simbox.core.fs import read_bounded_proc_bytes
from simbox.core.validate import has_control_chars, has_surrogates
from simbox.errors import FabricError, SimboxError
from simbox.fabric.models import (
    MAX_DETAIL_LENGTH,
    MAX_JSON_DEPTH,
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    validate_fabric_slug,
)

_PROC_MEMINFO = Path("/proc/meminfo")
_MAX_MEMINFO_BYTES = 256 * 1024  # 256 KiB cap for /proc/meminfo
_MEMTOTAL_RE = re.compile(r"^MemTotal:[ \t]+([0-9]{1,20})[ \t]+kB\Z")
_FABRIC_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:=/-]{0,127}\Z")
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")
_DEFAULT_FALLBACK_MEMORY_GB = 1.0


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


def host_cpu_cores() -> int:
    """Return a positive logical CPU core count, falling back safely to 1."""
    try:
        count = os.cpu_count()
    except OSError:
        count = None
    if isinstance(count, int) and not isinstance(count, bool) and count > 0:
        return count
    return 1


def _parse_meminfo_gb(meminfo_path: Path) -> float | None:
    try:
        raw = read_bounded_proc_bytes(meminfo_path, _MAX_MEMINFO_BYTES).decode(
            "utf-8", errors="replace"
        )
    except OSError:
        return None
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped.startswith("MemTotal:"):
            continue
        match = _MEMTOTAL_RE.match(stripped)
        if not match:
            continue
        try:
            kb = int(match.group(1))
        except ValueError:
            return None
        if kb <= 0:
            return None
        gb = kb / (1024.0 * 1024.0)
        if not math.isfinite(gb) or gb <= 0.0:
            return None
        return max(0.01, round(gb, 2))
    return None


def _sysconf_memory_gb() -> float | None:
    if not hasattr(os, "sysconf"):
        return None
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        phys_pages = os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return None
    if (
        isinstance(page_size, bool)
        or isinstance(phys_pages, bool)
        or not isinstance(page_size, int)
        or not isinstance(phys_pages, int)
        or page_size <= 0
        or phys_pages <= 0
    ):
        return None
    gb = (page_size * phys_pages) / (1024.0**3)
    if not math.isfinite(gb) or gb <= 0.0:
        return None
    return max(0.01, round(gb, 2))


def host_memory_gb(*, meminfo_path: Path | None = None) -> float:
    """Return host physical memory in GiB, never returning ``<= 0`` or raising on missing probes.

    Reads ``/proc/meminfo`` on Linux (or an explicit ``meminfo_path``) first, falls back to
    ``os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")``, and finally returns a safe
    positive default (``1.0``) if host memory cannot be determined.
    """
    if meminfo_path is not None:
        parsed = _parse_meminfo_gb(meminfo_path)
        if parsed is not None:
            return parsed
    elif sys.platform.startswith("linux"):
        parsed = _parse_meminfo_gb(_PROC_MEMINFO)
        if parsed is not None:
            return parsed

    sysconf_gb = _sysconf_memory_gb()
    if sysconf_gb is not None:
        return sysconf_gb
    return _DEFAULT_FALLBACK_MEMORY_GB


def normalize_host_os() -> str:
    """Return a clean, non-empty host OS identifier derived from ``sys.platform``."""
    raw = str(sys.platform).strip().lower()
    if raw.startswith("linux"):
        return "linux"
    if raw == "darwin":
        return "darwin"
    if raw in {"win32", "cygwin", "msys"}:
        return "windows"
    cleaned = sanitize_single_line(raw, max_len=128)
    return cleaned or "unknown"


def normalize_host_arch() -> str:
    """Return a valid fabric slug describing ``platform.machine()``, defaulting to ``unknown``."""
    try:
        raw = str(platform.machine()).strip().lower()
    except OSError:
        raw = ""
    if not raw:
        return "unknown"
    try:
        return validate_fabric_slug(raw, "host_arch")
    except FabricError:
        return "unknown"


def sanitize_single_line(text: str, *, max_len: int = 1024) -> str:
    """Strip disallowed control characters and lone surrogates for single-line metadata fields."""
    chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            continue
        if code in (0x09, 0x0A, 0x0D):
            chars.append(" ")
            continue
        if code < 0x20 or code == 0x7F:
            continue
        chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def sanitize_warning(text: str, *, max_len: int = 1024) -> str:
    """Sanitize a warning string so it always satisfies ``NodeCapabilityManifest.warnings``."""
    cleaned = sanitize_single_line(text, max_len=max_len)
    return cleaned or "Unknown driver warning"


def sanitize_detail(text: str, *, max_len: int = MAX_DETAIL_LENGTH) -> str:
    """Sanitize multiline action details for ``DriverActionResult.detail``."""
    chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            continue
        if code in (0x09, 0x0A, 0x0D):
            chars.append(ch)
            continue
        if code < 0x20 or code == 0x7F:
            continue
        chars.append(ch)
    cleaned = "".join(chars)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def validate_driver_label(label: object, field_name: str = "label") -> str:
    """Validate a node/driver capability label."""
    if not isinstance(label, str) or not label:
        raise FabricError(f"{field_name} must be a non-empty string")
    if "\x00" in label or has_control_chars(label) or has_surrogates(label):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if label.startswith("-") or ".." in label or "//" in label or "\\" in label:
        raise FabricError(f"Invalid {field_name} {label!r}")
    if not _FABRIC_LABEL_RE.match(label):
        raise FabricError(f"Invalid {field_name} {label!r}")
    return label


def merge_labels(*groups: Iterable[str]) -> tuple[str, ...]:
    """Validate and deduplicate label groups while preserving order."""
    merged: list[str] = []
    seen: set[str] = set()
    for group in groups:
        if isinstance(group, (str, bytes)):
            raise FabricError(f"labels must be a tuple of strings, got {type(group).__name__}")
        for idx, item in enumerate(group):
            clean = validate_driver_label(item, f"labels[{idx}]")
            if clean not in seen:
                seen.add(clean)
                merged.append(clean)
    return tuple(merged)


def validate_driver_device_name(device_name: object) -> str:
    """Validate a driver target device or VM name."""
    return validate_fabric_slug(device_name, "device_name")


def validate_driver_preset(preset: object) -> str:
    """Validate an optional device preset / model token."""
    if not isinstance(preset, str):
        raise FabricError(f"preset must be a string, got {type(preset).__name__}")
    if not preset or "\x00" in preset or has_control_chars(preset) or has_surrogates(preset):
        raise FabricError(f"Invalid preset {preset!r}")
    if preset != preset.strip() or preset.startswith("-"):
        raise FabricError(f"Invalid preset {preset!r}")
    if ".." in preset or "/" in preset or "\\" in preset or len(preset) > 128:
        raise FabricError(f"Invalid preset {preset!r}")
    return preset


def validate_driver_path(path: object, field_name: str) -> Path:
    """Validate a filesystem path against NUL/control/surrogate chars before any stat/resolve."""
    if not isinstance(path, (Path, str)):
        raise FabricError(f"{field_name} must be a Path or str, got {type(path).__name__}")
    raw = os.fspath(path)
    if (
        not raw
        or "\x00" in raw
        or "\r" in raw
        or "\n" in raw
        or has_control_chars(raw)
        or has_surrogates(raw)
    ):
        raise FabricError(f"Invalid {field_name}: {raw!r}")
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, OSError, ValueError) as exc:
        raise FabricError(f"Failed to expand {field_name} {raw!r}: {exc}") from exc
    expanded_str = str(expanded)
    if (
        not expanded_str
        or "\x00" in expanded_str
        or has_control_chars(expanded_str)
        or has_surrogates(expanded_str)
    ):
        raise FabricError(f"Invalid expanded {field_name}: {expanded_str!r}")
    return expanded


def validate_driver_bundle_id(bundle_id: object) -> str:
    """Validate an Apple bundle identifier before passing it to any driver backend."""
    if not isinstance(bundle_id, str) or not _BUNDLE_ID_RE.match(bundle_id):
        raise FabricError(
            f"Invalid bundle_id {bundle_id!r}",
            hint="Pass a valid bundle identifier such as com.example.app.",
        )
    return bundle_id


def validate_driver_launch_args(args: object) -> tuple[str, ...]:
    """Validate app launch arguments tuple."""
    if not isinstance(args, tuple):
        raise FabricError(f"args must be a tuple of strings, got {type(args).__name__}")
    validated: list[str] = []
    for idx, item in enumerate(args):
        if not isinstance(item, str):
            raise FabricError(f"args[{idx}] must be a string, got {type(item).__name__}")
        if "\x00" in item or has_surrogates(item):
            raise FabricError(f"args[{idx}] must not contain NUL or surrogate characters")
        if len(item) > MAX_DETAIL_LENGTH:
            raise FabricError(f"args[{idx}] exceeds maximum length of {MAX_DETAIL_LENGTH}")
        validated.append(item)
    return tuple(validated)


_JSON_CYCLE_PLACEHOLDER = "[cycle]"
_JSON_DEPTH_LIMIT_PLACEHOLDER = "[depth-limit-exceeded]"


def _sanitize_json_value(
    value: object,
    *,
    depth: int,
    max_depth: int,
    seen: set[int],
) -> Any:
    if depth > max_depth:
        return _JSON_DEPTH_LIMIT_PLACEHOLDER
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Path):
        return sanitize_detail(str(value))
    if isinstance(value, str):
        return sanitize_detail(value)
    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in seen:
            return _JSON_CYCLE_PLACEHOLDER
        if depth >= max_depth:
            return _JSON_DEPTH_LIMIT_PLACEHOLDER
        seen.add(obj_id)
        try:
            return [
                _sanitize_json_value(
                    item,
                    depth=depth + 1,
                    max_depth=max_depth,
                    seen=seen,
                )
                for item in value
            ]
        finally:
            seen.discard(obj_id)
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in seen:
            return _JSON_CYCLE_PLACEHOLDER
        if depth >= max_depth:
            return _JSON_DEPTH_LIMIT_PLACEHOLDER
        seen.add(obj_id)
        try:
            return {
                sanitize_single_line(str(k), max_len=256): _sanitize_json_value(
                    v,
                    depth=depth + 1,
                    max_depth=max_depth,
                    seen=seen,
                )
                for k, v in value.items()
            }
        finally:
            seen.discard(obj_id)
    return sanitize_detail(str(value))


def sanitize_json_data(value: object, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Convert arbitrary driver metadata into JSON-safe values accepted by DriverActionResult.

    Enforces a maximum container nesting depth matching :data:`MAX_JSON_DEPTH` (32) and
    tracks active container object IDs to break cycles. Cyclic containers are replaced with
    ``"[cycle]"`` and containers exceeding the nesting limit are replaced with
    ``"[depth-limit-exceeded]"``.
    """
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise FabricError(f"max_depth must be a non-negative integer, got {max_depth!r}")
    return _sanitize_json_value(value, depth=0, max_depth=max_depth, seen=set())


def sanitize_action_field(value: object) -> Any:
    """Reserve the outer data object when embedding metadata in a driver result."""
    return sanitize_json_data(value, max_depth=MAX_JSON_DEPTH - 1)


@runtime_checkable
class SimboxDriver(Protocol):
    """Structural protocol implemented by every Simbox Execution Fabric backend driver."""

    @property
    def backend(self) -> BackendKind: ...

    @property
    def provenance(self) -> HardwareProvenance: ...

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest: ...

    def list_devices(self) -> list[dict[str, Any]]: ...

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult: ...

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult: ...

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult: ...

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult: ...

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult: ...

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult: ...


@runtime_checkable
class PairingCapableDriver(Protocol):
    """Optional structural protocol for drivers supporting watch-to-phone device pairing."""

    def pair_devices(
        self,
        watch_device: str,
        phone_device: str,
        *,
        dry_run: bool = False,
    ) -> DriverActionResult: ...


class DriverRegistry:
    """In-memory registry of pluggable :class:`SimboxDriver` instances keyed by BackendKind."""

    def __init__(self) -> None:
        self._drivers: dict[BackendKind, SimboxDriver] = {}

    def register(self, driver: SimboxDriver, *, replace: bool = False) -> None:
        """Register a driver implementing :class:`SimboxDriver`.

        Rejects non-conforming drivers and duplicate backend registrations unless
        ``replace=True``.
        """
        if not isinstance(replace, bool):
            raise FabricError(f"replace must be a bool, got {type(replace).__name__}")
        if not isinstance(driver, SimboxDriver):
            raise FabricError(
                f"Driver {type(driver).__name__!r} does not conform to SimboxDriver protocol",
                hint="Implement all required SimboxDriver properties and lifecycle methods.",
            )
        backend = driver.backend
        if not isinstance(backend, BackendKind):
            raise FabricError(f"Driver.backend must be a BackendKind, got {type(backend).__name__}")
        provenance = driver.provenance
        if not isinstance(provenance, HardwareProvenance):
            raise FabricError(
                f"Driver.provenance must be a HardwareProvenance, got {type(provenance).__name__}"
            )
        if backend in self._drivers and not replace:
            raise FabricError(
                f"Driver already registered for backend {backend.value!r}",
                hint="Pass replace=True to explicitly override an existing driver registration.",
            )
        self._drivers[backend] = driver

    def get(self, backend: BackendKind) -> SimboxDriver:
        """Return the driver registered for ``backend`` or raise :class:`FabricError`."""
        if not isinstance(backend, BackendKind):
            raise FabricError(f"backend must be a BackendKind, got {type(backend).__name__}")
        driver = self._drivers.get(backend)
        if driver is None:
            registered = ", ".join(b.value for b in self._drivers)
            hint = (
                f"Registered backends: {registered}"
                if registered
                else "No drivers are currently registered."
            )
            raise FabricError(
                f"No driver registered for backend {backend.value!r}",
                hint=hint,
            )
        return driver

    def has(self, backend: BackendKind) -> bool:
        """Return True if a driver is registered for ``backend``."""
        return isinstance(backend, BackendKind) and backend in self._drivers

    def backends(self) -> tuple[BackendKind, ...]:
        """Return all registered backend identifiers in registration order."""
        return tuple(self._drivers.keys())

    def all_drivers(self) -> tuple[SimboxDriver, ...]:
        """Return all registered driver instances in registration order."""
        return tuple(self._drivers.values())

    @staticmethod
    def _fallback_node_id(driver: SimboxDriver, backend: BackendKind) -> str:
        try:
            raw_node_id = getattr(driver, "node_id", None)
        except (
            SimboxError,
            OSError,
            subprocess.TimeoutExpired,
            ValueError,
            RuntimeError,
            AttributeError,
        ):
            raw_node_id = None
        if isinstance(raw_node_id, str) and raw_node_id:
            try:
                return validate_fabric_slug(raw_node_id, "node_id")
            except FabricError:
                pass
        return f"local-{backend.value}"

    def probe_driver(
        self,
        driver: SimboxDriver,
        *,
        labels: tuple[str, ...] = (),
        backend: BackendKind | None = None,
    ) -> NodeCapabilityManifest:
        """Probe a single driver defensively with the same error isolation as :meth:`probe_all`."""
        return probe_driver_defensively(driver, labels=labels, backend=backend)

    def probe_all(self, *, labels: tuple[str, ...] = ()) -> list[NodeCapabilityManifest]:
        """Probe every registered driver defensively, isolating per-driver probe failures."""
        if not isinstance(labels, tuple):
            raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
        clean_labels = merge_labels(labels)

        return [
            self.probe_driver(driver, labels=clean_labels, backend=backend)
            for backend, driver in self._drivers.items()
        ]


def probe_driver_defensively(
    driver: SimboxDriver,
    *,
    labels: tuple[str, ...] = (),
    backend: BackendKind | None = None,
) -> NodeCapabilityManifest:
    """Probe a single driver defensively, isolating expected probe failures into a manifest.

    Catches ``(SimboxError, OSError, subprocess.TimeoutExpired, ValueError, RuntimeError)``,
    preserves any valid ``driver.node_id``, and allows fatal ``BaseException`` subclasses
    such as ``KeyboardInterrupt`` and ``SystemExit`` to propagate.
    """
    if not isinstance(labels, tuple):
        raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
    clean_labels = merge_labels(labels)
    resolved_backend = backend if backend is not None else driver.backend

    try:
        return driver.probe_capabilities(labels=clean_labels)
    except (
        SimboxError,
        OSError,
        subprocess.TimeoutExpired,
        ValueError,
        RuntimeError,
    ) as exc:
        unsupported_errnos = {errno.ENOSYS}
        enotsup = getattr(errno, "ENOTSUP", None)
        if isinstance(enotsup, int):
            unsupported_errnos.add(enotsup)
        status = (
            NodeStatus.UNSUPPORTED
            if isinstance(exc, OSError) and exc.errno in unsupported_errnos
            else NodeStatus.OFFLINE
        )
        return NodeCapabilityManifest(
            node_id=DriverRegistry._fallback_node_id(driver, resolved_backend),
            backend=resolved_backend,
            provenance={
                BackendKind.LINUX_X86SIM: HardwareProvenance.LINUX_EMULATED,
                BackendKind.LINUX_KVM_VM: HardwareProvenance.LINUX_KVM,
            }.get(resolved_backend, HardwareProvenance.EXTERNAL_PROVIDER),
            status=status,
            host_os=normalize_host_os(),
            host_arch=normalize_host_arch(),
            cpu_cores=host_cpu_cores(),
            memory_gb=host_memory_gb(),
            labels=merge_labels(("local",), clean_labels),
            warnings=(
                sanitize_warning(f"Capability probe failed for {resolved_backend.value}: {exc}"),
            ),
            probed_at=utc_now_iso(),
        )


__all__ = [
    "DriverRegistry",
    "PairingCapableDriver",
    "SimboxDriver",
    "host_cpu_cores",
    "host_memory_gb",
    "merge_labels",
    "normalize_host_arch",
    "normalize_host_os",
    "probe_driver_defensively",
    "sanitize_action_field",
    "sanitize_detail",
    "sanitize_json_data",
    "sanitize_single_line",
    "sanitize_warning",
    "utc_now_iso",
    "validate_driver_bundle_id",
    "validate_driver_device_name",
    "validate_driver_label",
    "validate_driver_launch_args",
    "validate_driver_path",
    "validate_driver_preset",
]

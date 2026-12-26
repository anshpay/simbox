"""Device selectors for sweep and verification workloads."""

from __future__ import annotations

from collections.abc import Mapping

from simbox.fabric.models import BackendKind, DriverActionResult


def android_boot_serial(boot: DriverActionResult | BaseException) -> str | None:
    records: tuple[object, ...]
    if isinstance(boot, BaseException):
        records = (getattr(boot, "boot_transition", None),)
    else:
        records = (boot.data, boot.data.get("boot_transition"))
    for record in records:
        if isinstance(record, Mapping):
            serial = record.get("serial")
            if isinstance(serial, str) and serial.strip():
                return serial.strip()
    return None


def resolve_workload_target(backend: BackendKind, name: str, uuid: str | None) -> str:
    return uuid if backend is BackendKind.MAC_NATIVE and uuid is not None else name

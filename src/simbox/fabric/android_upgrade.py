"""Run retained upgrades on exclusively leased, already restored Android AVDs."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from simbox.errors import FabricError
from simbox.fabric.apk_upgrade import checked_upgrade_apks
from simbox.fabric.drivers.android import AndroidDriver, validate_android_launch_target
from simbox.fabric.protocol import validate_driver_device_name


@dataclass(frozen=True)
class UpgradeState:
    """Independent observation of installed APK bytes and canonical application data."""

    apk_sha256: str
    history_sha256: str


@dataclass(frozen=True)
class UpgradeResult:
    device: str
    before: UpgradeState
    after: UpgradeState

    @property
    def preserved(self) -> bool:
        return self.before.history_sha256 == self.after.history_sha256


def _digest(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError as exc:
        raise FabricError(f"Cannot hash staged APK {path.name}") from exc


def run_retained_upgrades(
    driver: AndroidDriver,
    baseline: Path,
    candidates: Mapping[str, Path],
    *,
    package: str,
    history_sha256: str,
    observe: Callable[[str, str], UpgradeState],
    apksigner: str = "apksigner",
) -> tuple[UpgradeResult, ...]:
    """Check every fork before installing, then compare each launch with saved history.

    The caller owns exclusive AVD leases throughout. observe(device, package) must
    wait for readable state and raise on unavailable evidence. A changed history
    is a measured outcome. Infrastructure failures abort without reset or retry.
    """
    if validate_android_launch_target(package)[1]:
        raise FabricError("Expected a package ID, not an activity")
    if not isinstance(history_sha256, str) or not re.fullmatch("[a-f0-9]{64}", history_sha256):
        raise FabricError("Expected a lowercase SHA-256 digest of the saved history")
    forks = [(validate_driver_device_name(name), apk) for name, apk in candidates.items()]
    if not forks or len({name for name, _ in forks}) != len(forks):
        raise FabricError("Provide a distinct restored AVD for each upgrade")

    def read(device: str, digest: str) -> UpgradeState:
        state = observe(device, package)
        if not isinstance(state, UpgradeState) or state.apk_sha256 != digest:
            raise FabricError(f"{device}: installed APK does not match the checked build")
        if not isinstance(state.history_sha256, str) or not re.fullmatch(
            "[a-f0-9]{64}", state.history_sha256
        ):
            raise FabricError(f"{device}: missing or malformed history evidence")
        return state

    with checked_upgrade_apks(
        baseline, forks[0][1], *(apk for _, apk in forks[1:]), package=package, apksigner=apksigner
    ) as staged:
        expected = UpgradeState(_digest(staged[0]), history_sha256)
        plan = [
            (name, path, _digest(path)) for (name, _), path in zip(forks, staged[1:], strict=True)
        ]

        def check_start(name: str) -> None:
            if read(name, expected.apk_sha256) != expected:
                raise FabricError(f"{name}: restored history differs from the saved checkpoint")

        for name, _, _ in plan:
            check_start(name)

        results: list[UpgradeResult] = []
        for name, path, digest in plan:
            # Earlier launches may have taken time. Recheck the next fork before writing.
            if len(plan) > 1:
                check_start(name)
            install = driver.install_app(name, path)
            if not install.ok:
                raise FabricError(f"{name}: retained install failed: {install.detail}")
            launch = driver.launch_app(name, package)
            if not launch.ok:
                raise FabricError(f"{name}: upgrade launch failed: {launch.detail}")
            results.append(UpgradeResult(name, expected, read(name, digest)))
        return tuple(results)

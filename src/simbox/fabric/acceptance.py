"""Revision-bound SimboxProbe runs. No implicit targets or device discovery on a plan."""

from __future__ import annotations

import hashlib
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from simbox.core.fs import MAX_PNG_FILE_BYTES, read_bounded_regular_bytes
from simbox.core.validate import validate_vm_name
from simbox.errors import FabricError, SimboxError
from simbox.fabric.apk_manifest import inspect_apk_package
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.cas_transfer import materialize_artifact_for_install, resolve_app_artifact
from simbox.fabric.drivers.registry import build_default_registry
from simbox.fabric.ios.ipa import check_simulator_probe, validate_identity
from simbox.fabric.ios.usb import device_action
from simbox.fabric.models import BackendKind, HardwareProvenance, NodeStatus
from simbox.fabric.protocol import SimboxDriver
from simbox.fabric.verify import VerifyPlan, run_local_verification
from simbox.fabric.visual_diff import decode_png_rgba16
from simbox.iphone import IphoneBridge
from simbox.paths import SimboxPaths
from simbox.ssh import GuestSshClient, SshConfig
from simbox.vm import get_vm_record

PROVENANCE = {
    BackendKind.LINUX_X86SIM: HardwareProvenance.LINUX_EMULATED,
    BackendKind.LINUX_KVM_VM: HardwareProvenance.LINUX_KVM,
    BackendKind.MAC_NATIVE: HardwareProvenance.APPLE_HARDWARE,
    BackendKind.PHYSICAL_IOS: HardwareProvenance.PHYSICAL_DEVICE,
    BackendKind.ANDROID: HardwareProvenance.ANDROID_HOST,
}


@dataclass(frozen=True)
class ProbeTarget:
    backend: BackendKind
    app: Path
    digest: str
    bundle: str
    device: str | None = None
    guest_simulator: str | None = None
    manual: bool = False


def _validate_probe_identity(bundle: str, revision: str) -> None:
    validate_identity(bundle, revision)
    if len(set(revision)) == 1:
        raise FabricError("A uniform revision cannot identify a live probe")


def check_frame(png: bytes, revision: str) -> str:
    """Each hex digit occupies one column of four red/blue cells, high bit first."""
    _validate_probe_identity("org.example.SimboxProbe", revision)
    image = decode_png_rgba16(png)
    w, h = image.width, image.height
    if w < len(revision) * 2 or h < 100:
        raise FabricError("Invalid probe frame dimensions")
    for col, digit in enumerate(revision):
        x = (2 * col + 1) * w // (2 * len(revision))
        for bit in range(4):
            y = (17 + 2 * bit) * h // 40
            offset = 4 * (y * w + x)
            r, g, b, a = image.rgba16[offset : offset + 4]
            hi, lo = (b, r) if int(digit, 16) & (8 >> bit) else (r, b)
            if min(hi, a) < 45000 or max(lo, g) > 30000:
                raise FabricError("Probe frame did not match the source revision")
    return hashlib.sha256(png).hexdigest()


def _guest(paths: SimboxPaths, driver: SimboxDriver, target: ProbeTarget) -> IphoneBridge:
    name = validate_vm_name(target.device or "")
    manifest = driver.probe_capabilities()
    if (
        manifest.backend != target.backend
        or manifest.provenance != PROVENANCE[target.backend]
        or manifest.status not in (NodeStatus.READY, NodeStatus.DEGRADED)
    ):
        raise FabricError("Guest host unavailable")
    rows = [row for row in driver.list_devices() if row.get("name") == name]
    if len(rows) != 1 or rows[0].get("running") is not True:
        raise FabricError("Expected one running VM")
    record = get_vm_record(paths, name)
    if not record:
        raise FabricError("Register the guest SSH connection")
    return IphoneBridge(
        GuestSshClient(
            SshConfig(
                host="127.0.0.1",
                port=record.ssh_port,
                user=record.ssh_user,
                identity_file=Path(record.ssh_identity) if record.ssh_identity else None,
                known_hosts_file=paths.home / "known_hosts",
                require_known_host=True,
                multiplex=False,
            )
        )
    )


def _simulator(paths: SimboxPaths, target: ProbeTarget, work: Path, revision: str) -> bytes:
    if not target.device:
        raise FabricError("Missing device")
    store = ArtifactStore(paths)
    platform = "android" if target.backend is BackendKind.ANDROID else "ios"
    artifact = resolve_app_artifact(
        store, app_path=target.app, artifact_id=None, bundle_id=target.bundle, platform=platform
    )
    if artifact is None or artifact.artifact_id != target.digest:
        raise FabricError("Wrong artifact identity")
    payload = store.payload_path(artifact.artifact_id)
    if platform == "android":
        with payload.open("rb") as stream:
            inspect_apk_package(stream.fileno(), probe_revision=revision)
    else:
        check_simulator_probe(payload, revision)
    driver = build_default_registry(paths).get(target.backend)
    if target.backend is BackendKind.LINUX_KVM_VM:
        udid = target.guest_simulator
        if not udid or not re.fullmatch(
            r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", udid
        ):
            raise FabricError("Provide an explicit guest simulator UUID")
        bridge = _guest(paths, driver, target)
        matches = [d for d in bridge.list_devices() if d.udid == udid]
        if len(matches) != 1 or matches[0].state != "Booted" or not matches[0].is_available:
            raise FabricError("The guest simulator must already be booted")
        bridge.wait_booted(udid)
        app = materialize_artifact_for_install(store, target.digest, work)
        bridge.install_app(udid, app)
        bridge.launch_app(udid, target.bundle, auto_unwedge=False)
        time.sleep(2)
        shot = bridge.screenshot(udid, work / "probe.png")
        return read_bounded_regular_bytes(shot, MAX_PNG_FILE_BYTES)
    plan = VerifyPlan(
        device_name=target.device,
        platform=platform,
        bundle_id=target.bundle,
        artifact_id=target.digest,
        target_backends=(target.backend,),
        settle_seconds=2,
        keep_running=True,
    )
    run = run_local_verification(driver, plan, store, work=work)
    if (
        not run.ok
        or run.backend != target.backend
        or not run.screenshot_bytes
        or run.provenance != PROVENANCE[target.backend]
    ):
        raise FabricError("Incomplete verification")
    return run.screenshot_bytes


def run_probe(
    paths: SimboxPaths, revision: str, target: ProbeTarget, *, confirm: bool
) -> dict[str, str]:
    """Only positive, revision-specific app evidence can yield a live receipt."""
    _validate_probe_identity(target.bundle, revision)
    phone = target.backend is BackendKind.PHYSICAL_IOS
    guest = target.backend is BackendKind.LINUX_KVM_VM
    if (
        confirm is not True
        or not isinstance(target.backend, BackendKind)
        or target.backend not in PROVENANCE
        or not re.fullmatch("[0-9a-f]{64}", target.digest)
        or phone != (target.device is None)
        or (not phone and target.manual)
        or guest != (target.guest_simulator is not None)
    ):
        raise FabricError("Expected an approved probe with matching backend options and digest")
    result = {
        "backend": target.backend.value,
        "revision": revision,
        "artifact": target.digest,
        "bundle": target.bundle,
        "status": "failed",
    }
    try:
        if phone:
            receipt = device_action(
                paths.home,
                "manual" if target.manual else "run",
                ipa=target.app,
                digest=target.digest,
                bundle=target.bundle,
                revision=revision,
                confirm=True,
                require_probe_revision=True,
            )
            expected = "app-documents" if target.manual else "app-stdio"
            if not (
                receipt.get("ok") is True
                and receipt.get("revision") == revision
                and receipt.get("bundle") == target.bundle
                and receipt.get("verified") is True
                and receipt.get("installed") is True
                and receipt.get("evidence") == expected
                and receipt.get("sha256") == target.digest
                and receipt.get("provenance") == "physical-device"
            ):
                raise FabricError("Incomplete phone evidence")
            result["evidence"] = expected
        else:
            paths.home.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=paths.home) as work:
                frame = _simulator(paths, target, Path(work), revision)
                result["frame_sha256"] = check_frame(frame, revision)
                result["evidence"] = "revision-frame"
    except (SimboxError, OSError, ValueError) as exc:
        return dict(result, failure_class=type(exc).__name__)
    return dict(result, status="live", provenance=PROVENANCE[target.backend].value)


def acceptance_matrix(revision: str, receipts: list[dict[str, str]]) -> dict[str, dict[str, str]]:
    """Summarize trusted operator receipts. Never promote mock data or an absent backend."""
    _validate_probe_identity("org.example.SimboxProbe", revision)
    rows = {
        b.value: {
            "status": "unavailable",
            "reason": "no-receipt",
            "apple_signing": "mac-only"
            if b is BackendKind.MAC_NATIVE
            else "legally-unsupported"
            if b in (BackendKind.LINUX_X86SIM, BackendKind.LINUX_KVM_VM, BackendKind.ANDROID)
            else "unsupported",
        }
        for b in PROVENANCE
    }
    seen: set[BackendKind] = set()
    for receipt in receipts:
        if not isinstance(receipt, dict) or not all(isinstance(v, str) for v in receipt.values()):
            raise FabricError("Invalid acceptance receipt")
        backend = BackendKind(receipt.get("backend", ""))
        status = receipt.get("status")
        if (
            backend in seen
            or backend not in PROVENANCE
            or receipt.get("revision") != revision
            or status not in ("live", "failed", "mocked", "unavailable")
        ):
            raise FabricError("Unexpected, duplicate or stale acceptance receipt")
        seen.add(backend)
        row = rows[backend.value]
        del row["reason"]
        row["status"] = status
        if status == "live":
            phone = backend is BackendKind.PHYSICAL_IOS
            if (
                receipt.get("provenance") != PROVENANCE[backend].value
                or not re.fullmatch("[0-9a-f]{64}", receipt.get("artifact", ""))
                or (phone and receipt.get("evidence") not in ("app-stdio", "app-documents"))
                or (
                    not phone
                    and (
                        receipt.get("evidence") != "revision-frame"
                        or not re.fullmatch("[0-9a-f]{64}", receipt.get("frame_sha256", ""))
                    )
                )
            ):
                raise FabricError("Missing or inconsistent live evidence")
            validate_identity(receipt.get("bundle", ""), revision)
            for key in ("artifact", "provenance", "bundle", "evidence"):
                row[key] = receipt[key]
            if not phone:
                row["frame_sha256"] = receipt["frame_sha256"]
    return rows

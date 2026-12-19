"""Synthetic native boundary for the separate worker process in container CI."""

from __future__ import annotations

import struct
import sys
import zlib
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from simbox.cli import main
from simbox.deploy.probe import probe_host_capabilities
from simbox.native import NativeBootResult, NativeSimulatorClient
from simbox.paths import SimboxPaths

home = Path(sys.argv[1])
home.mkdir(parents=True, exist_ok=True)
caps = replace(probe_host_capabilities(SimboxPaths.resolve(home)), mode="native")
events = home / "events"
events.touch()
running: set[str] = set()


@dataclass(frozen=True)
class FixtureDevice:
    id: str
    name: str
    path: str

    @property
    def state(self) -> str:
        return "Running" if self.name in running else "Stopped"

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "state": self.state}


devices: list[FixtureDevice] = []
for index, name in enumerate(("first", "second"), start=1):
    device_id = f"device-fixture-{name}"
    device_path = home / "devices" / device_id
    device_path.mkdir(parents=True, exist_ok=True)
    (device_path / "sim.env").write_text(
        f"SIMULATOR_UDID=00000000-0000-4000-8000-{index:012d}\n", encoding="utf-8"
    )
    devices.append(FixtureDevice(device_id, name, str(device_path)))


def log(event: str) -> None:
    with events.open("a") as stream:
        stream.write(event + "\n")


class FixtureBootResult(NativeBootResult):
    """Expose the device to the browser only after the worker checks readiness."""

    def require_ready(self) -> None:
        super().require_ready()
        running.add(self.device)
        log("boot " + self.device)


def boot(name: str, *, gpu: str) -> NativeBootResult:
    return FixtureBootResult(device=name, elapsed_seconds=0.1, reached_home=True, state="Running")


def frame(name: str, path: Path, *, timeout: float) -> Path:
    if name not in running:
        raise ValueError

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    color = bytes([events.stat().st_size % 256, 110, 230])
    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 120, 240, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress((b"\0" + color * 120) * 240))
        + chunk(b"IEND", b"")
    )
    log("frame " + name)
    return path


with (
    patch("simbox.deploy.onboarding.probe_host_capabilities", return_value=caps),
    patch(
        "simbox.deploy.onboarding.get_x86sim_status",
        return_value=SimpleNamespace(installed=True, tag="fixture", source="fixture"),
    ),
    patch.object(
        NativeSimulatorClient,
        "status",
        return_value=SimpleNamespace(
            ready=True, checks=[], missing_assets=[], can_boot_now=True, boot_blockers=[]
        ),
    ),
    patch.object(NativeSimulatorClient, "list_runtimes", return_value=[]),
    patch.object(NativeSimulatorClient, "list_devices", return_value=devices),
    patch.object(NativeSimulatorClient, "start_device", side_effect=boot),
    patch.object(NativeSimulatorClient, "screenshot", side_effect=frame),
    patch.object(
        NativeSimulatorClient,
        "_run",
        side_effect=lambda args, **kw: (log(" ".join(args)), SimpleNamespace(stdout=""))[1],
    ),
):
    sys.exit(main(["serve", "worker", *sys.argv[2:]]))

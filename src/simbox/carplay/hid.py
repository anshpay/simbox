"""Linux CarPlay HID: create the car digitizer, then tap display 2.

x86Sim reads line commands from the device ``simhid.sock``. A phone tap uses
target ``0x32``. CarPlay uses target ``1``, and that service exists only after
dynamic-service operation 7 with the digitizer flag set. Sending a digitizer
event to an unregistered target aborts backboardd, so the first tap creates
the service before the down/up pair.
"""

from __future__ import annotations

import os
import socket
import struct
import time
from pathlib import Path

from simbox.carplay.linux import IOS27_HEIGHT, IOS27_WIDTH, load_inputs
from simbox.errors import CarPlayError

CARPLAY_HID_TARGET = 1
_CREATE_CARPLAY_OP = 7
_DIGITIZER_FLAG = 1
_SERVICE_TYPE = 0x7FFF0001
_DIGITIZER_TYPE = 0x0B
_PAYLOAD = 0xA0
_HEAD = 0x20
_HID_TIMEOUT = 5.0
_SERVICE_SETTLE_S = 0.05
_created_sockets: set[str] = set()


def hid_socket_path(data_dir: Path | None = None) -> Path:
    """Return the device simhid.sock, following the x86Sim short-path symlink."""
    override = os.environ.get("SIMBOX_CARPLAY_HID_SOCKET", "").strip()
    if not override:
        override = os.environ.get("SIMHID_SOCKET", "").strip()
    if override:
        path = Path(override)
    else:
        root = data_dir if data_dir is not None else load_inputs().data_dir
        if root is None:
            raise CarPlayError(
                "linux-x86sim cannot tap a CarPlay display",
                hint="set SIMBOX_CARPLAY_DATA so simhid.sock can be found",
            )
        path = root / "simhid.sock"
    if path.is_symlink():
        path = path.resolve()
    return path


def forget_carplay_services() -> None:
    """Drop cached services. A restarted device needs the create message again."""
    _created_sockets.clear()


def create_carplay_service_message() -> bytes:
    """IndigoHIDMessageToCreateCarPlayService: op 7, target 1, digitizer flag."""
    message = bytearray(_HEAD + _PAYLOAD)
    struct.pack_into("<I", message, 0x18, _PAYLOAD)
    message[0x1C] = 1
    struct.pack_into("<I", message, 0x20, _SERVICE_TYPE)
    struct.pack_into("<I", message, 0x30, _CREATE_CARPLAY_OP)
    struct.pack_into("<I", message, 0x40, CARPLAY_HID_TARGET)
    message[0x44] = _DIGITIZER_FLAG
    return bytes(message)


def digitizer_message(
    x: float,
    y: float,
    *,
    down: bool,
    width: int = IOS27_WIDTH,
    height: int = IOS27_HEIGHT,
    timestamp_ns: int | None = None,
) -> bytes:
    """One-finger digitizer down or up on CarPlay target 1. Coordinates are pixels."""
    if width < 1 or height < 1:
        raise CarPlayError("CarPlay tap needs a positive display size")
    nx = x / float(width)
    ny = y / float(height)
    ns = time.time_ns() if timestamp_ns is None else timestamp_ns
    touching = 1 if down else 0
    mask = 3
    message = bytearray(_HEAD + 2 * _PAYLOAD)
    struct.pack_into("<I", message, 0x18, _PAYLOAD)
    message[0x1C] = 2
    _fill_digitizer_payload(
        message,
        0x20,
        ns=ns,
        mask=mask,
        nx=nx,
        ny=ny,
        touching=touching,
        finger=False,
    )
    _fill_digitizer_payload(
        message,
        0xC0,
        ns=ns,
        mask=mask,
        nx=nx,
        ny=ny,
        touching=touching,
        finger=True,
    )
    return bytes(message)


def _fill_digitizer_payload(
    message: bytearray,
    offset: int,
    *,
    ns: int,
    mask: int,
    nx: float,
    ny: float,
    touching: int,
    finger: bool,
) -> None:
    struct.pack_into("<I", message, offset, _DIGITIZER_TYPE)
    struct.pack_into("<Q", message, offset + 4, ns)
    struct.pack_into("<I", message, offset + 0x10, 0x00400002)
    struct.pack_into("<I", message, offset + 0x14, 1)
    struct.pack_into("<I", message, offset + 0x18, mask)
    struct.pack_into("<d", message, offset + 0x1C, nx)
    struct.pack_into("<d", message, offset + 0x24, ny)
    struct.pack_into("<I", message, offset + 0x44, touching)
    struct.pack_into("<I", message, offset + 0x48, touching)
    struct.pack_into("<I", message, offset + 0x4C, CARPLAY_HID_TARGET)
    struct.pack_into("<I", message, offset + 0x50, 1)
    struct.pack_into("<I", message, offset + 0x54, 2)
    struct.pack_into("<H", message, offset + 0x90, 0x1FF)
    if finger:
        struct.pack_into("<I", message, offset + 0x10, 1)
        struct.pack_into("<I", message, offset + 0x14, 2)
        struct.pack_into("<d", message, offset + 0x3C, 90.0)
        struct.pack_into("<d", message, offset + 0x58, 1.5)
        struct.pack_into("<d", message, offset + 0x60, 1.5)
        struct.pack_into("<d", message, offset + 0x68, 0.0)
        struct.pack_into("<d", message, offset + 0x70, 4.6)
        struct.pack_into("<d", message, offset + 0x78, 3.8)


def raw_command(message: bytes) -> str:
    """x86Sim ``raw`` takes the Indigo bytes from offset 0x18."""
    if len(message) < 0x20:
        raise CarPlayError("CarPlay HID message is truncated")
    return "raw " + message[0x18:].hex()


def tap_linux_carplay(x: float, y: float, *, data_dir: Path | None = None) -> None:
    """Create the CarPlay digitizer on first tap, then send down and up."""
    if not (0.0 <= x <= float(IOS27_WIDTH) and 0.0 <= y <= float(IOS27_HEIGHT)):
        raise CarPlayError(
            "linux-x86sim cannot tap a CarPlay display",
            hint=f"tap coordinates must be inside {IOS27_WIDTH}x{IOS27_HEIGHT}",
        )
    sock_path = hid_socket_path(data_dir)
    if not sock_path.exists():
        raise CarPlayError(
            "linux-x86sim cannot tap a CarPlay display",
            hint=f"simhid.sock is missing at {sock_path}",
        )
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(_HID_TIMEOUT)
            sock.connect(str(sock_path))
            _require_hid_ready(sock)
            key = str(sock_path)
            if key not in _created_sockets:
                _send_line(sock, raw_command(create_carplay_service_message()))
                time.sleep(_SERVICE_SETTLE_S)
                _created_sockets.add(key)
            _send_line(sock, raw_command(digitizer_message(x, y, down=True)))
            _send_line(sock, raw_command(digitizer_message(x, y, down=False)))
    except CarPlayError:
        raise
    except OSError as exc:
        raise CarPlayError(
            "linux-x86sim cannot tap a CarPlay display",
            hint=f"simhid.sock failed: {exc}",
        ) from exc


def _require_hid_ready(sock: socket.socket) -> None:
    _send_line(sock, "ping")
    reply = _read_line(sock)
    if reply != "pong hid=1":
        raise CarPlayError(
            "linux-x86sim cannot tap a CarPlay display",
            hint=f"SimulatorHID is not ready: {reply or 'no ping reply'}",
        )


def _send_line(sock: socket.socket, line: str) -> None:
    sock.sendall((line + "\n").encode("ascii"))


def _read_line(sock: socket.socket) -> str:
    chunks = bytearray()
    while b"\n" not in chunks:
        piece = sock.recv(64)
        if not piece:
            break
        chunks.extend(piece)
        if len(chunks) > 128:
            break
    return chunks.decode("ascii", errors="replace").strip()

"""Single-case Linux replay over an operator-provisioned private Unix socket."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import socket
import socketserver
import tempfile
import threading
import time
from pathlib import Path

from simbox.core.fs import read_bounded_regular_bytes
from simbox.errors import FabricError
from simbox.fabric.simstate import load_simstate
from simbox.fabric.state_fork import fork_simstate
from simbox.paths import SimboxPaths

_LIMIT = 1024 * 1024
_FIELD = "Documents/value"


def _check_endpoint(endpoint: Path) -> None:
    owner = endpoint.parent.stat()
    if owner.st_uid != os.geteuid() or owner.st_mode & 0o077:
        raise FabricError("Replay requires an owner-only socket directory")


def _receive(sock: socket.socket, size: int) -> bytes:
    deadline = time.monotonic() + 5
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError
        data.extend(chunk)
    return bytes(data)


class _Request(socketserver.BaseRequestHandler):
    server: PrivateReplay

    def handle(self) -> None:
        try:
            request = _receive(self.request, 64)
            payload = self.server.resolve(request[:32], request[32:])
            if payload:
                self.request.settimeout(5)
                self.request.sendall(len(payload).to_bytes(4) + payload)
        except OSError:
            return


class PrivateReplay(socketserver.UnixStreamServer):
    """One ephemeral grant. Bind only inside an operator-owned private directory."""

    def __init__(
        self,
        endpoint: Path,
        archive: Path,
        *,
        parent_sha256: str,
        expected: bytes,
        worker_keys: tuple[bytes, ...],
        ttl: int,
    ) -> None:
        if type(ttl) is not int or not 1 <= ttl <= 86400:
            raise FabricError("Replay lifetime must be 1..86400 seconds")
        if not worker_keys or any(len(key) != 32 for key in worker_keys):
            raise FabricError("Provide random 32-byte worker keys")
        _check_endpoint(endpoint)
        data = read_bounded_regular_bytes(archive, _LIMIT)
        if hashlib.sha256(data).hexdigest() != parent_sha256:
            raise FabricError("Replay parent SHA-256 mismatch")
        self._payload = secrets.token_bytes(32) + hashlib.sha256(expected).digest() + data
        self.reference = hashlib.sha256(self._payload).hexdigest()
        self._workers = {hashlib.sha256(key).digest() for key in worker_keys}
        self._expires = time.clock_gettime(time.CLOCK_BOOTTIME) + ttl
        self._revoked = threading.Event()
        super().__init__(str(endpoint), _Request)

    def revoke(self) -> None:
        """Deny future resolutions. Previously delivered forks remain local."""
        self._revoked.set()

    def resolve(self, reference: bytes, key: bytes) -> bytes:
        if (
            reference.hex() != self.reference
            or hashlib.sha256(key).digest() not in self._workers
            or time.clock_gettime(time.CLOCK_BOOTTIME) >= self._expires
            or self._revoked.is_set()
        ):
            return b""
        return self._payload


def replay_private(
    paths: SimboxPaths, reference: str, *, endpoint: Path, worker_key: bytes
) -> dict[str, str | bool]:
    """Use trusted worker configuration, never an address supplied by a link."""
    if not re.fullmatch("[0-9a-f]{64}", reference) or len(worker_key) != 32:
        raise FabricError("Invalid private replay reference or authorization")
    try:
        _check_endpoint(endpoint)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(str(endpoint))
            sock.sendall(bytes.fromhex(reference) + worker_key)
            size = int.from_bytes(_receive(sock, 4))
            if not 64 < size <= _LIMIT + 64:
                raise FabricError("Invalid replay response size")
            payload = _receive(sock, size)
        if hashlib.sha256(payload).hexdigest() != reference:
            raise FabricError("Private replay SHA-256 mismatch")
        expected = payload[32:64].hex()
        data = payload[64:]
        paths.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=paths.home) as tmp:
            archive = Path(tmp) / "seed.simstate"
            archive.write_bytes(data)
            fixture = load_simstate(archive)
            if f"files/{_FIELD}" not in fixture.member_hashes:
                raise FabricError("Replay assertion input missing")
            fork = fork_simstate(
                paths,
                archive,
                name=secrets.token_hex(16),
                parent_sha256=hashlib.sha256(data).hexdigest(),
            )
        observed = read_bounded_regular_bytes(fork.workspace / "files" / _FIELD, _LIMIT)
    except OSError as exc:
        raise FabricError("Private replay denied or unavailable") from exc
    actual = hashlib.sha256(observed).hexdigest()
    return {
        **fork.to_dict(),
        "assertion": _FIELD,
        "expected_sha256": expected,
        "observed_sha256": actual,
        "passed": actual == expected,
    }

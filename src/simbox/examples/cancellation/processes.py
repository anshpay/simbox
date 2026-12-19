"""Private, bounded exchanges with the three local fixture clients."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from simbox.examples.cancellation.backend import Session

# Use the controller's package tree in both source and isolated wheel runs.
BOOT = """import sys
sys.path.insert(0, sys.argv[1])
from simbox.examples.cancellation.participant import participate
participate(sys.argv[2])
"""


@dataclass
class Participant:
    process: subprocess.Popen[bytes]
    channel: socket.socket
    cursor: int = 0

    def exchange(self, action: str, session: Session | None = None) -> int:
        request = [action, session.port, session.access] if session else [action]
        self.channel.sendall(json.dumps(request).encode())
        reply = json.loads(self.channel.recv(256))
        if reply[0] != self.process.pid or type(reply[1]) is not int:
            raise ValueError("unexpected participant response")
        return int(reply[1])

    def finish(self) -> None:
        try:
            if self.process.wait(timeout=5):
                raise ValueError("participant failed")
        except subprocess.TimeoutExpired as exc:
            raise ValueError("participant did not exit") from exc


@contextmanager
def launch(folder: Path, role: str) -> Iterator[Participant]:
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with parent, child:
        parent.settimeout(10)
        process = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                BOOT,
                str(Path(__file__).resolve().parents[3]),
                role,
            ],
            cwd=folder,
            env={"LC_ALL": "C", "HOME": str(folder), "SIMBOX_HOME": str(folder)},
            stdin=child.fileno(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            child.close()
            participant = Participant(process, parent)
            participant.cursor = participant.exchange("ready")
            yield participant
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

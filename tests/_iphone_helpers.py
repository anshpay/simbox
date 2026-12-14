"""Shared fixtures and helpers for SSH, guest-script, and IphoneBridge tests."""

from __future__ import annotations

import functools
import os
import shlex
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

SAMPLE_UDID = "12345678-1234-1234-1234-1234567890AB"
SAMPLE_UDID_2 = "ABCDEFAB-1234-5678-90AB-CDEFABCDEF12"
_SYSTEM_TOOL_DIRS: tuple[str, ...] = ("/usr/bin", "/bin")


def _resolve_system_tool(name: str) -> str | None:
    """Resolve a standard POSIX tool from fixed system directories, ignoring host PATH."""
    for directory in _SYSTEM_TOOL_DIRS:
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _bash_executable() -> str:
    return _resolve_system_tool("bash") or "/bin/bash"


@functools.lru_cache(maxsize=4)
def _bash_supports_compat32(bash_exe: str) -> bool:
    proc = subprocess.run(
        [bash_exe, "-O", "compat32", "-c", "true"],
        capture_output=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        timeout=15,
        check=False,
    )
    return proc.returncode == 0


def _bash_compat32_argv(*args: str) -> list[str]:
    """Build a Bash argv enabling compat32 only on Bash versions that define it."""
    bash_exe = _bash_executable()
    if _bash_supports_compat32(bash_exe):
        return [bash_exe, "-O", "compat32", *args]
    return [bash_exe, *args]


def _controlled_bash_env(bin_dir: Path | None = None) -> dict[str, str]:
    path_entries = [str(bin_dir)] if bin_dir is not None else []
    path_entries.extend(["/usr/bin", "/bin"])
    env = {
        "PATH": ":".join(path_entries),
        "LC_ALL": "C",
        "SIMBOX_SSHD_ETC_DIR": os.environ.get(
            "SIMBOX_SSHD_ETC_DIR",
            str(Path(tempfile.gettempdir()) / "_isolated_etc_ssh"),
        ),
        "SIMBOX_GUEST_STATE_DIR": os.environ.get(
            "SIMBOX_GUEST_STATE_DIR",
            str(Path(tempfile.gettempdir()) / "_isolated_guest_state"),
        ),
        "SIMBOX_DISABLE_DIRECT_SIMCTL": "1",
    }
    if "HOME" in os.environ:
        env["HOME"] = os.environ["HOME"]
    return env


def _write_python3_wrapper(bin_dir: Path) -> None:
    wrapper = bin_dir / "python3"
    wrapper.write_text(
        f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)


def _completed(
    stdout: str = "", stderr: str = "", returncode: int = 0
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["ssh"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def _completed_bytes(
    stdout: bytes = b"", stderr: bytes = b"", returncode: int = 0
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(
        args=["ssh"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def _minimal_valid_png() -> bytes:
    """Build a valid RFC 2083 1x1 RGB PNG (>= 67 bytes) ending with mandatory IEND chunk."""

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    idat = _chunk(b"IDAT", zlib.compress(b"\x00\x11\x22\x33"))
    iend = _chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + ihdr + idat + iend

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path


class SimboxError(Exception):
    """Base exception for all simbox domain and operational errors."""

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class HostCheckError(SimboxError):
    """Raised when a host environment probe or parser encounters invalid data."""


class DiskSpaceError(SimboxError):
    """Raised when available disk space is below the required threshold."""

    def __init__(
        self,
        message: str,
        *,
        path: Path | None = None,
        required_bytes: int | None = None,
        available_bytes: int | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message, hint=hint)
        self.path = path
        self.required_bytes = required_bytes
        self.available_bytes = available_bytes


class EngineInstallError(SimboxError):
    """Raised when downloading, verifying, extracting, or building reims-vgpu fails."""


class ChecksumMismatchError(EngineInstallError):
    """Raised when a downloaded file's SHA-256 digest does not match expected value."""

    def __init__(
        self,
        message: str,
        *,
        expected: str | None = None,
        actual: str | None = None,
        path: Path | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message, hint=hint)
        self.expected = expected
        self.actual = actual
        self.path = path


class UnsafeArchiveError(EngineInstallError):
    """Raised when an archive contains path traversal, special nodes, or escaping links."""


class ProfileError(SimboxError):
    """Raised when a VM profile name, port configuration, or resource request is invalid."""


class SubprocessError(SimboxError):
    """Raised when an external command fails or times out."""

    def __init__(
        self,
        message: str,
        *,
        cmd: Sequence[str] = (),
        returncode: int | None = None,
        stdout: str = "",
        stderr: str = "",
        hint: str | None = None,
    ) -> None:
        super().__init__(message, hint=hint)
        self.cmd = tuple(cmd)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class QmpError(SimboxError):
    """Raised when QEMU Machine Protocol (QMP) discovery, framing, or commands fail."""


class VmError(SimboxError):
    """Raised when VM lifecycle, validation, state persistence, or snapshot operations fail."""


class SshError(SimboxError):
    """Raised when SSH/SCP configuration, connectivity, or remote commands fail."""


class IphoneBridgeError(SimboxError):
    """Raised when macOS guest iOS Simulator (simctl) bridge operations fail."""


class DriverError(SimboxError):
    """Raised when inspecting, validating, or staging guest driver overlays fails."""

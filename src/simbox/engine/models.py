"""Data models and constants for the reims-vgpu engine backend."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simbox.core.archive import MAX_ARCHIVE_MEMBERS, MAX_ARCHIVE_UNCOMPRESSED_BYTES
from simbox.core.net import (
    ALLOWED_API_HOSTS,
    ALLOWED_DOWNLOAD_HOSTS,
    MAX_ARCHIVE_DOWNLOAD_BYTES,
    MAX_CHECKSUMS_BYTES,
    MAX_RELEASES_JSON_BYTES,
    USER_AGENT,
)

REIMS_RELEASES_API = "https://api.github.com/repos/steelbrain/reims-vgpu/releases"
REIMS_REPO_URL = "https://github.com/steelbrain/reims-vgpu.git"

MIN_INSTALL_FREE_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB
MAX_REDIRECTS = 5

COMPANION_TOOLS: tuple[str, ...] = ("reims-vgpu-compile", "reims-restore", "reims-util")
BIN_COMPANION_TOOLS: tuple[str, ...] = ("reims-restore", "reims-util")

MAX_SOURCE_PATCH_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_MANIFEST_BYTES = 256 * 1024  # 256 KiB
BINARY_HASH_CHUNK_SIZE = 64 * 1024  # 64 KiB
MAX_BINARY_HASH_BYTES = 512 * 1024 * 1024  # 512 MiB
MAX_TCG_TB_SIZE_MB = 1_048_576
MIN_TCG_TB_2G_RAM_BYTES = 12 * 1024 * 1024 * 1024  # 12 GiB
DEFAULT_TCG_TB_SIZE_MB = 2048

__all__ = [
    "ALLOWED_API_HOSTS",
    "ALLOWED_DOWNLOAD_HOSTS",
    "BINARY_HASH_CHUNK_SIZE",
    "BIN_COMPANION_TOOLS",
    "COMPANION_TOOLS",
    "DEFAULT_TCG_TB_SIZE_MB",
    "MAX_ARCHIVE_DOWNLOAD_BYTES",
    "MAX_ARCHIVE_MEMBERS",
    "MAX_ARCHIVE_UNCOMPRESSED_BYTES",
    "MAX_BINARY_HASH_BYTES",
    "MAX_CHECKSUMS_BYTES",
    "MAX_MANIFEST_BYTES",
    "MAX_REDIRECTS",
    "MAX_RELEASES_JSON_BYTES",
    "MAX_SOURCE_PATCH_FILE_BYTES",
    "MAX_TCG_TB_SIZE_MB",
    "MIN_INSTALL_FREE_BYTES",
    "MIN_TCG_TB_2G_RAM_BYTES",
    "REIMS_RELEASES_API",
    "REIMS_REPO_URL",
    "USER_AGENT",
    "EngineStatus",
    "LibCheckResult",
    "QemuRsPatchResult",
    "ReleaseAsset",
    "ReleaseInfo",
]


def derive_native_cpu(
    qemu_native_march: bool | None,
    rust_native_cpu: bool | None,
) -> bool | None:
    """Derive aggregate native_cpu from component flags without contradicting partial states."""
    if qemu_native_march is True and rust_native_cpu is True:
        return True
    if qemu_native_march is False or rust_native_cpu is False:
        return False
    return None


_derive_native_cpu = derive_native_cpu


@dataclass(frozen=True)
class ReleaseAsset:
    """Downloadable file asset attached to a GitHub release."""

    name: str
    download_url: str
    size: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "download_url": self.download_url,
            "size": self.size,
        }


@dataclass(frozen=True)
class ReleaseInfo:
    """Selected reims-vgpu Linux x86_64 release metadata."""

    tag: str
    version: str
    name: str
    archive_asset: ReleaseAsset
    checksums_asset: ReleaseAsset
    published_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tag": self.tag,
            "version": self.version,
            "name": self.name,
            "published_at": self.published_at,
            "archive_asset": self.archive_asset.to_dict(),
            "checksums_asset": self.checksums_asset.to_dict(),
        }


@dataclass(frozen=True)
class EngineStatus:
    """Current discovered state of the reims-vgpu engine on this host."""

    installed: bool
    version: str | None
    tag: str | None
    source: str | None
    engine_root: Path | None
    reims_ctl: Path | None
    qemu_x86_64: Path | None
    qemu_aarch64: Path | None
    tools: dict[str, Path | None]
    manifest_path: Path | None
    sha256: str | None = None
    installed_at: str | None = None
    tcg_tb_size_mb: int | None = None
    native_cpu: bool | None = None
    qemu_native_march: bool | None = None
    rust_native_cpu: bool | None = None
    qom_cast_debug_disabled: bool | None = None
    io_uring_enabled: bool | None = None
    io_uring_state: str | None = None
    qemu_storage_tuned: bool | None = None
    virtio_io_uring_patched: bool | None = None
    vmapple_iothread_patched: bool | None = None
    legacy_hda_gated: bool | None = None
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        effective_native_cpu = (
            _derive_native_cpu(self.qemu_native_march, self.rust_native_cpu)
            if (self.qemu_native_march is not None or self.rust_native_cpu is not None)
            else self.native_cpu
        )
        return {
            "installed": self.installed,
            "version": self.version,
            "tag": self.tag,
            "source": self.source,
            "engine_root": str(self.engine_root) if self.engine_root else None,
            "reims_ctl": str(self.reims_ctl) if self.reims_ctl else None,
            "qemu_x86_64": str(self.qemu_x86_64) if self.qemu_x86_64 else None,
            "qemu_aarch64": str(self.qemu_aarch64) if self.qemu_aarch64 else None,
            "tools": {name: str(path) if path else None for name, path in self.tools.items()},
            "manifest_path": str(self.manifest_path) if self.manifest_path else None,
            "sha256": self.sha256,
            "installed_at": self.installed_at,
            "tcg_tb_size_mb": self.tcg_tb_size_mb,
            "native_cpu": effective_native_cpu,
            "qemu_native_march": self.qemu_native_march,
            "rust_native_cpu": self.rust_native_cpu,
            "qom_cast_debug_disabled": self.qom_cast_debug_disabled,
            "io_uring_enabled": self.io_uring_enabled,
            "io_uring_state": self.io_uring_state,
            "qemu_storage_tuned": self.qemu_storage_tuned,
            "virtio_io_uring_patched": self.virtio_io_uring_patched,
            "vmapple_iothread_patched": self.vmapple_iothread_patched,
            "legacy_hda_gated": self.legacy_hda_gated,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class LibCheckResult:
    """Result of running `ldd` on a single engine binary."""

    binary_name: str
    binary_path: Path | None
    present: bool
    missing_libs: tuple[str, ...] = ()
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.present and not self.missing_libs and not self.error

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary_name": self.binary_name,
            "binary_path": str(self.binary_path) if self.binary_path else None,
            "present": self.present,
            "ok": self.ok,
            "missing_libs": list(self.missing_libs),
            "error": self.error,
        }


@dataclass(frozen=True)
class QemuRsPatchResult:
    """Result of patching crates/reims-ctl/src/qemu.rs for storage & legacy HDA tuning."""

    patched_text: str
    changed: bool
    qemu_storage_tuned: bool
    virtio_io_uring_patched: bool
    vmapple_iothread_patched: bool
    legacy_hda_gated: bool

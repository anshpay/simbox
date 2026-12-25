"""Host GPU vendor probing, CPU flags, and strict ELF64 trusted libjemalloc detection."""

from __future__ import annotations

import contextlib
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from simbox.core.fs import read_bounded_proc_bytes
from simbox.core.validate import has_control_chars, read_exact_fd

_SYS_PCI_DEVICES_ROOT = Path("/sys/bus/pci/devices")
_PCI_DISPLAY_CLASS_PREFIX = "0x03"
_PCI_VENDOR_MAP: dict[str, str] = {
    "0x10de": "nvidia",
    "0x1002": "amd",
    "0x8086": "intel",
}
_MAX_SYSFS_BYTES = 64
_JEMALLOC_SONAME = "libjemalloc.so.2"
# machine -> (ldconfig ABI tag, ELF e_machine, multiarch directory)
_X86_64 = ("x86-64", 62, "x86_64-linux-gnu")
_AARCH64 = ("aarch64", 183, "aarch64-linux-gnu")
_JEMALLOC_ARCHES = {"x86_64": _X86_64, "amd64": _X86_64, "aarch64": _AARCH64, "arm64": _AARCH64}
_JEMALLOC_LDCONFIG_LEFT_RE = re.compile(r"^\s*([^\s(]+)\s*\(([^)]*)\)\s*$")
_JEMALLOC_LDCONFIG_FALLBACK_PATHS: tuple[Path, ...] = (
    Path("/sbin/ldconfig"),
    Path("/usr/sbin/ldconfig"),
)
_JEMALLOC_FALLBACK_CANDIDATES: tuple[Path, ...] | None = None
_TRUSTED_SYSTEM_LIB_ROOTS: tuple[Path, ...] = (
    Path("/usr/lib"),
    Path("/usr/lib64"),
    Path("/lib"),
    Path("/lib64"),
)


def _read_sysfs(path: Path) -> str:
    raw = read_bounded_proc_bytes(path, _MAX_SYSFS_BYTES)
    return raw.decode("ascii", errors="ignore").strip().lower()


def detect_host_gpu_vendors(
    *,
    pci_root: Path | None = None,
) -> tuple[str, ...]:
    """Detect installed PCI display GPU vendors ('amd', 'intel', 'nvidia') without subprocesses."""
    root = _SYS_PCI_DEVICES_ROOT if pci_root is None else pci_root
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return ()

    vendors: dict[str, None] = {}
    for dev_dir in entries:
        try:
            if not _read_sysfs(dev_dir / "class").startswith(_PCI_DISPLAY_CLASS_PREFIX):
                continue
            vendor = _PCI_VENDOR_MAP.get(_read_sysfs(dev_dir / "vendor"))
        except OSError:
            continue
        if vendor is not None:
            vendors[vendor] = None
    return tuple(vendors)


def _parse_ldconfig_jemalloc_paths(output: str, *, machine: str | None = None) -> list[Path]:
    """Extract native 64-bit libjemalloc.so.2 candidate paths from `ldconfig -p` output."""
    arch = (machine if machine is not None else platform.machine()).strip().lower()
    known = _JEMALLOC_ARCHES.get(arch)
    paths: dict[str, Path] = {}
    for line in output.splitlines():
        if "=>" not in line:
            continue
        left, right = line.split("=>", 1)
        lib_path = right.strip()
        if not lib_path or "/lib32/" in lib_path or "/i386-linux-gnu/" in lib_path:
            continue
        match = _JEMALLOC_LDCONFIG_LEFT_RE.match(left)
        if not match or match[1] != _JEMALLOC_SONAME:
            continue
        abi_tokens = {token.strip().lower() for token in match[2].split(",")}
        if known is None or known[0] in abi_tokens:
            paths[lib_path] = Path(lib_path)
    return list(paths.values())


def _get_jemalloc_fallback_candidates() -> tuple[Path, ...]:
    if _JEMALLOC_FALLBACK_CANDIDATES is not None:
        return _JEMALLOC_FALLBACK_CANDIDATES
    known = _JEMALLOC_ARCHES.get(platform.machine().lower())
    if known is None:
        return ()
    return tuple(
        Path("/usr", directory, _JEMALLOC_SONAME)
        for directory in ("lib64", f"lib/{known[2]}", "lib")
    )


def _is_under(path: Path, root: Path) -> bool:
    """Check the root both as written and with its links resolved."""
    if path.is_relative_to(root):
        return True
    try:
        return path.is_relative_to(root.resolve(strict=False))
    except (OSError, RuntimeError, ValueError):
        return False


def _verify_trusted_shared_lib(candidate: Path, *, trusted_roots: Sequence[Path]) -> Path | None:
    """Verify candidate is a readable native 64-bit ET_DYN ELF under trusted system roots."""
    known = _JEMALLOC_ARCHES.get(platform.machine().lower())
    if known is None or has_control_chars(str(candidate)):
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return None
    if has_control_chars(str(resolved)):
        return None
    if not any(_is_under(resolved, root) for root in trusted_roots):
        return None

    fd = -1
    try:
        fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode) or mode & 0o002:
            return None
        hdr = read_exact_fd(fd, 20)
    except OSError:
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)

    # ELFCLASS64, ELFDATA2LSB, then ET_DYN for the native machine
    if len(hdr) < 20 or hdr[:6] != b"\x7fELF\x02\x01":
        return None
    return resolved if struct.unpack_from("<HH", hdr, 16) == (3, known[1]) else None


def _ldconfig_jemalloc_paths() -> list[Path]:
    ldconfig_bin = shutil.which("ldconfig")
    if ldconfig_bin is None:
        for fallback in _JEMALLOC_LDCONFIG_FALLBACK_PATHS:
            with contextlib.suppress(OSError):
                if fallback.is_file():
                    ldconfig_bin = str(fallback)
                    break
    if ldconfig_bin is None:
        return []
    try:
        proc = subprocess.run(
            [ldconfig_bin, "-p"],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    return _parse_ldconfig_jemalloc_paths(proc.stdout) if proc.returncode == 0 else []


def detect_host_jemalloc() -> Path | None:
    """Probe native 64-bit libjemalloc.so.2 under trusted system library roots on Linux."""
    if not sys.platform.startswith("linux"):
        return None
    if platform.machine().lower() not in _JEMALLOC_ARCHES or not _TRUSTED_SYSTEM_LIB_ROOTS:
        return None
    for find in (_ldconfig_jemalloc_paths, _get_jemalloc_fallback_candidates):
        for candidate in find():
            verified = _verify_trusted_shared_lib(
                candidate, trusted_roots=_TRUSTED_SYSTEM_LIB_ROOTS
            )
            if verified is not None:
                return verified
    return None


def is_jemalloc_preload(value: object) -> bool:
    """Return True if an existing LD_PRELOAD value points strictly to libjemalloc.so*."""
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return True
    if ":" in stripped or len(stripped.split()) > 1:
        return False
    return Path(stripped).name.startswith("libjemalloc.so")

"""Shared library (`ldd` / `ldconfig`) and SPICE OpenSSL compatibility checks."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path

from simbox.engine.models import LibCheckResult
from simbox.paths import (
    SimboxPaths,
    find_engine_tool,
    find_qemu_binary,
    find_reims_ctl,
)

_LDD_MISSING_RE = re.compile(r"^\s*([^\s=>]+)\s*=>\s*not found\b")
_LDCONFIG_LEFT_RE = re.compile(r"^\s*([^\s(]+)\s*\(([^)]*)\)\s*$")
_MACHINE_ABI_QUALIFIER: dict[str, str] = {
    "x86_64": "x86-64",
    "amd64": "x86-64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}
_LDCONFIG_FALLBACK_PATHS: tuple[Path, ...] = (
    Path("/sbin/ldconfig"),
    Path("/usr/sbin/ldconfig"),
)
_SPICE_LIB_CANDIDATES: tuple[Path, ...] = (
    Path("/usr/lib64/libspice-server.so"),
    Path("/usr/lib64/libspice-server.so.1"),
    Path("/usr/lib/x86_64-linux-gnu/libspice-server.so.1"),
    Path("/usr/lib/x86_64-linux-gnu/libspice-server.so"),
    Path("/usr/lib/aarch64-linux-gnu/libspice-server.so.1"),
    Path("/usr/lib/aarch64-linux-gnu/libspice-server.so"),
    Path("/usr/lib/libspice-server.so"),
    Path("/usr/lib/libspice-server.so.1"),
)


def parse_ldd_missing(output: str) -> list[str]:
    """Extract missing shared library sonames (`libfoo.so.X => not found`) from `ldd` output."""
    matches = map(_LDD_MISSING_RE.match, output.splitlines())
    return list(dict.fromkeys(match.group(1) for match in matches if match))


def detect_spice_openssl_mismatch(ldd_output: str) -> bool:
    """Return True if `ldd` output for libspice-server reports missing OpenSSL/transitive libs."""
    return isinstance(ldd_output, str) and bool(parse_ldd_missing(ldd_output))


def _parse_ldconfig_spice_path(output: str, *, machine: str | None = None) -> Path | None:
    """Resolve native 64-bit libspice-server.so path from `ldconfig -p` output."""
    arch = (machine if machine is not None else platform.machine()).strip().lower()
    required_abi = _MACHINE_ABI_QUALIFIER.get(arch)

    for line in output.splitlines():
        left, _, right = line.partition("=>")
        lib_path = right.strip()
        match = _LDCONFIG_LEFT_RE.match(left)
        if not match or not lib_path or "/lib32/" in lib_path or "/i386-linux-gnu/" in lib_path:
            continue
        if not f"{match.group(1)}.".startswith("libspice-server.so."):
            continue
        abi_tokens = {token.strip().lower() for token in match.group(2).split(",")}
        if required_abi is None or required_abi in abi_tokens:
            return Path(lib_path)
    return None


def _ordered_spice_lib_candidates(
    candidates: tuple[Path, ...],
    *,
    machine: str | None = None,
) -> tuple[Path, ...]:
    """Order fallback SPICE library candidates so the host's native multiarch dir goes first."""
    arch = (machine if machine is not None else platform.machine()).strip().lower()
    native = {"amd64": "x86_64", "arm64": "aarch64"}.get(arch, arch)
    if native not in ("x86_64", "aarch64"):
        return candidates

    def _priority(candidate: Path) -> int:
        text = candidate.as_posix()
        if "/usr/lib64/" in text:
            return 0
        if "-linux-gnu/" not in text:
            return 2
        return 1 if f"/{native}-linux-gnu/" in text else 3

    return tuple(sorted(candidates, key=_priority))


def _run_probe(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        env={**os.environ, "LC_ALL": "C"},
        timeout=15,
        check=False,
    )


def _find_spice_library() -> Path | None:
    ldconfig_bin = shutil.which("ldconfig") or next(
        (str(path) for path in _LDCONFIG_FALLBACK_PATHS if os.path.isfile(path)), None
    )
    if ldconfig_bin is not None:
        try:
            proc = _run_probe([ldconfig_bin, "-p"])
        except (OSError, subprocess.TimeoutExpired):
            pass
        else:
            resolved = _parse_ldconfig_spice_path(proc.stdout) if proc.returncode == 0 else None
            if resolved is not None and os.path.isfile(resolved):
                return resolved
    candidates = _ordered_spice_lib_candidates(_SPICE_LIB_CANDIDATES)
    return next((path for path in candidates if os.path.isfile(path)), None)


def should_disable_spice_for_source_build() -> bool:
    """Probe host libspice-server.so with `LC_ALL=C ldd` for missing transitive libraries."""
    ldd_bin = shutil.which("ldd")
    target = _find_spice_library() if ldd_bin is not None else None
    if ldd_bin is None or target is None:
        return False
    try:
        proc = _run_probe([ldd_bin, "--", str(target)])
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and detect_spice_openssl_mismatch(f"{proc.stdout}\n{proc.stderr}")


def _check_binary_libs(name: str, path: Path | None, ldd_bin: str | None) -> LibCheckResult:
    result = LibCheckResult(binary_name=name, binary_path=path, present=path is not None)
    if path is None:
        return result
    if ldd_bin is None:
        return replace(result, error="ldd binary not found in PATH")
    try:
        proc = _run_probe([ldd_bin, "--", str(path)])
    except (OSError, subprocess.TimeoutExpired) as exc:
        return replace(result, error=str(exc))
    combined = f"{proc.stdout}\n{proc.stderr}"
    missing = tuple(parse_ldd_missing(combined))
    # Static executables make ldd exit 1 with "not a dynamic executable" — treat as clean.
    if missing or proc.returncode == 0 or "not a dynamic executable" in combined.lower():
        return replace(result, missing_libs=missing)
    detail = proc.stderr.strip() or proc.stdout.strip() or f"ldd exited with {proc.returncode}"
    return replace(result, error=detail)


def check_engine_libs(paths: SimboxPaths) -> list[LibCheckResult]:
    """Run `ldd` on discovered engine binaries and report any missing shared libraries."""
    targets: list[tuple[str, Path | None]] = [
        ("reims-ctl", find_reims_ctl(paths)),
        ("qemu-system-x86_64", find_qemu_binary("x86_64", paths)),
        ("qemu-system-aarch64", find_qemu_binary("aarch64", paths)),
        ("reims-vgpu-compile", find_engine_tool("reims-vgpu-compile", paths)),
    ]
    ldd_bin = shutil.which("ldd")
    return [_check_binary_libs(name, path, ldd_bin) for name, path in targets]

"""Host-only retained upgrade checks for APKs signed by the same certificate set."""

from __future__ import annotations

import os
import re
import shutil
import stat
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

from simbox.core.subproc import c_locale_env, run_process_group_bounded
from simbox.errors import FabricError, SubprocessError
from simbox.fabric.apk_manifest import inspect_apk_package
from simbox.fabric.artifacts import MAX_ARTIFACT_TOTAL_BYTES
from simbox.paths import SimboxPaths


def _signers(tool: str, apk: Path) -> frozenset[str]:
    try:
        rc, output, _, truncated, err_truncated = run_process_group_bounded(
            [tool, "verify", "--verbose", "--print-certs", str(apk)],
            cwd=None,
            env=c_locale_env(),
            timeout_seconds=60,
            max_stream_bytes=256 * 1024,
        )
    except (OSError, SubprocessError) as exc:
        raise FabricError(f"APK signing evidence unavailable for {apk.name}") from exc
    if rc or truncated or err_truncated:
        raise FabricError(f"APK signature verification failed or incomplete for {apk.name}")

    # Ignore public key fingerprints and source stamps. Require every signer exactly once.
    # Build Tools 37 prefixes the scheme and omits #1 for a single signer.
    output = re.sub(
        r"^V(?:1|2|3\.[012]) Signer(?: #([1-9][0-9]{0,3}))?: ",
        lambda match: f"Signer #{match[1] or '1'} ",
        output,
        flags=re.M,
    )
    counts = re.findall(r"^Number of signers: ([1-9][0-9]{0,3})$", output, re.M)
    entries = re.findall(
        r"^Signer #([1-9][0-9]{0,3}) certificate SHA-256 digest: ([0-9a-fA-F]{64})$", output, re.M
    )
    fingerprints = frozenset(value.lower() for _, value in entries)
    if (
        len(counts) != 1
        or output.count("Number of signers:") != 1
        or len(re.findall(r"^Signer #[^\n]* certificate SHA-256 digest:", output, re.M))
        != len(entries)
        or int(counts[0]) != len(entries)
        or len(fingerprints) != len(entries)
        or {int(index) for index, _ in entries} != set(range(1, len(entries) + 1))
    ):
        raise FabricError(f"Incomplete APK signer evidence for {apk.name}")
    return fingerprints


def _stage(source: Path, target: Path, package: str) -> None:
    # Take a private bounded copy so a later path replacement cannot change the install.
    with open(
        source,
        "rb",
        opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK),
    ) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARTIFACT_TOTAL_BYTES:
            raise FabricError(f"Expected a regular, bounded APK for {target.name}")
        if shutil.disk_usage(target.parent).free < info.st_size:
            raise FabricError("Insufficient space to stage upgrade APK")
        with target.open("xb") as dest:
            remaining = info.st_size
            while remaining:
                chunk = stream.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise FabricError("APK changed while staging")
                dest.write(chunk)
                remaining -= len(chunk)
    with target.open("rb") as staged:
        if inspect_apk_package(staged.fileno()) != package:
            raise FabricError(f"APK package mismatch for {target.name}, expected {package!r}")


@contextmanager
def checked_upgrade_apks(
    baseline: Path, candidate: Path, *others: Path, package: str, apksigner: str = "apksigner"
) -> Iterator[tuple[Path, ...]]:
    """Yield private APKs in input order only after all pass. Install only these paths.

    Supply the retained package ID and put Android Build Tools on PATH or pass
    the apksigner executable. Key rotation and device-specific compatibility
    are outside this same-signer fixture contract.
    """
    tool = shutil.which(apksigner)
    if not tool:
        raise FabricError("APK signing evidence unavailable: install Android Build Tools apksigner")
    with ExitStack() as stack:
        try:
            home = SimboxPaths.resolve().home
            home.mkdir(parents=True, exist_ok=True)
            root = Path(
                stack.enter_context(tempfile.TemporaryDirectory(dir=home, prefix="upgrade-"))
            )
            staged = []
            expected = None
            for index, source in enumerate((baseline, candidate, *others)):
                path = root / f"{index}.apk"
                _stage(source, path, package)
                signers = _signers(tool, path)
                if expected is not None and signers != expected:
                    raise FabricError(
                        f"APK signer mismatch for {path.name}, same signing certificates required"
                    )
                expected = signers
                staged.append(path)
        except OSError as exc:
            raise FabricError(f"Cannot stage upgrade APKs: {exc}") from exc
        yield tuple(staged)

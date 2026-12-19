"""Local leased runner for pinned, prebuilt synthetic regression probes."""

from __future__ import annotations

import logging
import math
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from simbox.core.fs import atomic_write_bytes, read_bounded_regular_bytes
from simbox.errors import FabricError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.interop import SimlockLease, acquire_simlock_lease, release_simlock_lease
from simbox.fabric.mesh_protocol import validate_mesh_timeout
from simbox.fabric.regression import Observation, Probe
from simbox.fabric.simstate import SimstateFixture, extract_simstate

_MAX_BUILD_BYTES = 1024 * 1024


def leased_runner(
    store: ArtifactStore,
    worker: str,
    artifacts: Mapping[str, str],
    execute: Callable[[SimlockLease, Probe, bytes, float], Observation],
    *,
    timeout_seconds: float = 30,
) -> Callable[[Probe], Observation]:
    """Create a single-search runner for bisect_regression.

    Supply trusted revision -> CAS ID pins independently of the history's raw
    build hashes. Only small file builds are supported. The trusted synchronous
    callback must restore and attest both input pins on every attempt, honor
    the absolute monotonic deadline and reap any subprocess before returning.
    Local filesystem calls are cooperative. Cleanup has a separate 1s lock budget.
    """
    budget = validate_mesh_timeout(timeout_seconds)
    pins = dict(artifacts)
    deadline = time.monotonic() + budget

    def run(probe: Probe) -> Observation:
        unavailable = Observation(probe, "unavailable")
        artifact = pins.get(probe.revision)
        remaining = deadline - time.monotonic()
        # Simlock requires at least one second. Never round up the work budget.
        if artifact is None or remaining < 1:
            return unavailable
        try:
            lease = acquire_simlock_lease(
                store.paths,
                worker,
                owner=uuid4().hex,
                prefer_builtin=True,
                timeout_seconds=remaining,
                ttl_seconds=math.ceil(budget) + 5,
            )
        except (FabricError, OSError):
            return unavailable
        try:
            if time.monotonic() >= deadline:
                return unavailable
            data = read_bounded_regular_bytes(
                store.payload_path(artifact), _MAX_BUILD_BYTES, follow_symlinks=False
            )
            if sha256(data).hexdigest() != probe.build_sha256:
                return unavailable
            manifest = store.verified_manifest(artifact)
            if (
                manifest.kind != "file"
                or manifest.root_type != "file"
                or len(manifest.entries) != 1
                or manifest.entries[0].sha256 != probe.build_sha256
                or time.monotonic() >= deadline
            ):
                return unavailable
            observed = execute(lease, probe, data, deadline)
        except (FabricError, OSError, subprocess.SubprocessError):
            return unavailable
        finally:
            try:
                released = release_simlock_lease(
                    store.paths,
                    lease.resource,
                    lease_id=lease.lease_id,
                    owner=lease.owner,
                    prefer_builtin=True,
                    timeout_seconds=1,
                )["released"]
            except (FabricError, OSError):
                released = False
            if not released:
                logging.getLogger(__name__).warning(
                    "Could not confirm regression lease release for revision %s", probe.revision
                )
        if not released or time.monotonic() >= deadline:
            # A discarded verdict must not conceal a change in attested inputs.
            return Observation(observed.inputs, "unavailable")
        return observed

    return run


@dataclass(frozen=True)
class RestoredAttempt:
    lease: SimlockLease
    inputs: Probe
    build: bytes
    assertion: bytes
    state_dir: Path
    fixture: SimstateFixture
    deadline: float


def restored_runner(
    store: ArtifactStore,
    worker: str,
    artifacts: Mapping[str, str],
    execute: Callable[[RestoredAttempt], Observation],
    *,
    checkpoint: Path,
    assertion: bytes,
    timeout_seconds: float = 30,
) -> Callable[[Probe], Observation]:
    """Run trusted synchronous probes against disposable synthetic state.

    Pin the raw .simstate archive (up to 16 MiB) and assertion bytes independently
    in bisect_regression. The callback owns revision attestation and must finish
    all work within the leased_runner deadline. State expires on return.
    """

    def restore(lease: SimlockLease, probe: Probe, build: bytes, deadline: float) -> Observation:
        archive = read_bounded_regular_bytes(checkpoint, 16 * 1024 * 1024)
        actual = replace(
            probe,
            checkpoint_sha256=sha256(archive).hexdigest(),
            assertion_sha256=sha256(assertion).hexdigest(),
        )
        if actual != probe or time.monotonic() >= deadline:
            return Observation(actual, "unavailable")
        # Extract the bytes we hashed even if the source path is replaced.
        with tempfile.TemporaryDirectory(dir=store.paths.home, prefix=".regression-") as tmp:
            source = Path(tmp) / "checkpoint.simstate"
            atomic_write_bytes(source, archive, mode=0o600)
            state = Path(tmp) / "state"
            fixture = extract_simstate(source, state)
            if time.monotonic() >= deadline:
                return Observation(actual, "unavailable")
            return execute(
                RestoredAttempt(lease, actual, build, assertion, state, fixture, deadline)
            )

    return leased_runner(store, worker, artifacts, restore, timeout_seconds=timeout_seconds)

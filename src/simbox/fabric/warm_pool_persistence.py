"""Serialize pool access and atomically persist the locked snapshot."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import stat
from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path

from simbox.core.fs import (
    LockFileTypeError,
    atomic_write_json,
    fsync_dir,
    open_locked,
    read_bounded_regular_bytes,
    unlock_and_close,
)
from simbox.core.validate import strict_json_loads
from simbox.errors import FabricError
from simbox.fabric.models import BackendKind
from simbox.fabric.protocol import utc_now_iso
from simbox.fabric.warm_pool_models import (
    WARM_POOL_SCHEMA_VERSION,
    WarmPoolSnapshot,
    validate_backend,
)
from simbox.paths import SimboxPaths

MAX_WARM_POOL_STATE_BYTES = 2 * 1024 * 1024
WARM_POOL_STATE_FILENAME = "warm_pool.json"
WARM_POOL_LOCK_FILENAME = "warm_pool.lock"


def pool_directory(paths: SimboxPaths) -> Path:
    return paths.home / "fabric"


def warm_pool_state_path(paths: SimboxPaths) -> Path:
    """Return the canonical warm pool state path ``SIMBOX_HOME/fabric/warm_pool.json``."""
    clean_paths = validate_paths(paths)
    return pool_directory(clean_paths) / WARM_POOL_STATE_FILENAME


def warm_pool_lock_path(paths: SimboxPaths) -> Path:
    """Return the canonical warm pool lock path ``SIMBOX_HOME/fabric/warm_pool.lock``."""
    clean_paths = validate_paths(paths)
    return pool_directory(clean_paths) / WARM_POOL_LOCK_FILENAME


def validate_paths(paths: object) -> SimboxPaths:
    if not isinstance(paths, SimboxPaths):
        raise FabricError(f"paths must be a SimboxPaths, got {type(paths).__name__}")
    return paths


def ensure_fabric_dir(fabric_dir: Path) -> None:
    """Create missing directories up to ``fabric_dir`` with private ``0o700`` permissions."""
    if os.path.lexists(fabric_dir) and (fabric_dir.is_symlink() or not fabric_dir.is_dir()):
        raise FabricError(
            f"Fabric state directory path is not a directory: {fabric_dir}",
            hint="Remove the conflicting file/symlink at SIMBOX_HOME/fabric and retry.",
        )
    missing: list[Path] = []
    cur = fabric_dir
    while not cur.exists():
        missing.append(cur)
        next_parent = cur.parent
        if next_parent == cur:
            break
        cur = next_parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
    st = os.lstat(fabric_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise FabricError(
            f"Fabric state directory path is not a directory: {fabric_dir}",
            hint="Remove the conflicting file/symlink at SIMBOX_HOME/fabric and retry.",
        )
    if stat.S_IMODE(st.st_mode) != 0o700:
        os.chmod(fabric_dir, 0o700)


@contextlib.contextmanager
def warm_pool_lock(paths: SimboxPaths) -> Iterator[None]:
    """Acquire an exclusive advisory flock guarding ``warm_pool.json`` mutations."""
    clean_paths = validate_paths(paths)
    fabric_dir = pool_directory(clean_paths)
    lock_path = warm_pool_lock_path(clean_paths)
    try:
        ensure_fabric_dir(fabric_dir)
        fd = open_locked(lock_path, private=True)
    except LockFileTypeError as exc:
        raise FabricError(
            f"Refusing to use non-regular warm pool lock file: {lock_path}",
            hint="Remove the unexpected non-regular lock file and retry.",
        ) from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing to use symlink warm pool lock file: {lock_path}",
                hint="Remove the symlink lock file and retry.",
            ) from exc
        raise FabricError(
            f"Failed to acquire warm pool lock {lock_path}: {exc}",
            hint="Verify permissions on SIMBOX_HOME/fabric.",
        ) from exc

    # Never wrap `yield` inside the setup `except OSError` block above.
    try:
        yield
    finally:
        unlock_and_close(fd)


def load_snapshot_locked(paths: SimboxPaths, *, max_bytes: int) -> WarmPoolSnapshot:
    state_path = warm_pool_state_path(paths)
    if not os.path.lexists(state_path):
        return WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(),
        )
    try:
        raw = read_bounded_regular_bytes(state_path, max_bytes)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing to read symlink warm pool state file: {state_path}",
                hint="Remove the symlink at SIMBOX_HOME/fabric/warm_pool.json and retry.",
            ) from exc
        raise FabricError(
            f"Failed to read warm pool state {state_path}: {exc}",
            hint="Inspect permissions or recreate SIMBOX_HOME/fabric/warm_pool.json.",
        ) from exc
    try:
        parsed = strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FabricError(
            f"Corrupt warm pool state JSON at {state_path}: {exc}",
            hint="Repair or remove SIMBOX_HOME/fabric/warm_pool.json and retry.",
        ) from exc
    if not isinstance(parsed, Mapping):
        raise FabricError(
            f"Warm pool state at {state_path} must be a JSON object",
            hint="Repair or remove SIMBOX_HOME/fabric/warm_pool.json and retry.",
        )
    return WarmPoolSnapshot.from_dict(parsed)


def read_pool_status(
    paths: SimboxPaths,
    *,
    backend: BackendKind | None = None,
    max_bytes: int = MAX_WARM_POOL_STATE_BYTES,
) -> WarmPoolSnapshot:
    clean_paths = validate_paths(paths)
    selected = validate_backend(backend) if backend is not None else None
    with warm_pool_lock(clean_paths):
        snapshot = load_snapshot_locked(clean_paths, max_bytes=max_bytes)
    if selected is None:
        return snapshot
    return replace(
        snapshot, slots=tuple(slot for slot in snapshot.slots if slot.backend is selected)
    )


def save_snapshot_locked(paths: SimboxPaths, snapshot: WarmPoolSnapshot, *, max_bytes: int) -> None:
    fabric_dir = pool_directory(paths)
    ensure_fabric_dir(fabric_dir)
    state_path = warm_pool_state_path(paths)
    if os.path.lexists(state_path) and (state_path.is_symlink() or not state_path.is_file()):
        raise FabricError(
            f"Refusing to overwrite non-regular warm pool state path: {state_path}",
            hint="Remove the conflicting symlink or directory at warm_pool.json and retry.",
        )
    payload = snapshot.to_dict()
    try:
        serialized_bytes = (
            json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise FabricError(
            f"Failed to serialize warm pool state {state_path}: {exc}",
            hint="Verify warm pool slot metadata contains valid JSON values.",
        ) from exc
    if len(serialized_bytes) > max_bytes:
        raise FabricError(
            f"Refusing to persist warm pool state ({len(serialized_bytes)} bytes): "
            f"exceeds maximum allowed size of {max_bytes} bytes",
            hint="Prune stale warm pool slots before persisting additional entries.",
        )
    try:
        atomic_write_json(state_path, payload, mode=0o600)
        fsync_dir(fabric_dir)
    except (OSError, ValueError) as exc:
        raise FabricError(
            f"Failed to persist warm pool state {state_path}: {exc}",
            hint="Verify disk space and permissions on SIMBOX_HOME/fabric.",
        ) from exc

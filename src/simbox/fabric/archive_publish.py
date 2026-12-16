"""No-clobber directory publication for verified state and trace archives."""

from __future__ import annotations

import errno
import os
import secrets
from pathlib import Path

from simbox.core.fs import fsync_dir, remove_path_force, try_rename_noreplace
from simbox.errors import FabricError


def rename_exclusive(source: Path, target: Path) -> None:
    """Fail closed if a concurrent writer owns target or exclusion is unavailable."""
    result = try_rename_noreplace(source, target)
    if result is False:
        raise FileExistsError(errno.EEXIST, "Destination already exists", str(target))
    if result is None:
        raise OSError(errno.ENOTSUP, "Atomic no-replace rename is unsupported", str(target))


def publish_with_backup(stage: Path, dest: Path, *, kind: str, prefix: str) -> None:
    """Fallback when atomic exchange is unavailable. Never remove a newly arrived tree."""
    backup = dest.parent / f"{prefix}{secrets.token_hex(12)}"
    original = dest.lstat()
    try:
        rename_exclusive(dest, backup)
        rename_exclusive(stage, dest)
    except BaseException as exc:
        if os.path.lexists(backup) and os.path.samestat(backup.lstat(), original):
            try:
                rename_exclusive(backup, dest)
                fsync_dir(dest.parent)
            except OSError as restore_exc:
                if not isinstance(exc, Exception):
                    raise exc from restore_exc
                raise FabricError(
                    f"Failed to publish extracted {kind} into {dest}: {exc}; "
                    f"rollback failed ({restore_exc}); previous directory preserved at {backup}"
                ) from exc
        if isinstance(exc, OSError):
            raise FabricError(f"Failed to publish extracted {kind} into {dest}: {exc}") from exc
        raise
    fsync_dir(dest.parent)
    remove_path_force(backup)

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


def path_contains_source(dest: Path, source: Path) -> bool:
    """Return True if ``dest`` is ``source`` or any ancestor directory of ``source``."""
    resolved_src = source.resolve(strict=False)
    resolved_dest = dest.resolve(strict=False)
    if resolved_src.is_relative_to(resolved_dest) or source.absolute().is_relative_to(
        dest.absolute()
    ):
        return True
    try:
        dest_stat = os.stat(dest)
    except OSError:
        return False
    for candidate in (resolved_src, *resolved_src.parents):
        try:
            cand_stat = os.stat(candidate)
        except OSError:
            continue
        if os.path.samestat(dest_stat, cand_stat):
            return True
    return False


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
    if os.path.lexists(backup):
        try:
            backup_stat = backup.lstat()
        except FileNotFoundError:
            return
        if os.path.samestat(backup_stat, original):
            remove_path_force(backup)
        else:
            raise FabricError(
                f"Published extracted {kind} into {dest}, but destination changed concurrently "
                f"before backup; displaced directory preserved at {backup}"
            )

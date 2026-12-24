"""Swap a freshly built folder into place, and put the previous one back if anything fails."""

from __future__ import annotations

import contextlib
import os
import secrets
import tempfile
from collections.abc import Iterator
from pathlib import Path

from simbox.core.fs import (
    atomic_update_symlink,
    fsync_dir,
    remove_path_force,
    try_atomic_dir_exchange,
)
from simbox.errors import SimboxError


def _identity(path: Path) -> tuple[int, int] | None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino


class DirSwap:
    """One pending swap. Folders are told apart by inode, so an interrupt at any point is safe."""

    def __init__(self, stage: Path, error_cls: type[SimboxError]) -> None:
        self.stage = stage
        self._error_cls = error_cls
        self._dest: Path | None = None
        self._link: tuple[Path, Path, Path | None] | None = None

    def activate(self, new: Path, dest: Path) -> None:
        """Move ``new`` (the stage or a folder inside it) to ``dest``, keeping what was there."""
        try:
            self._new, self._new_id = new, _identity(new)
            self._old_id = _identity(dest)
            self._backup = dest.parent / f".{dest.name}.backup-{secrets.token_hex(6)}"
            self._dest = dest
            exchanged = (
                dest.is_dir() and not dest.is_symlink() and try_atomic_dir_exchange(new, dest)
            )
            if not exchanged:
                if self._old_id is not None:
                    os.rename(dest, self._backup)
                os.rename(new, dest)
            fsync_dir(dest.parent)
        except OSError as exc:
            raise self._error_cls(f"Failed to activate {dest}: {exc}") from exc

    def point(self, link: Path, target: Path) -> None:
        """Point the symlink ``link`` at ``target``."""
        try:
            previous = Path(os.readlink(link)) if link.is_symlink() else None
        except OSError as exc:
            raise self._error_cls(f"Failed to read current link {link}: {exc}") from exc
        self._link = (link, target, previous)
        atomic_update_symlink(link, target, error_cls=self._error_cls)

    def _previous_folder(self) -> Path | None:
        if self._old_id is None:
            return None
        for path in (self._backup, self._new):
            if _identity(path) == self._old_id:
                return path
        return None

    def undo(self, cause: BaseException) -> None:
        """Restore the link, then the folder; raise saying where things are if that fails."""
        reason = str(cause) or type(cause).__name__
        if self._link is not None:
            link, target, previous_target = self._link
            try:
                current = Path(os.readlink(link)) if link.is_symlink() else None
                if current == previous_target:
                    pass
                elif previous_target is None and current == target:
                    link.unlink()
                elif previous_target is not None and current in {None, target}:
                    atomic_update_symlink(link, previous_target, error_cls=self._error_cls)
            except (OSError, SimboxError) as exc:
                kept = self._previous_folder()
                note = f"; previous version preserved at {kept}" if kept else ""
                raise self._error_cls(
                    f"{reason}; restoring {link} failed ({exc}), so the active link still points "
                    f"to {target}{note}"
                ) from cause

        dest = self._dest
        if dest is None or _identity(dest) == self._old_id:
            return
        previous = self._previous_folder()
        try:
            if _identity(dest) == self._new_id:
                if previous is not None and try_atomic_dir_exchange(previous, dest):
                    return
                try:
                    os.rename(dest, self._backup if previous == self._new else self._new)
                except OSError:
                    remove_path_force(dest)
            if self._old_id is None:
                return
            if previous is None:
                raise FileNotFoundError("the previous version is no longer there")
            if os.path.lexists(dest):
                raise FileExistsError(f"something else is now at {dest}")
            os.rename(previous, dest)
        except OSError as exc:
            note = f"; it remains preserved at {previous}" if previous else ""
            raise self._error_cls(
                f"{reason}; restoring the previous {dest} failed ({exc}){note}"
            ) from cause

    def cleanup(self) -> None:
        for leftover in (self._backup if self._dest else None, self.stage):
            if leftover is not None:
                with contextlib.suppress(OSError):
                    remove_path_force(leftover)


@contextlib.contextmanager
def dir_swap(parent: Path, *, prefix: str, error_cls: type[SimboxError]) -> Iterator[DirSwap]:
    """Yield a staging folder in ``parent``; an exception in the body undoes the whole swap."""
    try:
        swap = DirSwap(Path(tempfile.mkdtemp(prefix=prefix, dir=parent)), error_cls)
    except OSError as exc:
        raise error_cls(f"Failed to create a staging folder in {parent}: {exc}") from exc
    try:
        yield swap
    except BaseException as exc:
        swap.undo(exc)
        swap.cleanup()
        raise
    swap.cleanup()

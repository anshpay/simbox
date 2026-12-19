"""One offline expenses transfer per private working directory."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

from simbox import get_version
from simbox.core.fs import fsync_dir_strict, try_rename_noreplace
from simbox.errors import SimboxError
from simbox.examples.expenses.handoff import (
    PACKAGE,
    ExpenseIdentity,
    produce_expenses,
    verified_expenses,
)
from simbox.fabric.state_fork import fork_simstate
from simbox.paths import SimboxPaths


def _read(name: str, limit: int = 4096) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    with os.fdopen(os.open(name, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or not 0 < info.st_size <= limit
        ):
            raise ValueError
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError
    return data


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError
    return result


def _identity(name: str) -> ExpenseIdentity:
    fields = json.loads(_read(name).decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(fields, dict) or not isinstance(fields.get("declared_permissions"), list):
        raise ValueError
    fields["declared_permissions"] = tuple(fields["declared_permissions"])
    return ExpenseIdentity(**fields)


def _transfer(produce: bool) -> str | None:
    """Return the digest, or None if atomic no-replace publication is unavailable."""
    home = Path.cwd()
    info = home.stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError
    if _read("version", 256) != (get_version() + "\n").encode():
        raise ValueError
    paths = SimboxPaths(home=home)
    expected = _identity("inventory.json")
    if produce:
        archive = produce_expenses(
            paths,
            observed=_identity("observed.json"),
            expected=expected,
            preferences=_read("expenses.xml"),
            ledger=_read("expenses.json"),
            permission=_read("permission.json"),
        )
        pin = hashlib.sha256(archive).hexdigest()
    else:
        archive = _read("coffee.simstate", 16384)
        pin = _read("approved.sha256", 65).decode("ascii").removesuffix("\n")

    with verified_expenses(paths, archive, expected=expected, expected_sha256=pin) as parent:
        if produce:
            published = try_rename_noreplace(parent, home / "coffee.simstate")
            if published is None:
                return None
            if published is False:
                raise FileExistsError
            fsync_dir_strict(home)
        else:
            # Reserve before any fork effect. Even removing the child cannot reset this slot.
            slot = home / "consumed"
            slot.mkdir(mode=0o700)
            fsync_dir_strict(home)
            fork_simstate(
                SimboxPaths(home=slot),
                parent,
                name="coffee",
                parent_sha256=pin,
                expected_bundle_id=PACKAGE,
                expected_platform="android",
            )
    return pin


def main() -> int:
    if sys.argv[1:] not in (["produce"], ["fork"]):
        sys.stderr.write("Use produce or fork in a private transfer directory.\n")
        return 2
    os.umask(0o077)
    try:
        pin = _transfer(sys.argv[1] == "produce")
    except FileExistsError:
        sys.stderr.write("Destination occupied. Inspect the existing result before cleanup.\n")
        return 1
    except (SimboxError, OSError, ValueError, TypeError, RecursionError):
        sys.stderr.write(
            "Transfer unconfirmed. Inspect output and consumed first. "
            "Check private inputs, version, inventory, digest and disk space.\n"
        )
        return 1
    if pin is None:
        sys.stderr.write("Cannot publish. Use a filesystem supporting atomic no-replace rename.\n")
        return 1
    sys.stdout.write(pin + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

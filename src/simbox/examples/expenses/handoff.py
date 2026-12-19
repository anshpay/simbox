"""Offline, reconstructed Android expenses checkpoint for a reviewed test build."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from simbox.core.fs import open_dir_anchored
from simbox.errors import FabricError
from simbox.fabric.simstate import create_simstate, load_simstate
from simbox.paths import SimboxPaths

PACKAGE = "org.simbox.offlineexpenses.cw1219"
CAMERA = "android.permission.CAMERA"
_LEDGER = b'[{"amount":4.5,"currency":"EUR","description":"coffee","id":"e-coffee"}]'
_DENIED = b'{"android.permission.CAMERA": false}'
_HEADER = b"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>"
_FIELDS = (
    b'<boolean name="initialized" value="true" />',
    b'<string name="last_variant">old</string>',
    b'<boolean name="drop_on_reconnect" value="false" />',
    b'<string name="rows">e-coffee|coffee|4.50|EUR|pending\n'
    b"e-lunch|lunch|12.00|EUR|pending</string>",
    b'<string name="write_id">00000000-0000-4000-8000-000000000000</string>',
)
_WRITE = re.compile(
    rb'<string name="write_id">[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-'
    rb"[89ab][0-9a-f]{3}-[0-9a-f]{12}</string>"
)


@dataclass(frozen=True, slots=True)
class ExpenseIdentity:
    """Local operator assertions for a single signer and reviewed manifest."""

    package: str
    declared_permissions: tuple[str, ...]
    apk_sha256: str
    signer_sha256: str
    source_revision: str
    sdk: int
    abi: str
    image_sha256: str
    service_revision: str


def _state_id(identity: ExpenseIdentity) -> str:
    if type(identity) is not ExpenseIdentity:
        raise FabricError("Expected an expenses build identity")
    if (
        identity.package != PACKAGE
        or identity.declared_permissions != ("android.permission.INTERNET", CAMERA)
        or type(identity.sdk) is not int
        or not 26 <= identity.sdk <= 99
        or identity.abi not in ("x86_64", "arm64-v8a")
        or any(
            type(value) is not str or not re.fullmatch("[0-9a-f]{64}", value)
            for value in (identity.apk_sha256, identity.signer_sha256, identity.image_sha256)
        )
        or any(
            type(value) is not str or not re.fullmatch("[0-9a-f]{40}", value)
            for value in (identity.source_revision, identity.service_revision)
        )
    ):
        raise FabricError("Unsupported expenses build identity or permission declaration")
    descriptor = json.dumps(asdict(identity), sort_keys=True, separators=(",", ":")).encode()
    return (
        "expenses-old-coffee-v1-store-v1-simstate-extract-" + hashlib.sha256(descriptor).hexdigest()
    )


def _check_preferences(raw: bytes) -> None:
    # Match complete literal elements. Never feed arbitrary input to an XML parser.
    data = raw.removeprefix(_HEADER).strip(b" \t\r\n")
    if not data.startswith(b"<map>") or not data.endswith(b"</map>"):
        raise FabricError("Invalid expenses preferences")
    data = _WRITE.sub(_FIELDS[-1], data[5:-6]).strip(b" \t\r\n")
    # Android serializers can escape the one row separator as a numeric LF.
    rows = _FIELDS[3]
    data = data.replace(rows.replace(b"\n", b"&#10;"), rows)
    remaining = set(_FIELDS)
    while remaining:
        field = next((item for item in remaining if data.startswith(item)), None)
        if field is None:
            raise FabricError("Unexpected or missing expenses preference")
        remaining.remove(field)
        data = data[len(field) :].lstrip(b" \t\r\n")
    if data:
        raise FabricError("Extra expenses preferences")


@contextmanager
def _stage(paths: SimboxPaths) -> Iterator[Path]:
    # Caller owns the home exclusively throughout the operation.
    try:
        fd = open_dir_anchored(paths.home, create=False, resolve=False)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise FabricError("Expected a private expenses home")
        finally:
            os.close(fd)
        scratch = tempfile.TemporaryDirectory(dir=paths.home, prefix=".expenses-")
    except (OSError, ValueError):
        raise FabricError("Cannot stage in expenses home") from None
    with scratch as directory:
        yield Path(directory) / "parent.simstate"


def _build(parent: Path, identity: ExpenseIdentity) -> bytes:
    fixture = create_simstate(
        parent,
        name="Reconstructed-expenses",
        bundle_id=PACKAGE,
        platform="android",
        state_id=_state_id(identity),
        created_at="2026-01-01T00:00:00Z",
        files_map={
            "Documents/expenses.xml": _HEADER + b"\n<map>\n" + b"\n".join(_FIELDS) + b"\n</map>\n",
            "Documents/expenses.json": _LEDGER,
            "Documents/permission.json": _DENIED,
        },
    )
    if load_simstate(parent) != fixture:
        raise FabricError("Expenses fixture failed verification")
    return parent.read_bytes()


def produce_expenses(
    paths: SimboxPaths,
    *,
    observed: ExpenseIdentity,
    expected: ExpenseIdentity,
    preferences: bytes,
    ledger: bytes,
    permission: bytes,
) -> bytes:
    """Reconstruct only the approved checkpoint from trusted local observations."""
    if _state_id(observed) != _state_id(expected):
        raise FabricError("Expenses build mismatch")
    if (
        any(
            type(value) is not bytes or len(value) > 4096
            for value in (preferences, ledger, permission)
        )
        or ledger != _LEDGER
        or permission != _DENIED
    ):
        raise FabricError("Unexpected expenses observation")
    _check_preferences(preferences)
    with _stage(paths) as parent:
        return _build(parent, expected)


@contextmanager
def verified_expenses(
    paths: SimboxPaths, archive: bytes, *, expected: ExpenseIdentity, expected_sha256: str
) -> Iterator[Path]:
    """Yield a private ephemeral parent for fork_simstate, with independent pins."""
    if (
        type(archive) is not bytes
        or len(archive) > 16384
        or type(expected_sha256) is not str
        or hashlib.sha256(archive).hexdigest() != expected_sha256
    ):
        raise FabricError("Invalid expenses archive or digest")
    with _stage(paths) as parent:
        # Only a local reconstruction reaches the archive reader, even on a bad pin.
        if _build(parent, expected) != archive:
            raise FabricError("Expenses archive differs from approved reconstruction")
        yield parent

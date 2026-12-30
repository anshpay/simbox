"""What a backend changed on the host for one session, kept until it is undone."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from simbox.carplay.models import SessionRecord
from simbox.core.fs import atomic_write_json, read_bounded_regular_bytes
from simbox.core.validate import strict_json_loads
from simbox.errors import CarPlayError

_MAX_BYTES = 64 * 1024


def _path(session: SessionRecord) -> Path:
    return Path(session.workdir) / "attachment.json"


def has_attachment(session: SessionRecord) -> bool:
    return _path(session).exists()


def read_attachment(session: SessionRecord) -> dict[str, Any] | None:
    if not has_attachment(session):
        return None
    try:
        payload = strict_json_loads(
            read_bounded_regular_bytes(_path(session), _MAX_BYTES).decode("utf-8")
        )
    except ValueError as exc:
        raise CarPlayError(f"CarPlay attachment record is invalid: {_path(session)}") from exc
    if not isinstance(payload, dict):
        raise CarPlayError(f"CarPlay attachment record is invalid: {_path(session)}")
    return payload


def write_attachment(session: SessionRecord, payload: dict[str, Any]) -> None:
    """Record an effect. Callers write this before the effect, so a crash leaves evidence."""
    atomic_write_json(_path(session), payload, mode=0o600)


def clear_attachment(session: SessionRecord) -> None:
    _path(session).unlink(missing_ok=True)

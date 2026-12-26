"""Isolated CarPlay sessions with leases, ports, workdirs, and cleanup."""

from __future__ import annotations

import secrets
import shutil
import socket
import time
from collections.abc import Callable
from pathlib import Path

from simbox.carplay.backends import select_backend
from simbox.carplay.models import SessionRecord
from simbox.carplay.profiles import (
    DEFAULT_APP_ID,
    DEFAULT_DISPLAY_ID,
    get_app_profile,
    get_display_profile,
)
from simbox.core.fs import (
    atomic_write_json,
    open_locked,
    read_bounded_regular_bytes,
    unlock_and_close,
)
from simbox.core.validate import strict_json_loads, validate_safe_segment
from simbox.errors import CarPlayError
from simbox.paths import SimboxPaths

_PORT_START = 18700
_PORT_END = 18899
_MAX_SESSIONS = 32
_INDEX_MAX_BYTES = 256 * 1024
Clock = Callable[[], float]


class SessionManager:
    """Create, look up, and reap CarPlay sessions under SIMBOX_HOME/carplay."""

    def __init__(self, paths: SimboxPaths | None = None, *, clock: Clock | None = None) -> None:
        self.paths = paths or SimboxPaths()
        self.clock = clock or time.time
        self.root = self.paths.home / "carplay"
        self.index_path = self.root / "sessions.json"
        self.lock_path = self.root / "sessions.lock"

    def _locked(self) -> int:
        self.root.mkdir(parents=True, exist_ok=True)
        return open_locked(self.lock_path, private=True)

    def _read_index(self) -> dict[str, SessionRecord]:
        if not self.index_path.is_file():
            return {}
        raw = read_bounded_regular_bytes(self.index_path, _INDEX_MAX_BYTES)
        payload = strict_json_loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise CarPlayError("CarPlay session index is invalid")
        records: dict[str, SessionRecord] = {}
        for key, value in payload.items():
            if not isinstance(value, dict):
                raise CarPlayError("CarPlay session index is invalid")
            records[str(key)] = SessionRecord(**value)
        return records

    def _write_index(self, records: dict[str, SessionRecord]) -> None:
        atomic_write_json(
            self.index_path,
            {key: record.to_dict(include_token=True) for key, record in records.items()},
            mode=0o600,
        )

    def _reap_locked(self, records: dict[str, SessionRecord]) -> dict[str, SessionRecord]:
        now = self.clock()
        live: dict[str, SessionRecord] = {}
        for session_id, record in records.items():
            if record.expires_at > now:
                live[session_id] = record
                continue
            shutil.rmtree(record.workdir, ignore_errors=True)
        return live

    def _allocate_port(self, used: set[int]) -> int:
        for port in range(_PORT_START, _PORT_END + 1):
            if port in used:
                continue
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind(("127.0.0.1", port))
                except OSError:
                    continue
            return port
        raise CarPlayError("No free CarPlay session port in 18700-18899")

    def start(
        self,
        *,
        backend: str = "auto",
        app_id: str = DEFAULT_APP_ID,
        display_id: str = DEFAULT_DISPLAY_ID,
        ttl_seconds: int = 3600,
        udid: str = "",
    ) -> SessionRecord:
        if ttl_seconds <= 0 or ttl_seconds > 86400:
            raise CarPlayError("ttl_seconds must be between 1 and 86400")
        get_app_profile(app_id, self.paths)
        get_display_profile(display_id, self.paths)
        chosen = select_backend(backend)
        lock_fd = self._locked()
        try:
            records = self._reap_locked(self._read_index())
            if len(records) >= _MAX_SESSIONS:
                raise CarPlayError(f"At most {_MAX_SESSIONS} CarPlay sessions can run at once")
            session_id = secrets.token_hex(8)
            workdir = self.root / "sessions" / session_id
            workdir.mkdir(parents=True, exist_ok=False)
            now = self.clock()
            record = SessionRecord(
                session_id=session_id,
                lease_token=secrets.token_hex(16),
                backend=chosen.name,
                app_id=app_id,
                display_id=display_id,
                port=self._allocate_port({item.port for item in records.values()}),
                workdir=str(workdir),
                created_at=now,
                expires_at=now + ttl_seconds,
                udid=udid,
            )
            records[session_id] = record
            self._write_index(records)
            return record
        finally:
            unlock_and_close(lock_fd)

    def get(self, session_id: str, *, lease_token: str) -> SessionRecord:
        if not isinstance(lease_token, str) or not lease_token:
            raise CarPlayError("CarPlay lease token is required")
        clean = validate_safe_segment(session_id, label="session id", error_cls=CarPlayError)
        lock_fd = self._locked()
        try:
            records = self._reap_locked(self._read_index())
            self._write_index(records)
            record = records.get(clean)
        finally:
            unlock_and_close(lock_fd)
        if record is None:
            raise CarPlayError(f"Unknown or expired CarPlay session {session_id!r}")
        if lease_token != record.lease_token:
            raise CarPlayError("CarPlay lease token does not match this session")
        return record

    def list_sessions(self) -> list[SessionRecord]:
        lock_fd = self._locked()
        try:
            records = self._reap_locked(self._read_index())
            self._write_index(records)
            return list(records.values())
        finally:
            unlock_and_close(lock_fd)

    def mark_attached(self, session_id: str) -> SessionRecord:
        lock_fd = self._locked()
        try:
            records = self._reap_locked(self._read_index())
            record = records.get(session_id)
            if record is None:
                raise CarPlayError(f"Unknown or expired CarPlay session {session_id!r}")
            updated = SessionRecord(**{**record.to_dict(include_token=True), "attached": True})
            records[session_id] = updated
            self._write_index(records)
            return updated
        finally:
            unlock_and_close(lock_fd)

    def stop(self, session_id: str, *, lease_token: str) -> None:
        record = self.get(session_id, lease_token=lease_token)
        lock_fd = self._locked()
        try:
            records = self._reap_locked(self._read_index())
            records.pop(record.session_id, None)
            self._write_index(records)
        finally:
            unlock_and_close(lock_fd)
        shutil.rmtree(record.workdir, ignore_errors=True)

    def enable(self, session_id: str, *, lease_token: str) -> SessionRecord:
        record = self.get(session_id, lease_token=lease_token)
        backend = select_backend(record.backend)
        display = get_display_profile(record.display_id, self.paths)
        app = get_app_profile(record.app_id, self.paths)
        backend.enable(record, display, app)
        return self.mark_attached(session_id)

    def capture(self, session_id: str, dest: Path, *, lease_token: str) -> Path:
        record = self.get(session_id, lease_token=lease_token)
        if dest.exists():
            raise CarPlayError(f"Refusing to overwrite screenshot path {dest}")
        try:
            return select_backend(record.backend).capture(record, dest)
        except (CarPlayError, OSError):
            dest.unlink(missing_ok=True)
            raise

    def tap(self, session_id: str, x: float, y: float, *, lease_token: str) -> None:
        record = self.get(session_id, lease_token=lease_token)
        select_backend(record.backend).tap(record, x, y)

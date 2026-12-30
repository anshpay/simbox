"""Isolated CarPlay sessions with leases, ports, workdirs, and cleanup."""

from __future__ import annotations

import errno
import secrets
import shutil
import socket
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from simbox.carplay.attachment import has_attachment
from simbox.carplay.backends import get_backend, select_backend
from simbox.carplay.models import SessionRecord
from simbox.carplay.profiles import (
    DEFAULT_APP_ID,
    DEFAULT_DISPLAY_ID,
    get_app_profile,
    get_display_profile,
)
from simbox.carplay.protocol import CarPlayBackend
from simbox.core.fs import (
    atomic_write_bytes,
    atomic_write_json,
    open_locked,
    read_bounded_regular_bytes,
    unlock_and_close,
)
from simbox.core.validate import strict_json_loads, validate_safe_segment
from simbox.errors import CarPlayError, SimboxError
from simbox.paths import SimboxPaths

_PORT_START = 18700
_PORT_END = 18899
_MAX_SESSIONS = 32
_INDEX_MAX_BYTES = 256 * 1024
Clock = Callable[[], float]


class SessionManager:
    """Create, look up, and reap CarPlay sessions under SIMBOX_HOME/carplay.

    The index lock covers short reads and writes of ``sessions.json``. Each session also has
    a lock that is held across backend calls, so enable, stop, and expiry cannot overlap.
    Take the session lock first.
    """

    def __init__(self, paths: SimboxPaths | None = None, *, clock: Clock | None = None) -> None:
        self.paths = paths or SimboxPaths()
        self.clock = clock or time.time
        self.root = self.paths.home / "carplay"
        self.index_path = self.root / "sessions.json"
        self.lock_path = self.root / "sessions.lock"

    @contextmanager
    def _index(self) -> Iterator[dict[str, SessionRecord]]:
        """Yield the records under the index lock. Callers write changes back themselves."""
        self.root.mkdir(parents=True, exist_ok=True)
        lock_fd = open_locked(self.lock_path, private=True)
        try:
            yield self._read_index()
        finally:
            unlock_and_close(lock_fd)

    def _session_lock_path(self, session_id: str) -> Path:
        return self.root / "locks" / f"{session_id}.lock"

    @contextmanager
    def _session_lock(self, session_id: str, *, blocking: bool = True) -> Iterator[None]:
        path = self._session_lock_path(session_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            lock_fd = open_locked(path, private=True, blocking=blocking)
        except OSError as exc:
            # Ending a session removes its lock file while others may be waiting on it.
            if exc.errno in (errno.ENOENT, errno.ESTALE):
                raise CarPlayError(f"Unknown or expired CarPlay session {session_id!r}") from exc
            raise
        try:
            yield
        finally:
            unlock_and_close(lock_fd)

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

    def _expired(self, record: SessionRecord) -> bool:
        return record.expires_at <= self.clock()

    def _end(self, record: SessionRecord) -> None:
        """Detach the display, then forget the session. The caller holds the session lock.

        A failed detach keeps the record, so the device stays reserved and can be retried.
        """
        if record.attached or has_attachment(record):
            get_backend(record.backend).detach(record)
        with self._index() as records:
            records.pop(record.session_id, None)
            self._write_index(records)
        shutil.rmtree(record.workdir, ignore_errors=True)
        self._session_lock_path(record.session_id).unlink(missing_ok=True)

    def _reap(self) -> dict[str, str]:
        """End expired sessions. Return why any of them could not be detached."""
        with self._index() as records:
            expired = [record for record in records.values() if self._expired(record)]
        failures: dict[str, str] = {}
        for item in expired:
            try:
                with self._session_lock(item.session_id, blocking=False):
                    with self._index() as records:
                        current = records.get(item.session_id)
                    if current is not None:
                        self._end(current)
            except BlockingIOError:
                failures[item.session_id] = "another operation is still using it"
            except SimboxError as exc:
                failures[item.session_id] = exc.hint or exc.message
            except OSError as exc:
                failures[item.session_id] = str(exc)
        return failures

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
        target = chosen.target(udid)
        failures = self._reap()
        with self._index() as records:
            if len(records) >= _MAX_SESSIONS:
                raise CarPlayError(f"At most {_MAX_SESSIONS} CarPlay sessions can run at once")
            for item in records.values():
                if target and (item.backend, item.target) == (chosen.name, target):
                    reason = failures.get(item.session_id)
                    raise CarPlayError(
                        f"CarPlay device {target!r} is already leased by session {item.session_id}",
                        hint=f"That lease expired but could not be detached: {reason}"
                        if reason
                        else "Stop that session first.",
                    )
            port = self._allocate_port({item.port for item in records.values()})
            session_id = secrets.token_hex(8)
            workdir = self.root / "sessions" / session_id
            now = self.clock()
            record = SessionRecord(
                session_id=session_id,
                lease_token=secrets.token_hex(16),
                backend=chosen.name,
                app_id=app_id,
                display_id=display_id,
                port=port,
                workdir=str(workdir),
                created_at=now,
                expires_at=now + ttl_seconds,
                udid=udid,
                target=target,
            )
            records[session_id] = record
            workdir.mkdir(parents=True, exist_ok=False)
            try:
                self._write_index(records)
            except BaseException:
                shutil.rmtree(workdir, ignore_errors=True)
                raise
            return record

    def get(self, session_id: str, *, lease_token: str) -> SessionRecord:
        if not isinstance(lease_token, str) or not lease_token:
            raise CarPlayError("CarPlay lease token is required")
        clean = validate_safe_segment(session_id, label="session id", error_cls=CarPlayError)
        self._reap()
        with self._index() as records:
            record = records.get(clean)
        if record is None or self._expired(record):
            raise CarPlayError(f"Unknown or expired CarPlay session {session_id!r}")
        if lease_token != record.lease_token:
            raise CarPlayError("CarPlay lease token does not match this session")
        return record

    def list_sessions(self) -> list[SessionRecord]:
        self._reap()
        with self._index() as records:
            return [record for record in records.values() if not self._expired(record)]

    @contextmanager
    def _leased(self, session_id: str, lease_token: str) -> Iterator[SessionRecord]:
        """Hold the session lock and yield the record as it stands under that lock."""
        record = self.get(session_id, lease_token=lease_token)
        with self._session_lock(record.session_id):
            yield self.get(session_id, lease_token=lease_token)

    def _backend(self, record: SessionRecord) -> CarPlayBackend:
        """Return the backend if it still points at the device this session leased."""
        backend = get_backend(record.backend)
        target = backend.target(record.udid)
        if target != record.target:
            raise CarPlayError(
                f"CarPlay session {record.session_id} leased device {record.target!r}, "
                f"but {target!r} is configured now",
                hint="Restore the device settings, or stop this session and start another.",
            )
        return backend

    def stop(self, session_id: str, *, lease_token: str) -> None:
        with self._leased(session_id, lease_token) as record:
            self._end(record)

    def enable(self, session_id: str, *, lease_token: str) -> SessionRecord:
        with self._leased(session_id, lease_token) as record:
            backend = self._backend(record)
            display = get_display_profile(record.display_id, self.paths)
            app = get_app_profile(record.app_id, self.paths)
            backend.enable(record, display, app)
            attached = replace(record, attached=True)
            with self._index() as records:
                records[record.session_id] = attached
                self._write_index(records)
            if self._expired(attached):
                self._end(attached)
                raise CarPlayError(
                    f"CarPlay session {session_id!r} expired during enable; "
                    "the display was detached"
                )
            return attached

    def capture(self, session_id: str, dest: Path, *, lease_token: str) -> Path:
        """Capture to dest, and keep the same frame in the workdir for review."""
        with self._leased(session_id, lease_token) as record:
            frame = Path(record.workdir) / "carplay.png"
            in_workdir = dest.resolve() == frame.resolve()
            if dest.exists() and not in_workdir:
                raise CarPlayError(f"Refusing to overwrite screenshot path {dest}")
            backend = self._backend(record)
            try:
                dest.unlink(missing_ok=True)
                written = backend.capture(record, dest)
                if not in_workdir:
                    atomic_write_bytes(frame, written.read_bytes())
                return written
            except (SimboxError, OSError):
                dest.unlink(missing_ok=True)
                raise

    def tap(self, session_id: str, x: float, y: float, *, lease_token: str) -> None:
        with self._leased(session_id, lease_token) as record:
            self._backend(record).tap(record, x, y)

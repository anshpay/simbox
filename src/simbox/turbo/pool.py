"""Warm simulator pools, zero-CPU freeze/thaw lifecycle, and saved snapshots."""

from __future__ import annotations

import contextlib
import errno
import inspect
import json
import logging
import os
import re
import secrets
import signal
import stat
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import simbox.turbo.freeze as _fz
from simbox.core.fs import fsync_dir, fsync_dir_strict
from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError
from simbox.native.client import NativeSimulatorClient
from simbox.native.models import (
    extract_x86sim_uuid,
    resolve_x86sim_device_uuid,
    validate_device_name,
    validate_model_name,
    validate_non_neg_int,
    validate_timeout,
    x86sim_device_claims_uuid,
)
from simbox.paths import atomic_write_json
from simbox.turbo.automation import TurboAutomationMixin
from simbox.turbo.freeze import (
    MAX_FREEZE_STATE_BYTES,
    THAW_INTENT_FALLBACK_DIRNAME,
    CgroupFreezeUncertainError,
    FrozenDeviceRecord,
    defer_sigint,
    freeze_record_fingerprint,
    hash_freeze_record_bytes,
    pid_uuid_binding,
    pidfd_send_signal,
    probe_pid_liveness_independent,
    process_has_exited,
    read_proc_uid_state_and_starttime,
    read_regular_file_bytes_bounded,
    verify_cgroup_frozen_membership,
    verify_pids_uuid_binding,
)

logger = logging.getLogger("simbox.turbo")

_SIGSTOP_RETRIES = 2
_SIGSTOP_RETRY_SECONDS = 0.5
_CANONICAL_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)

# Monkeypatch-sensitive bindings preserved for recovery tests.
_discover_device_pids = _fz.discover_device_pids
_find_dedicated_cgroup_freeze_file = _fz.find_dedicated_cgroup_freeze_file
_open_verified_pidfd = _fz.open_verified_pidfd
_read_bounded_json_file = _fz.read_bounded_json_file
_write_cgroup_freeze_value = _fz.write_cgroup_freeze_value

_DiskState = Literal["match", "absent", "inconclusive"]
_RetireStatus = Literal[
    "unlinked", "fsync_failed", "in_place_confirmed", "in_place_uncertain", "in_place_intact"
]
_JSON_ERRS = (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError)


def _cg_id(rec: FrozenDeviceRecord) -> tuple[int, int] | None:
    if rec.cgroup_dev is not None and rec.cgroup_ino is not None:
        return rec.cgroup_dev, rec.cgroup_ino
    return None


def _to_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _decode_json_obj(raw: bytes) -> dict[str, Any] | None:
    doc = _fz.decode_freeze_json(raw)
    return doc if isinstance(doc, dict) else None


def _write_all(fd: int, data: bytes, short_msg: str) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError(errno.EIO, short_msg)
        view = view[n:]


def _may_exist(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except OSError as exc:
        return exc.errno not in {errno.ENOENT, errno.ENOTDIR}


def _unlink_sync(paths: Sequence[Path], warn: str | None = None) -> None:
    for p in paths:
        try:
            p.unlink(missing_ok=True)
        except OSError as exc:
            if warn:
                logger.warning("Failed to remove %s %s: %s", warn, p, exc)
            continue
        with contextlib.suppress(OSError):
            fsync_dir(p.parent)


def _json_names(freeze_dir: Path, exclude: str = "") -> list[str]:
    with os.scandir(freeze_dir) as entries:
        return sorted(e.name for e in entries if e.name.endswith(".json") and e.name != exclude)


def _check_uuid(val: object, label: str) -> str:
    if not isinstance(val, str) or not _CANONICAL_UUID_RE.match(val.strip()):
        raise IphoneBridgeError(f"Invalid {label} {val!r}; expected canonical UUID")
    return val.strip().lower()


def _atomic_write_intent_file(target: Path, payload: Mapping[str, Any]) -> None:
    """Atomically and durably publish a 0o600 marker JSON file via temp + fsync + replace."""
    data = _to_json_bytes(payload)
    tmp = target.parent / f".simbox-ti-{os.getpid()}-{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _fz.O_NOFOLLOW | _fz.O_CLOEXEC
    fd = -1
    created = replaced = False
    had_existing = _may_exist(target)
    try:
        fd = os.open(tmp, flags, 0o600)
        created = True
        _write_all(fd, data, f"Short write creating thaw marker {tmp}")
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, target)
        created, replaced = False, True
        fsync_dir_strict(target.parent)
    except OSError:
        if replaced and not had_existing:
            with contextlib.suppress(OSError):
                target.unlink(missing_ok=True)
        raise
    finally:
        _fz.close_fds(fd)
        if created:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)


def _write_marker(
    pair: tuple[Path, Path], payload: Mapping[str, Any], err_prefix: str, hint: str
) -> Path:
    primary, fallback = pair
    try:
        _atomic_write_intent_file(primary, payload)
        return primary
    except OSError as first_exc:
        try:
            fallback.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fsync_dir_strict(fallback.parent.parent)
            _atomic_write_intent_file(fallback, payload)
            return fallback
        except OSError as fb_exc:
            raise IphoneBridgeError(
                f"{err_prefix} ({first_exc}; fallback: {fb_exc})", hint=hint
            ) from fb_exc


def _read_intent(path: Path) -> tuple[dict[str, Any] | None, bool]:
    try:
        raw = read_regular_file_bytes_bounded(path, max_bytes=16384)
    except (SimboxError, OSError):
        return None, True
    if raw is None:
        return None, False
    try:
        doc = _decode_json_obj(raw)
    except _JSON_ERRS:
        return None, True
    parsed = _fz.parse_thaw_intent(doc) if doc is not None else None
    return (parsed, False) if parsed is not None else (None, True)


def _has_sibling_copy(fdir: Path, exclude: str, fp: str | None, sha: str | None) -> bool:
    if fp is None and sha is None:
        return False
    try:
        names = _json_names(fdir, exclude)
    except OSError:
        return True
    for name in names:
        try:
            raw = read_regular_file_bytes_bounded(fdir / name, max_bytes=MAX_FREEZE_STATE_BYTES)
        except (SimboxError, OSError):
            return True
        if raw is None:
            continue
        if sha is not None and hash_freeze_record_bytes(raw) == sha:
            return True
        if fp is not None:
            with contextlib.suppress(*_JSON_ERRS):
                doc = _decode_json_obj(raw)
                rec = FrozenDeviceRecord.from_dict(doc) if doc is not None else None
                if rec is not None and freeze_record_fingerprint(rec) == fp:
                    return True
    return False


def _surviving_guards(fdir: Path, dev: str, exclude: str) -> tuple[list[dict[str, Any]], bool]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str | None, str | None]] = set()
    for p in _fz.thaw_intent_paths(fdir, dev):
        parsed, err = _read_intent(p)
        if err:
            return [], True
        if parsed is None:
            continue
        for fp, sha, uid in _fz.thaw_intent_guarded_entries(parsed):
            if (fp, sha) not in seen and _has_sibling_copy(fdir, exclude, fp, sha):
                seen.add((fp, sha))
                out.append({"device_uuid": uid, "record_fingerprint": fp, "record_sha256": sha})
    return out, False


def _clear_intents(fdir: Path, dev: str, intent_path: Path | None = None) -> None:
    paths = list(
        dict.fromkeys(
            ([intent_path] if intent_path else []) + list(_fz.thaw_intent_paths(fdir, dev))
        )
    )
    _unlink_sync(paths, "thaw intent")


def _clear_thaw_intent_if_unneeded(
    freeze_dir: Path,
    clean_dev: str,
    intent_path: Path | None = None,
    *,
    exclude_name: str,
    record_fp: str | None = None,
    record_sha256: str | None = None,
) -> None:
    if (record_fp is not None or record_sha256 is not None) and _has_sibling_copy(
        freeze_dir, exclude_name, record_fp, record_sha256
    ):
        return
    guards, err = _surviving_guards(freeze_dir, clean_dev, exclude_name)
    if not err and not guards:
        _clear_intents(freeze_dir, clean_dev, intent_path)


def _intent_dict(
    dev: str,
    uid: str | None,
    fname: str,
    sha: str,
    fp: str | None,
    retained: list[dict[str, Any]],
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "device": dev,
        "device_uuid": uid,
        "state_filename": fname,
        "record_sha256": sha,
        "started_at": datetime.now(UTC).isoformat(),
    }
    if fp:
        doc["record_fingerprint"] = fp
    if retained:
        doc["retained_records"] = retained
    return doc


def _write_thaw_intent(
    freeze_dir: Path,
    *,
    clean_dev: str,
    state_file: Path,
    record_sha256: str,
    record_fingerprint: str,
    device_uuid: str | None,
) -> Path:
    guards, err = _surviving_guards(freeze_dir, clean_dev, state_file.name)
    if err:
        raise IphoneBridgeError(
            f"Refusing to overwrite unreadable or corrupt thaw intent for {clean_dev!r}",
            hint=f"Inspect thaw-intent markers under {freeze_dir} before retrying.",
        )
    retained = [
        g
        for g in guards
        if (g.get("record_fingerprint"), g.get("record_sha256"))
        != (record_fingerprint, record_sha256)
    ]
    if len(retained) > _fz.MAX_RETAINED_INTENT_GUARDS:
        raise IphoneBridgeError(
            f"Too many surviving guarded freeze copies ({len(retained)}) "
            f"for {clean_dev!r}; resolve stale freeze copies before thawing",
            hint=f"Inspect and remove stale freeze copies under {freeze_dir}.",
        )
    payload = _intent_dict(
        clean_dev, device_uuid, state_file.name, record_sha256, record_fingerprint, retained
    )
    return _write_marker(
        _fz.thaw_intent_paths(freeze_dir, clean_dev),
        payload,
        f"Cannot record thaw intent for {clean_dev!r} before unfreezing",
        f"Ensure {freeze_dir} is writable before thawing {clean_dev!r}.",
    )


def _write_thaw_repair_marker(
    freeze_dir: Path, *, clean_dev: str, state_file: Path, state_dev: int, state_ino: int
) -> Path | None:
    payload: dict[str, Any] = {
        "device": clean_dev,
        "repaired_empty": True,
        "state_filename": state_file.name,
        "state_dev": state_dev,
        "state_ino": state_ino,
        "thawed_at": datetime.now(UTC).isoformat(),
    }
    try:
        return _write_marker(
            _fz.thaw_repair_marker_paths(freeze_dir, clean_dev),
            payload,
            f"Cannot record empty-truncation repair marker for {clean_dev!r}",
            f"Inspect and remove stale freeze state file {state_file} manually.",
        )
    except IphoneBridgeError as exc:
        logger.warning("%s", exc)
        return None


@dataclass
class _ThawIntentIndex:
    names: set[str] = field(default_factory=set)
    fps: set[str] = field(default_factory=set)
    digests: set[str] = field(default_factory=set)
    uncertain: bool = False

    def guards(self, path: Path, rec: FrozenDeviceRecord, raw: bytes | None) -> bool:
        return (
            self.uncertain
            or path.name in self.names
            or f"{rec.device}.json" in self.names
            or (bool(self.fps) and freeze_record_fingerprint(rec) in self.fps)
            or (
                raw is not None
                and bool(self.digests)
                and hash_freeze_record_bytes(raw) in self.digests
            )
        )


def _index_thaw_intents(freeze_dir: Path) -> _ThawIntentIndex:
    """Read primary and fallback guards once per locked snapshot."""
    idx = _ThawIntentIndex()
    dirs = [freeze_dir]
    fb = freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME
    try:
        fb_st = os.lstat(fb)
    except OSError as exc:
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            return _ThawIntentIndex(uncertain=True)
    else:
        if not stat.S_ISDIR(fb_st.st_mode):
            return _ThawIntentIndex(uncertain=True)
        dirs.append(fb)
    for d in dirs:
        try:
            with os.scandir(d) as entries:
                for e in entries:
                    if not (e.name.startswith(".") and e.name.endswith(_fz.THAW_INTENT_SUFFIX)):
                        continue
                    parsed, err = _read_intent(Path(e.path))
                    if err:
                        mapped = _fz.intent_basename_from_filename(e.name)
                        if mapped is None or not os.path.lexists(freeze_dir / mapped):
                            return _ThawIntentIndex(uncertain=True)
                        idx.names.add(mapped)
                    elif parsed is not None:
                        for fp, sha, _ in _fz.thaw_intent_guarded_entries(parsed):
                            if fp is not None:
                                idx.fps.add(fp)
                            if sha is not None:
                                idx.digests.add(sha)
        except OSError as exc:
            if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
                return _ThawIntentIndex(uncertain=True)
    return idx


def _invalidate_freeze_state_file_in_place(
    state_file: Path, clean_dev: str
) -> tuple[
    Literal["tombstone_confirmed", "truncated_confirmed", "uncertain", "intact"],
    OSError | None,
    tuple[int, int] | None,
]:
    fd = -1
    try:
        try:
            fd = os.open(state_file, os.O_WRONLY | _fz.O_NOFOLLOW | _fz.O_NONBLOCK | _fz.O_CLOEXEC)
        except OSError as exc:
            return (
                ("tombstone_confirmed", None, None)
                if exc.errno == errno.ENOENT
                else ("intact", exc, None)
            )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return (
                    "intact",
                    OSError(errno.EINVAL, f"Freeze state file is not a regular file: {state_file}"),
                    None,
                )
            dev_ino = (st.st_dev, st.st_ino)
            os.ftruncate(fd, 0)
        except OSError as exc:
            return "intact", exc, None
        payload = _to_json_bytes(
            {"device": clean_dev, "thawed": True, "thawed_at": datetime.now(UTC).isoformat()}
        )
        try:
            _write_all(fd, payload, f"Short write invalidating {state_file}")
            os.fsync(fd)
            return "tombstone_confirmed", None, dev_ino
        except OSError as write_exc:
            try:
                os.ftruncate(fd, 0)
                os.fsync(fd)
            except OSError as rep_exc:
                logger.warning(
                    "Truncated freeze state file %s after write/sync error (%s), and fallback "
                    "sync also failed (%s); on-disk clearing durability is uncertain",
                    state_file,
                    write_exc,
                    rep_exc,
                )
                return "uncertain", rep_exc, dev_ino
            logger.warning(
                "Durably truncated freeze state file %s after write/sync error (%s); "
                "marker left empty",
                state_file,
                write_exc,
            )
            return "truncated_confirmed", None, dev_ino
    finally:
        _fz.close_fds(fd)


def _finalize_in_place_invalidation(
    freeze_dir: Path,
    clean_dev: str,
    state_file: Path,
    intent_path: Path | None,
    *,
    record_fp: str | None = None,
    record_sha256: str | None = None,
) -> tuple[Literal["confirmed", "uncertain", "intact"], OSError | None]:
    try:
        res: Any = _invalidate_freeze_state_file_in_place(state_file, clean_dev)
    except OSError as exc:
        return "intact", exc
    status, err, dev_ino = res[0], res[1], (res[2] if len(res) > 2 else None)
    confirmed = status in {"tombstone_confirmed", "confirmed"}
    if status == "truncated_confirmed":
        marker = (
            _write_thaw_repair_marker(
                freeze_dir,
                clean_dev=clean_dev,
                state_file=state_file,
                state_dev=dev_ino[0],
                state_ino=dev_ino[1],
            )
            if dev_ino is not None
            else None
        )
        if marker is None:
            return "uncertain", OSError(
                errno.EIO, f"Could not durably record empty-truncation repair for {state_file}"
            )
        confirmed = True
    if confirmed:
        _clear_thaw_intent_if_unneeded(
            freeze_dir,
            clean_dev,
            intent_path,
            exclude_name=state_file.name,
            record_fp=record_fp,
            record_sha256=record_sha256,
        )
        return "confirmed", None
    return ("uncertain", err) if status == "uncertain" else ("intact", err)


@dataclass(frozen=True)
class _Guard:
    fdir: Path
    dev: str
    sf: Path
    intent: Path | None
    fp: str | None = None
    sha: str | None = None

    def clear_if_unneeded(self, exclude: str | None = None) -> None:
        _clear_thaw_intent_if_unneeded(
            self.fdir,
            self.dev,
            self.intent,
            exclude_name=self.sf.name if exclude is None else exclude,
            record_fp=self.fp,
            record_sha256=self.sha,
        )

    def restore_or_clear(self, exclude: str | None = None, drop: bool = True) -> None:
        guards, err = _surviving_guards(
            self.fdir, self.dev, self.sf.name if exclude is None else exclude
        )
        if err:
            return
        key = (self.fp, self.sha) if drop else (None, None)
        others = [g for g in guards if (g.get("record_fingerprint"), g.get("record_sha256")) != key]
        if not others:
            _clear_intents(self.fdir, self.dev, self.intent)
            return
        head_i = next(
            (
                i
                for i, g in enumerate(others)
                if isinstance(g.get("record_sha256"), str) and g["record_sha256"]
            ),
            None,
        )
        if head_i is None:
            return
        head = others[head_i]
        raw_fp = head.get("record_fingerprint")
        pair = _fz.thaw_intent_paths(self.fdir, self.dev)
        payload = _intent_dict(
            self.dev,
            head.get("device_uuid"),
            f"{self.dev}.json",
            head["record_sha256"],
            raw_fp if isinstance(raw_fp, str) and raw_fp else None,
            [g for i, g in enumerate(others) if i != head_i],
        )
        try:
            written = _write_marker(
                pair,
                payload,
                f"Cannot restore prior thaw intent for {self.dev!r}",
                f"Inspect thaw-intent markers under {self.fdir}.",
            )
        except IphoneBridgeError as exc:
            logger.warning("%s; keeping existing thaw-intent guard on disk", exc)
            return
        _unlink_sync([p for p in pair if p != written])

    def retire(
        self, on_intact: Callable[[OSError, OSError | None], None] | None = None
    ) -> tuple[_RetireStatus, OSError | None, OSError | None]:
        try:
            self.sf.unlink(missing_ok=True)
        except OSError as unlink_exc:
            logger.warning("Failed to remove freeze state file %s: %s", self.sf, unlink_exc)
            st, inv_exc = _finalize_in_place_invalidation(
                self.fdir, self.dev, self.sf, self.intent, record_fp=self.fp, record_sha256=self.sha
            )
            # Keep unlink_exc active as __context__ if refreeze raises KeyboardInterrupt.
            if st not in {"confirmed", "uncertain"} and on_intact is not None:
                on_intact(unlink_exc, inv_exc)
            mapped: _RetireStatus = (
                "in_place_confirmed"
                if st == "confirmed"
                else ("in_place_uncertain" if st == "uncertain" else "in_place_intact")
            )
            return mapped, unlink_exc, inv_exc
        try:
            fsync_dir_strict(self.sf.parent)
        except OSError as sync_exc:
            return "fsync_failed", sync_exc, None
        self.clear_if_unneeded()
        return "unlinked", None, None


# ---------------------------------------------------------------------------
# PID verification, signaling, refreeze, and inventory UUID matching
# ---------------------------------------------------------------------------


def _classify_pid(
    pid: int, uid: int, start: int, proc_root: Path | None
) -> tuple[Literal["stopped", "done", "running", "unverifiable"], OSError | None]:
    try:
        info = read_proc_uid_state_and_starttime(pid, proc_root=proc_root, raise_on_io_error=True)
    except OSError as exc:
        return (
            ("done", None)
            if probe_pid_liveness_independent(pid) == "exited"
            else ("unverifiable", exc)
        )
    if info is None:
        return (
            ("done", None)
            if probe_pid_liveness_independent(pid) == "exited"
            else ("unverifiable", None)
        )
    if info[0] != uid or info[2] != start or info[1] in {"Z", "X"}:
        return "done", None
    return ("stopped" if info[1] in {"T", "t"} else "running"), None


def _wait_pids_stopped(
    pids: Sequence[tuple[int, int]],
    dev: str,
    uid: int,
    proc_root: Path | None,
    timeout: float,
    *,
    strict_uuid: str | None = None,
    retry_deadline: float | None = None,
) -> bool:
    strict = strict_uuid is not None
    prefix = f"Refusing pinned freeze for native device {dev!r}: "
    confirmed: set[tuple[int, int]] = set()
    deadline = time.monotonic() + (
        min(_freeze_budget(timeout, retry_deadline), 2.0) if strict else max(0.0, timeout)
    )

    def _check(pid: int, st: int) -> Literal["stopped", "done", "running", "unverifiable"]:
        status, err = _classify_pid(pid, uid, st, proc_root)
        if status != "unverifiable":
            return status
        if strict:
            msg = (
                f"{prefix}could not confirm stopped state for PID {pid} ({err})."
                if err is not None
                else f"{prefix}PID {pid} status/stat unavailable without confirmed exit."
            )
            raise _fz.FreezeIdentityMismatchError(msg) from err
        if err is not None:
            logger.warning(
                "Could not confirm re-frozen stopped state for PID %d (%r): %s", pid, dev, err
            )
        else:
            logger.warning(
                "PID %d (%r) status/stat unavailable during thaw rollback without confirmed exit",
                pid,
                dev,
            )
        return status

    while True:
        pending: list[int] = []
        for pid, st in pids:
            status = _check(pid, st)
            if status == "unverifiable":
                return False
            if status == "done":
                continue
            if status == "stopped":
                confirmed.add((pid, st))
            elif not strict and (pid, st) in confirmed:
                logger.warning(
                    "PID %d for %r resumed concurrently during thaw rollback confirmation", pid, dev
                )
                return False
            else:
                pending.append(pid)
        if not pending:
            if not strict:
                for pid, st in pids:
                    if _check(pid, st) not in {"stopped", "done"}:
                        logger.warning(
                            "PID %d for %r did not remain stopped during final thaw rollback "
                            "confirmation",
                            pid,
                            dev,
                        )
                        return False
            return True
        if time.monotonic() >= deadline:
            if strict:
                raise _fz.FreezeIdentityMismatchError(
                    f"{prefix}PID(s) {pending!r} bound to UUID {strict_uuid!r} did not enter "
                    "stopped state after SIGSTOP."
                )
            logger.warning(
                "PID(s) %r for %r did not reach stopped state within %.2fs during rollback",
                pending,
                dev,
                timeout,
            )
            return False
        time.sleep(min(0.01, _freeze_budget(timeout, retry_deadline)) if strict else 0.01)


def _resume_handle(fd: int) -> None:
    with contextlib.suppress(ProcessLookupError):
        pidfd_send_signal(fd, signal.SIGCONT)


@contextlib.contextmanager
def _pidfd_scope() -> Iterator[list[int]]:
    slot = [-1]
    body_exc: BaseException | None = None
    try:
        yield slot
    except BaseException as exc:
        body_exc = exc
        raise
    finally:
        close_exc = _fz.close_fd_slots(slot)
        if close_exc is not None and body_exc is None:
            raise close_exc


def _refreeze_resumed_pids_best_effort(
    resumed_pids: Sequence[tuple[int, int]],
    *,
    clean_dev: str,
    my_uid: int,
    proc_root: Path | None,
    freeze_dir: Path | None = None,
    wait_stopped_timeout: float = 2.0,
) -> bool:
    """Re-send SIGSTOP to resumed PIDs; return True only when every PID stays stopped or exited."""
    lock = (
        _fz.dir_advisory_lock(freeze_dir, ".freeze.lock")
        if freeze_dir is not None
        else contextlib.nullcontext()
    )
    with lock:
        all_ok = True
        signaled: list[tuple[int, int]] = []
        for r_pid, r_start in resumed_pids:
            with _pidfd_scope() as slot:
                try:
                    with defer_sigint():
                        pfd = _open_verified_pidfd(r_pid, my_uid, r_start, proc_root=proc_root)
                        if pfd is not None:
                            slot[0] = pfd
                    if slot[0] < 0:
                        if _classify_pid(r_pid, my_uid, r_start, proc_root)[0] != "done":
                            all_ok = False
                            logger.warning(
                                "Could not verify PID %d for %r during thaw rollback",
                                r_pid,
                                clean_dev,
                            )
                        continue
                    pidfd_send_signal(slot[0], signal.SIGSTOP)
                    signaled.append((r_pid, r_start))
                except ProcessLookupError:
                    continue
                except OSError as exc:
                    all_ok = False
                    logger.warning(
                        "Failed to re-freeze PID %d for %r after thaw error: %s",
                        r_pid,
                        clean_dev,
                        exc,
                    )
        if not all_ok or not signaled:
            return all_ok
        if freeze_dir is None:
            logger.warning(
                "Refusing to confirm re-freeze for %r without freeze-directory lock serialization",
                clean_dev,
            )
            return False
        return _wait_pids_stopped(signaled, clean_dev, my_uid, proc_root, wait_stopped_timeout)


def _refreeze_after_thaw(
    resumed: Sequence[tuple[int, int]],
    rec: FrozenDeviceRecord,
    sf: Path,
    proc_root: Path | None,
    prior_intent: bool,
) -> bool:
    """Under the thaw lock, cover children forked between SIGCONT and rollback."""
    pending = resumed
    known = dict(rec.pids)
    try:
        for attempt in range(_SIGSTOP_RETRIES + 1):
            if not _refreeze_resumed_pids_best_effort(
                pending,
                clean_dev=rec.device,
                my_uid=os.geteuid(),
                proc_root=proc_root,
                freeze_dir=sf.parent,
            ):
                return False
            found = _discover_device_pids(
                rec.device,
                proc_root=proc_root,
                expected_uuid=rec.device_uuid,
                ps_uuid_bound_pids=known if rec.device_uuid else None,
            )
            kids = _fz.discover_stopped_parent_children(
                pending, proc_root=proc_root, expected_uuid=rec.device_uuid
            )
            pending = sorted((set(kids) | set(found)) - set(known.items()))
            if not pending:
                if attempt and not prior_intent:
                    atomic_write_json(sf, rec.to_dict())
                return True
            if attempt == _SIGSTOP_RETRIES:
                return False
            for pid, ticks in pending:
                info = read_proc_uid_state_and_starttime(
                    pid, proc_root=proc_root, raise_on_io_error=True
                )
                if (
                    pid in known
                    or info is None
                    or info[0] != os.geteuid()
                    or info[2] != ticks
                    or info[1] not in {"R", "S", "D", "I"}
                ):
                    return False
            known.update(pending)
            rec = replace(rec, pids=tuple(known.items()))
            _check_capacity(rec)
            atomic_write_json(sf, replace(rec, thaw_recovery_needed=True).to_dict())
    except (OSError, SimboxError) as exc:
        logger.warning("Could not verify thaw rollback for %r: %s", rec.device, exc)
    return False


def _resume_verified_pid(
    pid: int,
    starttime: int,
    *,
    clean_dev: str,
    my_uid: int,
    proc_root: Path | None,
    maybe_resumed_pids: list[tuple[int, int]],
    on_before_signal: Callable[[], None],
    on_not_resumed: Callable[[], None],
) -> bool:
    """Send SIGCONT to one verified PID; return True if resumed or False if vanished."""
    with _pidfd_scope() as slot:
        try:
            with defer_sigint():
                pfd = _open_verified_pidfd(pid, my_uid, starttime, proc_root=proc_root)
                if pfd is not None:
                    slot[0] = pfd
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to open handle for PID {pid} ({clean_dev!r}): {exc}"
            ) from exc
        if slot[0] < 0:
            return False
        on_before_signal()
        maybe_resumed_pids.append((pid, starttime))
        try:
            pidfd_send_signal(slot[0], signal.SIGCONT)
        except ProcessLookupError:
            maybe_resumed_pids.pop()
            on_not_resumed()
            return False
        except OSError as exc:
            maybe_resumed_pids.pop()
            on_not_resumed()
            raise IphoneBridgeError(f"Failed to resume PID {pid} for {clean_dev!r}: {exc}") from exc
        return True


def _canonical_uuids(doc: Mapping[str, Any] | None) -> frozenset[str]:
    if not isinstance(doc, Mapping):
        return frozenset()
    return frozenset(
        raw.strip().lower()
        for k in ("udid", "uuid", "device_uuid")
        if isinstance((raw := doc.get(k)), str) and _CANONICAL_UUID_RE.match(raw.strip())
    )


def _match_unique_inventory_uuid(devices: Sequence[Any], device_name: str) -> str | None:
    """Return the unique canonical UUID matching ``device_name`` in ``devices``, or ``None``."""
    target = device_name.strip().lower()
    if not target:
        return None
    norm: list[tuple[Any, Mapping[str, Any]]] = []
    hits: list[tuple[Any, Mapping[str, Any]]] = []
    keys = ("name", "device", "device_name", "udid", "uuid", "device_uuid", "id")
    for item in devices:
        raw = item.to_dict() if hasattr(item, "to_dict") else item
        if not isinstance(raw, Mapping):
            continue
        norm.append((item, raw))
        if (
            any(isinstance((v := raw.get(k)), str) and v.strip().lower() == target for k in keys)
            or resolve_x86sim_device_uuid(raw) == target
        ):
            hits.append((item, raw))
    if len(hits) != 1:
        return None
    mi, me = hits[0]
    uid = resolve_x86sim_device_uuid(me)
    if uid is None or any(
        not (oi is mi and oe is me) and x86sim_device_claims_uuid(oe, uid) for oi, oe in norm
    ):
        return None
    return uid


def _freeze_budget(timeout: float, deadline: float | None) -> float:
    if deadline is None:
        return timeout
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise _fz.FreezeIdentityMismatchError("SIGSTOP convergence deadline expired.")
    return min(timeout, rem)


def _check_capacity(rec: FrozenDeviceRecord) -> None:
    largest = replace(rec, device_uuid="0" * 36, thaw_recovery_needed=True)
    if len(json.dumps(largest.to_dict(), indent=2)) + 1 > MAX_FREEZE_STATE_BYTES:
        raise IphoneBridgeError(f"Freeze record for {rec.device!r} exceeds maximum size.")


def _stop_pids(
    pids: Sequence[tuple[int, int]],
    handles: list[tuple[int, int, int]],
    proc_root: Path | None,
    deadline: float | None = None,
) -> None:
    uid = os.geteuid()
    non_delivery = {errno.ESRCH, errno.EPERM, errno.EACCES, errno.EBADF, errno.EINVAL}
    for pid, st in pids:
        with _pidfd_scope() as slot:
            with defer_sigint():
                pfd = _open_verified_pidfd(pid, uid, st, proc_root=proc_root)
                if pfd is not None:
                    slot[0] = pfd
            if slot[0] < 0:
                if deadline is not None and not process_has_exited(pid, proc_root):
                    raise _fz.FreezeIdentityMismatchError(f"Lost identity of late PID {pid}.")
                continue
            info = read_proc_uid_state_and_starttime(
                pid, proc_root=proc_root, raise_on_io_error=True
            )
            if info is not None and info[1] in {"T", "t"}:
                raise _fz.FreezeIdentityMismatchError(
                    f"Refusing to take ownership of already stopped PID {pid}."
                )
            with defer_sigint():
                _freeze_budget(_SIGSTOP_RETRY_SECONDS, deadline)
                pfd = slot[0]
                handles.append((pid, st, pfd))
                slot[0] = -1
                try:
                    pidfd_send_signal(pfd, signal.SIGSTOP)
                except OSError as exc:
                    if isinstance(exc, ProcessLookupError) or exc.errno in non_delivery:
                        slot[0] = handles.pop()[2]
                    if not isinstance(exc, ProcessLookupError):
                        raise


def _read_strict(
    fdir: Path, path: Path, invalid_msg: str, invalid_hint: str
) -> tuple[FrozenDeviceRecord | None, bytes | None, bool]:
    if _fz.is_trusted_repaired_empty_record(fdir, path):
        return None, None, True
    res = _fz.read_strict_freeze_json_with_bytes(path, max_bytes=MAX_FREEZE_STATE_BYTES)
    if res is None:
        return None, None, False
    doc, raw = res
    rec = FrozenDeviceRecord.from_dict(doc)
    if rec is not None:
        return rec, raw, False
    if _fz.is_thawed_tombstone(doc, expected_filename=path.name):
        return None, None, True
    raise IphoneBridgeError(invalid_msg, hint=invalid_hint)


def _write_rec_cgroup(
    rec: FrozenDeviceRecord,
    cg_path: str,
    val: str,
    cg_root: Path | None,
    wait_timeout: float | None = None,
) -> tuple[int, int]:
    kw: dict[str, Any] = {
        "device_name": rec.device,
        "cgroup_root": cg_root,
        "expected_identity": _cg_id(rec),
    }
    if wait_timeout is not None:
        kw["wait_frozen_timeout"] = wait_timeout
    return _write_cgroup_freeze_value(Path(cg_path), val, **kw)


def _valid_int(val: object, lo: int, hi: int) -> int | None:
    return val if not isinstance(val, bool) and isinstance(val, int) and lo <= val <= hi else None


# ---------------------------------------------------------------------------
# TurboPoolMixin
# ---------------------------------------------------------------------------


class TurboPoolMixin(TurboAutomationMixin):
    """Warm simulator pool, zero-CPU freeze/thaw, and saved snapshot methods."""

    last_thaw_left_running: bool = False

    def _pool_json(self, sub: str, args: Sequence[str], *, timeout: float) -> dict[str, Any]:
        return self._run_json(["pool", sub, *args, "--json"], label=f"pool {sub}", timeout=timeout)

    @staticmethod
    def _ttl(ttl: int) -> str:
        return str(
            _fz.validate_int_range(
                ttl,
                label="ttl",
                min_value=10,
                max_value=86_400,
                error_message="Pool lease --ttl must be >= 10 seconds",
            )
        )

    def pool_status(self, *, pool: str = "pool", timeout: float = 30.0) -> dict[str, Any]:
        return self._pool_json(
            "status", ["--pool", _fz.validate_safe_name(pool, "pool name")], timeout=timeout
        )

    def pool_up(
        self,
        count: int,
        *,
        pool: str = "pool",
        model: str | None = None,
        preset: str | None = None,
        from_saved: str | None = None,
        watch: bool = False,
        watch_model: str | None = None,
        reserve_mb: int | None = None,
        force: bool = False,
        timeout: float = 600.0,
    ) -> dict[str, Any]:
        clean_pool = _fz.validate_safe_name(pool, "pool name")
        n = _fz.validate_int_range(
            count,
            label="count",
            max_value=32,
            error_message="Pool count must be >= 1",
            cls=IphoneBridgeError,
        )
        args = [str(n), "--pool", clean_pool]
        if model is not None:
            args += ["--model", validate_model_name(model)]
        if preset is not None:
            args += [
                "--preset",
                _fz.validate_choice(preset, _fz.VALID_POOL_PRESETS, "Invalid pool preset"),
            ]
        if from_saved is not None:
            args += ["--from", _fz.validate_safe_name(from_saved, "saved state name")]
        if watch_model is not None:
            args += ["--watch-model", validate_model_name(watch_model)]
        elif watch:
            args.append("--watch")
        if reserve_mb is not None:
            args += [
                "--reserve-mb",
                str(validate_non_neg_int(reserve_mb, label="reserve_mb", max_value=1_048_576)),
            ]
        if force:
            args.append("--force")
        return self._pool_json("up", args, timeout=timeout)

    def pool_take(
        self,
        *,
        pool: str = "pool",
        ttl: int = 1800,
        reset: str = "apps",
        wait: int = 0,
        paired_watch: bool = False,
        priority: str = "normal",
        holder: str | None = None,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        clean_pool = _fz.validate_safe_name(pool, "pool name")
        clean_ttl = self._ttl(ttl)
        _fz.validate_choice(reset, _fz.VALID_RESET_MODES, "Invalid pool reset mode")
        _fz.validate_choice(priority, _fz.VALID_PRIORITIES, "Invalid pool priority")
        clean_wait = validate_non_neg_int(wait, label="wait", max_value=3600)
        clean_to = validate_timeout(timeout)
        args = ["--pool", clean_pool, "--ttl", clean_ttl, "--reset", reset, "--priority", priority]
        if clean_wait > 0:
            args += ["--wait", str(clean_wait)]
        if paired_watch:
            args.append("--paired-watch")
        if holder is not None:
            args += ["--holder", _fz.validate_non_flag_text(holder, "holder")]
        return self._pool_json("take", args, timeout=max(clean_to, float(clean_wait) + 30.0))

    def pool_release(
        self, device: str, *, pool: str = "pool", reset: str | None = None, timeout: float = 60.0
    ) -> dict[str, Any]:
        args = [validate_device_name(device), "--pool", _fz.validate_safe_name(pool, "pool name")]
        if reset is not None:
            args += [
                "--reset",
                _fz.validate_choice(reset, _fz.VALID_RESET_MODES, "Invalid pool reset mode"),
            ]
        return self._pool_json("release", args, timeout=timeout)

    def pool_renew(
        self, device: str, *, pool: str = "pool", ttl: int = 1800, timeout: float = 30.0
    ) -> dict[str, Any]:
        dev = validate_device_name(device)
        clean_pool = _fz.validate_safe_name(pool, "pool name")
        return self._pool_json(
            "renew", [dev, "--pool", clean_pool, "--ttl", self._ttl(ttl)], timeout=timeout
        )

    def pool_down(
        self,
        *,
        pool: str = "pool",
        delete: bool = False,
        force: bool = False,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        args = ["--pool", _fz.validate_safe_name(pool, "pool name")]
        args += [f for cond, f in ((delete, "--delete"), (force, "--force")) if cond]
        return self._pool_json("down", args, timeout=timeout)

    def pool_ksm(self, mode: str | None = None, *, timeout: float = 30.0) -> dict[str, Any]:
        args = (
            [_fz.validate_choice(mode, _fz.VALID_KSM_MODES, "Invalid KSM mode")]
            if mode is not None
            else []
        )
        return self._pool_json("ksm", args, timeout=timeout)

    # --- Tier 1: Paused Cgroup / SIGSTOP Freeze & Instant (<300ms) Thaw ---

    def _probe_device_uuid(self, device_name: str, *, timeout: float) -> str | None:
        try:
            list_fn = getattr(self, "list_devices", None)
            if not callable(list_fn):
                list_fn = self._list_devices_fn
            if list_fn is not None:
                try:
                    inspect.signature(list_fn).bind(timeout=timeout)
                except (TypeError, ValueError):
                    devices = list_fn()
                else:
                    devices = list_fn(timeout=timeout)
            else:
                devices = NativeSimulatorClient(
                    binary_path=self._binary_override,
                    paths=self._paths,
                    env_overrides=self._env_overrides,
                ).list_devices(timeout=timeout)
        except (SimboxError, OSError):
            return None
        if not isinstance(devices, Sequence) or isinstance(devices, (str, bytes)):
            return None
        return _match_unique_inventory_uuid(devices, device_name)

    def _ps_hints(
        self,
        dev: str,
        timeout: float,
        exp_uuid: str | None,
        proc_root: Path | None,
        deadline: float | None = None,
    ) -> tuple[list[int], frozenset[str], dict[int, int]]:
        ps_pids: list[int] = []
        ps_uuids: frozenset[str] = frozenset()
        bound: dict[int, int] = {}
        pre_starts = (
            _fz.snapshot_proc_starttimes(proc_root=proc_root, uid=os.geteuid())
            if exp_uuid is not None
            else {}
        )
        try:
            ps_doc = self.ps(dev, timeout=_freeze_budget(timeout, deadline))
            ps_uuids = _canonical_uuids(ps_doc)
            rep_ok = exp_uuid is not None and ps_uuids == frozenset({exp_uuid})
            raw_procs = ps_doc.get("processes") or ps_doc.get("procs") or []
            if isinstance(raw_procs, list):
                for ent in raw_procs:
                    if not isinstance(ent, dict):
                        continue
                    euids = _canonical_uuids(ent)
                    if exp_uuid is not None and euids and euids != frozenset({exp_uuid}):
                        raise _fz.FreezeIdentityMismatchError(
                            f"Refusing to freeze native device {dev!r}: process entry "
                            f"claimed UUID(s) {sorted(euids)!r} (expected {exp_uuid!r})."
                        )
                    ebound = exp_uuid is not None and (
                        euids == frozenset({exp_uuid}) or (not euids and rep_ok)
                    )
                    est = _valid_int(ent.get("starttime"), 1, _fz.MAX_STARTTIME_TICKS)
                    for k in ("linux_pid", "host_pid"):
                        val = _valid_int(ent.get(k), 2, _fz.MAX_LINUX_PID)
                        if val is not None:
                            ps_pids.append(val)
                            if ebound:
                                if est is not None and (
                                    val not in pre_starts or pre_starts[val] == est
                                ):
                                    bound[val] = est
                                elif est is None and val in pre_starts:
                                    bound[val] = pre_starts[val]
        except _fz.FreezeIdentityMismatchError:
            raise
        except SimboxError:
            pass
        if exp_uuid is not None and ps_uuids and ps_uuids != frozenset({exp_uuid}):
            raise _fz.FreezeIdentityMismatchError(
                f"Refusing to freeze native device {dev!r}: process report claimed UUID(s) "
                f"{sorted(ps_uuids)!r} (expected {exp_uuid!r})."
            )
        return ps_pids, ps_uuids, bound

    def _verify_pinned_freeze_membership(
        self,
        *,
        clean_dev: str,
        clean_expected_uuid: str,
        clean_timeout: float,
        record: FrozenDeviceRecord,
        cg_file: Path | None,
        pre_ps_uuid_bound_pids: Mapping[int, int],
        proc_root: Path | None,
        cgroup_root: Path | None,
        retry_deadline: float | None = None,
    ) -> list[tuple[int, int]]:
        uid = os.geteuid()
        frozen_set = frozenset(record.pids)
        rec_pids = {p for p, _ in record.pids}
        pfx = f"Refusing pinned freeze for native device {clean_dev!r}: "

        if record.method == "sigstop":
            _wait_pids_stopped(
                record.pids,
                clean_dev,
                uid,
                proc_root,
                clean_timeout,
                strict_uuid=clean_expected_uuid,
                retry_deadline=retry_deadline,
            )
        post_ps, _, post_bound = self._ps_hints(
            clean_dev,
            _freeze_budget(clean_timeout, retry_deadline),
            clean_expected_uuid,
            proc_root,
            retry_deadline,
        )
        merged = {**pre_ps_uuid_bound_pids, **post_bound}
        post_pids = _discover_device_pids(
            clean_dev,
            ps_pids=post_ps,
            proc_root=proc_root,
            expected_uuid=clean_expected_uuid,
            ps_uuid_bound_pids=merged,
        )
        if not post_pids:
            raise _fz.FreezeIdentityMismatchError(
                f"{pfx}no frozen Linux processes remain verified for UUID {clean_expected_uuid!r}."
            )
        unstopped = [x for x in post_pids if x not in frozen_set]
        if unstopped and (record.method != "sigstop" or any(p in rec_pids for p, _ in unstopped)):
            raise _fz.FreezeIdentityMismatchError(
                f"{pfx}unstopped process(es) {unstopped!r} bound to UUID "
                f"{clean_expected_uuid!r} detected after freeze."
            )
        if record.method == "cgroup_v2":
            if cg_file is None:
                raise _fz.FreezeIdentityMismatchError(
                    f"{pfx}missing cgroup.freeze path during post-freeze verification."
                )
            verify_cgroup_frozen_membership(
                cg_file,
                clean_dev,
                allowed_pids=frozenset(rec_pids),
                post_pids=post_pids,
                expected_identity=_cg_id(record),
                proc_root=proc_root,
                cgroup_root=cgroup_root,
            )
        verify_pids_uuid_binding(
            post_pids,
            device_name=clean_dev,
            expected_uuid=clean_expected_uuid,
            ps_uuid_bound_pids=merged,
            proc_root=proc_root,
            pid_uuid_binding_fn=pid_uuid_binding,
        )
        late: list[tuple[int, int]] = []
        for cp, cst in post_pids:
            info, read_exc = None, None
            try:
                info = read_proc_uid_state_and_starttime(
                    cp, proc_root=proc_root, raise_on_io_error=True
                )
            except OSError as exc:
                read_exc = exc
            if process_has_exited(cp, proc_root):
                late.append((cp, cst))
                continue
            if record.method != "sigstop" and info is not None:
                continue
            if read_exc is not None:
                raise _fz.FreezeIdentityMismatchError(
                    f"{pfx}could not confirm post-freeze stopped state for PID {cp} ({read_exc})."
                ) from read_exc
            allowed = {"T", "t"} if cp in rec_pids else {"R", "S", "D", "I"}
            if info is None or info[0] != uid or info[2] != cst or info[1] not in allowed:
                raise _fz.FreezeIdentityMismatchError(
                    f"{pfx}post-freeze PID {cp} has unexpected identity or state "
                    f"(observed={info!r})."
                )
            if cp not in rec_pids:
                late.append((cp, cst))
        return late

    @staticmethod
    def _rollback_early_stops(
        handles: Sequence[tuple[int, int, int]], dev: str, now_iso: str, sf: Path
    ) -> None:
        unresolved = {p: st for p, st, _ in handles}
        try:
            for pid, _, fd in handles:
                try:
                    _resume_handle(fd)
                except OSError:
                    continue
                unresolved.pop(pid, None)
        finally:
            if unresolved:
                rec = FrozenDeviceRecord(
                    dev,
                    "sigstop",
                    now_iso,
                    None,
                    tuple(unresolved.items()),
                    thaw_recovery_needed=True,
                )
                try:
                    atomic_write_json(sf, rec.to_dict())
                except OSError as exc:
                    logger.warning(
                        "Failed to save early SIGSTOP recovery record %s for %r: %s", sf, dev, exc
                    )

    @staticmethod
    def _recover_late_stops(
        rec: FrozenDeviceRecord, unpersisted: Sequence[tuple[int, int, int]], dev: str, sf: Path
    ) -> tuple[FrozenDeviceRecord, bool]:
        tracked = dict(rec.pids)
        tracked.update((p, st) for p, st, _ in unpersisted)
        rec = replace(rec, pids=tuple(tracked.items()))
        try:
            atomic_write_json(sf, rec.to_dict())
            return rec, True
        except OSError as exc:
            logger.warning("Could not persist late stops: %s", exc)
        released = set()
        for pid, start, fd in unpersisted:
            try:
                _resume_handle(fd)
            except OSError as exc:
                logger.warning(
                    "Could not resume unpersisted late-stopped PID %d for %r: %s", pid, dev, exc
                )
            else:
                released.add((pid, start))
        if released:
            rec = replace(rec, pids=tuple(x for x in rec.pids if x not in released))
        if len(released) < len(unpersisted):
            recovery = replace(rec, thaw_recovery_needed=True)
            try:
                atomic_write_json(sf, recovery.to_dict())
            except OSError as exc:
                logger.warning(
                    "Could not persist recovery record for late stops on %r: %s", dev, exc
                )
                return rec, False
            return recovery, True
        return rec, True

    def freeze_device(
        self,
        device: str,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
        exclusive_cgroup: bool | None = None,
        pin_inventory_uuid: bool = False,
        expected_uuid: str | None = None,
        timeout: float = 30.0,
    ) -> FrozenDeviceRecord:
        """Freeze a running Linux-native device at 0% CPU for instant <300ms wake."""
        dev = validate_device_name(device)
        clean_to = validate_timeout(timeout)
        exp_uuid: str | None = None
        if expected_uuid is not None:
            exp_uuid = extract_x86sim_uuid(expected_uuid)
            if exp_uuid is None:
                raise HostCheckError(
                    f"Invalid expected_uuid for native device {dev!r}: {expected_uuid!r}"
                )
        allow_cg = (
            exclusive_cgroup
            if exclusive_cgroup is not None
            else os.environ.get("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "").strip() == "1"
        )
        fdir = self._paths.native_freeze_dir
        sf = fdir / f"{dev}.json"
        with _fz.dir_advisory_lock(fdir, ".freeze.lock"):
            existing, _, is_stale = _read_strict(
                fdir,
                sf,
                f"Cannot freeze native device {dev!r}: existing freeze record "
                f"{sf.name!r} is unusable",
                f"Inspect or repair freeze record {sf} before freezing {dev!r}.",
            )
            if existing is not None:
                raise IphoneBridgeError(
                    f"Native device {dev!r} is already recorded as frozen",
                    hint=f"Wake it first with 'simbox turbo thaw {dev}'.",
                )
            try:
                if is_stale:
                    sf.unlink(missing_ok=True)
                fsync_dir_strict(fdir)
            except OSError as exc:
                if is_stale:
                    raise IphoneBridgeError(
                        f"Cannot freeze native device {dev!r}: stale thawed completion "
                        f"marker {sf} could not be durably removed ({exc})",
                        hint=f"Remove stale freeze state file {sf} manually before freezing.",
                    ) from exc
                raise IphoneBridgeError(
                    f"Cannot freeze native device {dev!r}: directory sync for {fdir} "
                    f"failed ({exc})",
                    hint=f"Check the freeze directory {fdir} and retry.",
                ) from exc
            if is_stale:
                _unlink_sync(_fz.thaw_repair_marker_paths(fdir, dev), "thaw repair marker")

            pre_uuid = self._probe_device_uuid(dev, timeout=clean_to)
            if pin_inventory_uuid and exp_uuid is None:
                exp_uuid = pre_uuid
            if exp_uuid is not None and pre_uuid != exp_uuid:
                raise _fz.FreezeIdentityMismatchError(
                    f"Refusing to freeze native device {dev!r}: live inventory resolved "
                    f"UUID {pre_uuid!r} (expected {exp_uuid!r})."
                )
            ps_pids, ps_uuids, bound = self._ps_hints(dev, clean_to, exp_uuid, proc_root)
            if len(ps_uuids) > 1 or (
                len(ps_uuids) == 1 and pre_uuid is not None and next(iter(ps_uuids)) != pre_uuid
            ):
                pre_uuid = None

            pids = _discover_device_pids(
                dev,
                ps_pids=ps_pids,
                proc_root=proc_root,
                expected_uuid=exp_uuid,
                ps_uuid_bound_pids=bound,
            )
            if not pids:
                if exp_uuid is not None:
                    raise _fz.FreezeIdentityMismatchError(
                        f"Refusing UUID-bound freeze for native device {dev!r}: "
                        f"no running Linux processes verified for UUID {exp_uuid!r}."
                    )
                raise IphoneBridgeError(
                    f"No running Linux processes found for native device {dev!r}",
                    hint=f"Boot it first with 'simbox native boot {dev}'.",
                )
            if exp_uuid is not None:
                verify_pids_uuid_binding(
                    pids,
                    device_name=dev,
                    expected_uuid=exp_uuid,
                    ps_uuid_bound_pids=bound,
                    proc_root=proc_root,
                    pid_uuid_binding_fn=pid_uuid_binding,
                )
            cg_file = (
                _find_dedicated_cgroup_freeze_file(
                    pids, dev, proc_root=proc_root, cgroup_root=cgroup_root
                )
                if allow_cg
                else None
            )
            if exp_uuid is not None:
                recheck = self._probe_device_uuid(dev, timeout=clean_to)
                if recheck != exp_uuid:
                    raise _fz.FreezeIdentityMismatchError(
                        f"Refusing to freeze native device {dev!r}: live inventory changed to "
                        f"UUID {recheck!r} before freeze effect (expected {exp_uuid!r})."
                    )
            now_iso = datetime.now(UTC).isoformat()

            def _cg_rec(cdev: int, cino: int) -> FrozenDeviceRecord:
                return FrozenDeviceRecord(
                    dev, "cgroup_v2", now_iso, str(cg_file), tuple(pids), cdev, cino
                )

            _check_capacity(
                _cg_rec(2**64 - 1, 2**64 - 1)
                if cg_file
                else FrozenDeviceRecord(
                    dev, "sigstop", now_iso, None, tuple(pids), 2**64 - 1, 2**64 - 1
                )
            )
            rec: FrozenDeviceRecord | None = None
            saved = write_started = uncertain_done = False
            cg_dev = cg_ino = None
            cg_box: list[tuple[int, int]] = []
            handles: list[tuple[int, int, int]] = []

            def _clear_markers() -> None:
                _clear_thaw_intent_if_unneeded(fdir, dev, exclude_name=sf.name)
                _unlink_sync(_fz.thaw_repair_marker_paths(fdir, dev), "thaw repair marker")

            try:
                if cg_file is not None:
                    try:
                        cg_kw: dict[str, Any] = {
                            "device_name": dev,
                            "cgroup_root": cgroup_root,
                            "allowed_pids": frozenset(p for p, _ in pids),
                            "wait_frozen_timeout": min(clean_to, 5.0),
                        }
                        if _write_cgroup_freeze_value is _fz.write_cgroup_freeze_value:
                            cg_kw["out_identity"] = cg_box
                        cg_dev, cg_ino = _write_cgroup_freeze_value(cg_file, "1", **cg_kw)
                    except CgroupFreezeUncertainError as exc:
                        rec = _cg_rec(exc.cgroup_dev, exc.cgroup_ino)
                        try:
                            atomic_write_json(sf, rec.to_dict())
                        except OSError as save_exc:
                            uncertain_done = True
                            cg_box.clear()
                            raise IphoneBridgeError(
                                f"Cgroup freeze for {dev!r} could not be confirmed or reverted "
                                f"and saving recovery state {sf} failed ({save_exc}); unfreeze "
                                f"manually with: echo 0 > {cg_file}"
                            ) from exc
                        uncertain_done = True
                        cg_box.clear()
                        if exc.cause is not None and not isinstance(exc.cause, Exception):
                            raise exc.cause from exc
                        raise IphoneBridgeError(exc.message) from exc
                    rec = _cg_rec(cg_dev, cg_ino)
                else:
                    _stop_pids(pids, handles, proc_root)
                    stopped = [(p, st) for p, st, _ in handles]
                    if not stopped:
                        raise IphoneBridgeError(
                            f"All processes for native device {dev!r} exited before freeze"
                        )
                    rec = FrozenDeviceRecord(dev, "sigstop", now_iso, None, tuple(stopped))

                retry_dl: float | None = None
                obs_uuid: str | None = None
                persisted: frozenset[tuple[int, int]] = frozenset()
                for attempt in range(_SIGSTOP_RETRIES + 1):
                    write_started = True
                    atomic_write_json(sf, rec.to_dict())
                    saved = True
                    persisted = frozenset(rec.pids)
                    _fz.close_tracked_handles(handles)
                    if attempt == 0:
                        _clear_markers()
                    if exp_uuid is not None or pre_uuid is not None:
                        obs_uuid = self._probe_device_uuid(
                            dev, timeout=_freeze_budget(clean_to, retry_dl)
                        )
                    if exp_uuid is None:
                        break
                    if obs_uuid != exp_uuid:
                        raise _fz.FreezeIdentityMismatchError(
                            f"Refusing pinned freeze for native device {dev!r}: post-freeze "
                            f"inventory resolved UUID {obs_uuid!r} (expected {exp_uuid!r})."
                        )
                    late = self._verify_pinned_freeze_membership(
                        clean_dev=dev,
                        clean_expected_uuid=exp_uuid,
                        clean_timeout=clean_to,
                        record=rec,
                        cg_file=cg_file,
                        pre_ps_uuid_bound_pids=bound,
                        proc_root=proc_root,
                        cgroup_root=cgroup_root,
                        retry_deadline=retry_dl,
                    )
                    if not late:
                        break
                    _freeze_budget(clean_to, retry_dl)
                    if attempt == _SIGSTOP_RETRIES:
                        raise _fz.FreezeIdentityMismatchError(
                            f"Refusing pinned freeze for {dev!r}: unstopped process(es) "
                            f"{late!r} after SIGSTOP retries."
                        )
                    if retry_dl is None:
                        retry_dl = time.monotonic() + min(clean_to, _SIGSTOP_RETRY_SECONDS)
                    to_stop = late if rec.method == "sigstop" else []
                    _check_capacity(replace(rec, pids=rec.pids + tuple(to_stop)))
                    _stop_pids(to_stop, handles, proc_root, retry_dl)
                    rec = replace(rec, pids=rec.pids + tuple((p, st) for p, st, _ in handles))
                exp_post = exp_uuid if exp_uuid is not None else pre_uuid
                if obs_uuid is not None and obs_uuid == exp_post:
                    rec = replace(rec, device_uuid=obs_uuid)
                    atomic_write_json(sf, rec.to_dict())
                    _clear_markers()
            except BaseException as exc:
                if not uncertain_done:
                    if rec is None and cg_file is not None:
                        ed, ei = (
                            cg_box[0]
                            if (cg_dev is None or cg_ino is None) and cg_box
                            else (cg_dev, cg_ino)
                        )
                        if ed is not None and ei is not None:
                            rec = _cg_rec(ed, ei)
                    if rec is not None and (saved or write_started or not handles):
                        unpersisted = (
                            [h for h in handles if (h[0], h[1]) not in persisted]
                            if (saved and handles)
                            else []
                        )
                        if unpersisted:
                            rec, saved = self._recover_late_stops(rec, unpersisted, dev, sf)
                        self._rollback_freeze(
                            rec, sf, saved=saved, proc_root=proc_root, cgroup_root=cgroup_root
                        )
                    elif handles:
                        self._rollback_early_stops(handles, dev, now_iso, sf)
                if isinstance(exc, OSError):
                    msg = (
                        f"Failed to save freeze metadata for {dev!r}: {exc}"
                        if write_started
                        else f"Failed to freeze native device {dev!r}: {exc}"
                    )
                    raise IphoneBridgeError(msg) from exc
                raise
            finally:
                with contextlib.suppress(BaseException):
                    _fz.close_tracked_handles(handles)
            with contextlib.suppress(OSError):
                (fdir / f".{dev}.fallback-refused").unlink(missing_ok=True)
                fsync_dir(fdir)
        return rec

    @staticmethod
    def _probe_freeze_record_on_disk(
        state_file: Path, expected_payload: dict[str, Any], *, cancel_out: list[BaseException]
    ) -> _DiskState:
        outcome: _DiskState = "inconclusive"
        completed = False
        for _ in range(2):
            try:
                with defer_sigint():
                    try:
                        doc = _read_bounded_json_file(
                            state_file, max_bytes=MAX_FREEZE_STATE_BYTES, raise_on_io_error=True
                        )
                    except (SimboxError, OSError):
                        outcome = "inconclusive"
                    else:
                        outcome = (
                            "match"
                            if doc == expected_payload
                            else (
                                "absent"
                                if not doc and not _may_exist(state_file)
                                else "inconclusive"
                            )
                        )
                    completed = True
                return outcome
            except BaseException as cancel:
                if not cancel_out:
                    cancel_out.append(cancel)
                if completed:
                    return outcome
        return outcome

    def _rollback_unguarded_pre_release(
        self,
        record: FrozenDeviceRecord,
        state_file: Path,
        *,
        pre_payload: dict[str, Any],
        pre_guard_exc: BaseException | None,
        proc_root: Path | None,
        cgroup_root: Path | None,
        resumed_out: list[int],
        exited_out: list[int],
        cancel_out: list[BaseException],
    ) -> tuple[bool, bool, _DiskState]:
        state: _DiskState = "absent"
        entered = restored = False
        cancels_before = len(cancel_out)

        def _thaw(r: FrozenDeviceRecord = record) -> bool:
            return self._thaw_record_best_effort(
                r,
                proc_root=proc_root,
                cgroup_root=cgroup_root,
                resumed_out=resumed_out,
                exited_out=exited_out,
                cancel_out=cancel_out,
            )

        def _all_done() -> bool:
            done = set(resumed_out) | set(exited_out)
            return (
                record.method == "sigstop"
                and bool(record.pids)
                and all(p in done for p, _ in record.pids)
            )

        try:
            for attempt in range(2):
                try:
                    atomic_write_json(state_file, pre_payload)
                    state = "match"
                    break
                except OSError as exc:
                    state = self._probe_freeze_record_on_disk(
                        state_file, pre_payload, cancel_out=cancel_out
                    )
                    if state == "absent":
                        logger.warning(
                            "Freeze rollback for %r could not write thaw-intent guard (%s) or "
                            "pre-release recovery record %s (attempt %d: %s); attempting "
                            "best-effort release",
                            record.device,
                            pre_guard_exc,
                            state_file,
                            attempt + 1,
                            exc,
                        )
                    break
                except BaseException as cancel:
                    if not cancel_out:
                        cancel_out.append(cancel)
                    state = self._probe_freeze_record_on_disk(
                        state_file, pre_payload, cancel_out=cancel_out
                    )
                    if state != "absent":
                        break
                    if attempt == 1:
                        logger.warning(
                            "Freeze rollback for %r interrupted twice while saving pre-release "
                            "recovery record %s (%s); attempting best-effort release",
                            record.device,
                            state_file,
                            cancel,
                        )
            cancels_before = len(cancel_out)
            if state == "absent":
                restored, entered = _thaw(), True
        except BaseException as gap:
            if not cancel_out:
                cancel_out.append(gap)

        try:
            if restored or _all_done():
                restored = entered = True
            elif state == "absent" and (not entered or len(cancel_out) > cancels_before):
                if record.method == "sigstop" and (resumed_out or exited_out):
                    done = set(resumed_out) | set(exited_out)
                    rem = tuple((p, st) for p, st in record.pids if p not in done)
                    restored, entered = (
                        (True if not rem else _thaw(replace(record, pids=rem))),
                        True,
                    )
                else:
                    if not entered:
                        try:
                            state = self._probe_freeze_record_on_disk(
                                state_file, pre_payload, cancel_out=cancel_out
                            )
                        except BaseException as cancel:
                            cancel_out.append(cancel)
                            state = "inconclusive"
                    if state == "absent":
                        restored, entered = _thaw(), True
        except BaseException as retry_cancel:
            cancel_out.append(retry_cancel)
            restored = False
            if state == "absent":
                entered = True
        if not restored:
            try:
                if _all_done():
                    restored = entered = True
            except BaseException as cancel:
                cancel_out.append(cancel)
        return entered, restored, state

    def _rollback_freeze(
        self,
        record: FrozenDeviceRecord,
        state_file: Path,
        *,
        saved: bool,
        proc_root: Path | None,
        cgroup_root: Path | None,
    ) -> None:
        """Keep recovery metadata under the freeze lock unless rollback is confirmed."""

        def _skip(detail: str, *args: Any) -> None:
            logger.warning(
                f"Skipping freeze rollback unfreeze for %r because {detail}", record.device, *args
            )

        def _write_guard(g_sha: str, g_fp: str, g_uid: str | None) -> Path:
            return _write_thaw_intent(
                state_file.parent,
                clean_dev=record.device,
                state_file=state_file,
                record_sha256=g_sha,
                record_fingerprint=g_fp,
                device_uuid=g_uid,
            )

        intent: Path | None = None
        disk_rec: FrozenDeviceRecord | None = None
        sha = fp = None
        if saved or _may_exist(state_file):
            try:
                raw = read_regular_file_bytes_bounded(state_file, max_bytes=MAX_FREEZE_STATE_BYTES)
            except (SimboxError, OSError) as exc:
                _skip(
                    "recovery record %s could not be read (%s); keeping simulator frozen",
                    state_file,
                    exc,
                )
                return
            if raw is None:
                if saved:
                    _skip(
                        "previously saved record %s could not be verified; "
                        "keeping simulator frozen",
                        state_file,
                    )
                    return
            else:
                try:
                    parsed = _decode_json_obj(raw)
                    if parsed is None:
                        raise ValueError("Freeze record JSON root must be an object")
                    disk_rec = FrozenDeviceRecord.from_dict(parsed)
                    if disk_rec is None:
                        raise ValueError("Freeze record JSON could not be parsed")
                except (SimboxError, *_JSON_ERRS, TypeError) as exc:
                    _skip(
                        "recovery record %s could not be parsed (%s); keeping simulator frozen",
                        state_file,
                        exc,
                    )
                    return
                sha, fp = hash_freeze_record_bytes(raw), freeze_record_fingerprint(disk_rec)
                try:
                    intent = _write_guard(sha, fp, disk_rec.device_uuid)
                except (SimboxError, OSError) as exc:
                    _skip(
                        "thaw-intent guard could not be written (%s); "
                        "keeping recovery record at %s",
                        exc,
                        state_file,
                    )
                    return

        cancels: list[BaseException] = []
        pre_payload: dict[str, Any] | None = None
        pre_guard_exc: BaseException | None = None
        if intent is None:
            pre_payload = record.to_dict()
            sha = hash_freeze_record_bytes(_to_json_bytes(pre_payload))
            fp = freeze_record_fingerprint(record)
            try:
                intent = _write_guard(sha, fp, record.device_uuid)
            except (SimboxError, OSError) as exc:
                pre_guard_exc = exc
            except BaseException as cancel:
                pre_guard_exc = cancel
                cancels.append(cancel)

        guard = _Guard(state_file.parent, record.device, state_file, intent, fp, sha)
        note = (
            "keeping thaw-intent guard on disk"
            if intent is not None
            else "no thaw-intent guard was recorded"
        )
        resumed: list[int] = []
        exited: list[int] = []
        bk_exc: BaseException | None = None
        try:
            if intent is not None:
                restored = self._thaw_record_best_effort(
                    record,
                    proc_root=proc_root,
                    cgroup_root=cgroup_root,
                    resumed_out=resumed,
                    exited_out=exited,
                    cancel_out=cancels,
                )
            else:
                entered, restored, pre_state = self._rollback_unguarded_pre_release(
                    record,
                    state_file,
                    pre_payload=pre_payload if pre_payload is not None else record.to_dict(),
                    pre_guard_exc=pre_guard_exc,
                    proc_root=proc_root,
                    cgroup_root=cgroup_root,
                    resumed_out=resumed,
                    exited_out=exited,
                    cancel_out=cancels,
                )
                if not entered:
                    _skip(
                        "thaw-intent guard could not be written (%s); "
                        "recovery record %s status is %s",
                        pre_guard_exc,
                        state_file,
                        pre_state,
                    )
                    return
            if restored:
                post: _DiskState = (
                    "match"
                    if (saved or (disk_rec is not None and disk_rec.to_dict() == record.to_dict()))
                    else self._probe_freeze_record_on_disk(
                        state_file, record.to_dict(), cancel_out=cancels
                    )
                )
                if post == "match":
                    st, e1, e2 = guard.retire()
                    if st == "in_place_confirmed":
                        logger.warning(
                            "Invalidated un-unlinkable freeze state file %s in place during "
                            "freeze rollback",
                            state_file,
                        )
                    elif st == "in_place_uncertain":
                        logger.warning(
                            "Freeze rollback resumed %r, but durability of in-place clearing "
                            "for %s is uncertain (%s); %s",
                            record.device,
                            state_file,
                            e2,
                            note,
                        )
                    elif st == "in_place_intact":
                        logger.warning(
                            "Freeze rollback resumed %r, but %s remained intact after in-place "
                            "clearing failed (%s); %s",
                            record.device,
                            state_file,
                            e2,
                            note,
                        )
                    elif st == "fsync_failed":
                        logger.warning(
                            "Freeze rollback unlinked %s, but confirming directory removal "
                            "durability failed (%s); %s",
                            state_file,
                            e1,
                            note,
                        )
                elif post == "inconclusive":
                    logger.warning(
                        "Freeze rollback resumed %r, but post-release verification of %s was "
                        "inconclusive; preserving file and any thaw-intent guard on disk",
                        record.device,
                        state_file,
                    )
                elif intent is not None or (disk_rec is None and cancels):
                    if disk_rec is None:
                        guard.restore_or_clear(exclude="", drop=False)
                    else:
                        guard.clear_if_unneeded(exclude="")
                return
            if not resumed and not cancels and intent is not None:
                guard.restore_or_clear()
            if not saved:
                out = (
                    replace(record, thaw_recovery_needed=True)
                    if (resumed or cancels) and intent is None
                    else record
                )
                try:
                    atomic_write_json(state_file, out.to_dict())
                except OSError as exc:
                    logger.error(
                        "Freeze rollback and recovery write to %s failed: %s", state_file, exc
                    )
                    return
            logger.warning(
                "Freeze rollback incomplete. Recovery record at %s for 'simbox turbo thaw %s'.",
                state_file,
                record.device,
            )
        except BaseException as exc:
            bk_exc = exc
            raise
        finally:
            if cancels and bk_exc is None:
                raise cancels[0]

    def _thaw_record_best_effort(
        self,
        record: FrozenDeviceRecord,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
        resumed_out: list[int] | None = None,
        exited_out: list[int] | None = None,
        cancel_out: list[BaseException] | None = None,
    ) -> bool:
        """Return True only when the cgroup or every recorded PID was released."""
        if record.method == "cgroup_v2" and record.cgroup_freeze_file:
            try:
                _write_rec_cgroup(record, record.cgroup_freeze_file, "0", cgroup_root)
            except _fz.CgroupGoneError:
                return True
            except (SimboxError, OSError):
                return False
            except BaseException as exc:
                if cancel_out is not None:
                    cancel_out.append(exc)
                    return False
                raise
            return True
        uid = os.geteuid()
        restored = True
        pending_cancel: BaseException | None = None
        for idx, (pid, st) in enumerate(record.pids):
            slot = [-1]
            released = False

            def _mark_exit(p: int = pid) -> None:
                nonlocal released
                released = True
                if exited_out is not None:
                    exited_out.append(p)

            try:
                with defer_sigint():
                    pfd = _open_verified_pidfd(pid, uid, st, proc_root=proc_root)
                    if pfd is not None:
                        slot[0] = pfd
                    else:
                        _mark_exit()
                if released:
                    continue
                with defer_sigint():
                    try:
                        pidfd_send_signal(slot[0], signal.SIGCONT)
                    except ProcessLookupError:
                        _mark_exit()
                    else:
                        released = True
                        if resumed_out is not None:
                            resumed_out.append(pid)
            except ProcessLookupError:
                _mark_exit()
                continue
            except OSError:
                restored = False
            except BaseException as exc:
                if not released:
                    restored = False
                if pending_cancel is None:
                    pending_cancel = exc
            finally:
                close_exc = _fz.close_fd_slots(slot)
                if close_exc is not None and pending_cancel is None:
                    pending_cancel = close_exc
            if pending_cancel is not None:
                if idx + 1 < len(record.pids):
                    restored = False
                break
        if pending_cancel is not None:
            if cancel_out is not None:
                cancel_out.append(pending_cancel)
                return restored
            raise pending_cancel
        return restored

    def thaw_device(
        self,
        device: str,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
        expected_uuid: str | None = None,
        expected_record: FrozenDeviceRecord | None = None,
        reject_duplicate_for_uuid: str | None = None,
    ) -> dict[str, Any]:
        """Instantaneously wake a frozen native device (<300ms)."""
        call_left_running: bool | None = False
        try:
            dev = validate_device_name(device)
            exp_uuid = (
                _check_uuid(expected_uuid, "expected_uuid") if expected_uuid is not None else None
            )
            dup_uuid = (
                _check_uuid(reject_duplicate_for_uuid, "reject_duplicate_for_uuid")
                if reject_duplicate_for_uuid is not None
                else None
            )
            norm_exp: FrozenDeviceRecord | None = None
            if expected_record is not None:
                if not isinstance(expected_record, FrozenDeviceRecord):
                    raise IphoneBridgeError(
                        "Invalid expected_record: expected FrozenDeviceRecord, "
                        f"got {type(expected_record).__name__}"
                    )
                norm_exp = replace(
                    expected_record,
                    device_uuid=_fz.normalize_uuid(expected_record.device_uuid),
                    thaw_recovery_needed=False,
                )
            t0 = time.monotonic()
            fdir = self._paths.native_freeze_dir
            sf = fdir / f"{dev}.json"
            cg_unfrozen: bool | None = None
            stale_retired = False
            resumed: int | None = None
            resumed_pids: list[tuple[int, int]] = []
            uid = os.geteuid()

            with _fz.dir_advisory_lock(fdir, ".freeze.lock"):
                self.last_thaw_left_running = False
                raw: bytes | None = None
                doc: dict[str, Any] = {}
                with contextlib.suppress(SimboxError, OSError):
                    raw = read_regular_file_bytes_bounded(sf, max_bytes=MAX_FREEZE_STATE_BYTES)
                if raw is not None:
                    with contextlib.suppress(*_JSON_ERRS):
                        doc = _decode_json_obj(raw) or {}
                rec = FrozenDeviceRecord.from_dict(doc)
                if rec is None or rec.device != dev:
                    if _fz.is_thawed_tombstone(
                        doc, expected_filename=sf.name
                    ) or _fz.is_trusted_repaired_empty_record(fdir, sf):
                        raise IphoneBridgeError(
                            f"Native device {dev!r} was already thawed, but stale freeze "
                            f"state file {sf} could not be removed",
                            hint=f"Remove stale freeze state file {sf} manually.",
                        )
                    raise IphoneBridgeError(
                        f"Native device {dev!r} is not recorded as frozen",
                        hint="Run 'simbox turbo frozen' to list currently frozen devices.",
                    )
                actual_uuid = _fz.normalize_uuid(rec.device_uuid)
                if exp_uuid is not None and actual_uuid != exp_uuid:
                    raise IphoneBridgeError(
                        f"Freeze record for {dev!r} belongs to UUID {actual_uuid!r}, "
                        f"not expected UUID {exp_uuid!r}; refusing thaw",
                        hint="Inspect 'simbox turbo frozen' before thawing manually.",
                    )
                if (
                    norm_exp is not None
                    and replace(rec, device_uuid=actual_uuid, thaw_recovery_needed=False)
                    != norm_exp
                ):
                    raise IphoneBridgeError(
                        f"Freeze record for {dev!r} changed before thaw; refusing thaw",
                        hint="Inspect 'simbox turbo frozen' before thawing manually.",
                    )
                if dup_uuid is not None:
                    self._check_no_dup_locked(dev, sf.name, dup_uuid)
                if raw is None:
                    raise IphoneBridgeError(
                        f"Native device {dev!r} is not recorded as frozen",
                        hint="Run 'simbox turbo frozen' to list currently frozen devices.",
                    )
                sha, fp = hash_freeze_record_bytes(raw), freeze_record_fingerprint(rec)
                prior = _index_thaw_intents(fdir).guards(sf, rec, raw)
                intent = _write_thaw_intent(
                    fdir,
                    clean_dev=dev,
                    state_file=sf,
                    record_sha256=sha,
                    record_fingerprint=fp,
                    device_uuid=rec.device_uuid,
                )
                guard = _Guard(fdir, dev, sf, intent, fp, sha)

                def _maybe_restore() -> None:
                    if not prior:
                        guard.restore_or_clear()

                if rec.method == "cgroup_v2":
                    if not rec.cgroup_freeze_file:
                        _maybe_restore()
                        raise IphoneBridgeError(
                            f"Corrupted cgroup freeze state for {dev!r}: missing cgroup path"
                        )
                    try:
                        call_left_running = None
                        _write_rec_cgroup(rec, rec.cgroup_freeze_file, "0", cgroup_root)
                        cg_unfrozen = True
                        call_left_running = self.last_thaw_left_running = True
                    except _fz.CgroupGoneError:
                        cg_unfrozen = call_left_running = False
                        stale_retired = True
                    except (SimboxError, OSError):
                        call_left_running = False
                        _maybe_restore()
                        raise
                else:
                    maybe: list[tuple[int, int]] = []

                    def _set_uncertain() -> None:
                        nonlocal call_left_running
                        if not maybe:
                            call_left_running = None

                    def _clear_uncertain_if_none_resumed() -> None:
                        nonlocal call_left_running
                        if not maybe:
                            call_left_running = False

                    try:
                        for pid, st in rec.pids:
                            if _resume_verified_pid(
                                pid,
                                st,
                                clean_dev=dev,
                                my_uid=uid,
                                proc_root=proc_root,
                                maybe_resumed_pids=maybe,
                                on_before_signal=_set_uncertain,
                                on_not_resumed=_clear_uncertain_if_none_resumed,
                            ):
                                call_left_running = self.last_thaw_left_running = True
                                resumed_pids.append((pid, st))
                    except BaseException as exc:
                        if maybe:
                            self.last_thaw_left_running = True
                            ok = _refreeze_after_thaw(maybe, rec, sf, proc_root, prior)
                            call_left_running = self.last_thaw_left_running = not ok
                            if ok:
                                _maybe_restore()
                        elif isinstance(exc, (SimboxError, OSError)):
                            call_left_running = self.last_thaw_left_running = False
                            _maybe_restore()
                        raise
                    resumed = len(resumed_pids)

                def refreeze_intact(unlink_exc: OSError, inv_exc: OSError | None) -> None:
                    nonlocal call_left_running
                    refrozen = False
                    if cg_unfrozen and rec.cgroup_freeze_file:
                        try:
                            _write_rec_cgroup(
                                rec, rec.cgroup_freeze_file, "1", cgroup_root, wait_timeout=5.0
                            )
                            refrozen = True
                        except (SimboxError, OSError) as exc:
                            logger.warning(
                                "Failed to re-freeze cgroup for %r after unlink error: %s", dev, exc
                            )
                    elif rec.method == "sigstop" and resumed_pids:
                        refrozen = _refreeze_after_thaw(resumed_pids, rec, sf, proc_root, prior)
                    if refrozen:
                        call_left_running = self.last_thaw_left_running = False
                        _maybe_restore()
                    note = (
                        "device was re-frozen to match the retained record"
                        if refrozen
                        else "device may still be running with a stale freeze record on disk"
                    )
                    raise IphoneBridgeError(
                        f"Failed to remove freeze state file {sf} after thaw "
                        f"({unlink_exc}) and in-place clearing failed ({inv_exc}); {note}",
                        hint=f"Fix permissions on {sf} and inspect 'simbox turbo frozen'.",
                    ) from unlink_exc

                ret_st, e1, e2 = guard.retire(refreeze_intact)
                retire_errs = {
                    "in_place_confirmed": (
                        f"Thawed native device {dev!r} and invalidated freeze state "
                        f"file {sf} in place, but could not unlink it: {e1}",
                        f"Remove stale freeze state file {sf} once permissions allow.",
                    ),
                    "in_place_uncertain": (
                        f"Thawed native device {dev!r}, could not unlink freeze state "
                        f"file {sf} ({e1}), and in-place clearing durability is uncertain "
                        f"after sync failure ({e2})",
                        f"Inspect and remove stale freeze state file {sf} manually.",
                    ),
                    "fsync_failed": (
                        f"Thawed native device {dev!r} and unlinked freeze state file {sf}, "
                        f"but confirming directory removal durability failed ({e1}); "
                        "keeping thaw-intent guard on disk",
                        f"Verify {sf} is removed and inspect 'simbox turbo frozen' "
                        "before retrying.",
                    ),
                }
                if ret_st in retire_errs:
                    raise IphoneBridgeError(
                        retire_errs[ret_st][0], hint=retire_errs[ret_st][1]
                    ) from e1

            result: dict[str, Any] = {
                "device": dev,
                "method": rec.method,
                "recorded_pids": len(rec.pids),
                "resumed_processes": resumed,
                "wake_ms": round((time.monotonic() - t0) * 1000.0, 2),
            }
            if rec.method == "cgroup_v2":
                result["cgroup_unfrozen"] = bool(cg_unfrozen)
                result["stale_record_retired"] = stale_retired
            return result
        except BaseException as exc:
            with contextlib.suppress(AttributeError, TypeError):
                exc.thaw_left_running = call_left_running  # type: ignore[attr-defined]
            raise

    def _check_no_dup_locked(self, dev: str, sf_name: str, target_uuid: str) -> None:
        fdir = self._paths.native_freeze_dir
        try:
            names = _json_names(fdir, sf_name)
        except OSError as exc:
            raise IphoneBridgeError(
                f"Cannot scan freeze directory {fdir} before thaw: {exc}"
            ) from exc
        for name in names:
            sib, _, _ = _read_strict(
                fdir,
                fdir / name,
                f"Invalid freeze record {name!r}: unusable freeze metadata; refusing thaw",
                "Inspect 'simbox turbo frozen' before thawing manually.",
            )
            if sib is not None and _fz.normalize_uuid(sib.device_uuid) == target_uuid:
                raise IphoneBridgeError(
                    f"Refusing to thaw {dev!r}: duplicate freeze record {name!r} "
                    f"also claims UUID {target_uuid}",
                    hint="Inspect 'simbox turbo frozen' and resolve duplicate records first.",
                )

    @contextlib.contextmanager
    def freeze_lock(self) -> Iterator[None]:
        """Acquire Turbo's exclusive advisory freeze lock (re-entrant within a thread)."""
        with _fz.dir_advisory_lock(self._paths.native_freeze_dir, ".freeze.lock"):
            yield

    def list_frozen_devices(self, *, strict: bool = False) -> list[FrozenDeviceRecord]:
        """List all currently recorded frozen native simulator devices."""
        fdir = self._paths.native_freeze_dir
        if strict:
            try:
                st = os.lstat(fdir)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return []
                raise IphoneBridgeError(f"Cannot inspect freeze directory {fdir}: {exc}") from exc
            if not stat.S_ISDIR(st.st_mode):
                raise IphoneBridgeError(f"Freeze directory {fdir} is not a directory")
        elif not fdir.is_dir():
            return []

        records: list[FrozenDeviceRecord] = []
        with _fz.dir_advisory_lock(fdir, ".freeze.lock"):
            try:
                paths = (
                    [fdir / n for n in _json_names(fdir)] if strict else sorted(fdir.glob("*.json"))
                )
            except OSError as exc:
                if strict:
                    raise IphoneBridgeError(f"Cannot scan freeze directory {fdir}: {exc}") from exc
                return []
            intents = _index_thaw_intents(fdir)
            for p in paths:
                if strict:
                    rec, raw, _ = _read_strict(
                        fdir,
                        p,
                        f"Invalid freeze record {p.name!r}: unusable freeze metadata",
                        "Inspect or repair freeze records under native_freeze_dir before retrying.",
                    )
                else:
                    if _fz.is_trusted_repaired_empty_record(fdir, p):
                        continue
                    doc, raw = _fz.read_bounded_json_with_bytes(p, max_bytes=MAX_FREEZE_STATE_BYTES)
                    rec = FrozenDeviceRecord.from_dict(doc)
                if rec is not None:
                    records.append(
                        replace(rec, thaw_recovery_needed=True)
                        if intents.guards(p, rec, raw)
                        else rec
                    )
        return records

    # --- Tier 1: Saved Reflink Device States ---

    def saved_list(self, *, sizes: bool = False, timeout: float = 30.0) -> dict[str, Any]:
        return self._run_json(
            ["saved", "list", *(["--sizes"] if sizes else []), "--json"],
            label="saved list",
            timeout=timeout,
        )

    def saved_save(
        self, device: str, state_name: str, *, replace: bool = False, timeout: float = 300.0
    ) -> str:
        args = [
            "saved",
            "save",
            validate_device_name(device),
            _fz.validate_safe_name(state_name, "saved state name"),
        ]
        return self._run([*args, *(["--replace"] if replace else [])], timeout=timeout).strip()

    def saved_restore(
        self, state_name: str, new_device: str, *, replace: bool = False, timeout: float = 300.0
    ) -> str:
        args = [
            "saved",
            "restore",
            _fz.validate_safe_name(state_name, "saved state name"),
            validate_device_name(new_device),
        ]
        return self._run([*args, *(["--replace"] if replace else [])], timeout=timeout).strip()

    def saved_delete(self, state_name: str, *, timeout: float = 60.0) -> str:
        return self._run(
            ["saved", "delete", _fz.validate_safe_name(state_name, "saved state name")],
            timeout=timeout,
        ).strip()

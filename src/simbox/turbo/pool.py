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

from simbox.core.fs import fsync_dir, fsync_dir_strict
from simbox.core.validate import strict_json_loads
from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError
from simbox.native import (
    NativeSimulatorClient,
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
    MAX_FREEZE_JSON_DEPTH,
    MAX_FREEZE_STATE_BYTES,
    MAX_LINUX_PID,
    MAX_RETAINED_INTENT_GUARDS,
    MAX_STARTTIME_TICKS,
    THAW_INTENT_FALLBACK_DIRNAME,
    THAW_INTENT_SUFFIX,
    VALID_KSM_MODES,
    VALID_POOL_PRESETS,
    VALID_PRIORITIES,
    VALID_RESET_MODES,
    CgroupFreezeUncertainError,
    CgroupGoneError,
    FreezeIdentityMismatchError,
    FrozenDeviceRecord,
    check_json_nesting_depth,
    close_fd_slots,
    close_tracked_handles,
    defer_sigint,
    dir_advisory_lock,
    discover_device_pids,
    discover_stopped_parent_children,
    find_dedicated_cgroup_freeze_file,
    freeze_record_fingerprint,
    hash_freeze_record_bytes,
    intent_basename_from_filename,
    is_thawed_tombstone,
    is_trusted_repaired_empty_record,
    open_dedicated_cgroup_freeze_fd,
    open_dedicated_cgroup_handles,
    open_verified_pidfd,
    parse_thaw_intent,
    pid_uuid_binding,
    pidfd_send_signal,
    pinned_thaw_members,
    probe_pid_liveness_independent,
    read_bounded_json_file,
    read_bounded_json_with_bytes,
    read_proc_uid_state_and_starttime,
    read_regular_file_bytes_bounded,
    read_strict_freeze_json_file,
    read_strict_freeze_json_with_bytes,
    snapshot_proc_starttimes,
    thaw_intent_guarded_entries,
    thaw_intent_paths,
    thaw_repair_marker_paths,
    validate_non_flag_text,
    validate_safe_name,
    verify_cgroup_frozen_membership,
    verify_pids_uuid_binding,
    wait_cgroup_frozen,
    write_cgroup_freeze_value,
)

logger = logging.getLogger("simbox.turbo")

_MAX_FREEZE_STATE_BYTES = MAX_FREEZE_STATE_BYTES
_MAX_LINUX_PID = MAX_LINUX_PID
_SIGSTOP_RETRIES = 2
_SIGSTOP_RETRY_SECONDS = 0.5
_find_dedicated_cgroup_freeze_file = find_dedicated_cgroup_freeze_file
_validate_non_flag_text = validate_non_flag_text
_VALID_KSM_MODES = VALID_KSM_MODES
_VALID_POOL_PRESETS = VALID_POOL_PRESETS
_VALID_PRIORITIES = VALID_PRIORITIES
_VALID_RESET_MODES = VALID_RESET_MODES
_CgroupFreezeUncertainError = CgroupFreezeUncertainError
_CgroupGoneError = CgroupGoneError
_dir_advisory_lock = dir_advisory_lock
_discover_device_pids = discover_device_pids
_open_dedicated_cgroup_freeze_fd = open_dedicated_cgroup_freeze_fd
_open_dedicated_cgroup_handles = open_dedicated_cgroup_handles
_open_verified_pidfd = open_verified_pidfd
_read_bounded_json_file = read_bounded_json_file
_read_bounded_json_with_bytes = read_bounded_json_with_bytes
_read_strict_freeze_json_file = read_strict_freeze_json_file
_read_strict_freeze_json_with_bytes = read_strict_freeze_json_with_bytes
_validate_device_name = validate_device_name
_validate_model_name = validate_model_name
_validate_non_neg_int = validate_non_neg_int
_validate_safe_name = validate_safe_name
_validate_timeout = validate_timeout
_wait_cgroup_frozen = wait_cgroup_frozen
_write_cgroup_freeze_value = write_cgroup_freeze_value
_CANONICAL_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)


def _atomic_write_intent_file(target: Path, payload: Mapping[str, Any]) -> None:
    """Atomically and durably publish a 0o600 marker JSON file via temp + fsync + replace."""
    data = (json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    tmp_path = target.parent / f".simbox-ti-{os.getpid()}-{secrets.token_hex(6)}.tmp"
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    created = False
    replaced = False
    try:
        os.lstat(target)
        had_existing = True
    except OSError as exc:
        had_existing = exc.errno not in {errno.ENOENT, errno.ENOTDIR}
    try:
        fd = os.open(tmp_path, open_flags, 0o600)
        created = True
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError(errno.EIO, f"Short write creating thaw marker {tmp_path}")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, target)
        created = False
        replaced = True
        fsync_dir_strict(target.parent)
    except OSError:
        if replaced and not had_existing:
            with contextlib.suppress(OSError):
                target.unlink(missing_ok=True)
        raise
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if created:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def _write_durable_marker_with_fallback(
    primary: Path,
    fallback: Path,
    payload: Mapping[str, Any],
    *,
    error_prefix: str,
    hint: str,
) -> Path:
    """Durably publish a marker to primary or fallback directory (syncing parent on dir create)."""
    first_exc: OSError | None = None
    try:
        _atomic_write_intent_file(primary, payload)
        return primary
    except OSError as exc:
        first_exc = exc
    try:
        fallback_dir = fallback.parent
        fallback_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fsync_dir_strict(fallback_dir.parent)
        _atomic_write_intent_file(fallback, payload)
        return fallback
    except OSError as fallback_exc:
        raise IphoneBridgeError(
            f"{error_prefix} ({first_exc}; fallback: {fallback_exc})",
            hint=hint,
        ) from fallback_exc


def _collect_surviving_intent_guards(
    freeze_dir: Path,
    clean_dev: str,
    *,
    exclude_name: str,
) -> tuple[list[dict[str, Any]], bool]:
    """Collect guarded record identities from existing intents for ``clean_dev`` that still have
    a surviving equivalent freeze copy on disk (excluding ``exclude_name``).

    Returns ``(surviving_guards, had_unreadable_or_corrupt_intent)``.
    """
    surviving: list[dict[str, Any]] = []
    seen_keys: set[tuple[str | None, str | None]] = set()
    for path in thaw_intent_paths(freeze_dir, clean_dev):
        parsed, had_err = _read_thaw_intent_for_listing(path)
        if had_err:
            return [], True
        if parsed is None:
            continue
        for entry_fp, entry_sha, entry_uuid in thaw_intent_guarded_entries(parsed):
            key = (entry_fp, entry_sha)
            if key in seen_keys:
                continue
            if _has_surviving_equivalent_freeze_copy(
                freeze_dir,
                exclude_name=exclude_name,
                record_fp=entry_fp,
                record_sha256=entry_sha,
            ):
                seen_keys.add(key)
                surviving.append(
                    {
                        "device_uuid": entry_uuid,
                        "record_fingerprint": entry_fp,
                        "record_sha256": entry_sha,
                    }
                )
    return surviving, False


def _clear_thaw_intent_if_unneeded(
    freeze_dir: Path,
    clean_dev: str,
    intent_path: Path | None = None,
    *,
    exclude_name: str,
    record_fp: str | None = None,
    record_sha256: str | None = None,
) -> None:
    """Retire thaw intent(s) for ``clean_dev`` only when no guarded freeze copy survives."""
    if (record_fp is not None or record_sha256 is not None) and (
        _has_surviving_equivalent_freeze_copy(
            freeze_dir,
            exclude_name=exclude_name,
            record_fp=record_fp,
            record_sha256=record_sha256,
        )
    ):
        return
    surviving_guards, had_err = _collect_surviving_intent_guards(
        freeze_dir,
        clean_dev,
        exclude_name=exclude_name,
    )
    if had_err or surviving_guards:
        return
    _clear_thaw_intent(freeze_dir, clean_dev, intent_path)


def _restore_prior_thaw_intent_or_clear(
    freeze_dir: Path,
    clean_dev: str,
    intent_path: Path | None = None,
    *,
    exclude_name: str,
    drop_fp: str | None = None,
    drop_sha256: str | None = None,
) -> None:
    """Drop an unused current-record intent while preserving any surviving prior guards."""
    surviving_guards, had_err = _collect_surviving_intent_guards(
        freeze_dir,
        clean_dev,
        exclude_name=exclude_name,
    )
    if had_err:
        return
    other_guards = [
        item
        for item in surviving_guards
        if (item.get("record_fingerprint"), item.get("record_sha256")) != (drop_fp, drop_sha256)
    ]
    if not other_guards:
        _clear_thaw_intent(freeze_dir, clean_dev, intent_path)
        return
    head_idx = next(
        (
            idx
            for idx, item in enumerate(other_guards)
            if isinstance(item.get("record_sha256"), str) and bool(item.get("record_sha256"))
        ),
        None,
    )
    if head_idx is None:
        return
    head = other_guards[head_idx]
    rest = [item for idx, item in enumerate(other_guards) if idx != head_idx]
    payload: dict[str, Any] = {
        "device": clean_dev,
        "device_uuid": head.get("device_uuid"),
        "state_filename": f"{clean_dev}.json",
        "record_sha256": head["record_sha256"],
        "started_at": datetime.now(UTC).isoformat(),
    }
    if isinstance(head.get("record_fingerprint"), str) and head["record_fingerprint"]:
        payload["record_fingerprint"] = head["record_fingerprint"]
    if rest:
        payload["retained_records"] = rest
    primary, fallback = thaw_intent_paths(freeze_dir, clean_dev)
    try:
        written = _write_durable_marker_with_fallback(
            primary,
            fallback,
            payload,
            error_prefix=f"Cannot restore prior thaw intent for {clean_dev!r}",
            hint=f"Inspect thaw-intent markers under {freeze_dir}.",
        )
    except IphoneBridgeError as exc:
        logger.warning("%s; keeping existing thaw-intent guard on disk", exc)
        return
    for candidate in (primary, fallback):
        if candidate != written:
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                continue
            with contextlib.suppress(OSError):
                fsync_dir(candidate.parent)


def _write_thaw_intent(
    freeze_dir: Path,
    *,
    clean_dev: str,
    state_file: Path,
    record_sha256: str,
    record_fingerprint: str,
    device_uuid: str | None,
) -> Path:
    """Record a durable thaw-intent marker before unfreezing so failed cleanup fails closed."""
    surviving_guards, had_err = _collect_surviving_intent_guards(
        freeze_dir,
        clean_dev,
        exclude_name=state_file.name,
    )
    if had_err:
        raise IphoneBridgeError(
            f"Refusing to overwrite unreadable or corrupt thaw intent for {clean_dev!r}",
            hint=f"Inspect thaw-intent markers under {freeze_dir} before retrying.",
        )
    retained_records = [
        item
        for item in surviving_guards
        if (item.get("record_fingerprint"), item.get("record_sha256"))
        != (record_fingerprint, record_sha256)
    ]
    if len(retained_records) > MAX_RETAINED_INTENT_GUARDS:
        raise IphoneBridgeError(
            f"Too many surviving guarded freeze copies ({len(retained_records)}) "
            f"for {clean_dev!r}; resolve stale freeze copies before thawing",
            hint=f"Inspect and remove stale freeze copies under {freeze_dir}.",
        )
    payload: dict[str, Any] = {
        "device": clean_dev,
        "device_uuid": device_uuid,
        "state_filename": state_file.name,
        "record_sha256": record_sha256,
        "record_fingerprint": record_fingerprint,
        "started_at": datetime.now(UTC).isoformat(),
    }
    if retained_records:
        payload["retained_records"] = retained_records
    primary, fallback = thaw_intent_paths(freeze_dir, clean_dev)
    return _write_durable_marker_with_fallback(
        primary,
        fallback,
        payload,
        error_prefix=f"Cannot record thaw intent for {clean_dev!r} before unfreezing",
        hint=f"Ensure {freeze_dir} is writable before thawing {clean_dev!r}.",
    )


def _write_thaw_repair_marker(
    freeze_dir: Path,
    *,
    clean_dev: str,
    state_file: Path,
    state_dev: int,
    state_ino: int,
) -> Path | None:
    """Durably publish completion evidence for an empty-truncated freeze record repair."""
    payload: dict[str, Any] = {
        "device": clean_dev,
        "repaired_empty": True,
        "state_filename": state_file.name,
        "state_dev": state_dev,
        "state_ino": state_ino,
        "thawed_at": datetime.now(UTC).isoformat(),
    }
    primary, fallback = thaw_repair_marker_paths(freeze_dir, clean_dev)
    try:
        return _write_durable_marker_with_fallback(
            primary,
            fallback,
            payload,
            error_prefix=f"Cannot record empty-truncation repair marker for {clean_dev!r}",
            hint=f"Inspect and remove stale freeze state file {state_file} manually.",
        )
    except IphoneBridgeError as exc:
        logger.warning("%s", exc)
        return None


def _clear_thaw_intent(
    freeze_dir: Path,
    clean_dev: str,
    intent_path: Path | None = None,
) -> None:
    """Best-effort removal of thaw-intent marker(s) for ``clean_dev``."""
    candidates: list[Path] = []
    if intent_path is not None:
        candidates.append(intent_path)
    for path in thaw_intent_paths(freeze_dir, clean_dev):
        if path not in candidates:
            candidates.append(path)
    for path in candidates:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("Failed to remove thaw intent %s: %s", path, exc)
            continue
        with contextlib.suppress(OSError):
            fsync_dir(path.parent)


def _clear_thaw_repair_marker(freeze_dir: Path, clean_dev: str) -> None:
    """Best-effort removal of empty-truncation repair completion marker(s) for ``clean_dev``."""
    for path in thaw_repair_marker_paths(freeze_dir, clean_dev):
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("Failed to remove thaw repair marker %s: %s", path, exc)
            continue
        with contextlib.suppress(OSError):
            fsync_dir(path.parent)


def _read_thaw_intent_for_listing(path: Path) -> tuple[dict[str, Any] | None, bool]:
    """Read and parse a thaw-intent file; returns ``(parsed_or_None, unreadable_or_corrupt)``."""
    try:
        raw = read_regular_file_bytes_bounded(path, max_bytes=16384)
    except (SimboxError, OSError):
        return None, True
    if raw is None:
        return None, False
    try:
        text = raw.decode("utf-8")
        check_json_nesting_depth(text)
        doc = strict_json_loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None, True
    parsed = parse_thaw_intent(doc) if isinstance(doc, Mapping) else None
    if parsed is None:
        return None, True
    return parsed, False


@dataclass
class _ThawIntentIndex:
    names: set[str] = field(default_factory=set)
    fingerprints: set[str] = field(default_factory=set)
    digests: set[str] = field(default_factory=set)
    uncertain: bool = False

    def guards(self, path: Path, record: FrozenDeviceRecord, raw: bytes | None) -> bool:
        return (
            self.uncertain
            or path.name in self.names
            or f"{record.device}.json" in self.names
            or (bool(self.fingerprints) and freeze_record_fingerprint(record) in self.fingerprints)
            or (
                raw is not None
                and bool(self.digests)
                and hash_freeze_record_bytes(raw) in self.digests
            )
        )


def _index_thaw_intents(freeze_dir: Path) -> _ThawIntentIndex:
    """Read primary and fallback guards once per locked snapshot."""
    index = _ThawIntentIndex()
    scan_dirs: list[Path] = [freeze_dir]
    fallback_dir = freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME
    try:
        fb_st = os.lstat(fallback_dir)
    except OSError as exc:
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            return _ThawIntentIndex(uncertain=True)
        fb_st = None
    if fb_st is not None:
        if not stat.S_ISDIR(fb_st.st_mode):
            return _ThawIntentIndex(uncertain=True)
        scan_dirs.append(fallback_dir)
    for scan_dir in scan_dirs:
        try:
            with os.scandir(scan_dir) as entries:
                for entry in entries:
                    if not (entry.name.startswith(".") and entry.name.endswith(THAW_INTENT_SUFFIX)):
                        continue
                    parsed, had_err = _read_thaw_intent_for_listing(Path(entry.path))
                    if had_err:
                        mapped = intent_basename_from_filename(entry.name)
                        if mapped is None or not os.path.lexists(freeze_dir / mapped):
                            return _ThawIntentIndex(uncertain=True)
                        index.names.add(mapped)
                        continue
                    if parsed is None:
                        continue
                    for entry_fp, entry_sha, _entry_uuid in thaw_intent_guarded_entries(parsed):
                        if entry_fp is not None:
                            index.fingerprints.add(entry_fp)
                        if entry_sha is not None:
                            index.digests.add(entry_sha)
        except OSError as exc:
            if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
                return _ThawIntentIndex(uncertain=True)
    return index


def _invalidate_freeze_state_file_in_place(
    state_file: Path,
    clean_dev: str,
) -> tuple[
    Literal["tombstone_confirmed", "truncated_confirmed", "uncertain", "intact"],
    OSError | None,
    tuple[int, int] | None,
]:
    """Overwrite an un-unlinkable freeze state file in place with a non-frozen tombstone.

    Returns ``(status, error, dev_ino)`` distinguishing four outcomes:
    - ``("tombstone_confirmed", None, dev_ino)``: the file is already absent (``ENOENT``), or was
      truncated, overwritten with a valid completed-thaw tombstone, and durably ``fsync``ed.
    - ``("truncated_confirmed", None, dev_ino)``: tombstone write/sync failed, but fallback
      ``ftruncate(0)`` + ``fsync`` succeeded; callers must durably record repair completion
      evidence before retiring the thaw intent.
    - ``("uncertain", err, dev_ino)``: ``ftruncate(0)`` already mutated the file, but neither the
      tombstone ``fsync`` nor the fallback truncation ``fsync`` succeeded; callers must NOT
      re-freeze against destroyed recovery metadata and must NOT report confirmed invalidation.
    - ``("intact", err, None)``: opening, validating, or initial ``ftruncate(0)`` failed before
      the file was mutated, so the original freeze record remains intact on disk.
    """
    open_flags = (
        os.O_WRONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        try:
            fd = os.open(state_file, open_flags)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return "tombstone_confirmed", None, None
            return "intact", exc, None
        try:
            st = os.fstat(fd)
        except OSError as exc:
            return "intact", exc, None
        if not stat.S_ISREG(st.st_mode):
            return (
                "intact",
                OSError(errno.EINVAL, f"Freeze state file is not a regular file: {state_file}"),
                None,
            )
        dev_ino = (st.st_dev, st.st_ino)
        try:
            os.ftruncate(fd, 0)
        except OSError as exc:
            return "intact", exc, None
        payload = (
            json.dumps(
                {
                    "device": clean_dev,
                    "thawed": True,
                    "thawed_at": datetime.now(UTC).isoformat(),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        ).encode("utf-8")
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, f"Short write invalidating {state_file}")
                view = view[written:]
            os.fsync(fd)
            return "tombstone_confirmed", None, dev_ino
        except OSError as write_exc:
            # Original record was already truncated to 0 bytes; try to repair to a durably synced
            # empty file so callers can distinguish confirmed clearing from uncertain durability.
            try:
                os.ftruncate(fd, 0)
                os.fsync(fd)
            except OSError as repair_exc:
                logger.warning(
                    "Truncated freeze state file %s after write/sync error (%s), and fallback "
                    "sync also failed (%s); on-disk clearing durability is uncertain",
                    state_file,
                    write_exc,
                    repair_exc,
                )
                return "uncertain", repair_exc, dev_ino
            logger.warning(
                "Durably truncated freeze state file %s after write/sync error (%s); marker left "
                "empty",
                state_file,
                write_exc,
            )
            return "truncated_confirmed", None, dev_ino
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _has_surviving_equivalent_freeze_copy(
    freeze_dir: Path,
    *,
    exclude_name: str,
    record_fp: str | None,
    record_sha256: str | None,
) -> bool:
    """Return True if another freeze file matches the thawed record (or if scanning fails)."""
    if record_fp is None and record_sha256 is None:
        return False
    try:
        with os.scandir(freeze_dir) as entries:
            sibling_names = [
                entry.name
                for entry in entries
                if entry.name.endswith(".json") and entry.name != exclude_name
            ]
    except OSError:
        return True
    for name in sibling_names:
        sib_path = freeze_dir / name
        try:
            sib_raw = read_regular_file_bytes_bounded(sib_path, max_bytes=_MAX_FREEZE_STATE_BYTES)
        except (SimboxError, OSError):
            return True
        if sib_raw is None:
            continue
        if record_sha256 is not None and hash_freeze_record_bytes(sib_raw) == record_sha256:
            return True
        if record_fp is not None:
            try:
                raw_text = sib_raw.decode("utf-8")
                check_json_nesting_depth(raw_text)
                parsed_doc = strict_json_loads(raw_text)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                continue
            if isinstance(parsed_doc, dict):
                sib_rec = FrozenDeviceRecord.from_dict(parsed_doc)
                if sib_rec is not None and freeze_record_fingerprint(sib_rec) == record_fp:
                    return True
    return False


def _finalize_in_place_invalidation(
    freeze_dir: Path,
    clean_dev: str,
    state_file: Path,
    intent_path: Path | None,
    *,
    record_fp: str | None = None,
    record_sha256: str | None = None,
) -> tuple[Literal["confirmed", "uncertain", "intact"], OSError | None]:
    """Run in-place invalidation and retire thaw intent only when durable completion is proven."""
    try:
        raw_res: Any = _invalidate_freeze_state_file_in_place(state_file, clean_dev)
    except OSError as exc:
        return "intact", exc
    status = raw_res[0]
    err: OSError | None = raw_res[1]
    dev_ino: tuple[int, int] | None = raw_res[2] if len(raw_res) > 2 else None
    if status in {"tombstone_confirmed", "confirmed"}:
        _clear_thaw_intent_if_unneeded(
            freeze_dir,
            clean_dev,
            intent_path,
            exclude_name=state_file.name,
            record_fp=record_fp,
            record_sha256=record_sha256,
        )
        return "confirmed", None
    if status == "truncated_confirmed":
        if dev_ino is not None:
            marker = _write_thaw_repair_marker(
                freeze_dir,
                clean_dev=clean_dev,
                state_file=state_file,
                state_dev=dev_ino[0],
                state_ino=dev_ino[1],
            )
            if marker is not None:
                _clear_thaw_intent_if_unneeded(
                    freeze_dir,
                    clean_dev,
                    intent_path,
                    exclude_name=state_file.name,
                    record_fp=record_fp,
                    record_sha256=record_sha256,
                )
                return "confirmed", None
        return "uncertain", OSError(
            errno.EIO, f"Could not durably record empty-truncation repair for {state_file}"
        )
    if status == "uncertain":
        return "uncertain", err
    return "intact", err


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
    lock_cm = (
        _dir_advisory_lock(freeze_dir, ".freeze.lock")
        if freeze_dir is not None
        else contextlib.nullcontext()
    )
    with lock_cm:
        all_refrozen = True
        signaled: list[tuple[int, int]] = []
        for r_pid, r_start in resumed_pids:
            fd_slot = [-1]
            body_exc: BaseException | None = None
            try:
                with defer_sigint():
                    r_pidfd = _open_verified_pidfd(r_pid, my_uid, r_start, proc_root=proc_root)
                    if r_pidfd is not None:
                        fd_slot[0] = r_pidfd
                if fd_slot[0] < 0:
                    try:
                        cur = read_proc_uid_state_and_starttime(
                            r_pid, proc_root=proc_root, raise_on_io_error=True
                        )
                    except OSError:
                        cur = None
                    if cur is None and probe_pid_liveness_independent(r_pid) == "exited":
                        continue
                    if cur is not None and (
                        cur[0] != my_uid or cur[2] != r_start or cur[1] in {"Z", "X"}
                    ):
                        continue
                    all_refrozen = False
                    logger.warning(
                        "Could not verify PID %d for %r during thaw rollback",
                        r_pid,
                        clean_dev,
                    )
                    continue
                pidfd_send_signal(fd_slot[0], signal.SIGSTOP)
                signaled.append((r_pid, r_start))
            except ProcessLookupError:
                continue
            except OSError as stop_exc:
                all_refrozen = False
                logger.warning(
                    "Failed to re-freeze PID %d for %r after thaw error: %s",
                    r_pid,
                    clean_dev,
                    stop_exc,
                )
            except BaseException as exc:
                body_exc = exc
                raise
            finally:
                close_exc = close_fd_slots(fd_slot)
                if close_exc is not None and body_exc is None:
                    raise close_exc

        if not all_refrozen or not signaled:
            return all_refrozen
        if freeze_dir is None:
            logger.warning(
                "Refusing to confirm re-freeze for %r without freeze-directory lock serialization",
                clean_dev,
            )
            return False

        def _classify_pid(
            s_pid: int, s_start: int
        ) -> Literal["stopped", "done", "running", "unverifiable"]:
            try:
                info = read_proc_uid_state_and_starttime(
                    s_pid, proc_root=proc_root, raise_on_io_error=True
                )
            except OSError as exc:
                if probe_pid_liveness_independent(s_pid) == "exited":
                    return "done"
                logger.warning(
                    "Could not confirm re-frozen stopped state for PID %d (%r): %s",
                    s_pid,
                    clean_dev,
                    exc,
                )
                return "unverifiable"
            if info is None:
                if probe_pid_liveness_independent(s_pid) == "exited":
                    return "done"
                logger.warning(
                    "PID %d (%r) status/stat unavailable during thaw rollback without "
                    "confirmed exit",
                    s_pid,
                    clean_dev,
                )
                return "unverifiable"
            cur_uid, cur_state, cur_st = info
            if cur_uid != my_uid or cur_st != s_start or cur_state in {"Z", "X"}:
                return "done"
            if cur_state in {"T", "t"}:
                return "stopped"
            return "running"

        confirmed_stopped: set[tuple[int, int]] = set()
        deadline = time.monotonic() + max(0.0, wait_stopped_timeout)
        while True:
            pending: list[tuple[int, int]] = []
            for s_pid, s_start in signaled:
                status = _classify_pid(s_pid, s_start)
                if status == "unverifiable":
                    return False
                if status == "done":
                    continue
                if status == "stopped":
                    confirmed_stopped.add((s_pid, s_start))
                    continue
                if (s_pid, s_start) in confirmed_stopped:
                    logger.warning(
                        "PID %d for %r resumed concurrently during thaw rollback confirmation",
                        s_pid,
                        clean_dev,
                    )
                    return False
                pending.append((s_pid, s_start))
            if not pending:
                # Re-verify every signaled PID in a confirmation pass so a concurrent resume
                # of an earlier PID while checking later PIDs cannot report a stale True.
                for s_pid, s_start in signaled:
                    if _classify_pid(s_pid, s_start) not in {"stopped", "done"}:
                        logger.warning(
                            "PID %d for %r did not remain stopped during final thaw rollback "
                            "confirmation",
                            s_pid,
                            clean_dev,
                        )
                        return False
                return True
            if time.monotonic() >= deadline:
                logger.warning(
                    "PID(s) %r for %r did not reach stopped state within %.2fs during rollback",
                    [p for p, _ in pending],
                    clean_dev,
                    wait_stopped_timeout,
                )
                return False
            time.sleep(0.01)


def _refreeze_after_thaw(
    resumed: Sequence[tuple[int, int]],
    *,
    record: FrozenDeviceRecord,
    state_file: Path,
    proc_root: Path | None,
    prior_intent_active: bool,
) -> bool:
    """Under the thaw lock, cover children forked between SIGCONT and rollback."""
    pending = resumed
    known = dict(record.pids)
    try:
        for attempt in range(_SIGSTOP_RETRIES + 1):
            if not _refreeze_resumed_pids_best_effort(
                pending,
                clean_dev=record.device,
                my_uid=os.geteuid(),
                proc_root=proc_root,
                freeze_dir=state_file.parent,
            ):
                return False
            discovered = _discover_device_pids(
                record.device,
                proc_root=proc_root,
                expected_uuid=record.device_uuid,
                ps_uuid_bound_pids=known if record.device_uuid else None,
            )
            children = discover_stopped_parent_children(
                pending, proc_root=proc_root, expected_uuid=record.device_uuid
            )
            pending = sorted((set(children) | set(discovered)) - set(known.items()))
            if not pending:
                if attempt and not prior_intent_active:
                    atomic_write_json(state_file, record.to_dict())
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
            record = replace(record, pids=tuple(known.items()))
            _check_freeze_capacity(record)
            # The old intent only guards the original fingerprint. Mark the expanded
            # record explicitly until the next clean membership sweep.
            atomic_write_json(state_file, replace(record, thaw_recovery_needed=True).to_dict())
    except (OSError, SimboxError) as exc:
        logger.warning("Could not verify thaw rollback for %r: %s", record.device, exc)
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
    pidfd_slot = [-1]
    body_exc: BaseException | None = None
    try:
        with defer_sigint():
            pidfd = _open_verified_pidfd(pid, my_uid, starttime, proc_root=proc_root)
            if pidfd is not None:
                pidfd_slot[0] = pidfd
        if pidfd_slot[0] < 0:
            return False
        on_before_signal()
        maybe_resumed_pids.append((pid, starttime))
        try:
            pidfd_send_signal(pidfd_slot[0], signal.SIGCONT)
        except ProcessLookupError:
            maybe_resumed_pids.pop()
            on_not_resumed()
            return False
        except OSError as exc:
            maybe_resumed_pids.pop()
            on_not_resumed()
            raise IphoneBridgeError(f"Failed to resume PID {pid} for {clean_dev!r}: {exc}") from exc
        return True
    except OSError as exc:
        body_exc = exc
        raise IphoneBridgeError(
            f"Failed to open handle for PID {pid} ({clean_dev!r}): {exc}"
        ) from exc
    except BaseException as exc:
        body_exc = exc
        raise
    finally:
        close_exc = close_fd_slots(pidfd_slot)
        if close_exc is not None and body_exc is None:
            raise close_exc


def _extract_canonical_uuids(
    doc: Mapping[str, Any] | None,
    *,
    keys: tuple[str, ...] = ("udid", "uuid", "device_uuid"),
) -> frozenset[str]:
    """Return canonical lowercase UUIDs reported under explicit identity keys in ``doc``."""
    if not isinstance(doc, Mapping):
        return frozenset()
    found: set[str] = set()
    for key in keys:
        raw = doc.get(key)
        if isinstance(raw, str):
            stripped = raw.strip()
            if _CANONICAL_UUID_RE.match(stripped):
                found.add(stripped.lower())
    return frozenset(found)


def _match_unique_inventory_uuid(devices: Sequence[Any], device_name: str) -> str | None:
    """Return the unique canonical UUID matching ``device_name`` in ``devices``, or ``None``."""
    match = _match_inventory_entry(devices, device_name)
    return match[0] if match else None


def _match_inventory_entry(
    devices: Sequence[Any], device_name: str
) -> tuple[str, Mapping[str, Any]] | None:
    """Keep identity and health from the same unique inventory row."""
    target_key = device_name.strip().lower()
    if not target_key:
        return None
    normalized_entries: list[tuple[Any, Mapping[str, Any]]] = []
    matched_entries: list[tuple[Any, Mapping[str, Any]]] = []
    for item in devices:
        entry: Mapping[str, Any] | None = None
        if hasattr(item, "to_dict"):
            raw = item.to_dict()
            if isinstance(raw, Mapping):
                entry = raw
        elif isinstance(item, Mapping):
            entry = item
        if entry is None:
            continue
        normalized_entries.append((item, entry))
        matched = False
        for key in ("name", "device", "device_name", "udid", "uuid", "device_uuid", "id"):
            val = entry.get(key)
            if isinstance(val, str) and val.strip().lower() == target_key:
                matched = True
                break
        if not matched:
            resolved_uid = resolve_x86sim_device_uuid(entry)
            if resolved_uid is not None and resolved_uid == target_key:
                matched = True
        if matched:
            matched_entries.append((item, entry))
    if len(matched_entries) != 1:
        return None
    matched_item, matched_entry = matched_entries[0]
    resolved_target = resolve_x86sim_device_uuid(matched_entry)
    if resolved_target is None:
        return None
    for other_item, other_entry in normalized_entries:
        if other_item is matched_item and other_entry is matched_entry:
            continue
        if x86sim_device_claims_uuid(other_entry, resolved_target):
            return None
    return resolved_target, matched_entry


def _freeze_budget(timeout: float, deadline: float | None) -> float:
    if deadline is None:
        return timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FreezeIdentityMismatchError("SIGSTOP convergence deadline expired.")
    return min(timeout, remaining)


def _check_freeze_capacity(record: FrozenDeviceRecord) -> None:
    """Reserve room for the final UUID and a recovery flag before taking ownership."""
    largest = replace(record, device_uuid="0" * 36, thaw_recovery_needed=True)
    if len(json.dumps(largest.to_dict(), indent=2)) + 1 > _MAX_FREEZE_STATE_BYTES:
        raise IphoneBridgeError(f"Freeze record for {record.device!r} exceeds maximum size.")


def _stop_verified_pids(
    pids: Sequence[tuple[int, int]],
    stopped_handles: list[tuple[int, int, int]],
    *,
    proc_root: Path | None,
    deadline: float | None = None,
) -> None:
    """Transfer pidfd ownership before delivery, retaining all uncertain stops for rollback."""
    my_uid = os.geteuid()
    for pid, starttime in pids:
        pending_slot = [-1]
        acq_exc: BaseException | None = None
        try:
            with defer_sigint():
                pidfd = _open_verified_pidfd(pid, my_uid, starttime, proc_root=proc_root)
                if pidfd is not None:
                    pending_slot[0] = pidfd
            if pidfd is None:
                if deadline is not None:
                    raise FreezeIdentityMismatchError(f"Lost identity of late PID {pid}.")
                continue
            info = read_proc_uid_state_and_starttime(
                pid, proc_root=proc_root, raise_on_io_error=True
            )
            if info is not None and info[1] in {"T", "t"}:
                raise FreezeIdentityMismatchError(
                    f"Refusing to take ownership of already stopped PID {pid}."
                )
            with defer_sigint():
                _freeze_budget(_SIGSTOP_RETRY_SECONDS, deadline)
                stopped_handles.append((pid, starttime, pidfd))
                pending_slot[0] = -1
                try:
                    pidfd_send_signal(pidfd, signal.SIGSTOP)
                except OSError as exc:
                    # Only a definite non-delivery can relinquish rollback ownership.
                    if isinstance(exc, ProcessLookupError) or exc.errno in {
                        errno.ESRCH,
                        errno.EPERM,
                        errno.EACCES,
                        errno.EBADF,
                        errno.EINVAL,
                    }:
                        pending_slot[0] = stopped_handles.pop()[2]
                    if not isinstance(exc, ProcessLookupError):
                        raise
        except BaseException as exc:
            acq_exc = exc
            raise
        finally:
            close_exc = close_fd_slots(pending_slot)
            if close_exc is not None and acq_exc is None:
                raise close_exc


def _require_dedicated_cgroup(
    expected_cgroup: tuple[Path, int, int] | None,
    clean_expected_uuid: str | None,
    *,
    required: bool,
    exclusive: bool,
) -> bool:
    if expected_cgroup is not None and clean_expected_uuid is None:
        raise HostCheckError("Pinned cgroup freeze requires an expected UUID")
    required = required or expected_cgroup is not None
    if required and not exclusive:
        raise HostCheckError("Required cgroup freeze needs an exclusive cgroup guarantee")
    return required


def _select_freezer(
    pids: Sequence[tuple[int, int]],
    clean_dev: str,
    proc_root: Path | None,
    cgroup_root: Path | None,
    *,
    allow_cgroup_freeze: bool,
    require_cgroup: bool,
    expected_cgroup: tuple[Path, int, int] | None,
) -> Path | None:
    cg_file = (
        _find_dedicated_cgroup_freeze_file(
            pids,
            clean_dev,
            proc_root=proc_root,
            cgroup_root=cgroup_root,
            required=require_cgroup,
        )
        if allow_cgroup_freeze
        else None
    )
    if expected_cgroup is not None and cg_file != expected_cgroup[0]:
        raise IphoneBridgeError("Dedicated cgroup path changed")
    if require_cgroup and cg_file is None:
        raise IphoneBridgeError("Required dedicated cgroup unavailable")
    return cg_file


def _strict_members(
    expected_cgroup: tuple[Path, int, int] | None,
    record: FrozenDeviceRecord,
    proc_root: Path | None,
    *,
    normal_thaw: bool = False,
    cgroup_root: Path | None = None,
) -> dict[str, Any]:
    if expected_cgroup is None:
        return {}
    if normal_thaw:
        freeze_file = expected_cgroup[0]

        def verified_members() -> frozenset[int]:
            return pinned_thaw_members(
                record, freeze_file, proc_root=proc_root, cgroup_root=cgroup_root
            )

        return {
            "allowed_pids": verified_members(),
            "exact_members": True,
            "recheck_members": verified_members,
        }
    for pid, start in record.pids:
        info = read_proc_uid_state_and_starttime(pid, proc_root=proc_root)
        if info is None or info[0] != os.geteuid() or info[2] != start:
            raise IphoneBridgeError("Dedicated cgroup process identity changed")
    return {"allowed_pids": frozenset(dict(record.pids)), "exact_members": True}


class TurboPoolMixin(TurboAutomationMixin):
    """Warm simulator pool, zero-CPU freeze/thaw, and saved snapshot methods."""

    last_thaw_left_running: bool = False

    def pool_status(self, *, pool: str = "pool", timeout: float = 30.0) -> dict[str, Any]:
        clean_pool = _validate_safe_name(pool, "pool name")
        return self._run_json(
            ["pool", "status", "--pool", clean_pool, "--json"],
            label="pool status",
            timeout=timeout,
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
        clean_pool = _validate_safe_name(pool, "pool name")
        clean_count = _validate_non_neg_int(count, label="count", max_value=32)
        if clean_count < 1:
            raise IphoneBridgeError("Pool count must be >= 1")
        args = ["pool", "up", str(clean_count), "--pool", clean_pool]
        if model is not None:
            args.extend(["--model", _validate_model_name(model)])
        if preset is not None:
            if preset not in _VALID_POOL_PRESETS:
                valid = ", ".join(sorted(_VALID_POOL_PRESETS))
                raise HostCheckError(f"Invalid pool preset {preset!r}; expected one of: {valid}")
            args.extend(["--preset", preset])
        if from_saved is not None:
            args.extend(["--from", _validate_safe_name(from_saved, "saved state name")])
        if watch_model is not None:
            args.extend(["--watch-model", _validate_model_name(watch_model)])
        elif watch:
            args.append("--watch")
        if reserve_mb is not None:
            clean_res = _validate_non_neg_int(reserve_mb, label="reserve_mb", max_value=1_048_576)
            args.extend(["--reserve-mb", str(clean_res)])
        if force:
            args.append("--force")
        args.append("--json")
        return self._run_json(args, label="pool up", timeout=timeout)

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
        clean_pool = _validate_safe_name(pool, "pool name")
        clean_ttl = _validate_non_neg_int(ttl, label="ttl", max_value=86_400)
        if clean_ttl < 10:
            raise HostCheckError("Pool lease --ttl must be >= 10 seconds")
        if reset not in _VALID_RESET_MODES:
            valid = ", ".join(sorted(_VALID_RESET_MODES))
            raise HostCheckError(f"Invalid pool reset mode {reset!r}; expected one of: {valid}")
        if priority not in _VALID_PRIORITIES:
            valid = ", ".join(sorted(_VALID_PRIORITIES))
            raise HostCheckError(f"Invalid pool priority {priority!r}; expected one of: {valid}")
        clean_wait = _validate_non_neg_int(wait, label="wait", max_value=3600)
        clean_timeout = _validate_timeout(timeout)

        args = [
            "pool",
            "take",
            "--pool",
            clean_pool,
            "--ttl",
            str(clean_ttl),
            "--reset",
            reset,
            "--priority",
            priority,
        ]
        if clean_wait > 0:
            args.extend(["--wait", str(clean_wait)])
        if paired_watch:
            args.append("--paired-watch")
        if holder is not None:
            args.extend(["--holder", _validate_non_flag_text(holder, "holder")])
        args.append("--json")
        return self._run_json(
            args, label="pool take", timeout=max(clean_timeout, float(clean_wait) + 30.0)
        )

    def pool_release(
        self,
        device: str,
        *,
        pool: str = "pool",
        reset: str | None = None,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        clean_pool = _validate_safe_name(pool, "pool name")
        args = ["pool", "release", clean_dev, "--pool", clean_pool]
        if reset is not None:
            if reset not in _VALID_RESET_MODES:
                valid = ", ".join(sorted(_VALID_RESET_MODES))
                raise HostCheckError(f"Invalid pool reset mode {reset!r}; expected one of: {valid}")
            args.extend(["--reset", reset])
        args.append("--json")
        return self._run_json(args, label="pool release", timeout=timeout)

    def pool_renew(
        self,
        device: str,
        *,
        pool: str = "pool",
        ttl: int = 1800,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        clean_pool = _validate_safe_name(pool, "pool name")
        clean_ttl = _validate_non_neg_int(ttl, label="ttl", max_value=86_400)
        if clean_ttl < 10:
            raise HostCheckError("Pool lease --ttl must be >= 10 seconds")
        return self._run_json(
            ["pool", "renew", clean_dev, "--pool", clean_pool, "--ttl", str(clean_ttl), "--json"],
            label="pool renew",
            timeout=timeout,
        )

    def pool_down(
        self,
        *,
        pool: str = "pool",
        delete: bool = False,
        force: bool = False,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        clean_pool = _validate_safe_name(pool, "pool name")
        args = ["pool", "down", "--pool", clean_pool]
        if delete:
            args.append("--delete")
        if force:
            args.append("--force")
        args.append("--json")
        return self._run_json(args, label="pool down", timeout=timeout)

    def pool_ksm(self, mode: str | None = None, *, timeout: float = 30.0) -> dict[str, Any]:
        args = ["pool", "ksm"]
        if mode is not None:
            if mode not in _VALID_KSM_MODES:
                valid = ", ".join(sorted(_VALID_KSM_MODES))
                raise HostCheckError(f"Invalid KSM mode {mode!r}; expected one of: {valid}")
            args.append(mode)
        args.append("--json")
        return self._run_json(args, label="pool ksm", timeout=timeout)

    # --- Cgroup / SIGSTOP freeze and thaw ---

    def _probe_device_uuid(self, device_name: str, *, timeout: float) -> str | None:
        return _match_unique_inventory_uuid(self._inventory(timeout=timeout), device_name)

    def _inventory(self, *, timeout: float) -> Sequence[Any]:
        try:
            list_fn = getattr(self, "list_devices", None)
            if not callable(list_fn):
                list_fn = self._list_devices_fn
            if list_fn is not None:
                # Preserve legacy zero-argument inventory providers without replaying
                # a timed provider that raises TypeError inside its implementation.
                try:
                    inspect.signature(list_fn).bind(timeout=timeout)
                except (TypeError, ValueError):
                    devices = list_fn()
                else:
                    devices = list_fn(timeout=timeout)
            else:
                client = NativeSimulatorClient(
                    binary_path=self._binary_override,
                    paths=self._paths,
                    env_overrides=self._env_overrides,
                )
                devices = client.list_devices(timeout=timeout)
        except (SimboxError, OSError):
            return ()
        if not isinstance(devices, Sequence) or isinstance(devices, (str, bytes)):
            return ()
        return devices

    @staticmethod
    def _clear_stale_completion_marker_locked(
        freeze_dir: Path,
        state_file: Path,
        clean_dev: str,
        existing_doc: Mapping[str, Any],
    ) -> None:
        """Durably remove a leftover thawed tombstone or repaired-empty marker before freezing."""
        if not (
            is_thawed_tombstone(existing_doc, expected_filename=state_file.name)
            or is_trusted_repaired_empty_record(freeze_dir, state_file)
        ):
            try:
                fsync_dir_strict(freeze_dir)
            except OSError as sync_exc:
                raise IphoneBridgeError(
                    f"Cannot freeze native device {clean_dev!r}: directory sync for "
                    f"{freeze_dir} failed ({sync_exc})",
                    hint=f"Check the freeze directory {freeze_dir} and retry.",
                ) from sync_exc
            return
        try:
            state_file.unlink(missing_ok=True)
            fsync_dir_strict(freeze_dir)
        except OSError as cleanup_exc:
            raise IphoneBridgeError(
                f"Cannot freeze native device {clean_dev!r}: stale thawed completion "
                f"marker {state_file} could not be durably removed ({cleanup_exc})",
                hint=f"Remove stale freeze state file {state_file} manually before freezing.",
            ) from cleanup_exc
        _clear_thaw_repair_marker(freeze_dir, clean_dev)

    def _collect_ps_discovery_hints(
        self,
        clean_dev: str,
        *,
        clean_timeout: float,
        clean_expected_uuid: str | None,
        retry_deadline: float | None = None,
        proc_root: Path | None,
    ) -> tuple[list[int], frozenset[str], dict[int, int]]:
        """Collect PIDs, claimed UUIDs, and generation-pinned UUID bindings from ``x86sim ps``."""
        ps_pids: list[int] = []
        ps_uuids: frozenset[str] = frozenset()
        ps_uuid_bound_pids: dict[int, int] = {}
        pre_ps_starttimes: dict[int, int] = (
            snapshot_proc_starttimes(proc_root=proc_root, uid=os.geteuid())
            if clean_expected_uuid is not None
            else {}
        )
        try:
            ps_doc = self.ps(clean_dev, timeout=_freeze_budget(clean_timeout, retry_deadline))
            ps_uuids = _extract_canonical_uuids(ps_doc)
            report_matches_expected = clean_expected_uuid is not None and ps_uuids == frozenset(
                {clean_expected_uuid}
            )
            raw_procs = ps_doc.get("processes") or ps_doc.get("procs") or []
            if isinstance(raw_procs, list):
                for entry in raw_procs:
                    if not isinstance(entry, dict):
                        continue
                    entry_uuids = _extract_canonical_uuids(entry)
                    if (
                        clean_expected_uuid is not None
                        and entry_uuids
                        and entry_uuids != frozenset({clean_expected_uuid})
                    ):
                        raise FreezeIdentityMismatchError(
                            f"Refusing to freeze native device {clean_dev!r}: process entry "
                            f"claimed UUID(s) {sorted(entry_uuids)!r} "
                            f"(expected {clean_expected_uuid!r})."
                        )
                    entry_bound = clean_expected_uuid is not None and (
                        entry_uuids == frozenset({clean_expected_uuid})
                        or (not entry_uuids and report_matches_expected)
                    )
                    raw_entry_st = entry.get("starttime")
                    entry_st = (
                        raw_entry_st
                        if (
                            isinstance(raw_entry_st, int)
                            and not isinstance(raw_entry_st, bool)
                            and 0 < raw_entry_st <= MAX_STARTTIME_TICKS
                        )
                        else None
                    )
                    for key in ("linux_pid", "host_pid"):
                        val = entry.get(key)
                        if (
                            isinstance(val, int)
                            and not isinstance(val, bool)
                            and 1 < val <= _MAX_LINUX_PID
                        ):
                            ps_pids.append(val)
                            if entry_bound:
                                if entry_st is not None:
                                    if (
                                        val not in pre_ps_starttimes
                                        or pre_ps_starttimes[val] == entry_st
                                    ):
                                        ps_uuid_bound_pids[val] = entry_st
                                elif val in pre_ps_starttimes:
                                    ps_uuid_bound_pids[val] = pre_ps_starttimes[val]
        except FreezeIdentityMismatchError:
            raise
        except SimboxError:
            pass

        if (
            clean_expected_uuid is not None
            and ps_uuids
            and ps_uuids != frozenset({clean_expected_uuid})
        ):
            raise FreezeIdentityMismatchError(
                f"Refusing to freeze native device {clean_dev!r}: process report claimed "
                f"UUID(s) {sorted(ps_uuids)!r} (expected {clean_expected_uuid!r})."
            )
        return ps_pids, ps_uuids, ps_uuid_bound_pids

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
        """Verify the full snapshot and return only verified new running SIGSTOP targets."""
        my_uid = os.geteuid()
        frozen_pid_set = frozenset(record.pids)

        if record.method == "sigstop":
            deadline = time.monotonic() + min(_freeze_budget(clean_timeout, retry_deadline), 2.0)
            while True:
                pending: list[int] = []
                for pid, st in record.pids:
                    try:
                        info = read_proc_uid_state_and_starttime(
                            pid, proc_root=proc_root, raise_on_io_error=True
                        )
                    except OSError as exc:
                        if probe_pid_liveness_independent(pid) == "exited":
                            continue
                        raise FreezeIdentityMismatchError(
                            f"Refusing pinned freeze for native device {clean_dev!r}: "
                            f"could not confirm stopped state for PID {pid} ({exc})."
                        ) from exc
                    if info is None:
                        if probe_pid_liveness_independent(pid) == "exited":
                            continue
                        raise FreezeIdentityMismatchError(
                            f"Refusing pinned freeze for native device {clean_dev!r}: "
                            f"PID {pid} status/stat unavailable without confirmed exit."
                        )
                    cur_uid, cur_state, cur_st = info
                    if cur_uid != my_uid or cur_st != st:
                        continue
                    if cur_state in {"T", "t", "Z", "X"}:
                        continue
                    pending.append(pid)
                if not pending:
                    break
                if time.monotonic() >= deadline:
                    raise FreezeIdentityMismatchError(
                        f"Refusing pinned freeze for native device {clean_dev!r}: "
                        f"PID(s) {pending!r} bound to UUID {clean_expected_uuid!r} did not enter "
                        "stopped state after SIGSTOP."
                    )
                time.sleep(min(0.01, _freeze_budget(clean_timeout, retry_deadline)))

        post_ps_pids, _post_ps_uuids, post_ps_uuid_bound_pids = self._collect_ps_discovery_hints(
            clean_dev,
            clean_timeout=_freeze_budget(clean_timeout, retry_deadline),
            retry_deadline=retry_deadline,
            clean_expected_uuid=clean_expected_uuid,
            proc_root=proc_root,
        )
        merged_bound = dict(pre_ps_uuid_bound_pids)
        merged_bound.update(post_ps_uuid_bound_pids)
        post_pids = _discover_device_pids(
            clean_dev,
            ps_pids=post_ps_pids,
            proc_root=proc_root,
            expected_uuid=clean_expected_uuid,
            ps_uuid_bound_pids=merged_bound,
        )
        if not post_pids:
            raise FreezeIdentityMismatchError(
                f"Refusing pinned freeze for native device {clean_dev!r}: "
                f"no frozen Linux processes remain verified for UUID {clean_expected_uuid!r}."
            )
        unstopped = [item for item in post_pids if item not in frozen_pid_set]
        recorded_pids = {pid for pid, _ in record.pids}
        if unstopped and (
            record.method != "sigstop" or any(pid in recorded_pids for pid, _ in unstopped)
        ):
            raise FreezeIdentityMismatchError(
                f"Refusing pinned freeze for native device {clean_dev!r}: "
                f"unstopped process(es) {unstopped!r} bound to UUID {clean_expected_uuid!r} "
                "detected after freeze."
            )

        if record.method == "cgroup_v2":
            if cg_file is None:
                raise FreezeIdentityMismatchError(
                    f"Refusing pinned freeze for native device {clean_dev!r}: "
                    "missing cgroup.freeze path during post-freeze verification."
                )
            expected_identity = (
                (record.cgroup_dev, record.cgroup_ino)
                if record.cgroup_dev is not None and record.cgroup_ino is not None
                else None
            )
            if record.pinned_cgroup:
                if frozenset(post_pids) != frozen_pid_set:
                    raise FreezeIdentityMismatchError("Dedicated cgroup process set changed")
                for pid, start in post_pids:
                    info = read_proc_uid_state_and_starttime(pid, proc_root=proc_root)
                    if info is None or info[0] != my_uid or info[2] != start:
                        raise FreezeIdentityMismatchError(
                            "Dedicated cgroup process identity changed"
                        )
            verify_cgroup_frozen_membership(
                cg_file,
                clean_dev,
                allowed_pids=frozenset(p for p, _ in record.pids),
                post_pids=post_pids,
                exact_members=record.pinned_cgroup,
                expected_identity=expected_identity,
                proc_root=proc_root,
                cgroup_root=cgroup_root,
            )

        verify_pids_uuid_binding(
            post_pids,
            device_name=clean_dev,
            expected_uuid=clean_expected_uuid,
            ps_uuid_bound_pids=merged_bound,
            proc_root=proc_root,
            pid_uuid_binding_fn=pid_uuid_binding,
        )
        if record.method == "sigstop":
            late_running = []
            for cand_pid, cand_st in post_pids:
                try:
                    post_info = read_proc_uid_state_and_starttime(
                        cand_pid, proc_root=proc_root, raise_on_io_error=True
                    )
                except OSError as exc:
                    raise FreezeIdentityMismatchError(
                        f"Refusing pinned freeze for native device {clean_dev!r}: "
                        f"could not confirm post-freeze stopped state for PID {cand_pid} ({exc})."
                    ) from exc
                if post_info is not None and post_info[1] in {"Z", "X"}:
                    continue
                # A pre-stopped newcomer is not ours to resume on rollback or thaw.
                allowed_states = {"T", "t"} if cand_pid in recorded_pids else {"R", "S", "D", "I"}
                if (
                    post_info is None
                    or post_info[0] != my_uid
                    or post_info[2] != cand_st
                    or post_info[1] not in allowed_states
                ):
                    raise FreezeIdentityMismatchError(
                        f"Refusing pinned freeze for native device {clean_dev!r}: "
                        f"post-freeze PID {cand_pid} has unexpected identity or state "
                        f"(observed={post_info!r})."
                    )
                if cand_pid not in recorded_pids:
                    late_running.append((cand_pid, cand_st))
            return late_running
        return unstopped

    @staticmethod
    def _rollback_early_sigstop_handles(
        stopped_handles: Sequence[tuple[int, int, int]],
        *,
        clean_dev: str,
        now_iso: str,
        state_file: Path,
    ) -> None:
        """Resume stopped pidfds or persist an unverified recovery record on failure/interrupt."""
        unresolved_pids: dict[int, int] = {spid: stime for spid, stime, _fd in stopped_handles}
        try:
            for spid, _stime, spidfd in stopped_handles:
                try:
                    pidfd_send_signal(spidfd, signal.SIGCONT)
                except ProcessLookupError:
                    unresolved_pids.pop(spid, None)
                except OSError:
                    pass
                else:
                    unresolved_pids.pop(spid, None)
        finally:
            if unresolved_pids:
                recovery_record = FrozenDeviceRecord(
                    device=clean_dev,
                    method="sigstop",
                    frozen_at=now_iso,
                    cgroup_freeze_file=None,
                    pids=tuple(unresolved_pids.items()),
                    device_uuid=None,
                    thaw_recovery_needed=True,
                )
                try:
                    atomic_write_json(state_file, recovery_record.to_dict())
                except OSError as save_exc:
                    logger.warning(
                        "Failed to save early SIGSTOP recovery record %s for %r: %s",
                        state_file,
                        clean_dev,
                        save_exc,
                    )

    def _discover_freeze_targets(
        self,
        clean_dev: str,
        *,
        clean_timeout: float,
        clean_expected_uuid: str | None,
        proc_root: Path | None,
    ) -> tuple[list[tuple[int, int]], dict[int, int], frozenset[str]]:
        def discover() -> tuple[list[tuple[int, int]], dict[int, int], frozenset[str]]:
            ps_pids, ps_uuids, ps_uuid_bound_pids = self._collect_ps_discovery_hints(
                clean_dev,
                clean_timeout=clean_timeout,
                clean_expected_uuid=clean_expected_uuid,
                proc_root=proc_root,
            )

            pids = _discover_device_pids(
                clean_dev,
                ps_pids=ps_pids,
                proc_root=proc_root,
                expected_uuid=clean_expected_uuid,
                ps_uuid_bound_pids=ps_uuid_bound_pids,
            )
            if not pids:
                if clean_expected_uuid is not None:
                    raise FreezeIdentityMismatchError(
                        f"Refusing UUID-bound freeze for native device {clean_dev!r}: "
                        f"no running Linux processes verified for UUID {clean_expected_uuid!r}."
                    )
                raise IphoneBridgeError(
                    f"No running Linux processes found for native device {clean_dev!r}",
                    hint=f"Boot it first with 'simbox native boot {clean_dev}'.",
                )
            if clean_expected_uuid is not None:
                verify_pids_uuid_binding(
                    pids,
                    device_name=clean_dev,
                    expected_uuid=clean_expected_uuid,
                    ps_uuid_bound_pids=ps_uuid_bound_pids,
                    proc_root=proc_root,
                    pid_uuid_binding_fn=pid_uuid_binding,
                )

            return pids, ps_uuid_bound_pids, ps_uuids

        # A short-lived helper can disappear between enumeration and UUID checks.
        # Retry only before effects, with fresh ps hints and the same inventory pin.
        try:
            return discover()
        except FreezeIdentityMismatchError as exc:
            missing = exc.unverified_pid
            if missing is None or probe_pid_liveness_independent(missing) != "exited":
                raise
            survivors = {pair for pair in exc.candidates if pair[0] != missing}
            pids, bindings, uuids = discover()
            if not survivors.issubset(pids) or any(pid == missing for pid, _ in pids):
                raise
            return pids, bindings, uuids

    def freeze_device(
        self,
        device: str,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
        exclusive_cgroup: bool | None = None,
        require_cgroup: bool = False,
        expected_cgroup: tuple[Path, int, int] | None = None,
        pin_inventory_uuid: bool = False,
        expected_uuid: str | None = None,
        timeout: float = 30.0,
    ) -> FrozenDeviceRecord:
        """Pause a running Linux-native device and record its process identities.

        require_cgroup forbids signal fallback and requires manager exclusivity.
        expected_cgroup pins the validated control path and directory device/inode.
        Keep manager exclusivity through thaw and any recovery.
        """
        clean_dev = _validate_device_name(device)
        clean_timeout = _validate_timeout(timeout)
        clean_expected_uuid: str | None = None
        if expected_uuid is not None:
            clean_expected_uuid = extract_x86sim_uuid(expected_uuid)
            if clean_expected_uuid is None:
                raise HostCheckError(
                    f"Invalid expected_uuid for native device {clean_dev!r}: {expected_uuid!r}"
                )
        state_file = self._paths.native_freeze_dir / f"{clean_dev}.json"
        allow_cgroup_freeze = (
            exclusive_cgroup
            if exclusive_cgroup is not None
            else os.environ.get("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "").strip() == "1"
        )

        require_cgroup = _require_dedicated_cgroup(
            expected_cgroup,
            clean_expected_uuid,
            required=require_cgroup,
            exclusive=allow_cgroup_freeze,
        )
        freeze_dir = self._paths.native_freeze_dir
        with _dir_advisory_lock(freeze_dir, ".freeze.lock"):
            existing_doc: dict[str, Any] = {}
            if not is_trusted_repaired_empty_record(freeze_dir, state_file):
                strict_existing = _read_strict_freeze_json_with_bytes(
                    state_file, max_bytes=_MAX_FREEZE_STATE_BYTES
                )
                if strict_existing is not None:
                    existing_doc, _existing_raw = strict_existing
                    if FrozenDeviceRecord.from_dict(existing_doc) is not None:
                        raise IphoneBridgeError(
                            f"Native device {clean_dev!r} is already recorded as frozen",
                            hint=f"Wake it first with 'simbox turbo thaw {clean_dev}'.",
                        )
                    if not is_thawed_tombstone(existing_doc, expected_filename=state_file.name):
                        raise IphoneBridgeError(
                            f"Cannot freeze native device {clean_dev!r}: existing freeze record "
                            f"{state_file.name!r} is unusable",
                            hint=(
                                f"Inspect or repair freeze record {state_file} before "
                                f"freezing {clean_dev!r}."
                            ),
                        )
            self._clear_stale_completion_marker_locked(
                freeze_dir, state_file, clean_dev, existing_doc
            )

            # Bracket discovery, ps, and freeze with pre- and post-freeze live inventory probes
            # under .freeze.lock so device_uuid is recorded ONLY when the same unique canonical
            # UUID is verified before ps/discovery and immediately after freezing (CR R56 #1).
            pre_freeze_uuid = self._probe_device_uuid(clean_dev, timeout=clean_timeout)
            if pin_inventory_uuid and clean_expected_uuid is None:
                clean_expected_uuid = pre_freeze_uuid
            if clean_expected_uuid is not None and pre_freeze_uuid != clean_expected_uuid:
                raise FreezeIdentityMismatchError(
                    f"Refusing to freeze native device {clean_dev!r}: live inventory resolved "
                    f"UUID {pre_freeze_uuid!r} (expected {clean_expected_uuid!r})."
                )

            pids, ps_uuid_bound_pids, ps_uuids = self._discover_freeze_targets(
                clean_dev,
                clean_timeout=clean_timeout,
                clean_expected_uuid=clean_expected_uuid,
                proc_root=proc_root,
            )
            if len(ps_uuids) > 1 or (
                len(ps_uuids) == 1
                and pre_freeze_uuid is not None
                and next(iter(ps_uuids)) != pre_freeze_uuid
            ):
                pre_freeze_uuid = None

            # Only use cgroup.freeze when the cgroup manager explicitly guarantees
            # exclusive device ownership across the write; otherwise use race-free pidfd handles.
            cg_file = _select_freezer(
                pids,
                clean_dev,
                proc_root,
                cgroup_root,
                allow_cgroup_freeze=allow_cgroup_freeze,
                require_cgroup=require_cgroup,
                expected_cgroup=expected_cgroup,
            )
            if clean_expected_uuid is not None:
                recheck_uuid = self._probe_device_uuid(clean_dev, timeout=clean_timeout)
                if recheck_uuid != clean_expected_uuid:
                    raise FreezeIdentityMismatchError(
                        f"Refusing to freeze native device {clean_dev!r}: live inventory "
                        f"changed to UUID {recheck_uuid!r} before freeze effect "
                        f"(expected {clean_expected_uuid!r})."
                    )
            now_iso = datetime.now(UTC).isoformat()
            allowed_pid_set = frozenset(p for p, _ in pids)
            _check_freeze_capacity(
                FrozenDeviceRecord(
                    device=clean_dev,
                    method="cgroup_v2" if cg_file else "sigstop",
                    frozen_at=now_iso,
                    pids=tuple(pids),
                    cgroup_freeze_file=str(cg_file) if cg_file else None,
                    pinned_cgroup=expected_cgroup is not None,
                    cgroup_dev=2**64 - 1,
                    cgroup_ino=2**64 - 1,
                )
            )

            record: FrozenDeviceRecord | None = None
            saved = False
            write_started = False
            uncertain_handled = False
            cg_dev: int | None = None
            cg_ino: int | None = None
            cg_identity_box: list[tuple[int, int]] = []
            stopped_handles: list[tuple[int, int, int]] = []
            try:
                if cg_file is not None:
                    try:
                        cg_kwargs: dict[str, Any] = {
                            "device_name": clean_dev,
                            "cgroup_root": cgroup_root,
                            "allowed_pids": allowed_pid_set,
                            "wait_frozen_timeout": min(clean_timeout, 5.0),
                        }
                        if expected_cgroup is not None:
                            cg_kwargs["expected_identity"] = expected_cgroup[1:]
                            cg_kwargs["exact_members"] = True
                        if _write_cgroup_freeze_value is write_cgroup_freeze_value:
                            cg_kwargs["out_identity"] = cg_identity_box
                        cg_dev, cg_ino = _write_cgroup_freeze_value(cg_file, "1", **cg_kwargs)
                    except _CgroupFreezeUncertainError as exc:
                        # Persist an actionable record so the operator can still thaw the cgroup.
                        # Keep ``record`` and ``cg_identity_box`` available until the save finishes
                        # so an interrupt before replacement still enters guarded rollback/recovery.
                        record = FrozenDeviceRecord(
                            device=clean_dev,
                            method="cgroup_v2",
                            pinned_cgroup=expected_cgroup is not None,
                            device_uuid=clean_expected_uuid if expected_cgroup else None,
                            frozen_at=now_iso,
                            cgroup_freeze_file=str(cg_file),
                            pids=tuple(pids),
                            thaw_recovery_needed=expected_cgroup is not None,
                            cgroup_dev=exc.cgroup_dev,
                            cgroup_ino=exc.cgroup_ino,
                        )
                        try:
                            atomic_write_json(state_file, record.to_dict())
                        except OSError as save_exc:
                            uncertain_handled = True
                            cg_identity_box.clear()
                            recovery = (
                                "quarantine the host and inspect the pinned scope"
                                if expected_cgroup
                                else f"unfreeze manually with: echo 0 > {cg_file}"
                            )
                            raise IphoneBridgeError(
                                f"Cgroup freeze for {clean_dev!r} could not be confirmed or "
                                f"reverted and saving recovery state {state_file} failed "
                                f"({save_exc}); {recovery}"
                            ) from exc
                        uncertain_handled = True
                        cg_identity_box.clear()
                        if exc.cause is not None and not isinstance(exc.cause, Exception):
                            raise exc.cause from exc
                        message = (
                            "Uncertain freeze recorded. Recover only with the pinned cgroup "
                            "and verified membership."
                            if expected_cgroup
                            else exc.message
                        )
                        raise IphoneBridgeError(message) from exc
                    record = FrozenDeviceRecord(
                        device=clean_dev,
                        method="cgroup_v2",
                        pinned_cgroup=expected_cgroup is not None,
                        device_uuid=clean_expected_uuid if expected_cgroup else None,
                        frozen_at=now_iso,
                        cgroup_freeze_file=str(cg_file),
                        pids=tuple(pids),
                        cgroup_dev=cg_dev,
                        cgroup_ino=cg_ino,
                    )
                else:
                    _stop_verified_pids(pids, stopped_handles, proc_root=proc_root)
                    stopped = [(p, st) for p, st, _fd in stopped_handles]
                    if not stopped:
                        raise IphoneBridgeError(
                            f"All processes for native device {clean_dev!r} exited before freeze"
                        )
                    record = FrozenDeviceRecord(
                        device=clean_dev,
                        method="sigstop",
                        frozen_at=now_iso,
                        cgroup_freeze_file=None,
                        pids=tuple(stopped),
                    )
                retry_deadline: float | None = None
                observed_uuid: str | None = None
                persisted_pids: frozenset[tuple[int, int]] = frozenset()
                for attempt in range(_SIGSTOP_RETRIES + 1):
                    # Each sweep must have a provisional thaw record before releasing pidfds.
                    # Probe inventory before rediscovery so forks during the probe are included.
                    write_started = True
                    atomic_write_json(state_file, record.to_dict())
                    saved = True
                    persisted_pids = frozenset(record.pids)
                    close_tracked_handles(stopped_handles)
                    if attempt == 0:
                        _clear_thaw_intent_if_unneeded(
                            state_file.parent, clean_dev, exclude_name=state_file.name
                        )
                        _clear_thaw_repair_marker(state_file.parent, clean_dev)
                    if clean_expected_uuid is not None or pre_freeze_uuid is not None:
                        observed_uuid = self._probe_device_uuid(
                            clean_dev, timeout=_freeze_budget(clean_timeout, retry_deadline)
                        )
                    if clean_expected_uuid is None:
                        break
                    if observed_uuid != clean_expected_uuid:
                        raise FreezeIdentityMismatchError(
                            f"Refusing pinned freeze for native device {clean_dev!r}: "
                            f"post-freeze inventory resolved UUID {observed_uuid!r} "
                            f"(expected {clean_expected_uuid!r})."
                        )
                    late = self._verify_pinned_freeze_membership(
                        clean_dev=clean_dev,
                        clean_expected_uuid=clean_expected_uuid,
                        clean_timeout=clean_timeout,
                        record=record,
                        cg_file=cg_file,
                        pre_ps_uuid_bound_pids=ps_uuid_bound_pids,
                        proc_root=proc_root,
                        cgroup_root=cgroup_root,
                        retry_deadline=retry_deadline,
                    )
                    if not late:
                        break
                    if require_cgroup:
                        raise FreezeIdentityMismatchError(
                            "Unexpected late processes during required cgroup freeze"
                        )
                    if attempt == _SIGSTOP_RETRIES:
                        raise FreezeIdentityMismatchError(
                            f"Refusing pinned freeze for {clean_dev!r}: unstopped "
                            f"process(es) {late!r} after SIGSTOP retries."
                        )
                    _freeze_budget(clean_timeout, retry_deadline)
                    if retry_deadline is None:
                        retry_deadline = time.monotonic() + min(
                            clean_timeout, _SIGSTOP_RETRY_SECONDS
                        )
                    _check_freeze_capacity(replace(record, pids=record.pids + tuple(late)))
                    _stop_verified_pids(
                        late, stopped_handles, proc_root=proc_root, deadline=retry_deadline
                    )
                    record = replace(
                        record, pids=record.pids + tuple((p, st) for p, st, _ in stopped_handles)
                    )
                expected_post_uuid = (
                    clean_expected_uuid if clean_expected_uuid is not None else pre_freeze_uuid
                )
                if observed_uuid is not None and observed_uuid == expected_post_uuid:
                    record = replace(record, device_uuid=observed_uuid)
                    atomic_write_json(state_file, record.to_dict())
                    _clear_thaw_intent_if_unneeded(
                        state_file.parent, clean_dev, exclude_name=state_file.name
                    )
                    _clear_thaw_repair_marker(state_file.parent, clean_dev)
            except BaseException as exc:
                if not uncertain_handled:
                    if record is None and cg_file is not None:
                        eff_cg_dev = cg_dev
                        eff_cg_ino = cg_ino
                        if (eff_cg_dev is None or eff_cg_ino is None) and cg_identity_box:
                            eff_cg_dev, eff_cg_ino = cg_identity_box[0]
                        if eff_cg_dev is not None and eff_cg_ino is not None:
                            record = FrozenDeviceRecord(
                                device=clean_dev,
                                method="cgroup_v2",
                                frozen_at=now_iso,
                                cgroup_freeze_file=str(cg_file),
                                pids=tuple(pids),
                                pinned_cgroup=expected_cgroup is not None,
                                device_uuid=clean_expected_uuid if expected_cgroup else None,
                                cgroup_dev=eff_cg_dev,
                                cgroup_ino=eff_cg_ino,
                            )
                    if record is not None and (saved or write_started or not stopped_handles):
                        if saved and stopped_handles:
                            unpersisted = [
                                (pid, st, fd)
                                for pid, st, fd in stopped_handles
                                if (pid, st) not in persisted_pids
                            ]
                            if unpersisted:
                                # A retry can be interrupted inside SIGSTOP, before record
                                # replacement or while closing handles. Include each identity once.
                                tracked = dict(record.pids)
                                tracked.update((pid, st) for pid, st, _ in unpersisted)
                                record = replace(record, pids=tuple(tracked.items()))
                                # Rollback may refuse to resume anything if the guard cannot be
                                # written or read. Make all late stops recoverable before that
                                # probe, or release them before closing their handles.
                                try:
                                    atomic_write_json(state_file, record.to_dict())
                                except OSError as save_exc:
                                    logger.warning("Could not persist late stops: %s", save_exc)
                                    released_late: set[tuple[int, int]] = set()
                                    unresolved_late: list[tuple[int, int]] = []
                                    for spid, stime, spidfd in unpersisted:
                                        try:
                                            pidfd_send_signal(spidfd, signal.SIGCONT)
                                        except ProcessLookupError:
                                            released_late.add((spid, stime))
                                        except OSError as cont_exc:
                                            logger.warning(
                                                "Could not resume unpersisted late-stopped PID %d "
                                                "for %r: %s",
                                                spid,
                                                clean_dev,
                                                cont_exc,
                                            )
                                            unresolved_late.append((spid, stime))
                                        else:
                                            released_late.add((spid, stime))
                                    if released_late:
                                        record = replace(
                                            record,
                                            pids=tuple(
                                                item
                                                for item in record.pids
                                                if item not in released_late
                                            ),
                                        )
                                    if unresolved_late:
                                        recovery_record = replace(record, thaw_recovery_needed=True)
                                        try:
                                            atomic_write_json(state_file, recovery_record.to_dict())
                                        except OSError as rec_exc:
                                            logger.warning(
                                                "Could not persist recovery record for late "
                                                "stops on %r: %s",
                                                clean_dev,
                                                rec_exc,
                                            )
                                            saved = False
                                        else:
                                            record = recovery_record
                                            persisted_pids = frozenset(record.pids)
                                else:
                                    persisted_pids = frozenset(record.pids)
                        self._rollback_freeze(
                            record,
                            state_file,
                            saved=saved,
                            proc_root=proc_root,
                            cgroup_root=cgroup_root,
                        )
                    elif stopped_handles:
                        self._rollback_early_sigstop_handles(
                            stopped_handles,
                            clean_dev=clean_dev,
                            now_iso=now_iso,
                            state_file=state_file,
                        )
                if isinstance(exc, OSError):
                    err_msg = (
                        f"Failed to save freeze metadata for {clean_dev!r}: {exc}"
                        if write_started
                        else f"Failed to freeze native device {clean_dev!r}: {exc}"
                    )
                    raise IphoneBridgeError(err_msg) from exc
                raise
            finally:
                with contextlib.suppress(BaseException):
                    close_tracked_handles(stopped_handles)
            with contextlib.suppress(OSError):
                (state_file.parent / f".{clean_dev}.fallback-refused").unlink(missing_ok=True)
                fsync_dir(state_file.parent)
        return record

    @staticmethod
    def _probe_freeze_record_on_disk(
        state_file: Path,
        expected_payload: dict[str, Any],
        *,
        cancel_out: list[BaseException],
    ) -> Literal["match", "absent", "inconclusive"]:
        """Return ``'match'``, ``'absent'``, or ``'inconclusive'`` with SIGINT deferred."""
        outcome: Literal["match", "absent", "inconclusive"] = "inconclusive"
        completed = False
        for _ in range(2):
            try:
                with defer_sigint():
                    try:
                        doc = _read_bounded_json_file(
                            state_file,
                            max_bytes=_MAX_FREEZE_STATE_BYTES,
                            raise_on_io_error=True,
                        )
                    except (SimboxError, OSError):
                        outcome = "inconclusive"
                    else:
                        if doc == expected_payload:
                            outcome = "match"
                        elif not doc:
                            try:
                                os.lstat(state_file)
                            except OSError as st_exc:
                                outcome = (
                                    "absent"
                                    if st_exc.errno in {errno.ENOENT, errno.ENOTDIR}
                                    else "inconclusive"
                                )
                            else:
                                outcome = "inconclusive"
                        else:
                            outcome = "inconclusive"
                    completed = True
                return outcome
            except BaseException as rb_cancel:
                if not cancel_out:
                    cancel_out.append(rb_cancel)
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
    ) -> tuple[bool, bool, Literal["match", "absent", "inconclusive"]]:
        """Persist recovery state on guard failure, or release only when absence is confirmed.

        Returns ``(release_entered, restored, pre_save_state)`` while keeping save retries,
        read-back checks, and handoff into best-effort release in one continuous cancellation scope.
        """
        pre_save_state: Literal["match", "absent", "inconclusive"] = "absent"
        release_entered = False
        restored = False
        cancels_before_thaw = len(cancel_out)
        try:
            for save_attempt in range(2):
                try:
                    atomic_write_json(state_file, pre_payload)
                    pre_save_state = "match"
                    break
                except OSError as pre_save_exc:
                    pre_save_state = self._probe_freeze_record_on_disk(
                        state_file, pre_payload, cancel_out=cancel_out
                    )
                    if pre_save_state == "absent":
                        logger.warning(
                            "Freeze rollback for %r could not write thaw-intent guard (%s) or "
                            "pre-release recovery record %s (attempt %d: %s); attempting "
                            "best-effort release",
                            record.device,
                            pre_guard_exc,
                            state_file,
                            save_attempt + 1,
                            pre_save_exc,
                        )
                    break
                except BaseException as pre_save_cancel:
                    if not cancel_out:
                        cancel_out.append(pre_save_cancel)
                    pre_save_state = self._probe_freeze_record_on_disk(
                        state_file, pre_payload, cancel_out=cancel_out
                    )
                    if pre_save_state != "absent":
                        break
                    if save_attempt == 1:
                        logger.warning(
                            "Freeze rollback for %r interrupted twice while saving "
                            "pre-release recovery record %s (%s); attempting best-effort "
                            "release",
                            record.device,
                            state_file,
                            pre_save_cancel,
                        )
            cancels_before_thaw = len(cancel_out)
            if pre_save_state == "absent":
                restored = self._thaw_record_best_effort(
                    record,
                    proc_root=proc_root,
                    cgroup_root=cgroup_root,
                    resumed_out=resumed_out,
                    exited_out=exited_out,
                    cancel_out=cancel_out,
                )
                release_entered = True
        except BaseException as gap_cancel:
            if not cancel_out:
                cancel_out.append(gap_cancel)

        # Route both an escaped cancellation (release_entered=False) and an incomplete
        # cancelled return from _thaw_record_best_effort() (not restored with a new
        # cancellation during thaw) through one protected retry scope so:
        # 1. PIDs already resumed or confirmed exited are never signaled again.
        # 2. A second cancellation during retry selection or execution never bypasses
        #    _rollback_freeze()'s recovery record write.
        # 3. If every original PID is already confirmed released/exited after retry,
        #    take the completed-release path instead of writing an unneeded recovery file.
        def _all_sigstop_pids_released() -> bool:
            if record.method != "sigstop" or not record.pids:
                return False
            released = frozenset(resumed_out) | frozenset(exited_out)
            return all(pid in released for pid, _ in record.pids)

        try:
            thaw_interrupted = len(cancel_out) > cancels_before_thaw
            if restored or _all_sigstop_pids_released():
                restored = True
                release_entered = True
            elif pre_save_state == "absent" and (not release_entered or thaw_interrupted):
                if record.method == "sigstop" and (resumed_out or exited_out):
                    released_set = frozenset(resumed_out) | frozenset(exited_out)
                    outstanding_pids = tuple(
                        (pid, st) for pid, st in record.pids if pid not in released_set
                    )
                    if not outstanding_pids:
                        restored = True
                    else:
                        restored = self._thaw_record_best_effort(
                            replace(record, pids=outstanding_pids),
                            proc_root=proc_root,
                            cgroup_root=cgroup_root,
                            resumed_out=resumed_out,
                            exited_out=exited_out,
                            cancel_out=cancel_out,
                        )
                    release_entered = True
                else:
                    if not release_entered and pre_save_state == "absent":
                        try:
                            pre_save_state = self._probe_freeze_record_on_disk(
                                state_file, pre_payload, cancel_out=cancel_out
                            )
                        except BaseException as probe_cancel:
                            cancel_out.append(probe_cancel)
                            pre_save_state = "inconclusive"
                    if pre_save_state == "absent":
                        restored = self._thaw_record_best_effort(
                            record,
                            proc_root=proc_root,
                            cgroup_root=cgroup_root,
                            resumed_out=resumed_out,
                            exited_out=exited_out,
                            cancel_out=cancel_out,
                        )
                        release_entered = True
        except BaseException as retry_cancel:
            cancel_out.append(retry_cancel)
            restored = False
            if pre_save_state == "absent":
                release_entered = True
        if not restored:
            try:
                if _all_sigstop_pids_released():
                    restored = True
                    release_entered = True
            except BaseException as check_cancel:
                cancel_out.append(check_cancel)
        return release_entered, restored, pre_save_state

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
        intent_path: Path | None = None
        raw_state: bytes | None = None
        disk_record_sha256: str | None = None
        disk_record_fp: str | None = None
        disk_record: FrozenDeviceRecord | None = None
        file_may_exist = saved
        if not file_may_exist:
            try:
                os.lstat(state_file)
                file_may_exist = True
            except OSError as st_exc:
                if st_exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
                    file_may_exist = True
        if file_may_exist:
            try:
                raw_state = read_regular_file_bytes_bounded(
                    state_file, max_bytes=_MAX_FREEZE_STATE_BYTES
                )
            except (SimboxError, OSError) as read_exc:
                logger.warning(
                    "Skipping freeze rollback unfreeze for %r because recovery record %s could "
                    "not be read (%s); keeping simulator frozen",
                    record.device,
                    state_file,
                    read_exc,
                )
                return
            if raw_state is None:
                if saved:
                    logger.warning(
                        "Skipping freeze rollback unfreeze for %r because previously saved record "
                        "%s could not be verified; keeping simulator frozen",
                        record.device,
                        state_file,
                    )
                    return
            else:
                try:
                    raw_text = raw_state.decode("utf-8")
                    check_json_nesting_depth(raw_text, max_depth=MAX_FREEZE_JSON_DEPTH)
                    parsed_raw = strict_json_loads(raw_text)
                    if not isinstance(parsed_raw, dict):
                        raise ValueError("Freeze record JSON root must be an object")
                    disk_record = FrozenDeviceRecord.from_dict(parsed_raw)
                    if disk_record is None:
                        raise ValueError("Freeze record JSON could not be parsed")
                except (
                    SimboxError,
                    UnicodeDecodeError,
                    ValueError,
                    TypeError,
                    RecursionError,
                ) as parse_exc:
                    logger.warning(
                        "Skipping freeze rollback unfreeze for %r because recovery record %s "
                        "could not be parsed (%s); keeping simulator frozen",
                        record.device,
                        state_file,
                        parse_exc,
                    )
                    return
                disk_record_sha256 = hash_freeze_record_bytes(raw_state)
                disk_record_fp = freeze_record_fingerprint(disk_record)
                try:
                    intent_path = _write_thaw_intent(
                        state_file.parent,
                        clean_dev=record.device,
                        state_file=state_file,
                        record_sha256=disk_record_sha256,
                        record_fingerprint=disk_record_fp,
                        device_uuid=disk_record.device_uuid,
                    )
                except (SimboxError, OSError) as intent_exc:
                    logger.warning(
                        "Skipping freeze rollback unfreeze for %r because thaw-intent guard "
                        "could not be written (%s); keeping recovery record at %s",
                        record.device,
                        intent_exc,
                        state_file,
                    )
                    return
        rollback_cancel: list[BaseException] = []
        pre_payload: dict[str, Any] | None = None
        pre_guard_exc: BaseException | None = None
        if intent_path is None:
            # No freeze record exists on disk yet (e.g., provisional save failed before rename).
            # Establish a durable thaw-intent guard BEFORE attempting any release so a partial
            # or cancelled rollback cannot publish an unguarded recovery record. If the guard
            # cannot be written or is interrupted, persist the un-released freeze record for the
            # full stopped set first and skip starting a partial release; only fall through to
            # best-effort release when absence of state_file is confirmed.
            pre_payload = record.to_dict()
            pre_bytes = (
                json.dumps(pre_payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
            ).encode("utf-8")
            disk_record_sha256 = hash_freeze_record_bytes(pre_bytes)
            disk_record_fp = freeze_record_fingerprint(record)
            try:
                intent_path = _write_thaw_intent(
                    state_file.parent,
                    clean_dev=record.device,
                    state_file=state_file,
                    record_sha256=disk_record_sha256,
                    record_fingerprint=disk_record_fp,
                    device_uuid=record.device_uuid,
                )
            except (SimboxError, OSError) as exc:
                pre_guard_exc = exc
            except BaseException as cancel_exc:
                pre_guard_exc = cancel_exc
                rollback_cancel.append(cancel_exc)
        resumed_pids: list[int] = []
        exited_pids: list[int] = []
        restored = False
        bookkeeping_exc: BaseException | None = None
        try:
            if intent_path is not None:
                restored = self._thaw_record_best_effort(
                    record,
                    proc_root=proc_root,
                    cgroup_root=cgroup_root,
                    resumed_out=resumed_pids,
                    exited_out=exited_pids,
                    cancel_out=rollback_cancel,
                )
            else:
                if pre_payload is None:
                    pre_payload = record.to_dict()
                release_entered, restored, pre_save_state = self._rollback_unguarded_pre_release(
                    record,
                    state_file,
                    pre_payload=pre_payload,
                    pre_guard_exc=pre_guard_exc,
                    proc_root=proc_root,
                    cgroup_root=cgroup_root,
                    resumed_out=resumed_pids,
                    exited_out=exited_pids,
                    cancel_out=rollback_cancel,
                )
                if not release_entered:
                    logger.warning(
                        "Skipping freeze rollback unfreeze for %r because thaw-intent guard "
                        "could not be written (%s); recovery record %s status is %s",
                        record.device,
                        pre_guard_exc,
                        state_file,
                        pre_save_state,
                    )
                    return
            if restored:
                # An atomic write can be interrupted after rename but before it returns.
                post_state: Literal["match", "absent", "inconclusive"]
                if saved or (disk_record is not None and disk_record.to_dict() == record.to_dict()):
                    post_state = "match"
                else:
                    post_state = self._probe_freeze_record_on_disk(
                        state_file, record.to_dict(), cancel_out=rollback_cancel
                    )
                if post_state == "match":
                    try:
                        state_file.unlink(missing_ok=True)
                    except OSError as exc:
                        logger.warning("Failed to remove freeze state file %s: %s", state_file, exc)
                        inv_status, inv_exc = _finalize_in_place_invalidation(
                            state_file.parent,
                            record.device,
                            state_file,
                            intent_path,
                            record_fp=disk_record_fp,
                            record_sha256=disk_record_sha256,
                        )
                        if inv_status == "confirmed":
                            logger.warning(
                                "Invalidated un-unlinkable freeze state file %s in place during "
                                "freeze rollback",
                                state_file,
                            )
                        elif inv_status == "uncertain":
                            guard_note = (
                                "keeping thaw-intent guard on disk"
                                if intent_path is not None
                                else "no thaw-intent guard was recorded"
                            )
                            logger.warning(
                                "Freeze rollback resumed %r, but durability of in-place clearing "
                                "for %s is uncertain (%s); %s",
                                record.device,
                                state_file,
                                inv_exc,
                                guard_note,
                            )
                        else:
                            guard_note = (
                                "keeping thaw-intent guard on disk"
                                if intent_path is not None
                                else "no thaw-intent guard was recorded"
                            )
                            logger.warning(
                                "Freeze rollback resumed %r, but %s remained intact after in-place "
                                "clearing failed (%s); %s",
                                record.device,
                                state_file,
                                inv_exc,
                                guard_note,
                            )
                    else:
                        try:
                            fsync_dir_strict(state_file.parent)
                        except OSError as sync_exc:
                            guard_note = (
                                "keeping thaw-intent guard on disk"
                                if intent_path is not None
                                else "no thaw-intent guard was recorded"
                            )
                            logger.warning(
                                "Freeze rollback unlinked %s, but confirming directory removal "
                                "durability failed (%s); %s",
                                state_file,
                                sync_exc,
                                guard_note,
                            )
                        else:
                            _clear_thaw_intent_if_unneeded(
                                state_file.parent,
                                record.device,
                                intent_path,
                                exclude_name=state_file.name,
                                record_fp=disk_record_fp,
                                record_sha256=disk_record_sha256,
                            )
                elif post_state == "inconclusive":
                    logger.warning(
                        "Freeze rollback resumed %r, but post-release verification of %s was "
                        "inconclusive; preserving file and any thaw-intent guard on disk",
                        record.device,
                        state_file,
                    )
                elif intent_path is not None or (disk_record is None and rollback_cancel):
                    if disk_record is None:
                        _restore_prior_thaw_intent_or_clear(
                            state_file.parent,
                            record.device,
                            intent_path,
                            exclude_name="",
                        )
                    else:
                        _clear_thaw_intent_if_unneeded(
                            state_file.parent,
                            record.device,
                            intent_path,
                            exclude_name="",
                            record_fp=disk_record_fp,
                            record_sha256=disk_record_sha256,
                        )
                return
            if not resumed_pids and not rollback_cancel and intent_path is not None:
                _restore_prior_thaw_intent_or_clear(
                    state_file.parent,
                    record.device,
                    intent_path,
                    exclude_name=state_file.name,
                    drop_fp=disk_record_fp,
                    drop_sha256=disk_record_sha256,
                )
            if not saved:
                recovery_record = (
                    replace(record, thaw_recovery_needed=True)
                    if (resumed_pids or rollback_cancel) and intent_path is None
                    else record
                )
                # Retry the initial write if storage failed and the device is still paused.
                try:
                    atomic_write_json(state_file, recovery_record.to_dict())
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
            bookkeeping_exc = exc
            raise
        finally:
            if rollback_cancel and bookkeeping_exc is None:
                raise rollback_cancel[0]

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
            expected_id = (
                (record.cgroup_dev, record.cgroup_ino)
                if record.cgroup_dev is not None and record.cgroup_ino is not None
                else None
            )
            try:
                _write_cgroup_freeze_value(
                    Path(record.cgroup_freeze_file),
                    "0",
                    device_name=record.device,
                    cgroup_root=cgroup_root,
                    expected_identity=expected_id,
                )
            except _CgroupGoneError:
                return True
            except (SimboxError, OSError):
                return False
            except BaseException as exc:
                if cancel_out is not None:
                    cancel_out.append(exc)
                    return False
                raise
            return True
        my_uid = os.geteuid()
        restored = True
        pending_cancel: BaseException | None = None
        for idx, (pid, starttime) in enumerate(record.pids):
            pidfd_slot = [-1]
            pid_released = False
            try:
                with defer_sigint():
                    pidfd = _open_verified_pidfd(pid, my_uid, starttime, proc_root=proc_root)
                    if pidfd is not None:
                        pidfd_slot[0] = pidfd
                    else:
                        # _open_verified_pidfd() returns None only when the recorded PID is
                        # confirmed exited or replaced; treat as released (tracked separately
                        # from SIGCONT delivery so intent/recovery decisions stay accurate).
                        pid_released = True
                        if exited_out is not None:
                            exited_out.append(pid)
                if pid_released:
                    continue
                with defer_sigint():
                    try:
                        pidfd_send_signal(pidfd_slot[0], signal.SIGCONT)
                    except ProcessLookupError:
                        pid_released = True
                        if exited_out is not None:
                            exited_out.append(pid)
                    else:
                        pid_released = True
                        if resumed_out is not None:
                            resumed_out.append(pid)
            except ProcessLookupError:
                pid_released = True
                if exited_out is not None:
                    exited_out.append(pid)
                continue
            except OSError:
                restored = False
            except BaseException as exc:
                if not pid_released:
                    restored = False
                if pending_cancel is None:
                    pending_cancel = exc
            finally:
                close_exc = close_fd_slots(pidfd_slot)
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

    def thaw_and_wait(self, device: str, *, timeout: float) -> dict[str, Any]:
        """Resume once, then poll the same simulator outside the freeze lock."""
        device = _validate_device_name(device)
        budget = _validate_timeout(timeout, label="--wait-ready")
        started = time.monotonic()
        uid = self._probe_device_uuid(device, timeout=budget)
        if uid is None:
            raise IphoneBridgeError(
                f"Cannot identify a unique simulator for {device!r} before thaw.",
                hint="Check 'simbox native devices' and 'simbox turbo frozen'.",
            )
        result = self.thaw_device(device, expected_uuid=uid, reject_duplicate_for_uuid=uid)
        if result.get("stale_record_retired"):
            raise IphoneBridgeError(
                f"Cleared stale freeze record for {device!r}. Its cgroup no longer exists.",
                hint="Check 'simbox status' before starting the simulator.",
            )
        deadline = time.monotonic() + budget
        reason = "readiness check timed out"
        while (remaining := deadline - time.monotonic()) > 0:
            match = _match_inventory_entry(self._inventory(timeout=remaining), device)
            if match is None or match[0] != uid:
                reason = "simulator identity changed or could not be confirmed"
                break
            row = match[1]
            now = time.monotonic()
            if now >= deadline:
                break
            if (
                str(row.get("state")).strip().lower() in {"running", "booted"}
                and row.get("home") is True
                and row.get("responsive") is True
                and row.get("hung") is False
                and not row.get("unavailable")
                and not row.get("hung_reason")
            ):
                return {**result, "ready": True, "ready_ms": round((now - started) * 1000, 2)}
            time.sleep(min(0.25, deadline - now))
        raise IphoneBridgeError(
            f"Thaw completed for {device!r}, but readiness was not confirmed ({reason}).",
            hint="Check 'simbox status' before continuing. Do not repeat the thaw.",
        )

    def thaw_device(
        self,
        device: str,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
        expected_uuid: str | None = None,
        expected_cgroup: tuple[Path, int, int] | None = None,
        expected_record: FrozenDeviceRecord | None = None,
        reject_duplicate_for_uuid: str | None = None,
    ) -> dict[str, Any]:
        """Resume recorded processes without waiting for simulator readiness.

        With expected_cgroup the caller guarantees continuous manager exclusivity
        and supplies the preflight identity, UUID and exact recovery record.
        """
        call_left_running: bool | None = False
        try:
            clean_dev = _validate_device_name(device)
            clean_expected_uuid: str | None = None
            if expected_uuid is not None:
                if not isinstance(expected_uuid, str) or not _CANONICAL_UUID_RE.match(
                    expected_uuid.strip()
                ):
                    raise IphoneBridgeError(
                        f"Invalid expected_uuid {expected_uuid!r}; expected canonical UUID"
                    )
                clean_expected_uuid = expected_uuid.strip().lower()
            clean_dup_uuid: str | None = None
            if reject_duplicate_for_uuid is not None:
                if not isinstance(reject_duplicate_for_uuid, str) or not _CANONICAL_UUID_RE.match(
                    reject_duplicate_for_uuid.strip()
                ):
                    raise IphoneBridgeError(
                        f"Invalid reject_duplicate_for_uuid {reject_duplicate_for_uuid!r}; "
                        "expected canonical UUID"
                    )
                clean_dup_uuid = reject_duplicate_for_uuid.strip().lower()
            norm_expected_record: FrozenDeviceRecord | None = None
            if expected_record is not None:
                if not isinstance(expected_record, FrozenDeviceRecord):
                    raise IphoneBridgeError(
                        "Invalid expected_record: expected FrozenDeviceRecord, "
                        f"got {type(expected_record).__name__}"
                    )
                norm_expected_record = replace(
                    expected_record,
                    device_uuid=(
                        expected_record.device_uuid.strip().lower()
                        if isinstance(expected_record.device_uuid, str)
                        and expected_record.device_uuid.strip()
                        else None
                    ),
                )
            t0 = time.monotonic()
            state_file = self._paths.native_freeze_dir / f"{clean_dev}.json"
            cgroup_unfrozen: bool | None = None
            stale_record_retired = False
            resumed: int | None = None
            resumed_pids: list[tuple[int, int]] = []
            my_uid = os.geteuid()
            freeze_dir = self._paths.native_freeze_dir
            with _dir_advisory_lock(freeze_dir, ".freeze.lock"):
                self.last_thaw_left_running = False
                raw_state_bytes: bytes | None = None
                doc: dict[str, Any] = {}
                try:
                    raw_state_bytes = read_regular_file_bytes_bounded(
                        state_file, max_bytes=_MAX_FREEZE_STATE_BYTES
                    )
                except (SimboxError, OSError):
                    raw_state_bytes = None
                if raw_state_bytes is not None:
                    try:
                        raw_text = raw_state_bytes.decode("utf-8")
                        check_json_nesting_depth(raw_text)
                        parsed_doc = strict_json_loads(raw_text)
                        if isinstance(parsed_doc, dict):
                            doc = parsed_doc
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                        doc = {}
                record = FrozenDeviceRecord.from_dict(doc)
                if record is None or record.device != clean_dev:
                    if is_thawed_tombstone(
                        doc, expected_filename=state_file.name
                    ) or is_trusted_repaired_empty_record(freeze_dir, state_file):
                        raise IphoneBridgeError(
                            f"Native device {clean_dev!r} was already thawed, but stale freeze "
                            f"state file {state_file} could not be removed",
                            hint=f"Remove stale freeze state file {state_file} manually.",
                        )
                    raise IphoneBridgeError(
                        f"Native device {clean_dev!r} is not recorded as frozen",
                        hint="Run 'simbox turbo frozen' to list currently frozen devices.",
                    )
                if clean_expected_uuid is not None:
                    actual_uuid = (
                        record.device_uuid.strip().lower()
                        if isinstance(record.device_uuid, str) and record.device_uuid.strip()
                        else None
                    )
                    if actual_uuid != clean_expected_uuid:
                        raise IphoneBridgeError(
                            f"Freeze record for {clean_dev!r} belongs to UUID {actual_uuid!r}, "
                            f"not expected UUID {clean_expected_uuid!r}; refusing thaw",
                            hint="Inspect 'simbox turbo frozen' before thawing manually.",
                        )
                if norm_expected_record is not None:
                    norm_actual_record = replace(
                        record,
                        device_uuid=(
                            record.device_uuid.strip().lower()
                            if isinstance(record.device_uuid, str) and record.device_uuid.strip()
                            else None
                        ),
                        thaw_recovery_needed=False,
                    )
                    if norm_actual_record != replace(
                        norm_expected_record, thaw_recovery_needed=False
                    ):
                        raise IphoneBridgeError(
                            f"Freeze record for {clean_dev!r} changed before thaw; refusing thaw",
                            hint="Inspect 'simbox turbo frozen' before thawing manually.",
                        )
                if clean_dup_uuid is not None:
                    self._check_no_duplicate_freeze_locked(
                        clean_dev=clean_dev,
                        state_filename=state_file.name,
                        target_uuid=clean_dup_uuid,
                    )
                if raw_state_bytes is None:
                    raise IphoneBridgeError(
                        f"Native device {clean_dev!r} is not recorded as frozen",
                        hint="Run 'simbox turbo frozen' to list currently frozen devices.",
                    )
                if record.pinned_cgroup and expected_cgroup is None:
                    raise IphoneBridgeError(
                        "Thaw requires the pinned cgroup, expected UUID and freeze record"
                    )
                if expected_cgroup is not None and (
                    clean_expected_uuid is None
                    or expected_record is None
                    or record.method != "cgroup_v2"
                    or not record.pids
                    or len(dict(record.pids)) != len(record.pids)
                    or (record.cgroup_freeze_file, record.cgroup_dev, record.cgroup_ino)
                    != (str(expected_cgroup[0]), *expected_cgroup[1:])
                ):
                    raise IphoneBridgeError("Unverified dedicated cgroup recovery record")

                record_sha256 = hash_freeze_record_bytes(raw_state_bytes)
                record_fp = freeze_record_fingerprint(record)
                prior_intent_active = _index_thaw_intents(freeze_dir).guards(
                    state_file, record, raw_state_bytes
                )
                intent_path = _write_thaw_intent(
                    freeze_dir,
                    clean_dev=clean_dev,
                    state_file=state_file,
                    record_sha256=record_sha256,
                    record_fingerprint=record_fp,
                    device_uuid=record.device_uuid,
                )
                if record.method == "cgroup_v2":
                    if not record.cgroup_freeze_file:
                        if not prior_intent_active:
                            _restore_prior_thaw_intent_or_clear(
                                freeze_dir,
                                clean_dev,
                                intent_path,
                                exclude_name=state_file.name,
                                drop_fp=record_fp,
                                drop_sha256=record_sha256,
                            )
                        raise IphoneBridgeError(
                            f"Corrupted cgroup freeze state for {clean_dev!r}: missing cgroup path"
                        )
                    expected_id = (
                        (record.cgroup_dev, record.cgroup_ino)
                        if record.cgroup_dev is not None and record.cgroup_ino is not None
                        else None
                    )
                    try:
                        call_left_running = None
                        _write_cgroup_freeze_value(
                            Path(record.cgroup_freeze_file),
                            "0",
                            device_name=clean_dev,
                            cgroup_root=cgroup_root,
                            expected_identity=expected_id,
                            **_strict_members(
                                expected_cgroup,
                                record,
                                proc_root,
                                normal_thaw=not (
                                    prior_intent_active
                                    or record.thaw_recovery_needed
                                    or (expected_record and expected_record.thaw_recovery_needed)
                                ),
                                cgroup_root=cgroup_root,
                            ),
                        )
                        cgroup_unfrozen = True
                        call_left_running = True
                        self.last_thaw_left_running = True
                    except (SimboxError, OSError) as exc:
                        call_left_running = False
                        if isinstance(exc, _CgroupGoneError) and expected_cgroup is None:
                            # Only unpinned callers may retire a confirmed gone cgroup.
                            cgroup_unfrozen = False
                            stale_record_retired = True
                        else:
                            if not prior_intent_active:
                                _restore_prior_thaw_intent_or_clear(
                                    freeze_dir,
                                    clean_dev,
                                    intent_path,
                                    exclude_name=state_file.name,
                                    drop_fp=record_fp,
                                    drop_sha256=record_sha256,
                                )
                            raise
                else:
                    maybe_resumed_pids: list[tuple[int, int]] = []

                    def _mark_uncertain_before_first_signal() -> None:
                        nonlocal call_left_running
                        if not maybe_resumed_pids:
                            call_left_running = None

                    def _clear_uncertain_if_none_resumed() -> None:
                        nonlocal call_left_running
                        if not maybe_resumed_pids:
                            call_left_running = False

                    try:
                        for pid, starttime in record.pids:
                            if _resume_verified_pid(
                                pid,
                                starttime,
                                clean_dev=clean_dev,
                                my_uid=my_uid,
                                proc_root=proc_root,
                                maybe_resumed_pids=maybe_resumed_pids,
                                on_before_signal=_mark_uncertain_before_first_signal,
                                on_not_resumed=_clear_uncertain_if_none_resumed,
                            ):
                                call_left_running = True
                                self.last_thaw_left_running = True
                                resumed_pids.append((pid, starttime))
                    except BaseException as exc:
                        if maybe_resumed_pids:
                            self.last_thaw_left_running = True
                            all_refrozen = _refreeze_after_thaw(
                                maybe_resumed_pids,
                                record=record,
                                state_file=state_file,
                                proc_root=proc_root,
                                prior_intent_active=prior_intent_active,
                            )
                            call_left_running = not all_refrozen
                            self.last_thaw_left_running = call_left_running
                            if all_refrozen and not prior_intent_active:
                                _restore_prior_thaw_intent_or_clear(
                                    freeze_dir,
                                    clean_dev,
                                    intent_path,
                                    exclude_name=state_file.name,
                                    drop_fp=record_fp,
                                    drop_sha256=record_sha256,
                                )
                        elif isinstance(exc, (SimboxError, OSError)):
                            call_left_running = False
                            self.last_thaw_left_running = False
                            if not prior_intent_active:
                                _restore_prior_thaw_intent_or_clear(
                                    freeze_dir,
                                    clean_dev,
                                    intent_path,
                                    exclude_name=state_file.name,
                                    drop_fp=record_fp,
                                    drop_sha256=record_sha256,
                                )
                        raise
                    resumed = len(resumed_pids)
                try:
                    state_file.unlink(missing_ok=True)
                except OSError as unlink_exc:
                    logger.warning(
                        "Failed to remove freeze state file %s: %s", state_file, unlink_exc
                    )
                    inv_status, invalidate_exc = _finalize_in_place_invalidation(
                        freeze_dir,
                        clean_dev,
                        state_file,
                        intent_path,
                        record_fp=record_fp,
                        record_sha256=record_sha256,
                    )
                    if inv_status == "confirmed":
                        raise IphoneBridgeError(
                            f"Thawed native device {clean_dev!r} and invalidated freeze state "
                            f"file {state_file} in place, but could not unlink it: {unlink_exc}",
                            hint=(
                                f"Remove stale freeze state file {state_file} once permissions "
                                "allow."
                            ),
                        ) from unlink_exc
                    if inv_status == "uncertain":
                        raise IphoneBridgeError(
                            f"Thawed native device {clean_dev!r}, could not unlink freeze state "
                            f"file {state_file} ({unlink_exc}), and in-place clearing durability "
                            f"is uncertain after sync failure ({invalidate_exc})",
                            hint=(
                                f"Inspect and remove stale freeze state file {state_file} manually."
                            ),
                        ) from unlink_exc
                    refrozen = False
                    if cgroup_unfrozen and record.cgroup_freeze_file:
                        expected_id = (
                            (record.cgroup_dev, record.cgroup_ino)
                            if record.cgroup_dev is not None and record.cgroup_ino is not None
                            else None
                        )
                        try:
                            _write_cgroup_freeze_value(
                                Path(record.cgroup_freeze_file),
                                "1",
                                device_name=clean_dev,
                                cgroup_root=cgroup_root,
                                expected_identity=expected_id,
                                **_strict_members(expected_cgroup, record, proc_root),
                                wait_frozen_timeout=5.0,
                            )
                            refrozen = True
                            call_left_running = False
                            self.last_thaw_left_running = False
                        except (SimboxError, OSError) as refreeze_exc:
                            logger.warning(
                                "Failed to re-freeze cgroup for %r after unlink error: %s",
                                clean_dev,
                                refreeze_exc,
                            )
                    elif record.method == "sigstop" and resumed_pids:
                        refrozen = _refreeze_after_thaw(
                            resumed_pids,
                            record=record,
                            state_file=state_file,
                            proc_root=proc_root,
                            prior_intent_active=prior_intent_active,
                        )
                        if refrozen:
                            call_left_running = False
                            self.last_thaw_left_running = False
                    if refrozen and not prior_intent_active:
                        _restore_prior_thaw_intent_or_clear(
                            freeze_dir,
                            clean_dev,
                            intent_path,
                            exclude_name=state_file.name,
                            drop_fp=record_fp,
                            drop_sha256=record_sha256,
                        )
                    status_note = (
                        "device was re-frozen to match the retained record"
                        if refrozen
                        else "device may still be running with a stale freeze record on disk"
                    )
                    raise IphoneBridgeError(
                        f"Failed to remove freeze state file {state_file} after thaw "
                        f"({unlink_exc}) and in-place clearing failed ({invalidate_exc}); "
                        f"{status_note}",
                        hint=f"Fix permissions on {state_file} and inspect 'simbox turbo frozen'.",
                    ) from unlink_exc
                try:
                    fsync_dir_strict(state_file.parent)
                except OSError as sync_exc:
                    raise IphoneBridgeError(
                        f"Thawed native device {clean_dev!r} and unlinked freeze state file "
                        f"{state_file}, but confirming directory removal durability failed "
                        f"({sync_exc}); keeping thaw-intent guard on disk",
                        hint=(
                            f"Verify {state_file} is removed and inspect 'simbox turbo frozen' "
                            "before retrying."
                        ),
                    ) from sync_exc
                _clear_thaw_intent_if_unneeded(
                    freeze_dir,
                    clean_dev,
                    intent_path,
                    exclude_name=state_file.name,
                    record_fp=record_fp,
                    record_sha256=record_sha256,
                )
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            result: dict[str, Any] = {
                "device": clean_dev,
                "method": record.method,
                "recorded_pids": len(record.pids),
                "resumed_processes": resumed,
                "wake_ms": round(elapsed_ms, 2),
            }
            if record.method == "cgroup_v2":
                result["cgroup_unfrozen"] = bool(cgroup_unfrozen)
                result["stale_record_retired"] = stale_record_retired
            return result
        except BaseException as exc:
            with contextlib.suppress(AttributeError, TypeError):
                exc.thaw_left_running = call_left_running  # type: ignore[attr-defined]
            raise

    def _check_no_duplicate_freeze_locked(
        self,
        *,
        clean_dev: str,
        state_filename: str,
        target_uuid: str,
    ) -> None:
        """Verify under ``.freeze.lock`` that no sibling freeze record claims ``target_uuid``."""
        freeze_dir = self._paths.native_freeze_dir
        try:
            with os.scandir(freeze_dir) as entries:
                sibling_names = sorted(
                    entry.name
                    for entry in entries
                    if entry.name.endswith(".json") and entry.name != state_filename
                )
        except OSError as exc:
            raise IphoneBridgeError(
                f"Cannot scan freeze directory {freeze_dir} before thaw: {exc}"
            ) from exc
        for name in sibling_names:
            sib_path = freeze_dir / name
            if is_trusted_repaired_empty_record(freeze_dir, sib_path):
                continue
            sib_doc = _read_strict_freeze_json_file(
                sib_path,
                max_bytes=_MAX_FREEZE_STATE_BYTES,
            )
            if sib_doc is None:
                continue
            sib_rec = FrozenDeviceRecord.from_dict(sib_doc)
            if sib_rec is None:
                if is_thawed_tombstone(sib_doc, expected_filename=name):
                    continue
                raise IphoneBridgeError(
                    f"Invalid freeze record {name!r}: unusable freeze metadata; refusing thaw",
                    hint="Inspect 'simbox turbo frozen' before thawing manually.",
                )
            sib_uuid = (
                sib_rec.device_uuid.strip().lower()
                if isinstance(sib_rec.device_uuid, str) and sib_rec.device_uuid.strip()
                else None
            )
            if sib_uuid == target_uuid:
                raise IphoneBridgeError(
                    f"Refusing to thaw {clean_dev!r}: duplicate freeze record {name!r} "
                    f"also claims UUID {target_uuid}",
                    hint="Inspect 'simbox turbo frozen' and resolve duplicate records first.",
                )

    @contextlib.contextmanager
    def freeze_lock(self) -> Iterator[None]:
        """Acquire Turbo's exclusive advisory freeze lock (re-entrant within a thread)."""
        with _dir_advisory_lock(self._paths.native_freeze_dir, ".freeze.lock"):
            yield

    def list_frozen_devices(self, *, strict: bool = False) -> list[FrozenDeviceRecord]:
        """List all currently recorded frozen native simulator devices.

        When ``strict=True``, distinguish a genuinely absent freeze directory from
        directory/file I/O errors so callers fail closed instead of masking an active freeze.
        """
        freeze_dir = self._paths.native_freeze_dir
        if strict:
            try:
                dir_st = os.lstat(freeze_dir)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return []
                raise IphoneBridgeError(
                    f"Cannot inspect freeze directory {freeze_dir}: {exc}"
                ) from exc
            if not stat.S_ISDIR(dir_st.st_mode):
                raise IphoneBridgeError(f"Freeze directory {freeze_dir} is not a directory")
            records: list[FrozenDeviceRecord] = []
            with _dir_advisory_lock(freeze_dir, ".freeze.lock"):
                try:
                    with os.scandir(freeze_dir) as entries:
                        json_names = sorted(
                            entry.name for entry in entries if entry.name.endswith(".json")
                        )
                except OSError as exc:
                    raise IphoneBridgeError(
                        f"Cannot scan freeze directory {freeze_dir}: {exc}"
                    ) from exc
                intents = _index_thaw_intents(freeze_dir)
                for name in json_names:
                    rec_path = freeze_dir / name
                    if is_trusted_repaired_empty_record(freeze_dir, rec_path):
                        continue
                    strict_res = _read_strict_freeze_json_with_bytes(
                        rec_path,
                        max_bytes=_MAX_FREEZE_STATE_BYTES,
                    )
                    if strict_res is None:
                        continue
                    doc, rec_raw = strict_res
                    rec = FrozenDeviceRecord.from_dict(doc)
                    if rec is None:
                        if is_thawed_tombstone(doc, expected_filename=name):
                            continue
                        raise IphoneBridgeError(
                            f"Invalid freeze record {name!r}: unusable freeze metadata",
                            hint=(
                                "Inspect or repair freeze records under native_freeze_dir "
                                "before retrying."
                            ),
                        )
                    if intents.guards(rec_path, rec, rec_raw):
                        rec = replace(rec, thaw_recovery_needed=True)
                    records.append(rec)
            return records

        if not freeze_dir.is_dir():
            return []
        records = []
        with _dir_advisory_lock(freeze_dir, ".freeze.lock"):
            try:
                candidates = sorted(freeze_dir.glob("*.json"))
            except OSError:
                return []
            intents = _index_thaw_intents(freeze_dir)
            for path in candidates:
                if is_trusted_repaired_empty_record(freeze_dir, path):
                    continue
                doc, rec_raw_opt = _read_bounded_json_with_bytes(
                    path, max_bytes=_MAX_FREEZE_STATE_BYTES
                )
                rec = FrozenDeviceRecord.from_dict(doc)
                if rec is not None:
                    if intents.guards(path, rec, rec_raw_opt):
                        rec = replace(rec, thaw_recovery_needed=True)
                    records.append(rec)
        return records

    # --- Tier 1: Saved Reflink Device States ---

    def saved_list(self, *, sizes: bool = False, timeout: float = 30.0) -> dict[str, Any]:
        args = ["saved", "list"]
        if sizes:
            args.append("--sizes")
        args.append("--json")
        return self._run_json(args, label="saved list", timeout=timeout)

    def saved_save(
        self,
        device: str,
        state_name: str,
        *,
        replace: bool = False,
        timeout: float = 300.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        clean_state = _validate_safe_name(state_name, "saved state name")
        args = ["saved", "save", clean_dev, clean_state]
        if replace:
            args.append("--replace")
        return self._run(args, timeout=timeout).strip()

    def saved_restore(
        self,
        state_name: str,
        new_device: str,
        *,
        replace: bool = False,
        timeout: float = 300.0,
    ) -> str:
        clean_state = _validate_safe_name(state_name, "saved state name")
        clean_dev = _validate_device_name(new_device)
        args = ["saved", "restore", clean_state, clean_dev]
        if replace:
            args.append("--replace")
        return self._run(args, timeout=timeout).strip()

    def saved_delete(self, state_name: str, *, timeout: float = 60.0) -> str:
        clean_state = _validate_safe_name(state_name, "saved state name")
        return self._run(["saved", "delete", clean_state], timeout=timeout).strip()

"""Bounded x86sim freeze and journal scans with locked signature revalidation."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import stat
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from simbox.core.validate import (
    strict_json_loads,
)
from simbox.errors import SimboxError
from simbox.fabric.warm_pool_freeze import (
    X86SIM_FREEZE_LOCK_NAME,
    X86SimFreezeCheckResult,
    merge_tracked_freeze_basenames,
    valid_freeze_record_basename,
    valid_freeze_record_name,
)
from simbox.paths import SimboxPaths
from simbox.turbo.freeze import (
    THAW_INTENT_FALLBACK_DIRNAME,
    THAW_INTENT_SUFFIX,
    FrozenDeviceRecord,
    check_json_nesting_depth,
    dir_advisory_lock,
    freeze_record_fingerprint,
    hash_freeze_record_bytes,
    intent_basename_from_filename,
    is_thawed_tombstone,
    is_trusted_repaired_empty_record,
    parse_thaw_intent,
    thaw_intent_guarded_entries,
    thaw_intent_paths,
)

MAX_X86SIM_FREEZE_RECORD_BYTES = 64 * 1024


MAX_X86SIM_FREEZE_DIR_SCAN = 256


FreezeDirSig = frozenset[tuple[str, int, int, int, int, int]]


@dataclass(frozen=True)
class X86SimFreezeIndex:
    """Single-pass snapshot of ``native_freeze_dir`` for O(N+M) reconciliation and probing."""

    by_name: Mapping[str, tuple[bool, bool, str | None, bool]]
    verified_uuids: frozenset[str]
    verified_uuid_names: Mapping[str, str]
    scan_incomplete: bool
    dir_signature: FreezeDirSig | None = None
    verified_uuid_basenames: Mapping[str, str] = field(default_factory=dict)
    verified_uuid_all_basenames: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    tainted_uuid_basenames: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    tainted_basename_owners: Mapping[str, frozenset[str]] = field(default_factory=dict)
    intent_scan_incomplete: bool = False


@contextlib.contextmanager
def x86sim_freeze_lock(paths: SimboxPaths) -> Iterator[bool]:
    """Acquire Turbo's ``.freeze.lock``; yields True if acquired, False if unavailable.

    Callers holding ``warm_pool_lock`` MUST acquire ``.freeze.lock`` strictly after
    ``warm_pool_lock`` to keep lock ordering acyclic.
    """
    lock_cm = dir_advisory_lock(paths.native_freeze_dir, X86SIM_FREEZE_LOCK_NAME)
    try:
        lock_cm.__enter__()
    except (SimboxError, OSError):
        yield False
        return
    try:
        yield True
    finally:
        with contextlib.suppress(SimboxError, OSError):
            lock_cm.__exit__(None, None, None)


def inspect_x86sim_freeze_file_with_digest(
    freeze_path: Path,
) -> tuple[bool, bool, str | None, bool, str | None, str | None, bool]:
    """Return ``(exists, valid, verified_uuid, read_error, sha256, fingerprint, cleared)``."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(freeze_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return True, False, None, False, None, None, False
        chunks: list[bytes] = []
        total = 0
        max_bytes = MAX_X86SIM_FREEZE_RECORD_BYTES
        while total <= max_bytes:
            chunk = os.read(fd, min(4096, (max_bytes + 1) - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as exc:
        if exc.errno in {getattr(errno, "ELOOP", -1), errno.EISDIR}:
            return True, False, None, False, None, None, False
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            try:
                st_l = os.lstat(freeze_path)
                if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISREG(st_l.st_mode):
                    return True, False, None, False, None, None, False
                if stat.S_ISREG(st_l.st_mode):
                    return True, False, None, True, None, None, False
            except OSError:
                pass
            return False, False, None, True, None, None, False
        return False, False, None, False, None, None, False
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
    if total > max_bytes:
        return True, False, None, False, None, None, False
    raw_bytes = b"".join(chunks)
    if raw_bytes == b"" and is_trusted_repaired_empty_record(freeze_path.parent, freeze_path):
        return False, False, None, False, None, None, True
    raw_sha256 = hash_freeze_record_bytes(raw_bytes)
    try:
        raw_text = raw_bytes.decode("utf-8")
        check_json_nesting_depth(raw_text)
        doc = strict_json_loads(raw_text)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return True, False, None, False, raw_sha256, None, False
    if not isinstance(doc, Mapping):
        return True, False, None, False, raw_sha256, None, False
    if is_thawed_tombstone(doc, expected_filename=freeze_path.name):
        return False, False, None, False, None, None, True
    rec = FrozenDeviceRecord.from_dict(doc)
    if rec is None:
        return True, False, None, False, raw_sha256, None, False
    if rec.thaw_recovery_needed:
        return (
            True,
            False,
            rec.device_uuid,
            False,
            raw_sha256,
            freeze_record_fingerprint(rec),
            False,
        )
    return True, True, rec.device_uuid, False, raw_sha256, freeze_record_fingerprint(rec), False


def inspect_x86sim_freeze_file(freeze_path: Path) -> tuple[bool, bool, str | None, bool]:
    """Return ``(exists, valid, verified_device_uuid, read_error)`` for a freeze JSON file."""
    exists, valid, rec_uuid, read_error, _sha, _fp, _cleared = (
        inspect_x86sim_freeze_file_with_digest(freeze_path)
    )
    return exists, valid, (rec_uuid if valid else None), read_error


def read_x86sim_thaw_intent_file(intent_path: Path) -> tuple[dict[str, Any] | None, bool]:
    """Read and parse one thaw-intent journal file; return ``(parsed_or_none, error)``."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(intent_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, True
        chunks: list[bytes] = []
        total = 0
        while total <= 16384:
            chunk = os.read(fd, 16385 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > 16384:
            return None, True
        raw_text = b"".join(chunks).decode("utf-8")
        check_json_nesting_depth(raw_text)
        doc = strict_json_loads(raw_text)
        parsed = parse_thaw_intent(doc)
        if parsed is None:
            return None, True
        return parsed, False
    except OSError as exc:
        if exc.errno in {errno.ENOENT, errno.ENOTDIR}:
            return None, False
        return None, True
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None, True
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def capture_x86sim_freeze_dir_signature(paths: SimboxPaths) -> tuple[str, FreezeDirSig | None]:
    """Capture a zero-open stat signature of ``native_freeze_dir`` and fallback thaw intents."""
    sig_items: list[tuple[str, int, int, int, int, int]] = []
    try:
        with os.scandir(paths.native_freeze_dir) as entries:
            scanned = 0
            for entry in entries:
                scanned += 1
                if scanned > MAX_X86SIM_FREEZE_DIR_SCAN:
                    return "incomplete", None
                if entry.name == X86SIM_FREEZE_LOCK_NAME:
                    continue
                stat_fn = getattr(entry, "stat", None)
                if not callable(stat_fn):
                    return "no_stat", None
                st = stat_fn(follow_symlinks=False)
                sig_items.append(
                    (entry.name, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                )
    except OSError as exc:
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            return "incomplete", None
    fallback_dir = paths.native_freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME
    fallback_is_dir = False
    try:
        fb_st = os.lstat(fallback_dir)
    except OSError as exc:
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            return "incomplete", None
    else:
        if not stat.S_ISDIR(fb_st.st_mode):
            return "incomplete", None
        fallback_is_dir = True
    if fallback_is_dir:
        try:
            with os.scandir(fallback_dir) as entries:
                for scanned_fb, entry in enumerate(entries, start=1):
                    if scanned_fb > MAX_X86SIM_FREEZE_DIR_SCAN:
                        return "incomplete", None
                    stat_fn = getattr(entry, "stat", None)
                    if not callable(stat_fn):
                        return "no_stat", None
                    st = stat_fn(follow_symlinks=False)
                    sig_items.append(
                        (
                            f"{THAW_INTENT_FALLBACK_DIRNAME}/{entry.name}",
                            st.st_dev,
                            st.st_ino,
                            st.st_size,
                            st.st_mtime_ns,
                            st.st_ctime_ns,
                        )
                    )
        except OSError as exc:
            if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
                return "incomplete", None
    return "ok", frozenset(sig_items)


def scan_x86sim_fallback_intents(
    fallback_dir: Path,
    *,
    record_intent: Any,
    append_stat_sig: Any,
) -> bool:
    """Scan ``.thaw-intents`` fallback directory; return True iff the scan was incomplete."""
    try:
        fb_st = os.lstat(fallback_dir)
    except OSError as exc:
        return exc.errno not in {errno.ENOENT, errno.ENOTDIR}
    if not stat.S_ISDIR(fb_st.st_mode):
        return True
    try:
        with os.scandir(fallback_dir) as entries:
            for scanned_fb, entry in enumerate(entries, start=1):
                if scanned_fb > MAX_X86SIM_FREEZE_DIR_SCAN:
                    return True
                append_stat_sig(entry, f"{THAW_INTENT_FALLBACK_DIRNAME}/{entry.name}")
                if entry.name.startswith(".") and entry.name.endswith(THAW_INTENT_SUFFIX):
                    record_intent(Path(entry.path))
    except OSError as exc:
        return exc.errno not in {errno.ENOENT, errno.ENOTDIR}
    return False


def _intent_owners(
    *,
    digest_owners: set[str],
    fingerprint_owners: set[str],
    verified: str | None,
    fallback: set[str],
) -> set[str]:
    """Only use the filename if no matching content or record identity survives."""
    owners = digest_owners | fingerprint_owners
    if verified is not None:
        owners.add(verified)
    return owners or fallback


def build_x86sim_freeze_index(paths: SimboxPaths) -> X86SimFreezeIndex:
    """Scan ``native_freeze_dir`` once, preserving exhaustive-miss vs incomplete-scan status."""
    by_name: dict[str, tuple[bool, bool, str | None, bool]] = {}
    verified_uuids: set[str] = set()
    verified_uuid_names: dict[str, str] = {}
    verified_uuid_basenames: dict[str, str] = {}
    verified_uuid_all_basenames_lists: dict[str, list[str]] = {}
    tainted_uuid_basenames_lists: dict[str, list[str]] = {}
    tainted_basename_owners_sets: dict[str, set[str]] = {}
    tainted_digests: dict[str, set[str]] = {}
    tainted_fingerprints: dict[str, set[str]] = {}
    intent_uuids_by_filename: dict[str, set[str]] = {}
    intent_uuidless_filenames: set[str] = set()
    unreadable_intent_basenames: set[str] = set()
    has_unscoped_intent_error = False
    parsed_json_records: list[
        tuple[str, str, bool, bool, str | None, bool, str | None, str | None, bool]
    ] = []
    scan_incomplete = False
    intent_scan_incomplete = False
    sig_items: list[tuple[str, int, int, int, int, int]] = []
    sig_valid = True

    def _record_intent(entry_path: Path) -> None:
        nonlocal scan_incomplete, has_unscoped_intent_error, intent_scan_incomplete
        parsed, had_err = read_x86sim_thaw_intent_file(entry_path)
        if had_err:
            scan_incomplete = True
            has_unscoped_intent_error = True
            intent_scan_incomplete = True
            mapped = intent_basename_from_filename(entry_path.name)
            if mapped is not None:
                unreadable_intent_basenames.add(mapped)
            return
        if parsed is None:
            return
        fname = str(parsed["state_filename"])
        fname_uuids = intent_uuids_by_filename.setdefault(fname, set())
        for entry_fp, entry_sha, entry_uuid in thaw_intent_guarded_entries(parsed):
            if isinstance(entry_uuid, str):
                fname_uuids.add(entry_uuid)
            else:
                intent_uuidless_filenames.add(fname)
            if isinstance(entry_sha, str):
                sha_uuids = tainted_digests.setdefault(entry_sha, set())
                if isinstance(entry_uuid, str):
                    sha_uuids.add(entry_uuid)
            if isinstance(entry_fp, str):
                fp_uuids = tainted_fingerprints.setdefault(entry_fp, set())
                if isinstance(entry_uuid, str):
                    fp_uuids.add(entry_uuid)

    def _append_stat_sig(entry: Any, key_name: str) -> None:
        nonlocal sig_valid
        if not sig_valid:
            return
        stat_fn = getattr(entry, "stat", None)
        if not callable(stat_fn):
            sig_valid = False
            return
        try:
            st = stat_fn(follow_symlinks=False)
            sig_items.append(
                (key_name, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            )
        except OSError:
            sig_valid = False

    try:
        with os.scandir(paths.native_freeze_dir) as entries:
            scanned = 0
            for entry in entries:
                scanned += 1
                if scanned > MAX_X86SIM_FREEZE_DIR_SCAN:
                    scan_incomplete = True
                    intent_scan_incomplete = True
                    sig_valid = False
                    break
                if entry.name != X86SIM_FREEZE_LOCK_NAME:
                    _append_stat_sig(entry, entry.name)
                if entry.name.startswith(".") and entry.name.endswith(THAW_INTENT_SUFFIX):
                    _record_intent(Path(entry.path))
                    continue
                if not entry.name.endswith(".json"):
                    continue
                valid_basename = valid_freeze_record_basename(entry.name)
                if valid_basename is None:
                    # CR R62 Inline #3: Reject unretainable filenames (e.g. ".json") from
                    # confirming a freeze and keep the scan indeterminate while present.
                    scan_incomplete = True
                    continue
                stem = entry.name[:-5]
                try:
                    if entry.is_symlink():
                        parsed_json_records.append(
                            (stem, valid_basename, True, False, None, False, None, None, False)
                        )
                        continue
                    is_file_fn = getattr(entry, "is_file", None)
                    if callable(is_file_fn) and not is_file_fn(follow_symlinks=False):
                        parsed_json_records.append(
                            (stem, valid_basename, True, False, None, False, None, None, False)
                        )
                        continue
                except OSError:
                    scan_incomplete = True
                    continue
                exists, valid, rec_uuid, read_error, raw_sha256, rec_fp, is_cleared = (
                    inspect_x86sim_freeze_file_with_digest(Path(entry.path))
                )
                parsed_json_records.append(
                    (
                        stem,
                        valid_basename,
                        exists,
                        valid,
                        rec_uuid,
                        read_error,
                        raw_sha256,
                        rec_fp,
                        is_cleared,
                    )
                )
    except OSError as exc:
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            scan_incomplete = True
            intent_scan_incomplete = True
            sig_valid = False

    fallback_dir = paths.native_freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME
    if scan_x86sim_fallback_intents(
        fallback_dir,
        record_intent=_record_intent,
        append_stat_sig=_append_stat_sig,
    ):
        scan_incomplete = True
        intent_scan_incomplete = True
        has_unscoped_intent_error = True
        sig_valid = False

    for (
        stem,
        valid_basename,
        exists,
        valid,
        rec_uuid,
        read_error,
        raw_sha256,
        rec_fp,
        is_cleared,
    ) in parsed_json_records:
        if is_cleared:
            if (
                has_unscoped_intent_error
                or valid_basename in unreadable_intent_basenames
                or valid_basename in intent_uuids_by_filename
            ):
                cleared_taint_uuids = intent_uuids_by_filename.get(valid_basename, set())
                for t_uid in cleared_taint_uuids:
                    t_list = tainted_uuid_basenames_lists.setdefault(t_uid, [])
                    if valid_basename not in t_list:
                        t_list.append(valid_basename)
                if (
                    cleared_taint_uuids
                    and not has_unscoped_intent_error
                    and valid_basename not in unreadable_intent_basenames
                    and valid_basename not in intent_uuidless_filenames
                ):
                    tainted_basename_owners_sets.setdefault(valid_basename, set()).update(
                        cleared_taint_uuids
                    )
                by_name[stem] = (True, False, None, False)
            continue
        digest_taint = exists and raw_sha256 is not None and raw_sha256 in tainted_digests
        fp_taint = exists and rec_fp is not None and rec_fp in tainted_fingerprints
        unreadable_taint = (
            has_unscoped_intent_error or valid_basename in unreadable_intent_basenames
        )
        # F4f: Retain the intent UUID when the corresponding freeze path still exists on disk
        # in a damaged/empty/unreadable state, without tainting a valid replacement record for B.
        damaged_intent_taint = (
            (exists or read_error)
            and ((not valid and rec_fp is None) or read_error)
            and valid_basename in intent_uuids_by_filename
        )
        embedded_recovery_taint = exists and not valid and rec_uuid is not None
        if (
            digest_taint
            or fp_taint
            or unreadable_taint
            or damaged_intent_taint
            or embedded_recovery_taint
        ):
            taint_uuids: set[str] = set()
            if digest_taint and raw_sha256 is not None:
                taint_uuids.update(tainted_digests.get(raw_sha256, ()))
            if fp_taint and rec_fp is not None:
                taint_uuids.update(tainted_fingerprints.get(rec_fp, ()))
            if damaged_intent_taint or unreadable_taint:
                taint_uuids.update(intent_uuids_by_filename.get(valid_basename, ()))
            if rec_uuid is not None:
                taint_uuids.add(rec_uuid)
            for t_uid in taint_uuids:
                t_list = tainted_uuid_basenames_lists.setdefault(t_uid, [])
                if valid_basename not in t_list:
                    t_list.append(valid_basename)
            owner_uuids = _intent_owners(
                digest_owners=tainted_digests.get(raw_sha256, set())
                if digest_taint and raw_sha256 is not None
                else set(),
                fingerprint_owners=tainted_fingerprints.get(rec_fp, set())
                if fp_taint and rec_fp is not None
                else set(),
                verified=rec_uuid if not read_error else None,
                fallback=intent_uuids_by_filename.get(valid_basename, set())
                if rec_fp is None
                and not unreadable_taint
                and valid_basename not in intent_uuidless_filenames
                else set(),
            )
            if owner_uuids:
                tainted_basename_owners_sets.setdefault(valid_basename, set()).update(owner_uuids)
            valid = False
            rec_uuid = None
        if read_error:
            scan_incomplete = True
        if exists or read_error:
            by_name[stem] = (exists, valid, rec_uuid, read_error)
            if exists and valid and rec_uuid is not None:
                verified_uuids.add(rec_uuid)
                all_for_uuid = verified_uuid_all_basenames_lists.setdefault(rec_uuid, [])
                if valid_basename not in all_for_uuid:
                    all_for_uuid.append(valid_basename)
                # Retain a validated basename for lookup even when the stem cannot be
                # stored as a warm-pool device selector, preferring valid-selector files.
                valid_stem = valid_freeze_record_name(stem)
                if valid_stem is not None:
                    if rec_uuid not in verified_uuid_names:
                        verified_uuid_names[rec_uuid] = valid_stem
                        verified_uuid_basenames[rec_uuid] = valid_basename
                else:
                    verified_uuid_basenames.setdefault(rec_uuid, valid_basename)
    return X86SimFreezeIndex(
        by_name=by_name,
        verified_uuids=frozenset(verified_uuids),
        verified_uuid_names=verified_uuid_names,
        scan_incomplete=scan_incomplete,
        dir_signature=frozenset(sig_items) if sig_valid else None,
        verified_uuid_basenames=verified_uuid_basenames,
        verified_uuid_all_basenames={
            uid: tuple(sorted(names)) for uid, names in verified_uuid_all_basenames_lists.items()
        },
        tainted_uuid_basenames={
            uid: tuple(sorted(names)) for uid, names in tainted_uuid_basenames_lists.items()
        },
        tainted_basename_owners={
            base: frozenset(uids) for base, uids in tainted_basename_owners_sets.items()
        },
        intent_scan_incomplete=intent_scan_incomplete,
    )


def revalidate_x86sim_freeze_for_reconcile(
    paths: SimboxPaths,
    freeze_index: X86SimFreezeIndex | None,
    *,
    pre_probe_sig: tuple[str, FreezeDirSig | None],
    lock_ok: bool,
) -> tuple[X86SimFreezeIndex, bool]:
    """Revalidate x86sim freeze index under ``.freeze.lock`` and report pre-probe dir changes."""
    if not lock_ok:
        return (
            X86SimFreezeIndex(
                by_name={},
                verified_uuids=frozenset(),
                verified_uuid_names={},
                scan_incomplete=True,
                dir_signature=None,
                intent_scan_incomplete=True,
            ),
            False,
        )
    status, current_sig = capture_x86sim_freeze_dir_signature(paths)
    pre_status, pre_sig = pre_probe_sig
    freeze_dir_changed = pre_status == "ok" and status == "ok" and current_sig != pre_sig
    if (
        status == "ok"
        and freeze_index is not None
        and freeze_index.dir_signature is not None
        and current_sig == freeze_index.dir_signature
    ):
        return freeze_index, freeze_dir_changed
    if status == "incomplete":
        return (
            X86SimFreezeIndex(
                by_name={},
                verified_uuids=frozenset(),
                verified_uuid_names={},
                scan_incomplete=True,
                dir_signature=None,
                intent_scan_incomplete=True,
            ),
            False,
        )
    return build_x86sim_freeze_index(paths), freeze_dir_changed


def lookup_x86sim_freeze_record_status(
    paths: SimboxPaths,
    device_name: str,
    freeze_index: X86SimFreezeIndex | None = None,
) -> tuple[bool, bool, str | None, bool]:
    """Return ``(exists, confirmed_valid, owner_uuid, read_error)`` for an x86sim freeze file.

    Keeps parsed owner UUID attribution separate from verified-frozen status so a recovery-needed
    or intent-tainted record for UUID B is never treated as confirmed frozen for B while still
    excluding B's record as recovery evidence for another UUID A. Genuinely UUID-less or
    ambiguous records return ``owner_uuid=None``.
    """
    if freeze_index is not None:
        cached = freeze_index.by_name.get(device_name)
        if cached is None:
            return False, False, None, False
        exists, valid, verified_uuid, read_error = cached
        if valid:
            return exists, True, verified_uuid, read_error
        tainted_owners = freeze_index.tainted_basename_owners.get(f"{device_name}.json")
        owner_uuid = (
            next(iter(tainted_owners))
            if tainted_owners is not None and len(tainted_owners) == 1
            else None
        )
        return exists, False, owner_uuid, read_error
    exists, valid, parsed_uuid, read_error, raw_sha256, rec_fp, is_cleared = (
        inspect_x86sim_freeze_file_with_digest(paths.native_freeze_dir / f"{device_name}.json")
    )
    if exists or read_error or is_cleared:
        expected_name = f"{device_name}.json"
        intent_present = False
        intent_tainted = False
        intent_had_err = False
        matched_intent_uuids: set[str] = set()
        filename_intent_uuids: set[str] = set()
        filename_intent_has_uuidless = False
        for intent_path in thaw_intent_paths(paths.native_freeze_dir, device_name):
            if not os.path.lexists(intent_path):
                continue
            intent_present = True
            parsed, had_err = read_x86sim_thaw_intent_file(intent_path)
            if had_err:
                intent_tainted = True
                intent_had_err = True
                continue
            if parsed is None:
                continue
            same_filename = parsed["state_filename"] == expected_name
            entry_matched = False
            for entry_fp, entry_sha, entry_uuid in thaw_intent_guarded_entries(parsed):
                if same_filename:
                    if entry_uuid is not None:
                        filename_intent_uuids.add(entry_uuid)
                    else:
                        filename_intent_has_uuidless = True
                sha_match = (
                    raw_sha256 is not None
                    and same_filename
                    and entry_sha is not None
                    and entry_sha == raw_sha256
                )
                fp_match = rec_fp is not None and entry_fp is not None and entry_fp == rec_fp
                if sha_match or fp_match:
                    entry_matched = True
                    if entry_uuid is not None:
                        matched_intent_uuids.add(entry_uuid)
            if is_cleared or not valid or read_error or entry_matched:
                intent_tainted = True
        if is_cleared:
            if not intent_present:
                return False, False, None, False
            owner_uuid = (
                next(iter(filename_intent_uuids))
                if not intent_had_err
                and not filename_intent_has_uuidless
                and len(filename_intent_uuids) == 1
                else None
            )
            return True, False, owner_uuid, False
        if intent_tainted or not valid:
            owners: set[str] = set()
            if parsed_uuid is not None and not read_error:
                owners.add(parsed_uuid)
            owners.update(matched_intent_uuids)
            if (
                not owners
                and rec_fp is None
                and not intent_had_err
                and not filename_intent_has_uuidless
            ):
                owners.update(filename_intent_uuids)
            owner_uuid = next(iter(owners)) if len(owners) == 1 else None
            return True, False, owner_uuid, read_error
    return (
        exists,
        bool(exists and valid and not read_error),
        (parsed_uuid if valid else None),
        read_error,
    )


def lookup_x86sim_freeze_record(
    paths: SimboxPaths,
    device_name: str,
    freeze_index: X86SimFreezeIndex | None = None,
) -> tuple[bool, str | None, bool]:
    """Look up ``(exists, verified_rec_uuid, read_error)`` from a per-pass freeze index or disk."""
    exists, confirmed_valid, owner_uuid, read_error = lookup_x86sim_freeze_record_status(
        paths, device_name, freeze_index=freeze_index
    )
    return exists, (owner_uuid if confirmed_valid else None), read_error


def x86sim_freeze_record_matches(
    paths: SimboxPaths,
    device_name: str,
    expected_uuids: frozenset[str] = frozenset(),
    *,
    freeze_index: X86SimFreezeIndex | None = None,
) -> tuple[bool, bool]:
    """Return ``(confirmed_frozen, unverified_record_present)`` for an x86sim freeze file."""
    exists, confirmed_valid, owner_uuid, read_error = lookup_x86sim_freeze_record_status(
        paths, device_name, freeze_index=freeze_index
    )
    if read_error:
        return False, True
    if not exists:
        return False, False
    if not expected_uuids:
        return False, True
    if owner_uuid is None:
        return False, True
    if owner_uuid in expected_uuids:
        if confirmed_valid and len(expected_uuids) == 1:
            return True, False
        return False, True
    return False, False


def collect_x86sim_uuid_freeze_evidence(
    idx: X86SimFreezeIndex,
    expected_uuids: frozenset[str],
    *,
    tracked_verified: list[str],
    tracked_unresolved: list[str],
    owned_by_expected: set[str],
    record_observed_owner: Any,
    confirmed_name: str | None,
    confirmed_basename: str | None,
) -> tuple[bool, bool, str | None, str | None]:
    """Accumulate UUID-indexed verified and tainted freeze records into tracking structures."""
    has_confirmed = False
    has_unverified = False
    if len(expected_uuids) == 1:
        expected_uuid = next(iter(expected_uuids))
        tainted_for_uuid = idx.tainted_uuid_basenames.get(expected_uuid, ())
        if tainted_for_uuid:
            has_unverified = True
            for t_base in tainted_for_uuid:
                if t_base not in tracked_unresolved:
                    tracked_unresolved.append(t_base)
                owned_by_expected.add(t_base)
                record_observed_owner(t_base, expected_uuid)
        if expected_uuid in idx.verified_uuids:
            has_confirmed = True
            idx_name = valid_freeze_record_name(idx.verified_uuid_names.get(expected_uuid))
            idx_base = valid_freeze_record_basename(idx.verified_uuid_basenames.get(expected_uuid))
            if idx_name is not None and confirmed_name is None:
                confirmed_name = idx_name
                if idx_base is not None:
                    confirmed_basename = idx_base
            elif confirmed_basename is None and idx_base is not None:
                confirmed_basename = idx_base
            for all_base in idx.verified_uuid_all_basenames.get(expected_uuid, ()):
                if all_base not in tracked_verified:
                    tracked_verified.append(all_base)
                owned_by_expected.add(all_base)
                record_observed_owner(all_base, expected_uuid)
    elif expected_uuids:
        for exp_uid in sorted(expected_uuids):
            tainted_for_uuid = idx.tainted_uuid_basenames.get(exp_uid, ())
            if tainted_for_uuid:
                has_unverified = True
                for t_base in tainted_for_uuid:
                    if t_base not in tracked_unresolved:
                        tracked_unresolved.append(t_base)
                    t_owners = idx.tainted_basename_owners.get(t_base, frozenset())
                    if len(t_owners) == 1 and exp_uid in t_owners:
                        record_observed_owner(t_base, exp_uid)
            for all_base in idx.verified_uuid_all_basenames.get(exp_uid, ()):
                has_unverified = True
                if all_base not in tracked_unresolved:
                    tracked_unresolved.append(all_base)
                record_observed_owner(all_base, exp_uid)
    return has_confirmed, has_unverified, confirmed_name, confirmed_basename


def check_x86sim_freeze_records(
    paths: SimboxPaths,
    check_names: Iterable[str],
    expected_uuids: frozenset[str],
    *,
    freeze_index: X86SimFreezeIndex | None = None,
    prior_freeze_record_name: str | None = None,
    prior_freeze_record_basename: str | None = None,
    prior_tracked_freeze_basenames: Iterable[str] = (),
    prior_tracked_freeze_owners: Mapping[str, str] | None = None,
    prior_tracked_freeze_overflow: bool = False,
) -> X86SimFreezeCheckResult:
    """Check candidate freeze filenames, prior tracked refs, and verified UUID records.

    Evaluates every candidate and prior tracked reference without returning early so a valid
    copy cannot hide or discard an unresolved/damaged freeze record for the same device, and
    records all simultaneously observed verified basenames for the target UUID.
    """
    idx = freeze_index if freeze_index is not None else build_x86sim_freeze_index(paths)
    owners_map = dict(prior_tracked_freeze_owners) if prior_tracked_freeze_owners else {}
    has_confirmed = False
    has_unverified = False
    confirmed_name: str | None = None
    confirmed_basename: str | None = None
    tracked_verified: list[str] = []
    tracked_unresolved: list[str] = []
    owned_by_expected: set[str] = set()
    observed_owners_map: dict[str, str | None] = {}
    checked_stems: set[str] = set()

    def _record_observed_owner(base: str, owner: str) -> None:
        if base not in observed_owners_map:
            observed_owners_map[base] = owner
        elif observed_owners_map[base] != owner:
            observed_owners_map[base] = None

    def _record_confirmed(stem: str) -> None:
        nonlocal has_confirmed, confirmed_name, confirmed_basename
        has_confirmed = True
        valid_base = valid_freeze_record_basename(f"{stem}.json")
        valid_sel = valid_freeze_record_name(stem)
        if valid_base is not None:
            if valid_base not in tracked_verified:
                tracked_verified.append(valid_base)
            if len(expected_uuids) == 1:
                only_uid = next(iter(expected_uuids))
                owned_by_expected.add(valid_base)
                _record_observed_owner(valid_base, only_uid)
        if valid_sel is not None:
            if confirmed_name is None:
                confirmed_name = valid_sel
                confirmed_basename = valid_base
        elif confirmed_basename is None and valid_base is not None:
            confirmed_basename = valid_base

    def _inspect_stem(stem: str) -> None:
        nonlocal has_unverified
        if stem in checked_stems:
            return
        checked_stems.add(stem)
        valid_base = valid_freeze_record_basename(f"{stem}.json")
        if expected_uuids and valid_base is not None:
            tainted_owners = idx.tainted_basename_owners.get(valid_base)
            if tainted_owners and tainted_owners.isdisjoint(expected_uuids):
                return
            # Current contradictory claims veto both the previous owner and any
            # owner inferred from a single-target query.
            if tainted_owners and len(tainted_owners) > 1:
                has_unverified = True
                if valid_base not in tracked_unresolved:
                    tracked_unresolved.append(valid_base)
                return
            known_owner = owners_map.get(valid_base)
            if known_owner is not None and known_owner not in expected_uuids:
                exists, rec_uuid, read_error = lookup_x86sim_freeze_record(
                    paths, stem, freeze_index=idx
                )
                # F7b: Scope unresolved/damaged records known to belong to another UUID even when
                # reached via a reused live display name; never skip fresh verified records so
                # reassignment to expected_uuids is still detected.
                if (exists or read_error) and (read_error or rec_uuid is None):
                    return
        confirmed, unverified = x86sim_freeze_record_matches(
            paths, stem, expected_uuids, freeze_index=idx
        )
        if confirmed:
            _record_confirmed(stem)
        elif unverified:
            has_unverified = True
            if valid_base is not None:
                if valid_base not in tracked_unresolved:
                    tracked_unresolved.append(valid_base)
                exists_u, rec_uuid_u, read_err_u = lookup_x86sim_freeze_record(
                    paths, stem, freeze_index=idx
                )
                if (
                    exists_u
                    and not read_err_u
                    and rec_uuid_u is not None
                    and rec_uuid_u in expected_uuids
                ):
                    _record_observed_owner(valid_base, rec_uuid_u)
                elif len(expected_uuids) == 1 and owners_map.get(valid_base) in expected_uuids:
                    only_uid = next(iter(expected_uuids))
                    owned_by_expected.add(valid_base)
                    _record_observed_owner(valid_base, only_uid)

    prior_basenames, prior_overflow = merge_tracked_freeze_basenames(
        (
            f"{prior_freeze_record_name}.json" if prior_freeze_record_name is not None else None,
            prior_freeze_record_basename,
        ),
        prior_tracked_freeze_basenames,
        max_items=None,
    )
    if prior_overflow:
        has_unverified = True
    # Inspect persisted references BEFORE newly discovered live-name references so stored
    # damaged records stay ahead of new ones and are never evicted by the output cap.
    for prior_base in prior_basenames:
        prior_stem = prior_base[:-5]
        # Only deduplicate indexed reads. An earlier live-name miss during a
        # partial scan cannot retire a stored reference to the same file.
        if prior_stem in idx.by_name:
            _inspect_stem(prior_stem)
        elif idx.scan_incomplete:
            has_unverified = True
            if prior_base not in tracked_unresolved:
                tracked_unresolved.append(prior_base)
            if len(expected_uuids) == 1 and owners_map.get(prior_base) in expected_uuids:
                only_uid = next(iter(expected_uuids))
                owned_by_expected.add(prior_base)
                _record_observed_owner(prior_base, only_uid)

    for name in check_names:
        _inspect_stem(name)

    uuid_confirmed, uuid_unverified, confirmed_name, confirmed_basename = (
        collect_x86sim_uuid_freeze_evidence(
            idx,
            expected_uuids,
            tracked_verified=tracked_verified,
            tracked_unresolved=tracked_unresolved,
            owned_by_expected=owned_by_expected,
            record_observed_owner=_record_observed_owner,
            confirmed_name=confirmed_name,
            confirmed_basename=confirmed_basename,
        )
    )
    if uuid_confirmed:
        has_confirmed = True
    if uuid_unverified:
        has_unverified = True
    if idx.intent_scan_incomplete:
        has_confirmed = False
        confirmed_name = None
        confirmed_basename = None
        has_unverified = True
    elif idx.scan_incomplete and not has_confirmed:
        has_unverified = True

    tracked_basenames, tracked_overflow = merge_tracked_freeze_basenames(
        tracked_unresolved,
        (confirmed_basename,),
        tracked_verified,
    )
    has_any_damaged_in_dir = any(
        (ex or err) and not val for ex, val, _ruid, err in idx.by_name.values()
    )
    persisted_overflow = bool(
        prior_overflow
        or tracked_overflow
        or (
            prior_tracked_freeze_overflow
            and (idx.scan_incomplete or idx.intent_scan_incomplete or has_any_damaged_in_dir)
        )
    )
    if persisted_overflow:
        has_unverified = True
    for base in tracked_basenames:
        current = idx.tainted_basename_owners.get(base)
        if current:
            observed_owners_map[base] = next(iter(current)) if len(current) == 1 else None
        if observed_owners_map.get(base) is None:
            owned_by_expected.discard(base)
    observed_owners = tuple(
        sorted(
            (base, uid) for base, uid in observed_owners_map.items() if base in tracked_basenames
        )
    )
    return X86SimFreezeCheckResult(
        confirmed=has_confirmed,
        unverified=has_unverified,
        confirmed_name=confirmed_name,
        confirmed_basename=confirmed_basename,
        tracked_basenames=tracked_basenames,
        unresolved_basenames=tuple(b for b in tracked_unresolved if b in tracked_basenames),
        owned_basenames=tuple(b for b in tracked_basenames if b in owned_by_expected),
        owner_uuid=next(iter(expected_uuids)) if len(expected_uuids) == 1 else None,
        observed_owners=observed_owners,
        checked_uuids=expected_uuids,
        overflow=persisted_overflow,
    )

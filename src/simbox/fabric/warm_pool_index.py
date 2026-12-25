"""Bounded x86sim freeze and journal scans with locked signature revalidation."""

from __future__ import annotations

import contextlib
import errno
import os
import stat
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from simbox.core.fs import read_bounded_regular_bytes
from simbox.core.validate import strict_json_loads
from simbox.errors import SimboxError
from simbox.fabric.warm_pool_freeze import (
    X86SIM_FREEZE_LOCK_NAME,
    FreezeRecordRefs,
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
    is_thawed_tombstone,
    is_trusted_repaired_empty_record,
    parse_thaw_intent,
    thaw_intent_guarded_entries,
    thaw_intent_paths,
)

MAX_X86SIM_FREEZE_RECORD_BYTES = 64 * 1024
MAX_X86SIM_FREEZE_DIR_SCAN = 256
_MAX_THAW_INTENT_BYTES = 16 * 1024
_MISSING = frozenset({errno.ENOENT, errno.ENOTDIR})

type FreezeDirSig = frozenset[tuple[str, int, int, int, int, int]]


class FreezeFile(NamedTuple):
    """What reading one freeze file showed. A cleared file is a finished thaw, not a record."""

    exists: bool = False
    valid: bool = False
    uuid: str | None = None
    read_error: bool = False
    sha256: str | None = None
    fingerprint: str | None = None
    cleared: bool = False


@dataclass(frozen=True)
class X86SimFreezeIndex:
    """Single-pass snapshot of ``native_freeze_dir`` for O(N+M) reconciliation and probing.

    ``by_name`` holds ``(exists, valid, verified_uuid, read_error)`` for each record on disk.
    A tainted record is one a thaw journal or its own recovery mark disputes.
    """

    by_name: Mapping[str, tuple[bool, bool, str | None, bool]]
    scan_incomplete: bool
    dir_signature: FreezeDirSig | None = None
    verified_uuid_basenames: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    preferred_basenames: Mapping[str, str] = field(default_factory=dict)
    tainted_uuid_basenames: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    tainted_basename_owners: Mapping[str, frozenset[str]] = field(default_factory=dict)
    intent_scan_incomplete: bool = False

    def verified_name(self, uuid: str) -> str | None:
        """The device name of this UUID's verified record, if a slot could store it."""
        return valid_freeze_record_name(self.preferred_basenames.get(uuid, "")[:-5])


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


def inspect_x86sim_freeze_file_with_digest(freeze_path: Path) -> FreezeFile:
    """Read one freeze file without following links."""
    try:
        raw_bytes = read_bounded_regular_bytes(freeze_path, MAX_X86SIM_FREEZE_RECORD_BYTES)
    except OSError as exc:
        if exc.errno in _MISSING:
            return FreezeFile()
        if exc.errno in {errno.ELOOP, errno.EINVAL, errno.EFBIG}:
            return FreezeFile(exists=True)
        try:
            regular = stat.S_ISREG(os.lstat(freeze_path).st_mode)
        except OSError:
            return FreezeFile(read_error=True)
        return FreezeFile(exists=True, read_error=regular)
    if raw_bytes == b"" and is_trusted_repaired_empty_record(freeze_path.parent, freeze_path):
        return FreezeFile(cleared=True)
    unusable = FreezeFile(exists=True, sha256=hash_freeze_record_bytes(raw_bytes))
    try:
        raw_text = raw_bytes.decode("utf-8")
        check_json_nesting_depth(raw_text)
        doc = strict_json_loads(raw_text)
    except (ValueError, RecursionError):
        return unusable
    if not isinstance(doc, Mapping):
        return unusable
    if is_thawed_tombstone(doc, expected_filename=freeze_path.name):
        return FreezeFile(cleared=True)
    rec = FrozenDeviceRecord.from_dict(doc)
    if rec is None:
        return unusable
    return unusable._replace(
        valid=not rec.thaw_recovery_needed,
        uuid=rec.device_uuid,
        fingerprint=freeze_record_fingerprint(rec),
    )


class _Journals:
    """Who the thaw journals name, by record content, record identity and freeze filename."""

    def __init__(self, only_basename: str | None = None) -> None:
        self.only_basename = only_basename
        self.by_sha256: dict[str, set[str]] = {}
        self.by_fingerprint: dict[str, set[str]] = {}
        self.by_basename: dict[str, set[str]] = {}
        self.without_uuid: set[str] = set()
        self.all_suspect = False

    def read(self, intent_path: Path) -> None:
        """Add one journal. One that cannot be read puts every record in doubt."""
        try:
            raw_text = read_bounded_regular_bytes(intent_path, _MAX_THAW_INTENT_BYTES).decode()
            check_json_nesting_depth(raw_text)
            parsed = parse_thaw_intent(strict_json_loads(raw_text))
        except (FileNotFoundError, NotADirectoryError):
            return
        except (OSError, ValueError, RecursionError):
            parsed = None
        if parsed is None:
            self.all_suspect = True
            return
        basename = str(parsed["state_filename"])
        same_file = self.only_basename in {None, basename}
        for fingerprint, sha256, uuid in thaw_intent_guarded_entries(parsed):
            named = set() if uuid is None else {uuid}
            self.by_basename.setdefault(basename, set()).update(named)
            if uuid is None:
                self.without_uuid.add(basename)
            if sha256 is not None and same_file:
                self.by_sha256.setdefault(sha256, set()).update(named)
            if fingerprint is not None:
                self.by_fingerprint.setdefault(fingerprint, set()).update(named)

    def dispute(self, basename: str, file: FreezeFile) -> tuple[set[str], set[str]] | None:
        """Return ``(uuids_in_doubt, owners)`` of a record that proves nothing, else None.

        A journal's filename names an owner only when no matching content or record identity
        survives, so a valid replacement record for another device is left alone.
        """
        same_bytes = self.by_sha256.get(file.sha256 or "")
        same_record = self.by_fingerprint.get(file.fingerprint or "")
        filed = self.by_basename.get(basename)
        named = {*(same_bytes or ()), *(same_record or ())}
        if file.uuid is not None:
            named.add(file.uuid)
        lost = (
            filed is not None
            and file.fingerprint is None
            and (file.exists or file.read_error or file.cleared)
        )
        if (
            same_bytes is None
            and same_record is None
            and not self.all_suspect
            and not lost
            and (file.valid or file.uuid is None)
        ):
            return None
        in_doubt = named | (filed or set()) if lost or self.all_suspect else named
        by_filename = lost and not self.all_suspect and basename not in self.without_uuid
        return in_doubt, named or (filed or set() if by_filename else set())


def _dir_entries(directory: Path, *, follow: bool) -> Iterator[os.DirEntry[str]]:
    """Yield a bounded number of entries; anything but a missing directory raises for good."""
    if not follow and not stat.S_ISDIR(os.lstat(directory).st_mode):
        raise OSError(errno.EINVAL, "not a directory", str(directory))
    with os.scandir(directory) as entries:
        for count, entry in enumerate(entries, start=1):
            if count > MAX_X86SIM_FREEZE_DIR_SCAN:
                raise OSError(errno.E2BIG, "too many freeze files", str(directory))
            yield entry


def _scan_dirs(paths: SimboxPaths) -> tuple[tuple[Path, str], tuple[Path, str]]:
    """The freeze directory and the fallback journal directory, with their signature prefixes."""
    fallback = paths.native_freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME
    return (paths.native_freeze_dir, ""), (fallback, f"{THAW_INTENT_FALLBACK_DIRNAME}/")


def _signature_row(entry: os.DirEntry[str], prefix: str) -> tuple[str, int, int, int, int, int]:
    st = entry.stat(follow_symlinks=False)
    name = prefix + entry.name
    return name, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def capture_x86sim_freeze_dir_signature(paths: SimboxPaths) -> tuple[str, FreezeDirSig | None]:
    """Capture a zero-open stat signature of ``native_freeze_dir`` and fallback thaw intents."""
    rows: list[tuple[str, int, int, int, int, int]] = []
    for directory, prefix in _scan_dirs(paths):
        try:
            for entry in _dir_entries(directory, follow=not prefix):
                if prefix or entry.name != X86SIM_FREEZE_LOCK_NAME:
                    rows.append(_signature_row(entry, prefix))
        except OSError as exc:
            if exc.errno not in _MISSING:
                return "incomplete", None
    return "ok", frozenset(rows)


def build_x86sim_freeze_index(paths: SimboxPaths) -> X86SimFreezeIndex:
    """Scan ``native_freeze_dir`` once, preserving exhaustive-miss vs incomplete-scan status."""
    journals = _Journals()
    files: list[tuple[str, FreezeFile]] = []
    rows: list[tuple[str, int, int, int, int, int]] = []
    signed = True
    records_missed = False
    journals_missed = False
    for directory, prefix in _scan_dirs(paths):
        try:
            for entry in _dir_entries(directory, follow=not prefix):
                if prefix or entry.name != X86SIM_FREEZE_LOCK_NAME:
                    try:
                        rows.append(_signature_row(entry, prefix))
                    except OSError:
                        signed = False
                if entry.name.startswith(".") and entry.name.endswith(THAW_INTENT_SUFFIX):
                    journals.read(Path(entry.path))
                    continue
                if prefix or not entry.name.endswith(".json"):
                    continue
                if valid_freeze_record_basename(entry.name) is None:
                    records_missed = True
                    continue
                try:
                    regular = entry.is_file(follow_symlinks=False)
                except OSError:
                    records_missed = True
                    continue
                files.append(
                    (
                        entry.name,
                        inspect_x86sim_freeze_file_with_digest(Path(entry.path))
                        if regular
                        else FreezeFile(exists=True),
                    )
                )
        except OSError as exc:
            if exc.errno not in _MISSING:
                journals_missed = True
                signed = False
                if prefix:
                    journals.all_suspect = True
    journals_missed |= journals.all_suspect

    by_name: dict[str, tuple[bool, bool, str | None, bool]] = {}
    verified: dict[str, list[str]] = {}
    in_doubt: dict[str, list[str]] = {}
    owners: dict[str, frozenset[str]] = {}
    for basename, file in files:
        records_missed |= file.read_error
        valid, uuid = file.valid, file.uuid
        dispute = journals.dispute(basename, file)
        if dispute is not None:
            for named in dispute[0]:
                in_doubt.setdefault(named, []).append(basename)
            if dispute[1]:
                owners[basename] = frozenset(dispute[1])
            valid, uuid = False, None
        # A finished thaw that a journal still disputes counts as a record again.
        exists = file.exists or (file.cleared and dispute is not None)
        if not exists and not file.read_error:
            continue
        by_name[basename[:-5]] = (exists, valid, uuid, file.read_error)
        if valid and uuid is not None:
            verified.setdefault(uuid, []).append(basename)
    return X86SimFreezeIndex(
        by_name=by_name,
        scan_incomplete=records_missed or journals_missed,
        dir_signature=frozenset(rows) if signed else None,
        verified_uuid_basenames={uid: tuple(sorted(names)) for uid, names in verified.items()},
        # Prefer a file whose name a slot can store as its device name.
        preferred_basenames={
            uid: next((n for n in names if valid_freeze_record_name(n[:-5])), names[0])
            for uid, names in verified.items()
        },
        tainted_uuid_basenames={uid: tuple(sorted(names)) for uid, names in in_doubt.items()},
        tainted_basename_owners=owners,
        intent_scan_incomplete=journals_missed,
    )


def revalidate_x86sim_freeze_for_reconcile(
    paths: SimboxPaths,
    freeze_index: X86SimFreezeIndex | None,
    *,
    pre_probe_sig: tuple[str, FreezeDirSig | None],
    lock_ok: bool,
) -> tuple[X86SimFreezeIndex, bool]:
    """Revalidate x86sim freeze index under ``.freeze.lock`` and report pre-probe dir changes."""
    status, current = capture_x86sim_freeze_dir_signature(paths) if lock_ok else ("unlocked", None)
    if status != "ok":
        return X86SimFreezeIndex({}, scan_incomplete=True, intent_scan_incomplete=True), False
    changed = pre_probe_sig[0] == "ok" and pre_probe_sig[1] != current
    if freeze_index is None or freeze_index.dir_signature != current:
        freeze_index = build_x86sim_freeze_index(paths)
    return freeze_index, changed


def _sole(values: Collection[str]) -> str | None:
    return next(iter(values)) if len(values) == 1 else None


def lookup_x86sim_freeze_record_status(
    paths: SimboxPaths, device_name: str
) -> tuple[bool, bool, str | None, bool]:
    """Return ``(exists, confirmed_valid, owner_uuid, read_error)`` for an x86sim freeze file.

    Keeps parsed owner UUID attribution separate from verified-frozen status so a recovery-needed
    or intent-tainted record for UUID B is never treated as confirmed frozen for B while still
    excluding B's record as recovery evidence for another UUID A. Genuinely UUID-less or
    ambiguous records return ``owner_uuid=None``.
    """
    basename = f"{device_name}.json"
    file = inspect_x86sim_freeze_file_with_digest(paths.native_freeze_dir / basename)
    if not (file.exists or file.read_error or file.cleared):
        return False, False, None, False
    journals = _Journals(only_basename=basename)
    intents = [
        path
        for path in thaw_intent_paths(paths.native_freeze_dir, device_name)
        if os.path.lexists(path)
    ]
    for path in intents:
        journals.read(path)
    if file.cleared and not intents:
        return False, False, None, False
    dispute = journals.dispute(basename, file)
    if dispute is None and file.valid:
        return True, True, file.uuid, False
    return True, False, _sole(dispute[1]) if dispute else None, file.read_error


class _FreezeEvidence:
    """Records found for the expected devices. Files in doubt are kept ahead of verified ones."""

    def __init__(
        self, index: X86SimFreezeIndex, expected: frozenset[str], prior_owners: Mapping[str, str]
    ) -> None:
        self.index = index
        self.expected = expected
        self.only = _sole(expected)
        self.prior_owners = prior_owners
        self.confirmed = False
        self.unverified = False
        self.name: str | None = None
        self.basename: str | None = None
        self.verified: dict[str, None] = {}
        self.unresolved: dict[str, None] = {}
        self.owned: set[str] = set()
        self.owners: dict[str, str | None] = {}
        self.seen: set[str] = set()

    def observe(self, basename: str, owner: str) -> None:
        if self.owners.setdefault(basename, owner) != owner:
            self.owners[basename] = None

    def own(self, basename: str) -> None:
        if self.only is not None:
            self.owned.add(basename)
            self.observe(basename, self.only)

    def confirm(self, basename: str) -> None:
        self.confirmed = True
        self.verified[basename] = None
        self.own(basename)

    def prefer(self, basename: str) -> None:
        name = valid_freeze_record_name(basename[:-5])
        if self.basename is None or (self.name is None and name is not None):
            self.name, self.basename = name, basename

    def doubt(self, basename: str) -> None:
        self.unverified = True
        self.unresolved[basename] = None
        if self.prior_owners.get(basename) in self.expected:
            self.own(basename)

    def add_name(self, name: str) -> None:
        """Judge the record filed under one name, whoever may own it."""
        if name in self.seen or name not in self.index.by_name:
            return
        self.seen.add(name)
        basename = f"{name}.json"
        _exists, valid, uuid, _read_error = self.index.by_name[name]
        verified = uuid if valid else None
        if self.expected:
            claimed = self.index.tainted_basename_owners.get(basename)
            if claimed and claimed.isdisjoint(self.expected):
                return
            # A damaged record known to belong to another device is not this one's problem, even
            # under a reused name. Contradictory claims and fresh verified records still count.
            prior_owner = self.prior_owners.get(basename)
            if (
                verified is None
                and prior_owner is not None
                and prior_owner not in self.expected
                and not (claimed and len(claimed) > 1)
            ):
                return
            if verified is not None and verified not in self.expected:
                return
        if verified is not None and verified == self.only:
            self.confirm(basename)
            self.prefer(basename)
            return
        self.doubt(basename)
        if verified is not None and verified in self.expected:
            self.observe(basename, verified)

    def add_uuid(self, uuid: str) -> None:
        """Add every record the index holds for one expected device, whatever its filename."""
        for basename in self.index.tainted_uuid_basenames.get(uuid, ()):
            self.doubt(basename)
            self.own(basename)
            if self.only is None and self.index.tainted_basename_owners.get(basename) == {uuid}:
                self.observe(basename, uuid)
        copies = self.index.verified_uuid_basenames.get(uuid, ())
        if copies and self.only is not None:
            self.prefer(self.index.preferred_basenames[uuid])
        for basename in copies:
            if self.only is not None:
                self.confirm(basename)
            else:
                self.doubt(basename)
                self.observe(basename, uuid)


def check_prior_freeze(
    paths: SimboxPaths,
    names: Iterable[str],
    uuids: frozenset[str],
    prior: FreezeRecordRefs,
    *,
    index: X86SimFreezeIndex | None = None,
) -> X86SimFreezeCheckResult:
    """Check these devices, ignoring earlier references known to belong to any other device.

    Every name, earlier reference and indexed copy is judged, so a valid copy cannot hide a
    damaged record of the same device.
    """
    idx = index if index is not None else build_x86sim_freeze_index(paths)
    scoped = prior.scoped(uuids)
    found = _FreezeEvidence(idx, uuids, dict(prior.tracked_owners))
    stored, _ = merge_tracked_freeze_basenames(
        (None if scoped.name is None else f"{scoped.name}.json", scoped.basename),
        scoped.tracked_basenames,
        max_items=None,
    )
    # Stored references go first, so the size cap never drops them for newly found ones. A
    # partial scan that missed one cannot retire it.
    for basename in stored:
        if basename[:-5] in idx.by_name:
            found.add_name(basename[:-5])
        elif idx.scan_incomplete:
            found.doubt(basename)
    for name in names:
        found.add_name(name)
    for uuid in sorted(uuids):
        found.add_uuid(uuid)
    if idx.intent_scan_incomplete:
        found.confirmed = False
        found.name = found.basename = None
    found.unverified |= idx.scan_incomplete and not found.confirmed

    tracked, overflow = merge_tracked_freeze_basenames(
        found.unresolved, (found.basename,), found.verified
    )
    overflow |= scoped.overflow and (
        idx.scan_incomplete or not all(valid for _, valid, _, _ in idx.by_name.values())
    )
    for basename in tracked:
        claimed = idx.tainted_basename_owners.get(basename)
        if claimed:
            found.owners[basename] = _sole(claimed)
        if found.owners.get(basename) is None:
            found.owned.discard(basename)
    return X86SimFreezeCheckResult(
        confirmed=found.confirmed,
        unverified=found.unverified or overflow,
        confirmed_name=found.name,
        confirmed_basename=found.basename,
        tracked_basenames=tracked,
        unresolved_basenames=tuple(b for b in found.unresolved if b in tracked),
        owned_basenames=tuple(b for b in tracked if b in found.owned),
        owner_uuid=found.only,
        observed_owners=tuple(sorted((b, u) for b, u in found.owners.items() if b in tracked)),
        checked_uuids=uuids,
        overflow=overflow,
    )

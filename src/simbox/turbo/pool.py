"""Warm simulator pools, zero-CPU freeze/thaw lifecycle, and saved snapshots."""

from __future__ import annotations

import contextlib
import errno
import json
import logging
import os
import re
import signal
import stat
import time
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox.core.fs import fsync_dir
from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError
from simbox.native import (
    NativeSimulatorClient,
    validate_device_name,
    validate_model_name,
    validate_non_neg_int,
    validate_timeout,
)
from simbox.paths import atomic_write_json
from simbox.turbo.automation import TurboAutomationMixin
from simbox.turbo.freeze import (
    MAX_FREEZE_STATE_BYTES,
    MAX_LINUX_PID,
    VALID_KSM_MODES,
    VALID_POOL_PRESETS,
    VALID_PRIORITIES,
    VALID_RESET_MODES,
    CgroupFreezeUncertainError,
    CgroupGoneError,
    FrozenDeviceRecord,
    dir_advisory_lock,
    discover_device_pids,
    find_dedicated_cgroup_freeze_file,
    open_dedicated_cgroup_freeze_fd,
    open_dedicated_cgroup_handles,
    open_verified_pidfd,
    read_bounded_json_file,
    read_strict_freeze_json_file,
    validate_non_flag_text,
    validate_safe_name,
    wait_cgroup_frozen,
    write_cgroup_freeze_value,
)

logger = logging.getLogger("simbox.turbo")

_MAX_FREEZE_STATE_BYTES = MAX_FREEZE_STATE_BYTES
_MAX_LINUX_PID = MAX_LINUX_PID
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
_read_strict_freeze_json_file = read_strict_freeze_json_file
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


def _invalidate_freeze_state_file_in_place(state_file: Path, clean_dev: str) -> bool:
    """Overwrite an un-unlinkable freeze state file in place with a non-frozen tombstone.

    Returns ``True`` when the file is either already absent (``ENOENT``) or has been
    truncated, overwritten with a thawed marker, and fsynced so it can no longer certify
    a freeze record. Raises ``OSError`` if opening, validating, writing, or fsyncing fails.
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
                return True
            raise
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Freeze state file is not a regular file: {state_file}")
        os.ftruncate(fd, 0)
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
        except OSError as write_exc:
            # Original record was already truncated to 0 bytes; keep it empty so it cannot
            # certify cooling and report invalidation succeeded rather than re-freezing onto it.
            with contextlib.suppress(OSError):
                os.ftruncate(fd, 0)
                os.fsync(fd)
            logger.warning(
                "Truncated freeze state file %s after write error (%s); marker left empty",
                state_file,
                write_exc,
            )
        return True
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _refreeze_resumed_pids_best_effort(
    resumed_pids: Sequence[tuple[int, int]],
    *,
    clean_dev: str,
    my_uid: int,
    proc_root: Path | None,
) -> bool:
    """Re-send SIGSTOP to resumed PIDs; return True only if every PID was re-paused or exited."""
    all_refrozen = True
    for r_pid, r_start in resumed_pids:
        r_pidfd: int | None = None
        try:
            r_pidfd = _open_verified_pidfd(r_pid, my_uid, r_start, proc_root=proc_root)
            if r_pidfd is None:
                all_refrozen = False
                logger.warning(
                    "Could not verify PID %d for %r during thaw rollback",
                    r_pid,
                    clean_dev,
                )
                continue
            signal.pidfd_send_signal(r_pidfd, signal.SIGSTOP)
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
        finally:
            if r_pidfd is not None and r_pidfd >= 0:
                with contextlib.suppress(OSError):
                    os.close(r_pidfd)
    return all_refrozen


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
    target_key = device_name.strip().lower()
    if not target_key:
        return None
    matched_entries: list[Mapping[str, Any]] = []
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
        for key in ("name", "device", "device_name", "udid", "uuid", "device_uuid", "id"):
            val = entry.get(key)
            if isinstance(val, str) and val.strip().lower() == target_key:
                matched_entries.append(entry)
                break
    if len(matched_entries) != 1:
        return None
    uuids = _extract_canonical_uuids(matched_entries[0], keys=("udid", "uuid", "device_uuid", "id"))
    if len(uuids) != 1:
        return None
    return next(iter(uuids))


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

    # --- Tier 1: Paused Cgroup / SIGSTOP Freeze & Instant (<300ms) Thaw ---

    def _probe_device_uuid(self, device_name: str, *, timeout: float) -> str | None:
        """Query live x86sim inventory to resolve the unique canonical UUID for ``device_name``."""
        try:
            list_fn = getattr(self, "list_devices", None)
            if callable(list_fn):
                devices = list_fn()
            elif self._list_devices_fn is not None:
                devices = self._list_devices_fn()
            else:
                client = NativeSimulatorClient(
                    binary_path=self._binary_override,
                    paths=self._paths,
                    env_overrides=self._env_overrides,
                )
                devices = client.list_devices(timeout=timeout)
        except (SimboxError, OSError):
            return None
        if not isinstance(devices, Sequence) or isinstance(devices, (str, bytes)):
            return None
        return _match_unique_inventory_uuid(devices, device_name)

    def freeze_device(
        self,
        device: str,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
        exclusive_cgroup: bool | None = None,
        timeout: float = 30.0,
    ) -> FrozenDeviceRecord:
        """Freeze a running Linux-native device at 0% CPU for instant <300ms wake."""
        clean_dev = _validate_device_name(device)
        clean_timeout = _validate_timeout(timeout)
        state_file = self._paths.native_freeze_dir / f"{clean_dev}.json"
        allow_cgroup_freeze = (
            exclusive_cgroup
            if exclusive_cgroup is not None
            else os.environ.get("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "").strip() == "1"
        )

        with _dir_advisory_lock(self._paths.native_freeze_dir, ".freeze.lock"):
            existing_doc = _read_bounded_json_file(state_file, max_bytes=_MAX_FREEZE_STATE_BYTES)
            if FrozenDeviceRecord.from_dict(existing_doc) is not None:
                raise IphoneBridgeError(
                    f"Native device {clean_dev!r} is already recorded as frozen",
                    hint=f"Wake it first with 'simbox turbo thaw {clean_dev}'.",
                )

            # Bracket discovery, ps, and freeze with pre- and post-freeze live inventory probes
            # under .freeze.lock so device_uuid is recorded ONLY when the same unique canonical
            # UUID is verified before ps/discovery and immediately after freezing (CR R56 #1).
            pre_freeze_uuid = self._probe_device_uuid(clean_dev, timeout=clean_timeout)

            ps_pids: list[int] = []
            ps_uuids: frozenset[str] = frozenset()
            try:
                ps_doc = self.ps(clean_dev, timeout=clean_timeout)
                ps_uuids = _extract_canonical_uuids(ps_doc)
                raw_procs = ps_doc.get("processes") or ps_doc.get("procs") or []
                if isinstance(raw_procs, list):
                    for entry in raw_procs:
                        if not isinstance(entry, dict):
                            continue
                        for key in ("linux_pid", "host_pid"):
                            val = entry.get(key)
                            if (
                                isinstance(val, int)
                                and not isinstance(val, bool)
                                and 1 < val <= _MAX_LINUX_PID
                            ):
                                ps_pids.append(val)
            except SimboxError:
                pass

            if len(ps_uuids) > 1 or (
                len(ps_uuids) == 1
                and pre_freeze_uuid is not None
                and next(iter(ps_uuids)) != pre_freeze_uuid
            ):
                pre_freeze_uuid = None

            pids = _discover_device_pids(clean_dev, ps_pids=ps_pids, proc_root=proc_root)
            if not pids:
                raise IphoneBridgeError(
                    f"No running Linux processes found for native device {clean_dev!r}",
                    hint=f"Boot it first with 'simbox native boot {clean_dev}'.",
                )

            # Only use cgroup.freeze when the cgroup manager explicitly guarantees
            # exclusive device ownership across the write; otherwise use race-free pidfd handles.
            cg_file = (
                _find_dedicated_cgroup_freeze_file(
                    pids, clean_dev, proc_root=proc_root, cgroup_root=cgroup_root
                )
                if allow_cgroup_freeze
                else None
            )
            now_iso = datetime.now(UTC).isoformat()
            allowed_pid_set = frozenset(p for p, _ in pids)

            if cg_file is not None:
                try:
                    cg_dev, cg_ino = _write_cgroup_freeze_value(
                        cg_file,
                        "1",
                        device_name=clean_dev,
                        cgroup_root=cgroup_root,
                        allowed_pids=allowed_pid_set,
                        wait_frozen_timeout=min(clean_timeout, 5.0),
                    )
                except _CgroupFreezeUncertainError as exc:
                    # Persist an actionable record so the operator can still thaw the cgroup.
                    uncertain_record = FrozenDeviceRecord(
                        device=clean_dev,
                        method="cgroup_v2",
                        frozen_at=now_iso,
                        cgroup_freeze_file=str(cg_file),
                        pids=tuple(pids),
                        cgroup_dev=exc.cgroup_dev,
                        cgroup_ino=exc.cgroup_ino,
                    )
                    try:
                        atomic_write_json(state_file, uncertain_record.to_dict())
                    except OSError as save_exc:
                        raise IphoneBridgeError(
                            f"Cgroup freeze for {clean_dev!r} could not be confirmed or reverted "
                            f"and saving recovery state {state_file} failed ({save_exc}); "
                            f"unfreeze manually with: echo 0 > {cg_file}"
                        ) from exc
                    if exc.cause is not None and not isinstance(exc.cause, Exception):
                        raise exc.cause from exc
                    raise IphoneBridgeError(exc.message) from exc
                record = FrozenDeviceRecord(
                    device=clean_dev,
                    method="cgroup_v2",
                    frozen_at=now_iso,
                    cgroup_freeze_file=str(cg_file),
                    pids=tuple(pids),
                    cgroup_dev=cg_dev,
                    cgroup_ino=cg_ino,
                )
            else:
                my_uid = os.geteuid()
                stopped_handles: list[tuple[int, int, int]] = []
                try:
                    try:
                        for pid, starttime in pids:
                            pidfd = _open_verified_pidfd(
                                pid, my_uid, starttime, proc_root=proc_root
                            )
                            if pidfd is None:
                                continue
                            try:
                                signal.pidfd_send_signal(pidfd, signal.SIGSTOP)
                            except ProcessLookupError:
                                with contextlib.suppress(OSError):
                                    os.close(pidfd)
                                continue
                            except BaseException:
                                with contextlib.suppress(OSError):
                                    os.close(pidfd)
                                raise
                            stopped_handles.append((pid, starttime, pidfd))
                    except BaseException as exc:
                        for _spid, _stime, spidfd in stopped_handles:
                            with contextlib.suppress(OSError):
                                signal.pidfd_send_signal(spidfd, signal.SIGCONT)
                        if isinstance(exc, OSError):
                            raise IphoneBridgeError(
                                f"Failed to freeze native device {clean_dev!r}: {exc}"
                            ) from exc
                        raise
                    stopped = [(p, st) for p, st, _fd in stopped_handles]
                finally:
                    for _spid, _stime, spidfd in stopped_handles:
                        with contextlib.suppress(OSError):
                            os.close(spidfd)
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
            # A post-freeze inventory read can fail or be interrupted. Persist a usable
            # thaw record first, without claiming a UUID that has not yet been verified.
            saved = False
            try:
                atomic_write_json(state_file, record.to_dict())
                saved = True
                if pre_freeze_uuid is not None:
                    observed_uuid = self._probe_device_uuid(clean_dev, timeout=clean_timeout)
                    if observed_uuid == pre_freeze_uuid:
                        record = replace(record, device_uuid=observed_uuid)
                        atomic_write_json(state_file, record.to_dict())
            except BaseException as exc:
                self._rollback_freeze(
                    record, state_file, saved=saved, proc_root=proc_root, cgroup_root=cgroup_root
                )
                if isinstance(exc, OSError):
                    raise IphoneBridgeError(
                        f"Failed to save freeze metadata for {clean_dev!r}: {exc}"
                    ) from exc
                raise
        return record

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
        restored = self._thaw_record_best_effort(
            record, proc_root=proc_root, cgroup_root=cgroup_root
        )
        if restored:
            # An atomic write can be interrupted after rename but before it returns.
            if (
                saved
                or _read_bounded_json_file(state_file, max_bytes=_MAX_FREEZE_STATE_BYTES)
                == record.to_dict()
            ):
                try:
                    state_file.unlink(missing_ok=True)
                    fsync_dir(state_file.parent)
                except OSError as exc:
                    logger.warning("Failed to remove freeze state file %s: %s", state_file, exc)
                    with contextlib.suppress(OSError):
                        _invalidate_freeze_state_file_in_place(state_file, record.device)
            return
        if not saved:
            # Retry the initial write if storage failed and the device is still paused.
            try:
                atomic_write_json(state_file, record.to_dict())
            except OSError as exc:
                logger.error("Freeze rollback and recovery write to %s failed: %s", state_file, exc)
                return
        logger.warning(
            "Freeze rollback incomplete. Recovery record at %s for 'simbox turbo thaw %s'.",
            state_file,
            record.device,
        )

    def _thaw_record_best_effort(
        self,
        record: FrozenDeviceRecord,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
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
            return True
        my_uid = os.geteuid()
        restored = True
        for pid, starttime in record.pids:
            pidfd: int | None = None
            try:
                pidfd = _open_verified_pidfd(pid, my_uid, starttime, proc_root=proc_root)
                if pidfd is None:
                    restored = False
                    continue
                signal.pidfd_send_signal(pidfd, signal.SIGCONT)
            except ProcessLookupError:
                continue
            except OSError:
                restored = False
            finally:
                if pidfd is not None and pidfd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(pidfd)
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
        self.last_thaw_left_running = False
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
        with _dir_advisory_lock(self._paths.native_freeze_dir, ".freeze.lock"):
            doc = _read_bounded_json_file(state_file, max_bytes=_MAX_FREEZE_STATE_BYTES)
            record = FrozenDeviceRecord.from_dict(doc)
            if record is None or record.device != clean_dev:
                if doc.get("thawed") is True and doc.get("device") == clean_dev:
                    raise IphoneBridgeError(
                        f"Native device {clean_dev!r} was already thawed, but stale freeze state "
                        f"file {state_file} could not be removed",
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
                )
                if norm_actual_record != norm_expected_record:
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
            if record.method == "cgroup_v2":
                if not record.cgroup_freeze_file:
                    raise IphoneBridgeError(
                        f"Corrupted cgroup freeze state for {clean_dev!r}: missing cgroup path"
                    )
                expected_id = (
                    (record.cgroup_dev, record.cgroup_ino)
                    if record.cgroup_dev is not None and record.cgroup_ino is not None
                    else None
                )
                try:
                    _write_cgroup_freeze_value(
                        Path(record.cgroup_freeze_file),
                        "0",
                        device_name=clean_dev,
                        cgroup_root=cgroup_root,
                        expected_identity=expected_id,
                    )
                    cgroup_unfrozen = True
                    self.last_thaw_left_running = True
                except _CgroupGoneError:
                    # Confirmed gone (host rebooted or empty frozen cgroup removed): retire record.
                    cgroup_unfrozen = False
                    stale_record_retired = True
            else:
                try:
                    for pid, starttime in record.pids:
                        pidfd: int | None = None
                        try:
                            pidfd = _open_verified_pidfd(
                                pid, my_uid, starttime, proc_root=proc_root
                            )
                            if pidfd is None:
                                continue
                            try:
                                signal.pidfd_send_signal(pidfd, signal.SIGCONT)
                            except ProcessLookupError:
                                continue
                            except OSError as exc:
                                raise IphoneBridgeError(
                                    f"Failed to resume PID {pid} for {clean_dev!r}: {exc}"
                                ) from exc
                            self.last_thaw_left_running = True
                            resumed_pids.append((pid, starttime))
                        except OSError as exc:
                            raise IphoneBridgeError(
                                f"Failed to open handle for PID {pid} ({clean_dev!r}): {exc}"
                            ) from exc
                        finally:
                            if pidfd is not None and pidfd >= 0:
                                with contextlib.suppress(OSError):
                                    os.close(pidfd)
                except BaseException:
                    if resumed_pids:
                        all_refrozen = _refreeze_resumed_pids_best_effort(
                            resumed_pids,
                            clean_dev=clean_dev,
                            my_uid=my_uid,
                            proc_root=proc_root,
                        )
                        self.last_thaw_left_running = not all_refrozen
                    raise
                resumed = len(resumed_pids)
            try:
                state_file.unlink(missing_ok=True)
            except OSError as unlink_exc:
                logger.warning("Failed to remove freeze state file %s: %s", state_file, unlink_exc)
                invalidated = False
                invalidate_exc: OSError | None = None
                try:
                    invalidated = _invalidate_freeze_state_file_in_place(state_file, clean_dev)
                except OSError as exc:
                    invalidate_exc = exc
                if invalidated:
                    raise IphoneBridgeError(
                        f"Thawed native device {clean_dev!r} and invalidated freeze state "
                        f"file {state_file} in place, but could not unlink it: {unlink_exc}",
                        hint=f"Remove stale freeze state file {state_file} once permissions allow.",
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
                        )
                        refrozen = True
                        self.last_thaw_left_running = False
                    except (SimboxError, OSError) as refreeze_exc:
                        logger.warning(
                            "Failed to re-freeze cgroup for %r after unlink error: %s",
                            clean_dev,
                            refreeze_exc,
                        )
                elif record.method == "sigstop" and resumed_pids:
                    refrozen = _refreeze_resumed_pids_best_effort(
                        resumed_pids,
                        clean_dev=clean_dev,
                        my_uid=my_uid,
                        proc_root=proc_root,
                    )
                    if refrozen:
                        self.last_thaw_left_running = False
                status_note = (
                    "device was re-frozen to match the retained record"
                    if refrozen
                    else "device may still be running with a stale freeze record on disk"
                )
                raise IphoneBridgeError(
                    f"Failed to remove freeze state file {state_file} after thaw ({unlink_exc}) "
                    f"and in-place invalidation failed ({invalidate_exc}); {status_note}",
                    hint=f"Fix permissions on {state_file} and inspect 'simbox turbo frozen'.",
                ) from unlink_exc
            with contextlib.suppress(OSError):
                fsync_dir(state_file.parent)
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
            sib_doc = _read_strict_freeze_json_file(
                freeze_dir / name,
                max_bytes=_MAX_FREEZE_STATE_BYTES,
            )
            if sib_doc is None:
                continue
            sib_rec = FrozenDeviceRecord.from_dict(sib_doc)
            if sib_rec is None:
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
                for name in json_names:
                    doc = _read_strict_freeze_json_file(
                        freeze_dir / name,
                        max_bytes=_MAX_FREEZE_STATE_BYTES,
                    )
                    if doc is None:
                        continue
                    rec = FrozenDeviceRecord.from_dict(doc)
                    if rec is None:
                        raise IphoneBridgeError(
                            f"Invalid freeze record {name!r}: unusable freeze metadata",
                            hint=(
                                "Inspect or repair freeze records under native_freeze_dir "
                                "before retrying."
                            ),
                        )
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
            for path in candidates:
                doc = _read_bounded_json_file(path, max_bytes=_MAX_FREEZE_STATE_BYTES)
                rec = FrozenDeviceRecord.from_dict(doc)
                if rec is not None:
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

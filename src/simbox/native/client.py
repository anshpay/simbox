"""High-level zero-VM Apple 27.2 Simulator client wrapping x86sim."""

from __future__ import annotations

import codecs
import contextlib
import errno
import inspect
import json
import logging
import math
import os
import re
import secrets
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import simbox.native.models as m
import simbox.native.parsers as p
import simbox.native.presets as pr
from simbox._png import validate_png_file_with_identity
from simbox.core.fs import (
    backup_regular_file_in_dir,
    open_dir_anchored,
    private_staging_dir,
    rollback_screenshot_commits,
    screenshot_dir_lock,
    verify_published_paths,
    verify_staged_identity,
)
from simbox.core.validate import has_control_chars, safe_int_repr, strict_json_loads
from simbox.errors import (
    DiskSpaceError,
    HostCheckError,
    IphoneBridgeError,
    SimboxError,
    SubprocessError,
)
from simbox.native.models import (
    inspect_x86sim_device_identity,
    inspect_x86sim_device_udid_from_path,
)
from simbox.native.parsers import probe_x86sim_device_models
from simbox.native.xcode import (
    nearest_existing_ancestor,
    open_dir_fd_no_follow,
    x86sim_data_dir,
    x86sim_devicemodels_dir,
)
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.native")

_ENGINE_VERSION_RE = re.compile(r"^x86Sim (\S+)", re.MULTILINE)
_POST_WAIT_HOME_SETTLE_CAP = 60.0
_READY_STATES = frozenset({"running", "booted"})
_SETTLING_STATES = frozenset({"starting", "booting", "booting...", "running", "booted"})
_SERVE_ALLOWED: dict[str, frozenset[str]] = {
    "status": frozenset(),
    "stop": frozenset({"--tunnel"}),
    "link": frozenset({"--phone", "--ttl", "--control"}),
}
_OPEN_RO = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC
_OPEN_EXCL = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

# Kept as module attributes because integration tests monkeypatch them directly.
_run_x86sim = m.run_x86sim
_open_dir_fd_no_follow = open_dir_fd_no_follow


def _require_bool(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise IphoneBridgeError(f"{label} must be a bool, got {type(value).__name__}")
    return value


def _opt_int(value: int | None, label: str, minimum: int, maximum: int) -> int | None:
    if value is None:
        return None
    return m.validate_int_range_native(value, label=label, minimum=minimum, maximum=maximum)


def _validate_scale(scale: int | None) -> int | None:
    if scale is None:
        return None
    clean = m.validate_non_neg_int(scale, label="scale", max_value=8)
    if clean < 1:
        raise IphoneBridgeError("Screenshot --scale must be between 1 and 8")
    return clean


def _validate_ttl(ttl: str) -> str:
    if not isinstance(ttl, str):
        raise IphoneBridgeError(f"Invalid --ttl duration: {ttl!r}")
    clean = ttl.strip()
    if not m.TTL_RE.match(clean):
        raise IphoneBridgeError(f"Invalid --ttl duration {ttl!r}; expected e.g. '30m', '2h', '1d'")
    return clean


def _stat_sig(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        int(st.st_dev),
        int(st.st_ino),
        int(st.st_size),
        int(st.st_mtime_ns),
        int(st.st_ctime_ns),
    )


def _validate_png_in_dir(filename: str, dir_fd: int, label: str) -> tuple[int, int, int, int, int]:
    is_valid, png_meta, sig = validate_png_file_with_identity(filename, dir_fd=dir_fd)
    if not is_valid or sig is None:
        reason = (
            png_meta.get("reason") or png_meta.get("error") or "invalid PNG"
            if isinstance(png_meta, dict)
            else "invalid PNG"
        )
        raise IphoneBridgeError(
            f"Captured {label} screenshot failed RFC 2083 PNG validation: {reason}"
        )
    return sig


def _copy_fd_to_dir(
    src_fd: int, dst_name: str, dir_fd: int, mode: int, *, preserve_mode: bool = False
) -> None:
    dst_fd = os.open(dst_name, _OPEN_EXCL, mode, dir_fd=dir_fd)
    try:
        with os.fdopen(dst_fd, "wb") as dst_f:
            dst_fd = -1
            while chunk := os.read(src_fd, 65536):
                dst_f.write(chunk)
            dst_f.flush()
            if preserve_mode:
                os.fchmod(dst_f.fileno(), mode)
    except BaseException:
        if dst_fd != -1:
            os.close(dst_fd)
        if preserve_mode:
            with contextlib.suppress(OSError):
                os.unlink(dst_name, dir_fd=dir_fd)
        raise


def _require_regular_dual_mode(mode: int, path: Path) -> None:
    if stat.S_ISLNK(mode) or stat.S_ISDIR(mode):
        raise IphoneBridgeError(
            f"Refusing to overwrite symlink or directory at screenshot target: {path}"
        )
    if not stat.S_ISREG(mode):
        raise IphoneBridgeError(f"Refusing to overwrite non-regular screenshot target: {path}")


def _check_dual_dest(dir_fd: int, parent: Path, name: str) -> None:
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    _require_regular_dual_mode(st.st_mode, parent / name)


def _backup_dual_target(
    dir_fd: int, parent: Path, name: str
) -> tuple[str | None, tuple[int, int] | None]:
    dest_path = parent / name
    try:
        src_fd = os.open(name, _OPEN_RO, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.EISDIR}:
            raise IphoneBridgeError(
                f"Refusing to overwrite symlink or directory at screenshot target: {dest_path}"
            ) from exc
        raise IphoneBridgeError(
            f"Failed to inspect existing screenshot target {name!r}: {exc}"
        ) from exc
    try:
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise IphoneBridgeError(
                f"Refusing to overwrite non-regular screenshot target: {dest_path}"
            )
        bak_name = f".simbox-bak-{secrets.token_hex(6)}.png"
        _copy_fd_to_dir(src_fd, bak_name, dir_fd, stat.S_IMODE(st.st_mode), preserve_mode=True)
        return bak_name, (int(st.st_dev), int(st.st_ino))
    finally:
        os.close(src_fd)


def _rollback_dual_commits(
    dir_fd: int,
    parent: Path,
    commit_log: list[tuple[str, str | None, tuple[int, int] | None, tuple[int, int]]],
    preserved: set[str],
    commit_exc: BaseException,
) -> None:
    failures: list[str] = []
    for dest_name, bak_name, orig_id, tmp_id in reversed(commit_log):
        dest_path = parent / dest_name
        bak_note = f"; backup preserved at {parent / bak_name}" if bak_name is not None else ""
        try:
            cur_st: os.stat_result | None = os.lstat(dest_name, dir_fd=dir_fd)
        except FileNotFoundError:
            cur_st = None
        except OSError as exc:
            prefix = (
                f"cannot inspect {dest_path}"
                if bak_name
                else f"could not inspect newly created {dest_path}"
            )
            failures.append(f"{prefix} ({exc}){bak_note}")
            continue
        cur_id = (
            (int(cur_st.st_dev), int(cur_st.st_ino))
            if cur_st is not None and stat.S_ISREG(cur_st.st_mode)
            else None
        )
        if orig_id is not None and cur_id == orig_id:
            if bak_name is not None:
                preserved.discard(bak_name)
        elif cur_id == tmp_id:
            try:
                if bak_name is not None:
                    os.replace(bak_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                    preserved.discard(bak_name)
                else:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(dest_name, dir_fd=dir_fd)
            except OSError as exc:
                action = "restore" if bak_name is not None else "remove newly created"
                failures.append(f"failed to {action} {dest_path} ({exc}){bak_note}")
        elif bak_name is not None:
            failures.append(f"destination {dest_path} in unexpected state{bak_note}")
    if failures:
        detail = "; ".join(failures)
        logger.error("Dual screenshot rollback incomplete: %s", detail)
        if isinstance(commit_exc, Exception):
            raise IphoneBridgeError(
                f"Failed to save dual screenshots ({commit_exc}); {detail}"
            ) from commit_exc


def _unlink_in_dir(
    dir_fd: int,
    parent: Path,
    names: Sequence[str],
    skip: Collection[str] = (),
    *,
    warn: bool = False,
) -> None:
    for name in names:
        if name in skip:
            continue
        try:
            os.unlink(name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        except OSError as exc:
            if warn:
                logger.warning("Failed to remove screenshot backup %s: %s", parent / name, exc)


def _match_ready_device(
    devices: Sequence[m.X86SimDevice],
    clean_name: str,
    expected_uuid: str | None,
    validated_path: Path | None,
) -> tuple[m.X86SimDevice | None, str | None]:
    matches = [d for d in devices if d.name == clean_name]
    if len(matches) != 1:
        return None, None
    found = matches[0]
    if validated_path is not None and (
        m.validate_x86sim_device_path(found.path, expected_id=found.id) != validated_path
        or sum(
            m.validate_x86sim_device_path(d.path, expected_id=d.id) == validated_path
            for d in devices
        )
        != 1
    ):
        return None, None
    status, uid = inspect_x86sim_device_identity(found)
    bound = validated_path is not None or expected_uuid is not None
    if (status == "invalid" and bound) or (
        expected_uuid is not None and (status != "ok" or uid != expected_uuid)
    ):
        return None, None
    unique_uid = expected_uuid or (uid if validated_path is not None and status == "ok" else None)
    if unique_uid is not None and any(
        m.x86sim_device_claims_uuid(d, unique_uid) for d in devices if d is not found
    ):
        return None, None
    return found, uid


class NativeSimulatorClient:
    """High-level Linux-native iOS 27.2+ Simulator client backed by external `x86sim`."""

    def __init__(
        self,
        *,
        binary_path: Path | str | None = None,
        paths: SimboxPaths | None = None,
        env_overrides: Mapping[str, str] | None = None,
    ) -> None:
        self._paths = paths or SimboxPaths()
        self._binary_override = binary_path
        self._env_overrides = dict(env_overrides) if env_overrides is not None else None

    @property
    def binary(self) -> Path:
        return m.resolve_x86sim_binary(self._binary_override, paths=self._paths)

    def _run(
        self,
        args: Sequence[str],
        *,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
        on_stderr_chunk: Callable[[bytes], None] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        kw: dict[str, Any] = {
            "timeout": timeout,
            "env_overrides": self._env_overrides,
            "allowed_returncodes": allowed_returncodes,
        }
        if on_stderr_chunk is not None:
            kw["on_stderr_chunk"] = on_stderr_chunk
        return _run_x86sim(self.binary, args, **kw)

    def _phone_cmd(
        self, clean_name: str, *args: str | None, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> str:
        argv = ["--phone", clean_name, *(a for a in args if a is not None)]
        return self._run(argv, timeout=timeout).stdout.strip()

    def _pair_cmd(
        self, pair_id: str, cmd: str, *extra: str, timeout: float, **fields: Any
    ) -> dict[str, Any]:
        clean = m.validate_pair_id(pair_id)
        out = self._run([cmd, clean, *extra], timeout=timeout).stdout.strip()
        return {"pair_id": clean, **fields, "output": out}

    def engine_version(self, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT) -> str | None:
        """Return the release x86sim says it is: None if too old to say, "" if unreadable."""
        # Exit 2 is "unknown command": 0.12.x has no --version.
        proc = self._run(["--version"], timeout=timeout, allowed_returncodes=frozenset({0, 2}))
        if proc.returncode == 2:
            return None
        match = _ENGINE_VERSION_RE.search(proc.stdout)
        return match.group(1) if match is not None else ""

    def status(self, *, no_aot: bool = False, timeout: float = 45.0) -> m.X86SimReadiness:
        return p.probe_x86sim_readiness(
            binary_path=self.binary,
            no_aot=no_aot,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )

    def list_gpus(
        self, *, device: str | None = None, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> m.X86SimGpuReport:
        return p.probe_x86sim_gpu_report(
            device=device,
            binary_path=self.binary,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )

    def _set_gpu_for_selector(
        self, selector: str, gpu_selector: str, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> m.X86SimGpuReport:
        clean_gpu = m.validate_gpu_selector(gpu_selector)
        set_proc = self._run(["--phone", selector, "gpu", "set", clean_gpu], timeout=timeout)
        if (stripped := set_proc.stdout.strip()).startswith("{"):
            with contextlib.suppress(HostCheckError):
                return p.parse_x86sim_gpu_json(stripped)
        report = self.list_gpus(device=selector, timeout=timeout)
        combined = f"{set_proc.stdout}\n{set_proc.stderr}".lower()
        needs_restart = report.needs_restart or ("restart" in combined)
        changed = (
            report.changed
            or needs_restart
            or not ("already" in combined or "unchanged" in combined)
        )
        if changed != report.changed or needs_restart != report.needs_restart:
            return replace(report, changed=changed, needs_restart=needs_restart)
        return report

    def set_gpu(
        self, device: str, gpu_selector: str, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> m.X86SimGpuReport:
        return self._set_gpu_for_selector(
            m.validate_device_name(device), gpu_selector, timeout=timeout
        )

    def list_models(
        self, *, platform_filter: str | None = None, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> list[m.X86SimDeviceModel]:
        models = probe_x86sim_device_models(
            binary_path=self.binary, timeout=timeout, env_overrides=self._env_overrides
        )
        if platform_filter is None:
            return models
        if not isinstance(platform_filter, str):
            raise HostCheckError(f"Invalid platform filter {platform_filter!r}; expected a string")
        wanted = platform_filter.strip().lower()
        if not wanted or wanted == "all":
            return models
        if wanted in {"ipados", "ipad"}:
            return [mod for mod in models if mod.identifier.lower().startswith("ipad")]
        if wanted == "iphone":
            return [mod for mod in models if mod.identifier.lower().startswith("iphone")]
        wanted = "visionos" if wanted == "xros" else wanted
        return [mod for mod in models if mod.platform.lower() == wanted]

    def list_runtimes(
        self, platform_filter: str = "ios", *, timeout: float = 60.0
    ) -> list[m.X86SimRuntime]:
        clean = m.validate_choice(
            platform_filter,
            m.VALID_RUNTIME_PLATFORMS,
            "platform filter",
            normalize="none",
            error_cls=HostCheckError,
        )
        proc = self._run(
            ["runtime", "list", m.RUNTIME_PLATFORM_CLI_MAP[clean], "--json"], timeout=timeout
        )
        return p.parse_x86sim_runtimes_json(proc.stdout)

    def runtime_url(self, build: str, *, timeout: float = 60.0) -> str:
        clean_build = m.validate_build_id(build)
        proc = self._run(["runtime", "url", clean_build], timeout=timeout)
        url = next(
            (
                line.strip()
                for line in proc.stdout.splitlines()
                if line.strip().startswith(("https://", "http://"))
            ),
            "",
        )
        if not url:
            raise IphoneBridgeError(
                f"x86sim did not return a download URL for runtime build {clean_build!r}"
            )
        return url

    def _lookup_runtime(self, platform: str, build: str, timeout: float) -> m.X86SimRuntime | None:
        return next(
            (rt for rt in self.list_runtimes(platform, timeout=timeout) if rt.build == build),
            None,
        )

    def fetch_runtime(
        self,
        build: str,
        *,
        min_free_gb: float | None = None,
        platform_hint: str | None = None,
        timeout: float = m.DEFAULT_X86SIM_FETCH_TIMEOUT,
        stream_progress: bool = False,
    ) -> Path:
        clean_build = m.validate_build_id(build)
        clean_timeout = m.validate_timeout(timeout)
        if min_free_gb is not None:
            clean_min_gb = m.validate_timeout(
                min_free_gb, label="min_free_gb", max_value=m.MAX_MIN_FREE_GB
            )
        else:
            inferred_platform, catalog_size_gb = platform_hint, None
            with contextlib.suppress(HostCheckError, SubprocessError, IphoneBridgeError):
                if matched := self._lookup_runtime("all", clean_build, min(clean_timeout, 30.0)):
                    inferred_platform = inferred_platform or matched.platform
                    catalog_size_gb = matched.size_gb
            clean_min_gb = pr.estimate_runtime_min_free_gb(
                clean_build,
                platform_name=inferred_platform,
                size_gb=catalog_size_gb,
                conservative=(catalog_size_gb is None),
            )

        data_dir = x86sim_data_dir(self._env_overrides)
        probe_dir = nearest_existing_ancestor(data_dir)
        try:
            usage = shutil.disk_usage(probe_dir)
        except OSError as exc:
            raise IphoneBridgeError(f"Failed to check disk space in {probe_dir}: {exc}") from exc
        required_bytes = int(clean_min_gb * (1024**3))
        if usage.free < required_bytes:
            raise DiskSpaceError(
                f"Insufficient free disk space in {data_dir} to fetch runtime {clean_build} "
                f"({usage.free / (1024**3):.1f} GiB free, need >= {clean_min_gb:.1f} GiB peak)",
                path=data_dir,
                required_bytes=required_bytes,
                available_bytes=usage.free,
                hint=(
                    "Free space in XDG_DATA_HOME/x86sim or remove an unused runtime with "
                    "'simbox native runtime delete <BUILD> --all --yes'."
                ),
            )
        try:
            data_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to prepare x86sim data directory {data_dir}: {exc}"
            ) from exc

        decoder = (
            codecs.getincrementaldecoder("utf-8")(errors="replace") if stream_progress else None
        )

        def _write_err(text: str) -> None:
            if text:
                with contextlib.suppress(OSError):
                    sys.stderr.write(text)
                    sys.stderr.flush()

        on_chunk = (lambda c: _write_err(decoder.decode(c, final=False))) if decoder else None
        try:
            proc = self._run(
                ["runtime", "fetch", clean_build], timeout=clean_timeout, on_stderr_chunk=on_chunk
            )
        finally:
            if decoder is not None:
                _write_err(decoder.decode(b"", final=True))
        last_line = next(
            (line.strip() for line in reversed(proc.stdout.splitlines()) if line.strip()), ""
        )
        if last_line and not has_control_chars(last_line) and Path(last_line).is_absolute():
            return Path(last_line)
        return data_dir / "runtimes"

    def delete_runtime(
        self,
        build: str,
        *,
        delete_all: bool = False,
        stop: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        timeout: float = 300.0,
    ) -> m.X86SimRuntimeDeleteResult:
        clean_build = m.validate_build_id(build)
        if dry_run and yes:
            raise IphoneBridgeError(
                "Cannot combine --dry-run with --yes",
                hint="Use either --dry-run to preview or --yes to delete.",
            )
        if not dry_run and not yes:
            raise IphoneBridgeError(
                f"Refusing non-interactive deletion of runtime {clean_build!r} without --yes",
                hint=(
                    f"Preview with 'simbox native runtime delete {clean_build} --dry-run' or "
                    "confirm with '--yes'."
                ),
            )
        args = [
            "runtime",
            "delete",
            clean_build,
            *(("--all",) if delete_all else ()),
            *(("--stop",) if stop else ()),
            "--dry-run" if dry_run else "--yes",
            "--json",
        ]
        proc = self._run(args, timeout=timeout, allowed_returncodes=frozenset({0, 1}))
        if proc.returncode == 0:
            return p.parse_x86sim_runtime_delete_json(
                proc.stdout, build_fallback=clean_build, dry_run=dry_run
            )
        # Exit code 1 is structured only when x86sim emits valid schema-1 JSON with a blocker.
        if proc.stdout.strip():
            with contextlib.suppress(HostCheckError):
                parsed = p.parse_x86sim_runtime_delete_json(
                    proc.stdout, build_fallback=clean_build, dry_run=dry_run
                )
                if parsed.blocker:
                    return parsed
        detail = (proc.stderr or proc.stdout).strip()
        raise SubprocessError(
            f"x86sim {' '.join(args)} failed with exit code {proc.returncode}"
            + (f": {detail[:400]}" if detail else ""),
            cmd=m.build_x86sim_argv(self.binary, args),
            returncode=proc.returncode,
            stderr=proc.stderr,
        )

    def duo_readiness(
        self, *, resolve_url: bool = True, timeout: float = 30.0
    ) -> m.NativeDuoReadiness:
        v68_path = x86sim_devicemodels_dir(self._env_overrides) / "V68.usdz"
        try:
            st = v68_path.stat()
            v68_present = stat.S_ISREG(st.st_mode) and st.st_size > 0
        except OSError:
            v68_present = False

        data_dir = x86sim_data_dir(self._env_overrides)
        free_gb: float | None = None
        with contextlib.suppress(OSError):
            free_gb = shutil.disk_usage(nearest_existing_ancestor(data_dir)).free / (1024**3)

        runtime_installed, runtime_size_gb, notes = False, None, []
        try:
            if duo_rt := self._lookup_runtime("ios", m.DUO_RUNTIME_BUILD, timeout):
                runtime_installed, runtime_size_gb = duo_rt.downloaded, duo_rt.size_gb
        except (HostCheckError, SubprocessError, IphoneBridgeError) as exc:
            notes.append(f"Catalog lookup skipped: {exc}")

        required_peak_gb = pr.estimate_runtime_min_free_gb(
            m.DUO_RUNTIME_BUILD, platform_name="ios", size_gb=runtime_size_gb
        )
        cdn_url: str | None = None
        if resolve_url:
            try:
                cdn_url = self.runtime_url(m.DUO_RUNTIME_BUILD, timeout=timeout)
            except (HostCheckError, SubprocessError, IphoneBridgeError) as exc:
                notes.append(f"Runtime URL check unavailable: {exc}")

        if not v68_present:
            notes.append(
                "3D hinge model V68.usdz not staged yet; run "
                "'simbox native setup-xcode --xip <Xcode_27.2.xip>' or '--from-vm <vm>'."
            )
        if not runtime_installed:
            if free_gb is not None and free_gb < required_peak_gb:
                deficit = required_peak_gb - free_gb
                notes.append(
                    f"Runtime {m.DUO_RUNTIME_BUILD} (~8.3 GB download, ~26 GB unpacked) needs "
                    f">= {required_peak_gb:.1f} GiB peak free space ({free_gb:.1f} GiB free; "
                    f"free ~{deficit:.1f} GiB before running "
                    f"'simbox native runtime fetch {m.DUO_RUNTIME_BUILD}')."
                )
            else:
                notes.append(
                    f"Fetch the iPhone Duo runtime with "
                    f"'simbox native runtime fetch {m.DUO_RUNTIME_BUILD}'."
                )

        return m.NativeDuoReadiness(
            v68_usdz_present=v68_present,
            v68_usdz_path=v68_path,
            runtime_build=m.DUO_RUNTIME_BUILD,
            runtime_installed=runtime_installed,
            runtime_url=cdn_url,
            free_disk_gb=free_gb,
            required_peak_gb=required_peak_gb,
            has_disk_headroom=(
                runtime_installed or (free_gb is not None and free_gb >= required_peak_gb)
            ),
            ready_to_create=runtime_installed,
            notes=tuple(notes),
        )

    def list_devices(self, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT) -> list[m.X86SimDevice]:
        return p.parse_x86sim_devices_json(
            self._run(["device", "list", "--json"], timeout=timeout).stdout
        )

    def create_device(
        self,
        name: str,
        model: str,
        *,
        gpu: str | None = None,
        strict_preset: bool = False,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_name = m.validate_device_name(name)
        if strict_preset:
            matched_preset = pr.resolve_native_device_preset(model)
            if matched_preset is None:
                valid = ", ".join(item.alias for item in pr.NATIVE_DEVICE_PRESETS)
                raise IphoneBridgeError(
                    f"Unknown native simulator preset {model!r}",
                    hint=f"Use one of: {valid} (or pass --model for any raw x86sim model name).",
                )
            clean_model = matched_preset.model
        else:
            clean_model, matched_preset = pr.resolve_model_or_preset(model)
        clean_gpu = m.validate_gpu_selector(gpu) if gpu is not None else None
        proc = self._run(["device", "create", "--model", clean_model, clean_name], timeout=timeout)
        gpu_report = (
            self.set_gpu(clean_name, clean_gpu, timeout=m.DEFAULT_X86SIM_TIMEOUT)
            if clean_gpu is not None
            else None
        )
        out: dict[str, Any] = {
            "name": clean_name,
            "model": clean_model,
            "path": proc.stdout.strip(),
            "gpu": gpu_report.to_dict() if gpu_report is not None else None,
        }
        if matched_preset is not None:
            out.update(
                preset=matched_preset.alias,
                platform=matched_preset.platform,
                recommended_runtime=matched_preset.recommended_runtime,
            )
        return out

    def delete_device(
        self, name: str, *, stop: bool = False, timeout: float = 60.0
    ) -> dict[str, Any]:
        clean_name = m.validate_device_name(name)
        proc = self._run(
            ["device", "delete", clean_name, *(("--stop",) if stop else ()), "--json"],
            timeout=timeout,
        )
        with contextlib.suppress(json.JSONDecodeError, ValueError):
            if isinstance(doc := strict_json_loads(proc.stdout), dict):
                return doc
        return {"name": clean_name, "deleted": True}

    def _resolve_start_path(
        self, clean_name: str, clean_uuid: str | None, device_path: Path | str | None
    ) -> Path | None:
        validated_path: Path | None = None
        if device_path is not None:
            validated_path = m.validate_x86sim_device_path(device_path)
            if validated_path is None:
                raise IphoneBridgeError(
                    f"Invalid or unreadable x86sim device path for {clean_name!r}: {device_path!r}"
                )
            if inspect_x86sim_device_udid_from_path(validated_path)[0] == "invalid":
                raise IphoneBridgeError(
                    f"Refusing to start x86sim device {clean_name!r}: invalid or conflicting "
                    f"sim.env under {validated_path}."
                )
        elif clean_uuid is not None:
            matches = [d for d in self.list_devices() if d.name == clean_name]
            if len(matches) == 1 and m.resolve_x86sim_device_uuid(matches[0]) == clean_uuid:
                validated_path = m.validate_x86sim_device_path(
                    matches[0].path, expected_id=matches[0].id
                )
        if clean_uuid is not None:
            if validated_path is None:
                raise IphoneBridgeError(
                    f"Cannot verify x86sim device {clean_name!r} at a validated path "
                    f"for UUID {clean_uuid}."
                )
            if inspect_x86sim_device_udid_from_path(validated_path) != ("ok", clean_uuid):
                raise IphoneBridgeError(
                    f"Cannot verify x86sim device {clean_name!r} at {validated_path} "
                    f"for UUID {clean_uuid}."
                )
        return validated_path

    def _poll_home_ready(
        self,
        clean_name: str,
        expected_uuid: str | None,
        validated_path: Path | None,
        settle_deadline: float,
    ) -> tuple[bool, m.X86SimDevice | None, str | None]:
        try:
            accepts_timeout = any(
                param.kind == inspect.Parameter.VAR_KEYWORD or param.name == "timeout"
                for param in inspect.signature(self.list_devices).parameters.values()
            )
        except (TypeError, ValueError):
            accepts_timeout = False

        dev_info: m.X86SimDevice | None = None
        accepted_uuid: str | None = None
        first = True
        while True:
            rem = settle_deadline - time.monotonic()
            if not first and rem <= 0.0:
                break
            first = False
            q_timeout = max(0.05, min(m.DEFAULT_X86SIM_TIMEOUT, max(rem, 0.05)))
            try:
                devices = (
                    self.list_devices(timeout=q_timeout) if accepts_timeout else self.list_devices()
                )
            except SimboxError:
                break
            found, found_uuid = _match_ready_device(
                devices, clean_name, expected_uuid, validated_path
            )
            if found is None:
                # Keep any prior observation; never fabricate "running" on absence/ambiguity.
                break
            dev_info, accepted_uuid = found, found_uuid
            state = dev_info.state.strip().lower()
            if state in _READY_STATES and dev_info.home and not dev_info.hung:
                return True, dev_info, accepted_uuid
            if state not in _SETTLING_STATES:
                break
            rem_sleep = settle_deadline - time.monotonic()
            if rem_sleep <= 0.0:
                break
            time.sleep(min(0.25, rem_sleep))
        return False, dev_info, accepted_uuid

    def start_device(
        self,
        name: str,
        *,
        wait_home: bool = True,
        wait_slot_seconds: int = 0,
        home_timeout: float = m.DEFAULT_X86SIM_BOOT_TIMEOUT,
        gpu: str | None = None,
        expected_uuid: str | None = None,
        device_path: Path | str | None = None,
    ) -> m.NativeBootResult:
        clean_name = m.validate_device_name(name)
        clean_expected_uuid: str | None = None
        if expected_uuid is not None:
            clean_expected_uuid = m.extract_x86sim_uuid(expected_uuid)
            if clean_expected_uuid is None:
                raise IphoneBridgeError(
                    f"Invalid expected simulator UUID for {clean_name!r}: {expected_uuid!r}"
                )
        clean_wait_slot = m.validate_non_neg_int(
            wait_slot_seconds, label="wait_slot_seconds", max_value=3600
        )
        clean_home_timeout = m.validate_timeout(home_timeout, label="home_timeout")
        validated_path = self._resolve_start_path(clean_name, clean_expected_uuid, device_path)
        # x86sim accepts an absolute device directory for `--phone` and `start`, so a display-name
        # swap cannot redirect us. Paths survive delete/recreate, so UUIDs are still verified.
        target = str(validated_path) if validated_path is not None else clean_name
        if gpu is not None:
            if validated_path is not None:
                self._set_gpu_for_selector(target, gpu)
            else:
                self.set_gpu(clean_name, gpu)

        t0 = time.monotonic()
        start_args = [
            "start",
            target,
            *(("--wait", str(clean_wait_slot)) if clean_wait_slot > 0 else ()),
        ]
        start_timeout = min(m.MAX_TIMEOUT_SECONDS, clean_wait_slot + max(60.0, clean_home_timeout))
        start_proc = self._run(start_args, timeout=start_timeout)
        if not wait_home:
            return m.NativeBootResult(
                device=clean_name,
                elapsed_seconds=time.monotonic() - t0,
                reached_home=False,
                state="running",
                output=start_proc.stdout.strip(),
                device_path=str(validated_path) if validated_path is not None else None,
            )

        # x86sim may report success before the home screen is actually ready.
        wait_started = time.monotonic()
        try:
            self._run(
                ["--phone", target, "wait", "home", str(max(1, math.ceil(clean_home_timeout)))],
                timeout=min(m.MAX_TIMEOUT_SECONDS, clean_home_timeout + 30.0),
            )
        except SubprocessError as exc:
            if exc.returncode == 1 and any(
                line.strip() == "no frame"
                for stream in (exc.stderr, exc.stdout)
                for line in stream.splitlines()
            ):
                exc.hint = (
                    "Check 'simbox native devices --json' before retrying. "
                    "If the device is still starting, give it time to finish. "
                    "If it stopped or hung, check the x86sim boot log "
                    "(AppImage default: ~/.cache/x86sim/launcher-boot-<device-id>.log)."
                )
            raise

        rem = max(0.0, clean_home_timeout - max(0.0, time.monotonic() - wait_started))
        settle = min(_POST_WAIT_HOME_SETTLE_CAP, max(0.5, min(clean_home_timeout, 5.0), rem))
        reached_home, dev_info, accepted_uuid = self._poll_home_ready(
            clean_name, clean_expected_uuid, validated_path, time.monotonic() + settle
        )
        return m.NativeBootResult(
            device=clean_name,
            elapsed_seconds=time.monotonic() - t0,
            reached_home=reached_home,
            state=dev_info.state if dev_info is not None else "unknown",
            memory_mb=dev_info.memory_mb if dev_info is not None else None,
            gpu_name=dev_info.gpu_name if dev_info is not None else None,
            output=start_proc.stdout.strip(),
            device_uuid=accepted_uuid if dev_info is not None else None,
            device_path=(
                str(validated_path) if dev_info is not None and validated_path is not None else None
            ),
        )

    def stop_device(self, name: str, *, timeout: float = 60.0) -> str:
        return self._run(["stop", m.validate_device_name(name)], timeout=timeout).stdout.strip()

    def install_app(self, name: str, app_path: Path | str, *, timeout: float = 300.0) -> str:
        clean = m.validate_device_name(name)
        local_path = m.validate_path(app_path, "app bundle/archive")
        try:
            resolved_app = local_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"App path does not exist: {local_path}",
                hint="Pass a valid .app bundle, .ipa, .xcarchive, or archive path.",
            ) from exc
        return self._phone_cmd(clean, "install", str(resolved_app), timeout=timeout)

    def launch_app(
        self,
        name: str,
        bundle_id: str,
        *,
        terminate_existing: bool = False,
        timeout: float = 60.0,
    ) -> str:
        clean = m.validate_device_name(name)
        bid = m.validate_bundle_id(bundle_id)
        term = "--terminate-running-process" if terminate_existing else None
        return self._phone_cmd(clean, "launch", term, bid, timeout=timeout)

    def open_url(self, name: str, url: str, *, timeout: float = 60.0) -> str:
        clean = m.validate_device_name(name)
        return self._phone_cmd(clean, "openurl", m.validate_url(url), timeout=timeout)

    def _run_screenshot(
        self, clean_name: str, out_file: Path, scale: int | None, timeout: float
    ) -> None:
        scale_args = ("--scale", str(scale)) if scale is not None else ()
        self._phone_cmd(clean_name, "screenshot", str(out_file), *scale_args, timeout=timeout)

    def screenshot(
        self,
        name: str,
        out_path: Path | str,
        *,
        scale: int | None = None,
        timeout: float = 30.0,
    ) -> Path:
        clean_name = m.validate_device_name(name)
        clean_timeout = m.validate_timeout(timeout)
        target = m.validate_path(out_path, "screenshot output")
        clean_scale = _validate_scale(scale)

        if os.path.islink(target):
            raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {target}")
        dest_name = target.name
        if (
            not dest_name
            or dest_name in {".", ".."}
            or "/" in dest_name
            or "\\" in dest_name
            or len(dest_name.encode("utf-8")) > 255
        ):
            raise IphoneBridgeError(f"Invalid screenshot filename: {target!r}")

        try:
            parent = target.parent.resolve()
            dir_fd = open_dir_anchored(parent, create=True, resolve=False)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Failed to prepare screenshot output directory for {target}: {exc}"
            ) from exc

        dest = parent / dest_name
        created_backups: list[str] = []
        preserved: set[str] = set()
        try:
            try:
                existing: os.stat_result | None = os.lstat(dest_name, dir_fd=dir_fd)
            except FileNotFoundError:
                existing = None
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Failed to inspect screenshot output path {dest}: {exc}"
                ) from exc
            if existing is not None:
                if stat.S_ISLNK(existing.st_mode):
                    raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {dest}")
                if stat.S_ISDIR(existing.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a file path, not a directory: {dest}"
                    )
                if not stat.S_ISREG(existing.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a regular file: {dest}"
                    )

            with private_staging_dir(dir_fd, parent) as (stage_dir, stage_fd, temps):
                tmp_name = f".simbox-shot-{os.getpid()}-{secrets.token_hex(6)}.png"
                temps.append(tmp_name)
                self._run_screenshot(clean_name, stage_dir / tmp_name, clean_scale, clean_timeout)
                sig = _validate_png_in_dir(tmp_name, stage_fd, "native")

                commit_log: list[list[Any]] = []
                with screenshot_dir_lock(dir_fd):
                    try:
                        try:
                            bak = f".simbox-bak-{os.getpid()}-{secrets.token_hex(6)}.tmp"
                            orig_id = backup_regular_file_in_dir(
                                dir_fd, dest_name, bak, created_backups
                            )
                            bak_name = bak if orig_id is not None else None
                            tmp_id = verify_staged_identity(stage_fd, tmp_name, sig)
                            row: list[Any] = [dest_name, dest, bak_name, orig_id, tmp_id, False]
                            if bak_name is not None:
                                preserved.add(bak_name)
                            commit_log.append(row)
                            os.replace(tmp_name, dest_name, src_dir_fd=stage_fd, dst_dir_fd=dir_fd)
                            row[5] = True
                        except OSError as exc:
                            if exc.errno == errno.EISDIR:
                                raise IphoneBridgeError(
                                    f"Screenshot destination is a directory: {dest}"
                                ) from exc
                            raise IphoneBridgeError(
                                f"Failed to save native screenshot to {dest}: {exc}"
                            ) from exc
                        verify_published_paths(dir_fd, parent, [(dest_name, dest, tmp_id)])
                        preserved.clear()
                    except BaseException as commit_exc:
                        rollback_screenshot_commits(
                            dir_fd, parent, commit_log, preserved, commit_exc
                        )
                        raise
            return dest
        finally:
            try:
                _unlink_in_dir(dir_fd, parent, created_backups, preserved, warn=True)
            finally:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)

    def fold(
        self,
        name: str,
        *,
        posture: str | None = None,
        angle: float | None = None,
        ms: int = 600,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        if (posture is None) == (angle is None):
            raise IphoneBridgeError(
                "Specify exactly one of posture or angle",
                hint=(
                    "Use --posture <folded|unfolded|half-portrait|half-landscape> "
                    "OR --angle <0..180>."
                ),
            )
        clean_ms = m.validate_non_neg_int(ms, label="ms", max_value=10_000)
        if posture is not None:
            target_deg = m.POSTURE_TO_DEGREES[
                m.validate_choice(
                    posture, m.POSTURE_TO_DEGREES, "foldable posture", prefix="Unsupported"
                )
            ]
        else:
            if isinstance(angle, bool) or not isinstance(angle, (int, float)):
                raise IphoneBridgeError(
                    f"angle must be a number between 0 and 180, got {safe_int_repr(angle)}"
                )
            try:
                target_deg = float(angle)
            except OverflowError as exc:
                raise IphoneBridgeError(
                    "angle is too large to represent as a finite float"
                ) from exc
            if not math.isfinite(target_deg) or not (0.0 <= target_deg <= 180.0):
                raise IphoneBridgeError(f"angle must be between 0 and 180, got {target_deg!r}")
            if target_deg == 0.0:
                target_deg = 0.0

        out = self._phone_cmd(clean, "raw", f"hinge {target_deg:g} {clean_ms}", timeout=timeout)
        return {
            "device": clean,
            "angle": target_deg,
            "posture": posture,
            "ms": clean_ms,
            "output": out,
        }

    def screenshot_dual(
        self,
        name: str,
        out_path: Path | str,
        *,
        settle_seconds: float = 2.5,
        ms: int = 600,
        scale: int | None = None,
        wake_inner: bool = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        clean_name = m.validate_device_name(name)
        clean_settle = m.validate_finite_float_native(
            settle_seconds, label="settle_seconds", minimum=0.0, maximum=30.0
        )
        clean_ms = m.validate_non_neg_int(ms, label="ms", max_value=10_000)
        clean_timeout = m.validate_timeout(timeout)
        clean_scale = _validate_scale(scale)

        base = m.validate_path(out_path, "screenshot output")
        suffix, stem = (base.suffix or ".png"), (base.stem if base.suffix else base.name)
        if not stem or stem in {".", ".."}:
            raise IphoneBridgeError(f"Invalid dual screenshot base path: {out_path!r}")
        folded_name, unfolded_name = f"{stem}-folded{suffix}", f"{stem}-unfolded{suffix}"
        for dest_name in (folded_name, unfolded_name):
            try:
                encoded = os.fsencode(dest_name)
            except (UnicodeEncodeError, ValueError) as exc:
                raise IphoneBridgeError(
                    f"Invalid dual screenshot filename {dest_name!r}: {exc}"
                ) from exc
            if not dest_name or dest_name in {".", ".."} or "/" in dest_name or len(encoded) > 255:
                raise IphoneBridgeError(f"Invalid dual screenshot filename: {dest_name!r}")

        tmp_folded = f".simbox-dual-{secrets.token_hex(6)}.png"
        tmp_unfolded = f".simbox-dual-{secrets.token_hex(6)}.png"
        dir_fd = -1
        capture_dir: Path | None = None
        staged_names: list[str] = []
        created_backups: list[str] = []
        preserved: set[str] = set()
        commit_log: list[tuple[str, str | None, tuple[int, int] | None, tuple[int, int]]] = []
        all_published = False

        def _capture(
            cap_root: Path, posture: str, tmp_name: str, wake: bool
        ) -> tuple[int, int, int, int, int]:
            self.fold(clean_name, posture=posture, ms=clean_ms, timeout=clean_timeout)
            if clean_settle > 0.0:
                time.sleep(clean_settle)
            if wake:
                with contextlib.suppress(SubprocessError):
                    self.button(clean_name, "home", timeout=clean_timeout)
                if clean_settle > 0.0:
                    time.sleep(min(1.5, clean_settle))
            cap_path = cap_root / tmp_name
            self._run_screenshot(clean_name, cap_path, clean_scale, clean_timeout)
            try:
                cap_fd = os.open(cap_path, _OPEN_RO)
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Captured {posture} screenshot missing or unreadable: {exc}"
                ) from exc
            try:
                if not stat.S_ISREG(os.fstat(cap_fd).st_mode):
                    raise IphoneBridgeError(f"Captured {posture} screenshot is not a regular file")
                staged_names.append(tmp_name)
                _copy_fd_to_dir(cap_fd, tmp_name, dir_fd, 0o600)
            finally:
                os.close(cap_fd)
            return _validate_png_in_dir(tmp_name, dir_fd, posture)

        try:
            try:
                base.parent.mkdir(parents=True, exist_ok=True)
                parent = base.parent.resolve(strict=True)
                dir_fd = _open_dir_fd_no_follow(parent)
                capture_dir = Path(tempfile.mkdtemp(prefix="simbox-dual-cap-"))
            except (OSError, RuntimeError) as exc:
                raise IphoneBridgeError(f"Failed to prepare screenshot directory: {exc}") from exc

            for dest_name in (folded_name, unfolded_name):
                _check_dual_dest(dir_fd, parent, dest_name)

            plan = (
                (folded_name, tmp_folded, _capture(capture_dir, "folded", tmp_folded, False)),
                (
                    unfolded_name,
                    tmp_unfolded,
                    _capture(capture_dir, "unfolded", tmp_unfolded, wake_inner),
                ),
            )
            with screenshot_dir_lock(dir_fd):
                backups = []
                for dest_name, _tmp, _sig in plan:
                    bak, orig_id = _backup_dual_target(dir_fd, parent, dest_name)
                    if bak is not None:
                        created_backups.append(bak)
                    backups.append((bak, orig_id))
                try:
                    published: list[tuple[str, Path, tuple[int, int]]] = []
                    for (dest_name, tmp_name, sig), (bak, orig_id) in zip(
                        plan, backups, strict=True
                    ):
                        st = os.lstat(tmp_name, dir_fd=dir_fd)
                        if not stat.S_ISREG(st.st_mode) or _stat_sig(st) != sig:
                            raise IphoneBridgeError(
                                f"Staged screenshot {tmp_name!r} changed before publication"
                            )
                        tmp_id = (int(st.st_dev), int(st.st_ino))
                        if bak is not None:
                            preserved.add(bak)
                        commit_log.append((dest_name, bak, orig_id, tmp_id))
                        os.replace(tmp_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                        published.append((dest_name, parent / dest_name, tmp_id))
                    verify_published_paths(dir_fd, parent, published)
                    all_published = True
                    preserved.clear()
                except BaseException as commit_exc:
                    _rollback_dual_commits(dir_fd, parent, commit_log, preserved, commit_exc)
                    raise
                with contextlib.suppress(OSError):
                    os.fsync(dir_fd)

            return {
                "device": clean_name,
                "captures": [
                    {"posture": "folded", "angle": 0.0, "path": str(parent / folded_name)},
                    {"posture": "unfolded", "angle": 180.0, "path": str(parent / unfolded_name)},
                ],
            }
        except OSError as exc:
            if exc.errno == errno.EISDIR:
                raise IphoneBridgeError(
                    f"Screenshot destination is a directory under {base.parent}"
                ) from exc
            raise IphoneBridgeError(f"Failed to save dual screenshots: {exc}") from exc
        finally:
            if not all_published:
                _unlink_in_dir(dir_fd, base.parent, staged_names)
            _unlink_in_dir(dir_fd, base.parent, created_backups, preserved)
            if dir_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)
            if capture_dir is not None:
                shutil.rmtree(capture_dir, ignore_errors=True)

    def pointer(
        self,
        name: str,
        action: str,
        *,
        dx: float | None = None,
        dy: float | None = None,
        nx: float | None = None,
        ny: float | None = None,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        act = m.validate_choice(action, m.VALID_POINTER_ACTIONS, "pointer action")
        args = ["pointer"]
        payload: dict[str, Any] = {"device": clean, "action": act}

        def _pair(
            a_lbl: str, b_lbl: str, a: float | None, b: float | None, lo: float, hi: float, msg: str
        ) -> None:
            if a is None or b is None:
                raise IphoneBridgeError(msg)
            ca = m.validate_finite_float_native(a, label=a_lbl, minimum=lo, maximum=hi)
            cb = m.validate_finite_float_native(b, label=b_lbl, minimum=lo, maximum=hi)
            args.extend([act, f"{ca:g}", f"{cb:g}"])
            payload[a_lbl], payload[b_lbl] = ca, cb

        if act in {"move", "scroll"}:
            if nx is not None or ny is not None:
                raise IphoneBridgeError(f"pointer {act!r} does not accept --nx/--ny coordinates")
            _pair(
                "dx", "dy", dx, dy, -10_000.0, 10_000.0, f"pointer {act!r} requires both dx and dy"
            )
        elif act == "at":
            if dx is not None or dy is not None:
                raise IphoneBridgeError("pointer 'at' does not accept --dx/--dy deltas")
            _pair(
                "nx", "ny", nx, ny, 0.0, 1.0, "pointer 'at' requires normalized nx and ny in 0..1"
            )
        else:
            if any(v is not None for v in (dx, dy, nx, ny)):
                raise IphoneBridgeError(
                    f"pointer {act!r} does not accept --dx/--dy/--nx/--ny coordinates"
                )
            args.extend(["button", act] if act in {"down", "up"} else [act])
        payload["output"] = self._phone_cmd(clean, *args, timeout=timeout)
        return payload

    def trackpad(
        self, name: str, enabled: bool, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        state = "on" if _require_bool(enabled, "enabled") else "off"
        out = self._phone_cmd(clean, "trackpad", state, timeout=timeout)
        return {"device": clean, "trackpad": state, "output": out}

    def rotate(
        self, name: str, direction: str, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        clean_dir = m.validate_choice(direction, m.VALID_ROTATE_DIRECTIONS, "rotate direction")
        out = self._phone_cmd(clean, "rotate", clean_dir, timeout=timeout)
        return {"device": clean, "direction": clean_dir, "output": out}

    def orientation(
        self, name: str, value: str | None = None, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        val = (
            m.validate_choice(value, m.VALID_ORIENTATIONS, "orientation", normalize="strip")
            if value is not None
            else None
        )
        out = self._phone_cmd(clean, "orientation", val, timeout=timeout)
        return {"device": clean, "orientation": val if val is not None else out, "output": out}

    def pair_devices(
        self, watch: str, phone: str, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        clean_watch, clean_phone = m.validate_device_name(watch), m.validate_device_name(phone)
        proc = self._run(["pair", clean_watch, clean_phone], timeout=timeout)
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return {
            "watch": clean_watch,
            "phone": clean_phone,
            "pair_id": lines[-1] if lines else "",
            "output": proc.stdout.strip(),
        }

    def unpair_devices(
        self, pair_id: str, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        return self._pair_cmd(pair_id, "unpair", timeout=timeout, unpaired=True)

    def activate_pair(
        self, pair_id: str, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        return self._pair_cmd(pair_id, "pair_activate", timeout=timeout, active=True)

    def set_pair_together(
        self, pair_id: str, together: bool, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        clean = m.validate_pair_id(pair_id)
        mode = "on" if _require_bool(together, "together") else "off"
        out = self._run(["pair_set", clean, "--together", mode], timeout=timeout).stdout.strip()
        return {"pair_id": clean, "together": together, "output": out}

    def list_pairs(self, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT) -> list[m.X86SimPair]:
        return p.parse_x86sim_pairs_json(
            self._run(["list", "pairs", "--json"], timeout=timeout).stdout
        )

    def crown(
        self,
        name: str,
        delta: float,
        *,
        steps: int | None = None,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        clean_delta = m.validate_finite_float_native(
            delta, label="delta", minimum=-1000.0, maximum=1000.0
        )
        clean_steps = _opt_int(steps, "steps", 1, 1000)
        steps_arg = str(clean_steps) if clean_steps is not None else None
        out = self._phone_cmd(clean, "crown", f"{clean_delta:g}", steps_arg, timeout=timeout)
        return {"device": clean, "delta": clean_delta, "steps": clean_steps, "output": out}

    def gesture(
        self, name: str, gesture_name: str, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        clean_gesture = m.validate_choice(gesture_name, m.VALID_GESTURES, "watch gesture")
        out = self._phone_cmd(clean, "gesture", clean_gesture, timeout=timeout)
        return {"device": clean, "gesture": clean_gesture, "output": out}

    def button(
        self,
        name: str,
        button_name: str,
        *,
        ms: int | None = None,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        clean_btn = m.validate_choice(button_name, m.VALID_BUTTONS, "hardware button")
        clean_ms = _opt_int(ms, "ms", 1, 10_000)
        ms_arg = str(clean_ms) if clean_ms is not None else None
        out = self._phone_cmd(clean, "button", clean_btn, ms_arg, timeout=timeout)
        return {"device": clean, "button": clean_btn, "ms": clean_ms, "output": out}

    def snapshot(
        self,
        name: str,
        *,
        diff: bool = False,
        all_elements: bool = False,
        as_json: bool = True,
        compact: bool = False,
        ocr: bool = False,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        if compact and not as_json:
            raise IphoneBridgeError(
                "Cannot combine --compact with --text",
                hint="--compact emits compact JSON; omit --text or omit --compact.",
            )
        fmt_flag = "--compact" if compact else ("--json" if as_json else None)
        t0 = time.monotonic()
        raw = self._phone_cmd(
            clean,
            "snapshot",
            "--diff" if diff else None,
            "--all" if all_elements else None,
            fmt_flag,
            "--ocr" if ocr else None,
            timeout=timeout,
        )
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if as_json or compact:
            with contextlib.suppress(json.JSONDecodeError, ValueError):
                return {"device": clean, "elapsed_ms": elapsed_ms, "snapshot": json.loads(raw)}
        return {"device": clean, "elapsed_ms": elapsed_ms, "text": raw}

    def tap(
        self,
        name: str,
        target: str | None = None,
        *,
        x: int | None = None,
        y: int | None = None,
        long_press_ms: int | None = None,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        has_target, has_xy = target is not None, (x is not None or y is not None)
        if has_target == has_xy:
            raise IphoneBridgeError(
                "Specify either an accessibility target OR pixel coordinates (x and y)",
                hint="Examples: tap(dev, '@e3') or tap(dev, x=200, y=400).",
            )
        if has_xy:
            if x is None or y is None:
                raise IphoneBridgeError("Coordinate tap requires both x and y")
            if long_press_ms is not None:
                raise IphoneBridgeError(
                    "--long-press-ms requires an accessibility target, not raw pixel coordinates"
                )
            cx = m.validate_int_range_native(x, label="x", minimum=0, maximum=16_384)
            cy = m.validate_int_range_native(y, label="y", minimum=0, maximum=16_384)
            out = self._phone_cmd(clean, "tap", str(cx), str(cy), timeout=timeout)
            return {"device": clean, "x": cx, "y": cy, "output": out}

        if target is None:
            raise IphoneBridgeError("Tap requires either (x, y) coordinates or a target selector")
        clean_target = m.validate_target_selector(target)
        clean_ms = _opt_int(long_press_ms, "long_press_ms", 50, 10_000)
        args = (
            ("long-press", clean_target, "--ms", str(clean_ms))
            if clean_ms is not None
            else ("tap", clean_target)
        )
        return {
            "device": clean,
            "target": clean_target,
            "long_press_ms": clean_ms,
            "output": self._phone_cmd(clean, *args, timeout=timeout),
        }

    def type_text(
        self,
        name: str,
        text: str,
        *,
        into: str | None = None,
        clear: bool = False,
        submit: bool = False,
        keys: bool = False,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        clean_text = m.validate_input_text(text)
        clean_into = (
            m.validate_target_selector(into, label="into target") if into is not None else None
        )
        tail = [
            *(("--into", clean_into) if clean_into is not None else ()),
            *(("--clear",) if clear else ()),
            *(("--submit",) if submit else ()),
            *(("--keys",) if keys else ()),
        ]
        try:
            out = self._phone_cmd(clean, "type", clean_text, *tail, timeout=timeout)
        except SubprocessError as exc:
            redacted = ["--phone", clean, "type", "<redacted>", *tail]
            raise SubprocessError(
                f"x86sim type command failed for device {clean!r} "
                f"(exit code {exc.returncode}); typed text redacted",
                cmd=m.build_x86sim_argv(self.binary, redacted),
                returncode=exc.returncode,
                stderr="",
            ) from None
        return {"device": clean, "into": clean_into, "length": len(clean_text), "output": out}

    def swipe(
        self,
        name: str,
        *,
        direction: str | None = None,
        x1: int | None = None,
        y1: int | None = None,
        x2: int | None = None,
        y2: int | None = None,
        ms: int | None = None,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        has_dir = direction is not None
        if has_dir == any(c is not None for c in (x1, y1, x2, y2)):
            raise IphoneBridgeError(
                "Specify either direction (up/down/left/right/home/back) OR x1, y1, x2, y2"
            )
        if has_dir:
            if not isinstance(direction, str):
                raise IphoneBridgeError(f"Invalid swipe direction {direction!r}")
            if ms is not None:
                raise IphoneBridgeError(
                    "--ms is only supported for coordinate swipes, not directional swipes"
                )
            clean_dir = m.validate_choice(direction, m.VALID_SWIPE_DIRECTIONS, "swipe direction")
            out = self._phone_cmd(clean, "swipe", clean_dir, timeout=timeout)
            return {"device": clean, "direction": clean_dir, "output": out}

        if x1 is None or y1 is None or x2 is None or y2 is None:
            raise IphoneBridgeError("Coordinate swipe requires all four of x1, y1, x2, y2")
        coords = [
            m.validate_int_range_native(v, label=lbl, minimum=0, maximum=16_384)
            for lbl, v in (("x1", x1), ("y1", y1), ("x2", x2), ("y2", y2))
        ]
        clean_ms = _opt_int(ms, "ms", 1, 10_000)
        ms_arg = str(clean_ms) if clean_ms is not None else None
        out = self._phone_cmd(clean, "swipe", *(str(c) for c in coords), ms_arg, timeout=timeout)
        return {"device": clean, "coords": coords, "ms": clean_ms, "output": out}

    def biometric(
        self,
        name: str,
        action: str,
        *,
        kind: str | None = None,
        timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        clean_action = m.validate_choice(action, m.VALID_BIOMETRIC_ACTIONS, "biometric action")
        clean_kind = (
            m.validate_choice(kind, m.VALID_BIOMETRIC_KINDS, "biometric kind", strict_str=True)
            if kind is not None
            else None
        )
        out = self._phone_cmd(clean, "biometric", clean_action, clean_kind, timeout=timeout)
        return {"device": clean, "action": clean_action, "kind": clean_kind, "output": out}

    def fidelity(
        self, name: str, mode: str | None = None, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        clean = m.validate_device_name(name)
        clean_mode = (
            m.validate_choice(mode, m.VALID_FIDELITY_MODES, "fidelity mode", strict_str=True)
            if mode is not None
            else None
        )
        out = self._phone_cmd(clean, "fidelity", clean_mode, timeout=timeout)
        return {"device": clean, "mode": clean_mode or out, "output": out}

    def open_hub(
        self, target: str | None = None, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT
    ) -> dict[str, Any]:
        args = ["open"]
        clean_target: str | None = None
        if target is not None:
            if not isinstance(target, str):
                raise IphoneBridgeError(f"Invalid open target {target!r}")
            raw_t = target.strip()
            clean_target = (
                raw_t.lower()
                if raw_t.lower() in m.VALID_OPEN_PAGES
                else m.validate_device_name(raw_t)
            )
            args.append(clean_target)
        return {
            "target": clean_target or "hub",
            "output": self._run(args, timeout=timeout).stdout.strip(),
        }

    def serve(
        self,
        action: str = "status",
        *,
        listen: str | None = None,
        phone: str | None = None,
        background: bool = True,
        ttl: str | None = None,
        control: bool = False,
        open_browser: bool = False,
        tunnel: str | None = None,
        timeout: float = 45.0,
    ) -> dict[str, Any]:
        clean_action = m.validate_choice(action, m.VALID_SERVE_ACTIONS, "serve action")
        if clean_action == "start":
            if control:
                raise IphoneBridgeError(
                    "--control is only supported with 'serve link', not 'serve start'"
                )
        else:
            allowed = _SERVE_ALLOWED[clean_action]
            unsupported = [
                flag
                for flag, present in (
                    ("--listen", listen is not None),
                    ("--phone", phone is not None),
                    ("--foreground", not background),
                    ("--ttl", ttl is not None),
                    ("--control", control),
                    ("--open", open_browser),
                    ("--tunnel", tunnel is not None),
                )
                if present and flag not in allowed
            ]
            if unsupported:
                raise IphoneBridgeError(
                    f"{', '.join(unsupported)} cannot be used with 'serve {clean_action}'"
                )

        args = ["serve", *((clean_action,) if clean_action != "start" else ())]
        if clean_action == "start" and background:
            args.append("--bg")
        if listen is not None:
            if (
                not isinstance(listen, str)
                or not m.LISTEN_ADDR_RE.match(listen.strip())
                or listen.strip().startswith("-")
            ):
                raise IphoneBridgeError(f"Invalid --listen address: {listen!r}")
            args.extend(["--listen", listen.strip()])
        if phone is not None:
            args.extend(["--phone", m.validate_device_name(phone)])
        if control:
            args.append("--control")
        if ttl is not None:
            args.extend(["--ttl", _validate_ttl(ttl)])
        if tunnel is not None:
            clean_tunnel = m.validate_choice(
                tunnel, m.VALID_SERVE_TUNNELS, "serve tunnel", strict_str=True, non_str_sep=": "
            )
            args.append(f"--{clean_tunnel}" if clean_action == "start" else clean_tunnel)
        if open_browser:
            args.append("--open")

        if clean_action == "start" and not background:
            argv = m.build_x86sim_argv(self.binary, args)
            env = m.build_x86sim_env(self.binary, self._env_overrides)
            try:
                fg_proc = subprocess.run(argv, env=env, check=False)
            except KeyboardInterrupt:
                return {
                    "action": clean_action,
                    "foreground": True,
                    "interrupted": True,
                    "output": "",
                }
            except OSError as exc:
                raise SubprocessError(
                    f"Failed to execute x86sim ({self.binary}): {exc}", cmd=argv
                ) from exc
            if fg_proc.returncode not in (0, 130, -int(getattr(signal, "SIGINT", 2))):
                raise SubprocessError(
                    f"x86sim {' '.join(args)} failed with exit code {fg_proc.returncode}",
                    cmd=argv,
                    returncode=fg_proc.returncode,
                )
            return {
                "action": clean_action,
                "foreground": True,
                "interrupted": fg_proc.returncode != 0,
                "returncode": fg_proc.returncode,
                "output": "",
            }
        return {"action": clean_action, "output": self._run(args, timeout=timeout).stdout.strip()}

    def dev_status(self, *, timeout: float = m.DEFAULT_X86SIM_TIMEOUT) -> m.DarlingCliSummary:
        proc = self._run(["dev", "status"], timeout=timeout, allowed_returncodes=frozenset({0, 1}))
        return p.probe_darling_cli_tools(
            env_overrides=self._env_overrides, dev_status_output=proc.stdout
        )

    def aot_status(self, *, timeout: float = 60.0) -> dict[str, Any]:
        proc = self._run(["aot", "status", "--json"], timeout=timeout)
        try:
            doc = strict_json_loads(proc.stdout)
        except (json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Failed to parse x86sim aot status JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise HostCheckError("x86sim aot status JSON root must be an object")
        return doc

    def aot_update(self, *, timeout: float = 1800.0) -> str:
        return self._run(["aot", "update"], timeout=timeout).stdout.strip()

    def benchmark(
        self, name: str, *, samples: int = 3, fps_seconds: int = 3, timeout: float = 120.0
    ) -> m.NativeBenchmarkResult:
        clean_name = m.validate_device_name(name)
        clean_timeout = m.validate_timeout(timeout)
        clean_samples = m.validate_non_neg_int(
            samples, label="samples", max_value=m.MAX_BENCHMARK_SAMPLES
        )
        if clean_samples < 1:
            raise IphoneBridgeError("samples must be >= 1")
        clean_fps_secs = m.validate_non_neg_int(fps_seconds, label="fps_seconds", max_value=30)
        if clean_fps_secs < 1:
            raise IphoneBridgeError("fps_seconds must be >= 1")

        dev = next(
            (
                d
                for d in self.list_devices(timeout=min(clean_timeout, m.DEFAULT_X86SIM_TIMEOUT))
                if d.name == clean_name
            ),
            None,
        )
        if dev is None:
            raise IphoneBridgeError(
                f"Native simulator device {clean_name!r} not found",
                hint="Run 'simbox native devices' to list devices.",
            )
        if dev.state != "running":
            raise IphoneBridgeError(
                f"Native simulator device {clean_name!r} is {dev.state!r} (must be running)",
                hint=f"Boot it first with 'simbox native boot {clean_name}'.",
            )

        shot_samples: list[float] = []
        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix="simbox-native-bench-"))
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to create temporary directory for benchmark screenshots: {exc}"
            ) from exc
        try:
            for idx in range(clean_samples):
                sample_path = tmp_dir / f"sample-{idx}.png"
                t0 = time.monotonic()
                try:
                    self.screenshot(clean_name, sample_path, timeout=min(clean_timeout, 30.0))
                finally:
                    with contextlib.suppress(OSError):
                        sample_path.unlink(missing_ok=True)
                shot_samples.append((time.monotonic() - t0) * 1000.0)
        finally:
            with contextlib.suppress(OSError):
                shutil.rmtree(tmp_dir)

        fps_val: float | None = None
        with contextlib.suppress(SubprocessError):
            fps_out = self._phone_cmd(
                clean_name, "fps", str(clean_fps_secs), timeout=float(clean_fps_secs) + 15.0
            )
            if match := m.FPS_NUMBER_RE.search(fps_out):
                parsed = m.coerce_finite_float(float(match.group(1)))
                if parsed is not None and parsed >= 0.0:
                    fps_val = parsed

        return m.NativeBenchmarkResult(
            device=dev.name,
            model=dev.model,
            os_version=dev.os_version,
            gpu_name=dev.gpu_name,
            gpu_vendor=m.classify_gpu_vendor(name=dev.gpu_name or ""),
            gpu_buffers=dev.gpu_buffers,
            memory_mb=dev.memory_mb,
            gpu_memory_mb=dev.gpu_memory_mb,
            processes=dev.processes,
            screenshot_samples_ms=tuple(shot_samples),
            screenshot_median_ms=statistics.median(shot_samples),
            fps=fps_val,
        )

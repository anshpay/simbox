"""Base turbo client: x86sim execution, limits, translator/AOT config, profiling, smart install."""

from __future__ import annotations

import contextlib
import json
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import simbox.turbo.freeze as _fz
from simbox.core.validate import strict_json_loads
from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError
from simbox.native.models import (
    DEFAULT_X86SIM_TIMEOUT,
    resolve_x86sim_binary,
    run_x86sim,
    run_x86sim_interactive,
    validate_bundle_id,
    validate_device_name,
    validate_non_neg_int,
    validate_path,
    validate_timeout,
)
from simbox.paths import SimboxPaths
from simbox.turbo.host_tune import build_turbo_gpu_env
from simbox.turbo.macho import (
    AppBundleFingerprint,
    AppCacheDiff,
    BundleScanLimitError,
    clear_app_bundle_cache,
    diff_app_bundle_cache,
    inspect_app_bundle,
    invalidate_app_bundle_cache_entry,
    record_app_bundle_cache,
    touch_app_bundle_cache_lru,
)

_strict_json_loads = strict_json_loads
_MAX_JSON_SNIPPET_CHARS = 800
_MAX_JSON_OUTPUT_CHARS = 8 * 1024 * 1024
_NOT_INSTALLED_TOKENS = (
    "not installed",
    "not_installed",
    "not-installed",
    "uninstalled",
    "installed: no",
    "installed: false",
    "installed: 0",
    "installed=false",
    "installed=no",
    "installed=0",
    "not found",
    "no such",
)


@dataclass(frozen=True)
class AotFeatureToggle:
    """Single iOS subsystem toggle reported by `x86sim aot features list`."""

    name: str
    enabled: bool
    approx_mb: int
    when: str
    label: str

    def to_dict(self) -> dict[str, Any]:
        return dict(vars(self))


def parse_aot_features_list(text: str) -> tuple[str, list[AotFeatureToggle]]:
    """Parse `x86sim aot features list` output in O(N) time."""
    preset = "unknown"
    toggles: list[AotFeatureToggle] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "(preset:" in line:
            if tok := line.split("(preset:", 1)[1].split(")", 1)[0].strip():
                preset = tok
            continue
        if match := _fz.FEATURE_LINE_RE.match(line):
            toggles.append(
                AotFeatureToggle(
                    match.group(2),
                    match.group(1).lower() == "x",
                    int(match.group(3)),
                    match.group(4).strip(),
                    match.group(5).strip(),
                )
            )
    return preset, toggles


def _json_output_snippet(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if len(text) <= _MAX_JSON_SNIPPET_CHARS:
        return repr(text)
    return repr("..." + text[-(_MAX_JSON_SNIPPET_CHARS - 3) :])


def _looks_like_truncated_json(raw: str) -> bool:
    text = raw.strip()
    return (text.startswith("{") and not text.endswith("}")) or (
        text.startswith("[") and not text.endswith("]")
    )


def parse_x86sim_json_output(raw: str, *, label: str, command: str) -> dict[str, Any]:
    """Parse an x86sim JSON document defensively, bounding size, nesting, and diagnostics."""
    snippet = _json_output_snippet(raw)
    hint = (
        f"Run `{command}` directly to inspect x86sim's full output, and verify the "
        "installed x86sim version supports this command."
    )
    if not raw.strip():
        raise HostCheckError(
            f"x86sim {label} produced no output (expected JSON from `{command}`)", hint=hint
        )
    if len(raw) > _MAX_JSON_OUTPUT_CHARS:
        raise HostCheckError(
            f"x86sim {label} JSON output exceeded {_MAX_JSON_OUTPUT_CHARS} characters "
            f"(got {len(raw)}); tail: {snippet}",
            hint=hint,
        )
    try:
        doc = _strict_json_loads(raw)
    except RecursionError as exc:
        raise HostCheckError(
            f"Failed to parse x86sim {label} JSON (excessively nested JSON); "
            f"x86sim printed: {snippet}",
            hint=hint,
        ) from exc
    except (json.JSONDecodeError, ValueError) as exc:
        detail = "truncated JSON document" if _looks_like_truncated_json(raw) else "invalid JSON"
        raise HostCheckError(
            f"Failed to parse x86sim {label} JSON ({detail}: {exc}); x86sim printed: {snippet}",
            hint=hint,
        ) from exc
    if not isinstance(doc, dict):
        raise HostCheckError(
            f"x86sim {label} JSON root must be an object, got {type(doc).__name__}; "
            f"x86sim printed: {snippet}",
            hint=hint,
        )
    return doc


def _limit_str(name: str, value: object) -> str:
    clean = _fz.match_token(value, _fz.NON_EMPTY_LIMIT_VALUE_RE, f"Invalid {name} value: {value!r}")
    return f"{name}={clean}"


class TurboRuntimeBase:
    """Core x86sim turbo execution, limits, translator/AOT config, profiling, and env methods."""

    def __init__(
        self,
        *,
        binary_path: Path | str | None = None,
        paths: SimboxPaths | None = None,
        env_overrides: Mapping[str, str] | None = None,
        list_devices_fn: Callable[..., Sequence[Any]] | None = None,
    ) -> None:
        self._paths = paths or SimboxPaths()
        self._binary_override = binary_path
        self._env_overrides = dict(env_overrides) if env_overrides is not None else None
        self._list_devices_fn = list_devices_fn

    @property
    def binary(self) -> Path:
        return resolve_x86sim_binary(self._binary_override, paths=self._paths)

    def _effective_env(self) -> dict[str, str] | None:
        merged: dict[str, str] = {}
        cache_root = self._paths.shader_cache_dir
        if not cache_root.is_symlink() and cache_root.is_dir():
            for sub, vendor in (("mesa", "amd"), ("nvidia", "nvidia")):
                d = cache_root / sub
                if not d.is_symlink() and d.is_dir():
                    for k, v in build_turbo_gpu_env(self._paths, vendor).items():
                        if k not in os.environ:
                            merged[k] = v
        if self._env_overrides:
            merged.update(self._env_overrides)
        return merged or None

    def _exec_kwargs(
        self, timeout: float, allowed_returncodes: frozenset[int], cwd: Path | str | None
    ) -> dict[str, Any]:
        kw: dict[str, Any] = {
            "timeout": timeout,
            "env_overrides": self._effective_env(),
            "allowed_returncodes": allowed_returncodes,
        }
        if cwd is not None:
            kw["cwd"] = cwd
        return kw

    def _run(
        self,
        args: Sequence[str],
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
        cwd: Path | str | None = None,
    ) -> str:
        return run_x86sim(
            self.binary, args, **self._exec_kwargs(timeout, allowed_returncodes, cwd)
        ).stdout

    def _run_interactive(
        self,
        args: Sequence[str],
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
        cwd: Path | str | None = None,
    ) -> None:
        run_x86sim_interactive(
            self.binary, args, **self._exec_kwargs(timeout, allowed_returncodes, cwd)
        )

    def _run_json(
        self,
        args: Sequence[str],
        *,
        label: str,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
    ) -> dict[str, Any]:
        raw = self._run(args, timeout=timeout, allowed_returncodes=allowed_returncodes)
        return parse_x86sim_json_output(raw, label=label, command=" ".join(["x86sim", *args]))

    def limits_status(self, *, timeout: float = 30.0) -> dict[str, Any]:
        return self._run_json(["limits", "--json"], label="limits", timeout=timeout)

    def limits_set(self, settings: Mapping[str, str], *, timeout: float = 30.0) -> dict[str, Any]:
        if not settings:
            raise HostCheckError("Specify at least one KEY=VALUE setting for host limits")
        pairs = [
            f"{ck}={cv}" for k, v in settings.items() for ck, cv in [_fz.validate_limit_kv(k, v)]
        ]
        self._run(["limits", "set", *pairs], timeout=timeout)
        return self.limits_status(timeout=timeout)

    def limits_device(
        self,
        device: str,
        *,
        mem_max: str | None = None,
        cpu_quota: str | None = None,
        cpu_weight: int | None = None,
        io_max: str | None = None,
        io_iops: int | None = None,
        timeout: float = 30.0,
    ) -> str:
        args = ["limits", "device", validate_device_name(device)]
        if mem_max is not None:
            args.append(_limit_str("mem_max", mem_max))
        if cpu_quota is not None:
            args.append(_limit_str("cpu_quota", cpu_quota))
        if cpu_weight is not None:
            w = _fz.validate_int_range(cpu_weight, label="cpu_weight", max_value=10_000)
            args.append(f"cpu_weight={w}")
        if io_max is not None:
            args.append(_limit_str("io_max", io_max))
        if io_iops is not None:
            iops = validate_non_neg_int(io_iops, label="io_iops", max_value=10_000_000)
            args.append(f"io_iops={iops}")
        if len(args) == 3:
            raise HostCheckError(
                "Specify at least one device cap: "
                "mem_max, cpu_quota, cpu_weight, io_max, or io_iops"
            )
        return self._run(args, timeout=timeout).strip()

    def translator_show(self, device: str, *, timeout: float = 30.0) -> str:
        return self._run(
            ["translator", validate_device_name(device), "show"], timeout=timeout
        ).strip()

    def translator_set(
        self,
        device: str,
        settings: Mapping[str, str],
        *,
        program: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = validate_device_name(device)
        if not settings:
            raise HostCheckError("Specify at least one X86SIM_A64_*=VALUE translator setting")
        args = ["translator", clean_dev, "set"]
        if program is not None:
            args += ["--program", _fz.validate_safe_name(program, "program name")]
        args += [
            f"{ck}={cv}"
            for k, v in settings.items()
            for ck, cv in [_fz.validate_translator_kv(k, v)]
        ]
        return self._run(args, timeout=timeout).strip()

    def translator_clear(self, device: str, *, timeout: float = 30.0) -> str:
        return self._run(
            ["translator", validate_device_name(device), "clear"], timeout=timeout
        ).strip()

    def translator_apply_preset(
        self, device: str, preset: str, *, timeout: float = 30.0
    ) -> dict[str, Any]:
        clean_dev = validate_device_name(device)
        _fz.validate_choice(preset, _fz.TRANSLATOR_PRESETS, "Unknown translator preset")
        kv = _fz.TRANSLATOR_PRESETS[preset]
        out = (
            self.translator_set(clean_dev, kv, timeout=timeout)
            if kv
            else self.translator_clear(clean_dev, timeout=timeout)
        )
        return {"device": clean_dev, "preset": preset, "settings": dict(kv), "output": out}

    def aot_config(self, *, timeout: float = 30.0) -> dict[str, Any]:
        return self._run_json(["aot", "config"], label="aot config", timeout=timeout)

    def aot_features_list(self, device: str, *, timeout: float = 30.0) -> dict[str, Any]:
        clean_dev = validate_device_name(device)
        raw = self._run(["aot", "--device", clean_dev, "features", "list"], timeout=timeout)
        preset, toggles = parse_aot_features_list(raw)
        return {"device": clean_dev, "preset": preset, "features": [t.to_dict() for t in toggles]}

    def aot_features_preset(self, device: str, preset: str, *, timeout: float = 30.0) -> str:
        clean_dev = validate_device_name(device)
        _fz.validate_choice(preset, _fz.VALID_POOL_PRESETS, "Invalid AOT feature preset")
        return self._run(
            ["aot", "--device", clean_dev, "features", "preset", preset], timeout=timeout
        ).strip()

    def aot_features_set(
        self, device: str, feature: str, enabled: bool, *, timeout: float = 30.0
    ) -> str:
        clean_dev = validate_device_name(device)
        _fz.match_token(feature, _fz.FEATURE_NAME_RE, f"Invalid AOT feature name: {feature!r}")
        state = "on" if enabled else "off"
        return self._run(
            ["aot", "--device", clean_dev, "features", "set", feature, state], timeout=timeout
        ).strip()

    def profile_app(
        self,
        device: str,
        target: str,
        *,
        seconds: int = 10,
        out_path: Path | str | None = None,
        fmt: str = "text",
        timeout: float = 120.0,
    ) -> str:
        clean_dev = validate_device_name(device)
        clean_target = _fz.validate_non_flag_text(target, "bundle_id or pid")
        clean_secs = _fz.validate_int_range(seconds, label="seconds", max_value=300)
        _fz.validate_choice(fmt, _fz.VALID_PROFILE_FORMATS, "Invalid profile format")
        args = ["profile", clean_dev, clean_target, "--secs", str(clean_secs), "--format", fmt]
        if out_path is not None:
            args += ["--out", _fz.validate_abs_path_arg(out_path, "profile output")]
        eff_to = max(validate_timeout(timeout), float(clean_secs) + 30.0)
        return self._run(args, timeout=eff_to).strip()

    def _is_app_installed_on_device(
        self, device: str, bundle_id: str | None, *, timeout: float = 15.0
    ) -> bool:
        """Positively verify ``bundle_id`` is currently installed on ``device`` (fail-closed)."""
        if not bundle_id:
            return False
        try:
            proc = run_x86sim(
                self.binary,
                ["--phone", device, "app-state", bundle_id],
                timeout=min(timeout, 30.0),
                env_overrides=self._effective_env(),
            )
        except SimboxError:
            return False
        raw = proc.stdout.strip()
        if not raw:
            return False
        if raw.startswith("{"):
            try:
                doc = _strict_json_loads(raw)
                if isinstance(doc, dict):
                    return doc.get("installed") is True
            except (json.JSONDecodeError, ValueError):
                return False
        lower = raw.lower()
        if any(neg in lower for neg in _NOT_INSTALLED_TOKENS):
            return False
        if re.search(r"\binstalled\s*[:=]\s*(?:yes|true|1)\b", lower):
            return True
        return any(line.strip() == "installed" for line in lower.splitlines())

    def install_app_smart(
        self, device: str, app_path: Path | str, *, if_changed: bool = False, timeout: float = 300.0
    ) -> dict[str, Any]:
        """Install an app bundle with Mach-O LC_UUID diffing and optional skip-if-unchanged."""
        clean_dev = validate_device_name(device)
        local_path = validate_path(app_path, "app bundle")
        try:
            resolved_app = local_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(f"App path does not exist: {local_path}") from exc
        with _fz.dir_advisory_lock(self._paths.app_aot_cache_dir, ".cache.lock"):
            return self._install_locked(clean_dev, resolved_app, if_changed, timeout)

    def _install_locked(
        self, clean_dev: str, resolved_app: Path, if_changed: bool, timeout: float
    ) -> dict[str, Any]:
        fp: AppBundleFingerprint | None = None
        diff: AppCacheDiff | None = None
        cache_warning: str | None = None
        if resolved_app.is_dir():
            try:
                fp = inspect_app_bundle(resolved_app)
                diff = diff_app_bundle_cache(self._paths, clean_dev, fp)
            except BundleScanLimitError as exc:
                fp = diff = None
                cache_warning = exc.message
            if (
                if_changed
                and fp is not None
                and diff is not None
                and diff.identical
                and self._is_app_installed_on_device(clean_dev, fp.bundle_id, timeout=timeout)
            ):
                touch_app_bundle_cache_lru(self._paths, clean_dev, fp.cache_identity)
                return {
                    "device": clean_dev,
                    "app_path": str(resolved_app),
                    "installed": True,
                    "skipped": True,
                    "reason": "bundle_unchanged",
                    "cache_updated": True,
                    "fingerprint": fp.to_dict(),
                    "diff": diff.to_dict(),
                    "output": "",
                }

        # An interrupted install may have taken effect. Retire stale evidence first.
        if fp is None or fp.bundle_id is None:
            with contextlib.suppress(SimboxError, OSError):
                clear_app_bundle_cache(self._paths, device=clean_dev)
        else:
            invalidate_app_bundle_cache_entry(self._paths, clean_dev, fp.cache_identity)
        out = self._run(
            ["--phone", clean_dev, "install", str(resolved_app)], timeout=timeout
        ).strip()
        cache_updated = False
        if fp is not None:
            try:
                record_app_bundle_cache(self._paths, clean_dev, fp)
                cache_updated = True
            except (SimboxError, OSError) as exc:
                invalidate_app_bundle_cache_entry(self._paths, clean_dev, fp.cache_identity)
                cache_warning = f"App installed, but cache index update failed: {exc}"
        result: dict[str, Any] = {
            "device": clean_dev,
            "app_path": str(resolved_app),
            "installed": True,
            "skipped": False,
            "cache_updated": cache_updated,
            "fingerprint": fp.to_dict() if fp is not None else None,
            "diff": diff.to_dict() if diff is not None else None,
            "output": out,
        }
        if cache_warning:
            result["cache_warning"] = cache_warning
        return result

    def apply_env(
        self,
        device: str,
        *,
        appearance: str | None = None,
        locale: str | None = None,
        language: str | None = None,
        timezone: str | None = None,
        location: str | None = None,
        grants: Sequence[str] = (),
        keychain_reset: bool = False,
        restart: bool = False,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        args = ["env", validate_device_name(device)]
        if appearance is not None:
            if not isinstance(appearance, str) or appearance not in _fz.VALID_APPEARANCES:
                raise HostCheckError(f"Invalid appearance {appearance!r}; expected light or dark")
            args += ["--appearance", appearance]
        for flag, label, val in (
            ("--language", "language", language),
            ("--locale", "locale", locale),
        ):
            if val is not None:
                clean = _fz.match_token(
                    val, _fz.LOCALE_RE, f"Invalid {label} specification: {val!r}", strip=True
                )
                args += [flag, clean]
        if timezone is not None:
            if (
                not isinstance(timezone, str)
                or not _fz.TIMEZONE_RE.match(timezone.strip())
                or ".." in timezone
                or "//" in timezone
            ):
                raise HostCheckError(f"Invalid timezone: {timezone!r}")
            args += ["--timezone", timezone.strip()]
        if location is not None:
            clean_loc = _fz.match_token(
                location,
                _fz.LAT_LON_RE,
                f"Invalid location (expected LAT,LON): {location!r}",
                strip=True,
            )
            lat_v, lon_v = (float(p) for p in clean_loc.split(",", 1))
            if not (-90.0 <= lat_v <= 90.0 and -180.0 <= lon_v <= 180.0):
                raise HostCheckError(
                    f"GPS coordinates out of range (lat -90..90, lon -180..180): {location!r}"
                )
            args.append(f"--location={clean_loc}")
        for grant in grants:
            if not isinstance(grant, str) or "=" not in grant:
                raise HostCheckError(f"Invalid --grant {grant!r}; expected SERVICE=BUNDLEID")
            svc, bid = grant.split("=", 1)
            _fz.validate_choice(svc, _fz.VALID_PRIVACY_SERVICES, "Invalid privacy service")
            validate_bundle_id(bid)
            args += ["--grant", f"{svc}={bid}"]
        if keychain_reset:
            args.append("--keychain-reset")
        if restart:
            args.append("--restart")
        return self._run_json([*args, "--json"], label="env", timeout=timeout)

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
from simbox.turbo.freeze import (
    FEATURE_LINE_RE,
    FEATURE_NAME_RE,
    LAT_LON_RE,
    LOCALE_RE,
    NON_EMPTY_LIMIT_VALUE_RE,
    TIMEZONE_RE,
    TRANSLATOR_PRESETS,
    VALID_APPEARANCES,
    VALID_POOL_PRESETS,
    VALID_PRIVACY_SERVICES,
    VALID_PROFILE_FORMATS,
    dir_advisory_lock,
    validate_abs_path_arg,
    validate_duration,
    validate_limit_kv,
    validate_non_flag_text,
    validate_safe_name,
    validate_translator_kv,
    validate_value_text,
)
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

_NON_EMPTY_LIMIT_VALUE_RE = NON_EMPTY_LIMIT_VALUE_RE
_VALID_POOL_PRESETS = VALID_POOL_PRESETS
_validate_abs_path_arg = validate_abs_path_arg
_validate_non_flag_text = validate_non_flag_text

_strict_json_loads = strict_json_loads
_run_x86sim = run_x86sim
_run_x86sim_interactive = run_x86sim_interactive
_validate_bundle_id = validate_bundle_id
_validate_device_name = validate_device_name
_validate_non_neg_int = validate_non_neg_int
_validate_path = validate_path
_validate_timeout = validate_timeout
_validate_duration = validate_duration
_validate_limit_kv = validate_limit_kv
_validate_safe_name = validate_safe_name
_validate_translator_kv = validate_translator_kv
_validate_value_text = validate_value_text
_FEATURE_LINE_RE = FEATURE_LINE_RE
_FEATURE_NAME_RE = FEATURE_NAME_RE
_LAT_LON_RE = LAT_LON_RE
_LOCALE_RE = LOCALE_RE
_TIMEZONE_RE = TIMEZONE_RE
_VALID_APPEARANCES = VALID_APPEARANCES
_VALID_PRIVACY_SERVICES = VALID_PRIVACY_SERVICES
_VALID_PROFILE_FORMATS = VALID_PROFILE_FORMATS
_BundleScanLimitError = BundleScanLimitError
_invalidate_app_bundle_cache_entry = invalidate_app_bundle_cache_entry
_touch_app_bundle_cache_lru = touch_app_bundle_cache_lru


@dataclass(frozen=True)
class AotFeatureToggle:
    """Single iOS subsystem toggle reported by `x86sim aot features list`."""

    name: str
    enabled: bool
    approx_mb: int
    when: str
    label: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "approx_mb": self.approx_mb,
            "when": self.when,
            "label": self.label,
        }


def parse_aot_features_list(text: str) -> tuple[str, list[AotFeatureToggle]]:
    """Parse `x86sim aot features list` output in O(N) time."""
    preset = "unknown"
    toggles: list[AotFeatureToggle] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "(preset:" in line:
            after = line.split("(preset:", 1)[1]
            preset_tok = after.split(")", 1)[0].strip()
            if preset_tok:
                preset = preset_tok
            continue
        match = _FEATURE_LINE_RE.match(line)
        if match:
            toggles.append(
                AotFeatureToggle(
                    name=match.group(2),
                    enabled=match.group(1).lower() == "x",
                    approx_mb=int(match.group(3)),
                    when=match.group(4).strip(),
                    label=match.group(5).strip(),
                )
            )
    return preset, toggles


_MAX_JSON_SNIPPET_CHARS = 800
_MAX_JSON_OUTPUT_CHARS = 8 * 1024 * 1024  # 8 MiB safety cap before json.loads


def _json_output_snippet(raw: str) -> str:
    """Quote the tail of what x86sim printed for a JSON parse error message."""
    text = raw.strip()
    if not text:
        return ""
    if len(text) <= _MAX_JSON_SNIPPET_CHARS:
        return repr(text)
    return repr("..." + text[-(_MAX_JSON_SNIPPET_CHARS - 3) :])


def _looks_like_truncated_json(raw: str) -> bool:
    """Heuristically detect a JSON document cut off before its closing bracket."""
    text = raw.strip()
    if text.startswith("{"):
        return not text.endswith("}")
    if text.startswith("["):
        return not text.endswith("]")
    return False


def parse_x86sim_json_output(raw: str, *, label: str, command: str) -> dict[str, Any]:
    """Parse an x86sim JSON document defensively, bounding size, nesting, and diagnostics."""
    snippet = _json_output_snippet(raw)
    hint = (
        f"Run `{command}` directly to inspect x86sim's full output, and verify the "
        "installed x86sim version supports this command."
    )
    if not raw.strip():
        raise HostCheckError(
            f"x86sim {label} produced no output (expected JSON from `{command}`)",
            hint=hint,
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
        truncated = _looks_like_truncated_json(raw)
        detail = "truncated JSON document" if truncated else "invalid JSON"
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
        # Auto-wire persistent shader cache dirs when configured via `host tune --apply`.
        cache_root = self._paths.shader_cache_dir
        if not cache_root.is_symlink() and cache_root.is_dir():
            mesa_dir = cache_root / "mesa"
            nv_dir = cache_root / "nvidia"
            if not mesa_dir.is_symlink() and mesa_dir.is_dir():
                for k, v in build_turbo_gpu_env(self._paths, "amd").items():
                    if k not in os.environ:
                        merged[k] = v
            if not nv_dir.is_symlink() and nv_dir.is_dir():
                for k, v in build_turbo_gpu_env(self._paths, "nvidia").items():
                    if k not in os.environ:
                        merged[k] = v
        if self._env_overrides:
            merged.update(self._env_overrides)
        return merged or None

    def _run(
        self,
        args: Sequence[str],
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
        cwd: Path | str | None = None,
    ) -> str:
        run_kwargs: dict[str, Any] = {
            "timeout": timeout,
            "env_overrides": self._effective_env(),
            "allowed_returncodes": allowed_returncodes,
        }
        if cwd is not None:
            run_kwargs["cwd"] = cwd
        proc = _run_x86sim(
            self.binary,
            args,
            **run_kwargs,
        )
        return proc.stdout

    def _run_interactive(
        self,
        args: Sequence[str],
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
        cwd: Path | str | None = None,
    ) -> None:
        run_kwargs: dict[str, Any] = {
            "timeout": timeout,
            "env_overrides": self._effective_env(),
            "allowed_returncodes": allowed_returncodes,
        }
        if cwd is not None:
            run_kwargs["cwd"] = cwd
        _run_x86sim_interactive(
            self.binary,
            args,
            **run_kwargs,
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

    def limits_set(
        self,
        settings: Mapping[str, str],
        *,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        if not settings:
            raise HostCheckError("Specify at least one KEY=VALUE setting for host limits")
        pairs: list[str] = []
        for k, v in settings.items():
            ck, cv = _validate_limit_kv(k, v)
            pairs.append(f"{ck}={cv}")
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
        clean_dev = _validate_device_name(device)
        args = ["limits", "device", clean_dev]
        added = False
        if mem_max is not None:
            if not isinstance(mem_max, str) or not _NON_EMPTY_LIMIT_VALUE_RE.match(mem_max):
                raise HostCheckError(f"Invalid mem_max value: {mem_max!r}")
            args.append(f"mem_max={mem_max}")
            added = True
        if cpu_quota is not None:
            if not isinstance(cpu_quota, str) or not _NON_EMPTY_LIMIT_VALUE_RE.match(cpu_quota):
                raise HostCheckError(f"Invalid cpu_quota value: {cpu_quota!r}")
            args.append(f"cpu_quota={cpu_quota}")
            added = True
        if cpu_weight is not None:
            clean_w = _validate_non_neg_int(cpu_weight, label="cpu_weight", max_value=10_000)
            if clean_w < 1:
                raise HostCheckError("cpu_weight must be between 1 and 10000")
            args.append(f"cpu_weight={clean_w}")
            added = True
        if io_max is not None:
            if not isinstance(io_max, str) or not _NON_EMPTY_LIMIT_VALUE_RE.match(io_max):
                raise HostCheckError(f"Invalid io_max value: {io_max!r}")
            args.append(f"io_max={io_max}")
            added = True
        if io_iops is not None:
            clean_iops = _validate_non_neg_int(io_iops, label="io_iops", max_value=10_000_000)
            args.append(f"io_iops={clean_iops}")
            added = True
        if not added:
            raise HostCheckError(
                "Specify at least one device cap: "
                "mem_max, cpu_quota, cpu_weight, io_max, or io_iops"
            )
        return self._run(args, timeout=timeout).strip()

    def translator_show(self, device: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        return self._run(["translator", clean_dev, "show"], timeout=timeout).strip()

    def translator_set(
        self,
        device: str,
        settings: Mapping[str, str],
        *,
        program: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        if not settings:
            raise HostCheckError("Specify at least one X86SIM_A64_*=VALUE translator setting")
        args = ["translator", clean_dev, "set"]
        if program is not None:
            args.extend(["--program", _validate_safe_name(program, "program name")])
        for k, v in settings.items():
            ck, cv = _validate_translator_kv(k, v)
            args.append(f"{ck}={cv}")
        return self._run(args, timeout=timeout).strip()

    def translator_clear(self, device: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        return self._run(["translator", clean_dev, "clear"], timeout=timeout).strip()

    def translator_apply_preset(
        self,
        device: str,
        preset: str,
        *,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        if preset not in TRANSLATOR_PRESETS:
            valid = ", ".join(sorted(TRANSLATOR_PRESETS))
            raise HostCheckError(f"Unknown translator preset {preset!r}; expected one of: {valid}")
        kv = TRANSLATOR_PRESETS[preset]
        if not kv:
            out = self.translator_clear(clean_dev, timeout=timeout)
        else:
            out = self.translator_set(clean_dev, kv, timeout=timeout)
        return {
            "device": clean_dev,
            "preset": preset,
            "settings": dict(kv),
            "output": out,
        }

    def aot_config(self, *, timeout: float = 30.0) -> dict[str, Any]:
        return self._run_json(["aot", "config"], label="aot config", timeout=timeout)

    def aot_features_list(self, device: str, *, timeout: float = 30.0) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        raw = self._run(["aot", "--device", clean_dev, "features", "list"], timeout=timeout)
        preset, toggles = parse_aot_features_list(raw)
        return {
            "device": clean_dev,
            "preset": preset,
            "features": [t.to_dict() for t in toggles],
        }

    def aot_features_preset(self, device: str, preset: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        if preset not in _VALID_POOL_PRESETS:
            valid = ", ".join(sorted(_VALID_POOL_PRESETS))
            raise HostCheckError(f"Invalid AOT feature preset {preset!r}; expected one of: {valid}")
        return self._run(
            ["aot", "--device", clean_dev, "features", "preset", preset], timeout=timeout
        ).strip()

    def aot_features_set(
        self, device: str, feature: str, enabled: bool, *, timeout: float = 30.0
    ) -> str:
        clean_dev = _validate_device_name(device)
        if not isinstance(feature, str) or not _FEATURE_NAME_RE.match(feature):
            raise HostCheckError(f"Invalid AOT feature name: {feature!r}")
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
        clean_dev = _validate_device_name(device)
        clean_target = _validate_non_flag_text(target, "bundle_id or pid")
        clean_secs = _validate_non_neg_int(seconds, label="seconds", max_value=300)
        if clean_secs < 1:
            raise HostCheckError("seconds must be between 1 and 300")
        if fmt not in _VALID_PROFILE_FORMATS:
            valid = ", ".join(sorted(_VALID_PROFILE_FORMATS))
            raise HostCheckError(f"Invalid profile format {fmt!r}; expected one of: {valid}")
        args = [
            "profile",
            clean_dev,
            clean_target,
            "--secs",
            str(clean_secs),
            "--format",
            fmt,
        ]
        if out_path is not None:
            args.extend(["--out", _validate_abs_path_arg(out_path, "profile output")])
        clean_timeout = _validate_timeout(timeout)
        return self._run(args, timeout=max(clean_timeout, float(clean_secs) + 30.0)).strip()

    # --- Tier 2: Incremental App Install with Mach-O AOT Cache Fingerprinting ---

    def _is_app_installed_on_device(
        self,
        device: str,
        bundle_id: str | None,
        *,
        timeout: float = 15.0,
    ) -> bool:
        """Positively verify ``bundle_id`` is currently installed on ``device`` (fail-closed)."""
        if not bundle_id:
            return False
        try:
            proc = _run_x86sim(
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
        if any(
            neg in lower
            for neg in (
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
        ):
            return False
        if re.search(r"\binstalled\s*[:=]\s*(?:yes|true|1)\b", lower):
            return True
        return any(line.strip() == "installed" for line in lower.splitlines())

    def install_app_smart(
        self,
        device: str,
        app_path: Path | str,
        *,
        if_changed: bool = False,
        timeout: float = 300.0,
    ) -> dict[str, Any]:
        """Install an app bundle with Mach-O LC_UUID diffing and optional skip-if-unchanged."""
        clean_dev = _validate_device_name(device)
        local_path = _validate_path(app_path, "app bundle")
        try:
            resolved_app = local_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(f"App path does not exist: {local_path}") from exc

        # One lock orders the cache decision, device mutation and fingerprint publication.
        with dir_advisory_lock(self._paths.app_aot_cache_dir, ".cache.lock"):
            return self._install_locked(clean_dev, resolved_app, if_changed, timeout)

    def _install_locked(
        self, clean_dev: str, resolved_app: Path, if_changed: bool, timeout: float
    ) -> dict[str, Any]:
        fp: AppBundleFingerprint | None = None
        diff: AppCacheDiff | None = None
        cache_skipped_reason: str | None = None
        if resolved_app.is_dir():
            try:
                fp = inspect_app_bundle(resolved_app)
                diff = diff_app_bundle_cache(self._paths, clean_dev, fp)
            except _BundleScanLimitError as exc:
                # Never let cache scan limits block an ordinary app installation.
                fp = None
                diff = None
                cache_skipped_reason = exc.message

            if (
                if_changed
                and fp is not None
                and diff is not None
                and diff.identical
                and self._is_app_installed_on_device(clean_dev, fp.bundle_id, timeout=timeout)
            ):
                _touch_app_bundle_cache_lru(self._paths, clean_dev, fp.cache_identity)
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
            _invalidate_app_bundle_cache_entry(self._paths, clean_dev, fp.cache_identity)
        out = self._run(
            ["--phone", clean_dev, "install", str(resolved_app)],
            timeout=timeout,
        ).strip()
        cache_updated = False
        cache_warning: str | None = cache_skipped_reason
        if fp is not None:
            try:
                record_app_bundle_cache(self._paths, clean_dev, fp)
                cache_updated = True
            except (SimboxError, OSError) as exc:
                _invalidate_app_bundle_cache_entry(self._paths, clean_dev, fp.cache_identity)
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
        clean_dev = _validate_device_name(device)
        args = ["env", clean_dev]
        if appearance is not None:
            if not isinstance(appearance, str) or appearance not in _VALID_APPEARANCES:
                raise HostCheckError(f"Invalid appearance {appearance!r}; expected light or dark")
            args.extend(["--appearance", appearance])
        if language is not None:
            if not isinstance(language, str) or not _LOCALE_RE.match(language.strip()):
                raise HostCheckError(f"Invalid language specification: {language!r}")
            args.extend(["--language", language.strip()])
        if locale is not None:
            if not isinstance(locale, str) or not _LOCALE_RE.match(locale.strip()):
                raise HostCheckError(f"Invalid locale specification: {locale!r}")
            args.extend(["--locale", locale.strip()])
        if timezone is not None:
            if (
                not isinstance(timezone, str)
                or not _TIMEZONE_RE.match(timezone.strip())
                or ".." in timezone
                or "//" in timezone
            ):
                raise HostCheckError(f"Invalid timezone: {timezone!r}")
            args.extend(["--timezone", timezone.strip()])
        if location is not None:
            if not isinstance(location, str) or not _LAT_LON_RE.match(location.strip()):
                raise HostCheckError(f"Invalid location (expected LAT,LON): {location!r}")
            clean_loc = location.strip()
            lat_s, lon_s = clean_loc.split(",", 1)
            lat_v, lon_v = float(lat_s), float(lon_s)
            if not (-90.0 <= lat_v <= 90.0 and -180.0 <= lon_v <= 180.0):
                raise HostCheckError(
                    f"GPS coordinates out of range (lat -90..90, lon -180..180): {location!r}"
                )
            args.append(f"--location={clean_loc}")
        for grant in grants:
            if not isinstance(grant, str) or "=" not in grant:
                raise HostCheckError(f"Invalid --grant {grant!r}; expected SERVICE=BUNDLEID")
            svc, bid = grant.split("=", 1)
            if svc not in _VALID_PRIVACY_SERVICES:
                valid = ", ".join(sorted(_VALID_PRIVACY_SERVICES))
                raise HostCheckError(f"Invalid privacy service {svc!r}; expected one of: {valid}")
            _validate_bundle_id(bid)
            args.extend(["--grant", f"{svc}={bid}"])
        if keychain_reset:
            args.append("--keychain-reset")
        if restart:
            args.append("--restart")
        args.append("--json")
        return self._run_json(args, label="env", timeout=timeout)

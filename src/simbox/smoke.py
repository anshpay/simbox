from __future__ import annotations

import contextlib
import errno
import itertools
import math
import os
import plistlib
import struct
import tempfile
import time
import xml.parsers.expat
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

from simbox._png import ADAM7_PASSES, ParsedPng, parse_and_validate_png_file
from simbox.core.fs import (
    fsync_dir,
    read_bounded_regular_bytes,
)
from simbox.core.validate import has_control_chars, validate_vm_name
from simbox.errors import IphoneBridgeError, SimboxError
from simbox.iphone import (
    MAX_GUEST_TIMEOUT_SECS,
    IphoneBridge,
    SimulatorDevice,
    resolve_simulator_device,
    validate_bundle_id,
    validate_display_selector,
    validate_open_url,
)
from simbox.paths import SimboxPaths

_MAX_GUEST_TIMEOUT_SECS = MAX_GUEST_TIMEOUT_SECS
_fsync_dir = fsync_dir
_has_control_chars = has_control_chars

_ADAM7_PASSES = ADAM7_PASSES
_MAX_UNIQUE_COLOR_WITNESSES = 256
_MAX_INFO_PLIST_BYTES = 1024 * 1024  # 1 MiB cap for app Info.plist
_DEFAULT_SMOKE_URL = "https://example.com"
_DEFAULT_SETTLE_SECONDS = 2.0
_MAX_SETTLE_SECONDS = 60.0
_BLANK_FRAME_RETRIES = 2
_BLANK_FRAME_RETRY_DELAY = 1.5


def _validate_local_path(path: Path | str, label: str) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw or has_control_chars(raw):
        raise IphoneBridgeError(f"Invalid {label} path: {raw!r}")
    return Path(raw)


def _expand_local_path(path: Path | str, label: str) -> Path:
    raw = _validate_local_path(path, label)
    try:
        return raw.expanduser()
    except (RuntimeError, OSError) as exc:
        raise IphoneBridgeError(f"Failed to expand {label} path {raw}: {exc}") from exc


def _read_bounded_plist_file(path: Path) -> bytes:
    try:
        return read_bounded_regular_bytes(path, _MAX_INFO_PLIST_BYTES)
    except OSError as exc:
        message = f"Failed to open app Info.plist at {path}: {exc}"
        if exc.errno == errno.EINVAL:
            message = f"App Info.plist is not a regular file: {path}"
        elif exc.errno == errno.EFBIG:
            message = f"App Info.plist exceeds {_MAX_INFO_PLIST_BYTES} bytes: {path}"
        raise IphoneBridgeError(
            message, hint="Pass --bundle-id <BUNDLE_ID> explicitly to launch the app."
        ) from exc


def _resolve_app_bundle_id(app_bundle: Path) -> str:
    """Resolve and validate CFBundleIdentifier from an app bundle's Info.plist."""
    try:
        if not app_bundle.exists() or not app_bundle.is_dir():
            raise IphoneBridgeError(
                f"App bundle directory not found: {app_bundle}",
                hint="Pass an unpacked .app bundle directory or pass --bundle-id explicitly.",
            )
        resolved_app = app_bundle.resolve()
    except IphoneBridgeError:
        raise
    except OSError as exc:
        raise IphoneBridgeError(
            f"Failed to inspect app bundle {app_bundle}: {exc}",
            hint="Pass an unpacked .app bundle directory or pass --bundle-id explicitly.",
        ) from exc

    candidates = [resolved_app / "Info.plist", resolved_app / "Contents" / "Info.plist"]
    info_plist: Path | None = None
    for candidate in candidates:
        if (
            candidate.parent != resolved_app
            and os.path.lexists(candidate.parent)
            and candidate.parent.is_symlink()
        ):
            raise IphoneBridgeError(
                f"Unsafe symlink at app bundle Contents directory: {candidate.parent}",
                hint="Pass --bundle-id <BUNDLE_ID> explicitly to launch the app.",
            )
        if os.path.lexists(candidate):
            info_plist = candidate
            break

    if info_plist is None:
        raise IphoneBridgeError(
            f"Could not resolve CFBundleIdentifier from {app_bundle} (missing Info.plist)",
            hint="Pass --bundle-id <BUNDLE_ID> explicitly so the installed app can be launched.",
        )

    raw_bytes = _read_bounded_plist_file(info_plist)
    try:
        parsed = plistlib.loads(raw_bytes)
    except (
        plistlib.InvalidFileException,
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        LookupError,
        xml.parsers.expat.ExpatError,
    ) as exc:
        raise IphoneBridgeError(
            f"Failed to parse app Info.plist {info_plist}: {exc}",
            hint="Pass --bundle-id <BUNDLE_ID> explicitly so the installed app can be launched.",
        ) from exc

    if not isinstance(parsed, dict):
        raise IphoneBridgeError(
            f"Invalid non-dict app Info.plist: {info_plist}",
            hint="Pass --bundle-id <BUNDLE_ID> explicitly so the installed app can be launched.",
        )

    raw_bid = parsed.get("CFBundleIdentifier")
    if not isinstance(raw_bid, str) or not raw_bid.strip():
        raise IphoneBridgeError(
            f"App Info.plist {info_plist} does not define a valid CFBundleIdentifier",
            hint="Pass --bundle-id <BUNDLE_ID> explicitly so the installed app can be launched.",
        )
    return validate_bundle_id(raw_bid)


class SmokeStepRecord(TypedDict):
    """Structured record for a single step in a Virtual iPhone smoke test."""

    step: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class SmokeTestResult:
    """Structured result of an end-to-end Virtual iPhone Simulator smoke test."""

    vm_name: str
    device_udid: str | None
    device_name: str | None
    runtime: str | None
    url_opened: str | None
    screenshot_path: Path | None
    screenshot_bytes: int
    non_blank: bool
    elapsed_seconds: float
    steps: list[SmokeStepRecord]
    passed: bool
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.passed,
            "vm_name": self.vm_name,
            "device_udid": self.device_udid,
            "device_name": self.device_name,
            "runtime": self.runtime,
            "url_opened": self.url_opened,
            "screenshot_path": str(self.screenshot_path) if self.screenshot_path else None,
            "screenshot_bytes": self.screenshot_bytes,
            "non_blank": self.non_blank,
            "elapsed_seconds": self.elapsed_seconds,
            "steps": [dict(step) for step in self.steps],
            "passed": self.passed,
            "error": self.error,
        }


def _unfilter_scanline(
    filter_type: int,
    raw: bytes,
    prev: bytes,
    bpp: int,
    zero_row: bytes,
    *,
    zero_tail: bytes | None = None,
    prev_uniform_px: bytes | None = None,
    swar_masks: tuple[int, int] | None = None,
) -> bytes:
    if filter_type == 0:
        return raw

    length = len(raw)
    if filter_type == 4 and raw == zero_row:
        return prev
    # With no preceding row, Paeth predicts the left byte just like Sub.
    if filter_type == 1 or (filter_type == 4 and prev == zero_row):
        if length <= bpp:
            return raw
        zt = zero_tail if zero_tail is not None else b"\x00" * (length - bpp)
        if length % bpp == 0 and raw[bpp:] == zt:
            return raw[:bpp] * (length // bpp)
        out = bytearray(raw)
        for i in range(bpp, length):
            out[i] = (out[i] + out[i - bpp]) & 0xFF
        return bytes(out)

    if filter_type == 2:  # Up
        if raw == zero_row:
            return prev
        if prev == zero_row:
            return raw
        if swar_masks is not None:
            mask7f, mask80 = swar_masks
        else:
            mask7f = int.from_bytes(b"\x7f" * length, "little")
            mask80 = int.from_bytes(b"\x80" * length, "little")
        a = int.from_bytes(raw, "little")
        b = int.from_bytes(prev, "little")
        return (((a & mask7f) + (b & mask7f)) ^ ((a ^ b) & mask80)).to_bytes(length, "little")

    if filter_type == 3:  # Average
        if raw == zero_row and prev == zero_row:
            return zero_row
        if prev_uniform_px is not None and length > bpp and length % bpp == 0:
            zt = zero_tail if zero_tail is not None else b"\x00" * (length - bpp)
            if (
                raw[bpp:] == zt
                and bytes((raw[i] + (prev[i] >> 1)) & 0xFF for i in range(bpp)) == prev_uniform_px
            ):
                return prev
        out = bytearray(length)
        limit = min(bpp, length)
        for i in range(limit):
            out[i] = (raw[i] + (prev[i] >> 1)) & 0xFF
        for i in range(bpp, length):
            out[i] = (raw[i] + ((out[i - bpp] + prev[i]) >> 1)) & 0xFF
        return bytes(out)

    if filter_type == 4:  # Paeth
        out = bytearray(length)
        limit = min(bpp, length)
        for i in range(limit):
            out[i] = (raw[i] + prev[i]) & 0xFF
        for i in range(bpp, length):
            left = out[i - bpp]
            up = prev[i]
            up_left = prev[i - bpp]
            p = left + up - up_left
            pa = abs(p - left)
            pb = abs(p - up)
            pc = abs(p - up_left)
            if pa <= pb and pa <= pc:
                pred = left
            elif pb <= pc:
                pred = up
            else:
                pred = up_left
            out[i] = (raw[i] + pred) & 0xFF
        return bytes(out)

    raise ValueError(f"Unsupported PNG filter type {filter_type}")


class _FrameColors:
    def __init__(self, bit_depth: int) -> None:
        self.opaque = 65535 if bit_depth == 16 else 255
        self.early_exit_spread = 8 * 257 if bit_depth == 16 else 8
        self.unique: set[tuple[int, ...]] = set()
        self.indices: set[int] = set()
        self.capped = False
        self.min_color = self.min_alpha = self.opaque
        self.max_color = self.max_alpha = 0

    @property
    def spread(self) -> int:
        return max(0, self.max_color - self.min_color, self.max_alpha - self.min_alpha)

    def enough(self) -> bool:
        return len(self.unique) >= 16 and self.spread >= self.early_exit_spread

    def record(self, pixel: tuple[int, ...]) -> None:
        if len(self.unique) < _MAX_UNIQUE_COLOR_WITNESSES:
            self.unique.add(pixel)
        elif pixel not in self.unique:
            self.capped = True
        *channels, alpha = pixel
        if alpha < self.min_alpha:
            self.min_alpha = alpha
        if alpha > self.max_alpha:
            self.max_alpha = alpha
        if alpha:
            low, high = min(channels), max(channels)
            if low < self.min_color:
                self.min_color = low
            if high > self.max_color:
                self.max_color = high


def _distinct[T](values: Iterable[T]) -> Iterator[T]:
    """Drop most repeats, in order, a small batch at a time: a row can hold millions of pixels."""
    for batch in itertools.batched(values, 1024):
        yield from dict.fromkeys(batch)


def _samples(row: bytes, width: int, depth: int) -> Iterable[int]:
    if depth == 8:
        return row[:width]
    if depth == 16:
        return (sample for (sample,) in struct.iter_unpack(">H", row))
    per_byte = 8 // depth
    mask = (1 << depth) - 1
    return ((row[x // per_byte] >> (8 - depth * (x % per_byte + 1))) & mask for x in range(width))


def _inspect_scanline(row: bytes, *, width: int, png: ParsedPng, colors: _FrameColors) -> None:
    depth = png.bit_depth
    if png.color_type == 3:
        # Every index must be valid, even after enough colors have been seen.
        if png.palette is None:
            raise ValueError("Indexed PNG scanline missing PLTE palette")
        transparency = png.trns_palette or b""
        for idx in set(_samples(row, width, depth)) - colors.indices:
            if idx >= len(png.palette):
                raise ValueError("palette_index_out_of_range")
            alpha = transparency[idx] if idx < len(transparency) else 255
            colors.record((*png.palette[idx], alpha) if alpha else (0, 0, 0, 0))
            colors.indices.add(idx)
        return

    # Below, repeats change nothing, so most are dropped first.
    seen = colors.unique
    if png.color_type == 0:
        scale = 255 // ((1 << depth) - 1) if depth < 8 else 1
        for sample in _distinct(_samples(row, width, depth)):
            gray = (0, 0) if sample == png.trns_gray else (sample * scale, colors.opaque)
            if gray in seen:
                continue
            colors.record(gray)
            if colors.enough():
                break
        return

    fmt = ">" + ("H" if depth == 16 else "B") * png.channels
    transparent = (0, 0) if png.color_type == 4 else (0, 0, 0, 0)
    rgb = png.color_type == 2
    for pixel in _distinct(struct.iter_unpack(fmt, row)):
        if rgb:
            pixel = transparent if pixel == png.trns_rgb else (*pixel, colors.opaque)
        elif not pixel[-1]:
            pixel = transparent
        if pixel in seen:
            continue
        colors.record(pixel)
        if colors.enough():
            break


def is_png_non_blank(png_path: Path) -> tuple[bool, dict[str, Any]]:
    """Validate a PNG and check for variation in visible channels or alpha."""
    try:
        clean_path = _expand_local_path(png_path, "png_path")
    except IphoneBridgeError as exc:
        return False, {"reason": str(exc)}

    parsed, parse_err = parse_and_validate_png_file(clean_path)
    if parsed is None:
        return False, parse_err

    bit_depth = parsed.bit_depth
    color_type = parsed.color_type
    channels = parsed.channels
    raw_pixels = parsed.raw_pixels
    meta = dict(parsed.meta)

    bpp = max(1, (channels * bit_depth + 7) // 8)
    colors = _FrameColors(bit_depth)
    cursor = 0

    for pw, ph in parsed.passes:
        if color_type != 3 and colors.enough():
            break
        stride = (pw * channels * bit_depth + 7) // 8
        row_step = 1 + stride
        zero_row = b"\x00" * stride
        zero_tail = b"\x00" * (stride - bpp) if stride > bpp else b""
        zero_alpha_row = b"\x00" * pw if (color_type == 6 and bit_depth == 8) else None
        swar_masks: tuple[int, int] | None = None
        prev_row = zero_row
        prev_uniform_px: bytes | None = (
            b"\x00" * bpp if (bit_depth in (8, 16) and stride == pw * bpp) else None
        )
        prev_inspected_row: bytes | None = None

        for _row_idx in range(ph):
            if color_type != 3 and colors.enough():
                break

            filter_type = raw_pixels[cursor]
            row_raw = raw_pixels[cursor + 1 : cursor + row_step]
            cursor += row_step

            if filter_type not in (0, 1, 2, 3, 4):
                return False, {**meta, "reason": f"Unsupported PNG filter type {filter_type}"}

            if (
                filter_type == 2
                and swar_masks is None
                and row_raw != zero_row
                and prev_row != zero_row
            ):
                swar_masks = (
                    int.from_bytes(b"\x7f" * stride, "little"),
                    int.from_bytes(b"\x80" * stride, "little"),
                )

            try:
                cur_row = _unfilter_scanline(
                    filter_type,
                    row_raw,
                    prev_row,
                    bpp,
                    zero_row,
                    zero_tail=zero_tail,
                    prev_uniform_px=prev_uniform_px,
                    swar_masks=swar_masks,
                )
                prev_row = cur_row
                if cur_row == prev_inspected_row:
                    continue
                prev_inspected_row = cur_row
                prev_uniform_px = None
                if bit_depth in (8, 16) and stride == pw * bpp:
                    first_px = cur_row[:bpp]
                    if pw == 1 or cur_row == first_px * pw:
                        prev_uniform_px = first_px
                if prev_uniform_px is not None:
                    _inspect_scanline(prev_uniform_px, width=1, png=parsed, colors=colors)
                elif zero_alpha_row is not None and cur_row[3::4] == zero_alpha_row:
                    colors.record((0, 0, 0, 0))
                else:
                    _inspect_scanline(cur_row, width=pw, png=parsed, colors=colors)
            except ValueError as exc:
                return False, {**meta, "reason": str(exc)}

    meta["unique_pixels"] = len(colors.unique)
    meta["channel_spread"] = colors.spread
    if colors.capped:
        meta["unique_colors_capped"] = True
    if len(colors.unique) < 2 or colors.spread == 0:
        return False, {**meta, "reason": "blank_uniform_frame"}
    return True, meta


def _select_simulator_device(
    devices: list[SimulatorDevice],
    requested: str | None,
) -> SimulatorDevice:
    return resolve_simulator_device(devices, requested, prefer_booted=False)


def _sleep(seconds: float) -> None:
    """Sleep helper isolated for deterministic monkeypatching in tests."""
    time.sleep(seconds)


def _validate_settle_seconds(value: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or (isinstance(value, float) and not math.isfinite(value))
        or value < 0.0
        or value > _MAX_SETTLE_SECONDS
    ):
        raise IphoneBridgeError(
            f"settle_seconds must be a finite number between 0 and {_MAX_SETTLE_SECONDS:g}, "
            f"got {value!r}",
            hint=f"Pass --settle with a value between 0 and {_MAX_SETTLE_SECONDS:g} seconds.",
        )
    result = float(value)
    return 0.0 if result == 0.0 else result


def _validate_optional_positive_timeout(value: float | None, label: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IphoneBridgeError(f"{label} must be a finite number > 0, got {value!r}")
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise IphoneBridgeError(f"{label} is too large to represent as a finite float") from exc
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise IphoneBridgeError(f"{label} must be a finite number > 0, got {value!r}")
    if numeric > _MAX_GUEST_TIMEOUT_SECS:
        raise IphoneBridgeError(
            f"{label} must be <= {_MAX_GUEST_TIMEOUT_SECS:g} seconds, got {numeric:g}"
        )
    return numeric


def run_iphone_smoke_test(
    bridge: IphoneBridge,
    vm_name: str,
    *,
    device: str | None = None,
    test_url: str | None = None,
    screenshot_out: Path | None = None,
    app_bundle: Path | None = None,
    bundle_id: str | None = None,
    settle_seconds: float = _DEFAULT_SETTLE_SECONDS,
    display: str | None = None,
    boot_timeout: float | None = None,
    action_timeout: float | None = None,
) -> SmokeTestResult:
    """Run an end-to-end Virtual iPhone Simulator check: env -> boot -> launch/URL -> PNG verify."""
    clean_vm = validate_vm_name(vm_name)
    clean_settle = _validate_settle_seconds(settle_seconds)
    clean_boot_timeout = _validate_optional_positive_timeout(boot_timeout, "boot_timeout")
    clean_action_timeout = _validate_optional_positive_timeout(action_timeout, "action_timeout")
    clean_display: str | None = None
    if display is not None:
        clean_display = validate_display_selector(display)
        if clean_display.lower() == "all":
            raise IphoneBridgeError(
                "smoke-test --display cannot be 'all'",
                hint="Specify a single display selector (e.g. 'cover', 'inner', '1', or '3').",
            )
    if test_url is not None:
        clean_url: str | None = validate_open_url(test_url)
    elif app_bundle is None and bundle_id is None:
        clean_url = _DEFAULT_SMOKE_URL
    else:
        clean_url = None
    clean_bundle_id = validate_bundle_id(bundle_id) if bundle_id is not None else None
    if device is not None and (not isinstance(device, str) or not device.strip()):
        raise IphoneBridgeError("device must be a non-empty simulator name, UDID, or 'booted'")

    final_out = (
        _expand_local_path(screenshot_out, "screenshot_out") if screenshot_out is not None else None
    )
    validated_app = _expand_local_path(app_bundle, "app_bundle") if app_bundle is not None else None

    if validated_app is not None and clean_bundle_id is None and clean_url is None:
        clean_bundle_id = _resolve_app_bundle_id(validated_app)

    started = time.monotonic()
    steps: list[SmokeStepRecord] = []
    selected: SimulatorDevice | None = None
    url_opened: str | None = None
    saved_path: Path | None = None
    screenshot_bytes = 0
    non_blank = False
    captured_tmp: Path | None = None
    captured_actual: Path | None = None

    def _is_same_path(first: Path, second: Path | None) -> bool:
        if second is None:
            return False
        try:
            return os.path.samefile(first, second)
        except OSError:
            try:
                return first.resolve() == second.resolve()
            except OSError:
                return first == second

    def _cleanup_unverified_capture() -> None:
        nonlocal captured_tmp, captured_actual
        for path_to_remove in (captured_tmp, captured_actual):
            if path_to_remove is not None and not _is_same_path(path_to_remove, saved_path):
                with contextlib.suppress(OSError):
                    path_to_remove.unlink(missing_ok=True)
        captured_tmp = None
        captured_actual = None

    def _ok(detail: str, *, step: str | None = None) -> None:
        steps.append({"step": step or current_step, "ok": True, "detail": detail})

    def _finish(error: str | None = None) -> SmokeTestResult:
        if error is not None:
            _cleanup_unverified_capture()
            steps.append({"step": current_step, "ok": False, "detail": error})
        return SmokeTestResult(
            vm_name=clean_vm,
            device_udid=selected.udid if selected else None,
            device_name=selected.name if selected else None,
            runtime=selected.runtime if selected else None,
            url_opened=url_opened,
            screenshot_path=saved_path,
            screenshot_bytes=screenshot_bytes,
            non_blank=non_blank,
            elapsed_seconds=round(max(0.0, time.monotonic() - started), 3),
            steps=steps,
            passed=error is None,
            error=error,
        )

    current_step = "check_environment"
    try:
        prefetched_devices: list[SimulatorDevice] | None = None
        if type(bridge) is IphoneBridge:
            env, prefetched_devices = bridge.probe_environment_and_devices()
        else:
            env = bridge.check_environment()
        if not env.simctl_available:
            return _finish(
                "xcrun simctl is unavailable in guest (install Xcode and iOS Simulator runtime)",
            )
        _ok(
            f"macOS {env.macos_version or '?'} ({env.arch or '?'}), "
            f"{env.xcode_version or 'Xcode'}, {len(env.runtimes)} runtime(s)"
        )

        current_step = "list_devices"
        devices = prefetched_devices if prefetched_devices is not None else bridge.list_devices()
        selected = _select_simulator_device(devices, device)
        _ok(f"Selected {selected.name} ({selected.udid}, state={selected.state})")

        boot_kwargs: dict[str, Any] = (
            {"timeout": clean_boot_timeout} if clean_boot_timeout is not None else {}
        )
        action_kwargs: dict[str, Any] = (
            {"timeout": clean_action_timeout} if clean_action_timeout is not None else {}
        )

        state_lower = selected.state.lower()
        if state_lower not in ("booted", "booting"):
            current_step = "boot"
            _ok(bridge.boot(selected.udid, **boot_kwargs))
        current_step = "bootstatus"
        _ok(bridge.wait_booted(selected.udid, **boot_kwargs))

        if validated_app is not None:
            current_step = "install_app"
            _ok(bridge.install_app(selected.udid, validated_app, **action_kwargs))

        if clean_bundle_id is not None:
            current_step = "launch_app"
            _ok(bridge.launch_app(selected.udid, clean_bundle_id, **action_kwargs))

        if clean_url is not None:
            current_step = "open_url"
            open_msg = bridge.open_url(selected.udid, clean_url, **action_kwargs)
            url_opened = clean_url
            _ok(open_msg)

        if (clean_bundle_id is not None or clean_url is not None) and clean_settle > 0.0:
            current_step = "settle"
            _sleep(clean_settle)

        raw_capture_dir = final_out.parent if final_out is not None else SimboxPaths().logs_dir
        raw_capture_dir.mkdir(parents=True, exist_ok=True)
        capture_dir = raw_capture_dir.resolve()
        tmp_prefix = ".simbox-smoke-" if final_out is not None else f"smoke-{clean_vm}-"

        max_capture_attempts = (1 + _BLANK_FRAME_RETRIES) if clean_settle > 0.0 else 1
        png_meta: dict[str, Any] = {}
        attempt = 0
        if clean_display is not None:
            action_kwargs = {"display": clean_display, **action_kwargs}

        for attempt in range(1, max_capture_attempts + 1):
            current_step = "screenshot"
            fd, tmp_name = tempfile.mkstemp(prefix=tmp_prefix, suffix=".png", dir=str(capture_dir))
            os.close(fd)
            captured_tmp = Path(tmp_name)

            captured_actual = bridge.screenshot(selected.udid, captured_tmp, **action_kwargs)
            try:
                screenshot_bytes = int(captured_actual.stat().st_size)
            except OSError:
                screenshot_bytes = 0

            current_step = "verify_png"
            non_blank, png_meta = is_png_non_blank(captured_actual)
            reason = None if non_blank else str(png_meta.get("reason", "blank_frame"))
            if reason != "blank_uniform_frame" or attempt == max_capture_attempts:
                break
            _cleanup_unverified_capture()
            _sleep(_BLANK_FRAME_RETRY_DELAY)

        if captured_actual is None or captured_tmp is None:
            raise IphoneBridgeError("Screenshot capture finished without producing a PNG artifact")
        attempt_note = f" (attempt {attempt})" if attempt > 1 else ""
        _ok(f"Captured {screenshot_bytes} bytes{attempt_note}", step="screenshot")
        if reason is not None:
            return _finish(f"Simulator screenshot failed non-blank validation ({reason})")

        if final_out is not None:
            os.replace(captured_actual, final_out)
            _fsync_dir(final_out.parent)
            saved_path = final_out
            keep_tmp = _is_same_path(captured_tmp, captured_actual)
        else:
            saved_path = captured_actual
            keep_tmp = False
        if not keep_tmp and not _is_same_path(captured_tmp, saved_path):
            with contextlib.suppress(OSError):
                captured_tmp.unlink(missing_ok=True)
        captured_tmp = None
        captured_actual = None

        _ok(f"{png_meta.get('width')}x{png_meta.get('height')} PNG verified non-blank")
    except (SimboxError, OSError) as exc:
        msg = exc.message if isinstance(exc, SimboxError) else str(exc)
        return _finish(msg)
    except BaseException:
        _cleanup_unverified_capture()
        raise

    return _finish()

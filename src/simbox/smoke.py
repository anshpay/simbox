from __future__ import annotations

import contextlib
import math
import os
import plistlib
import stat
import struct
import tempfile
import time
import xml.parsers.expat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

from simbox._png import ADAM7_PASSES, parse_and_validate_png_file
from simbox.core.fs import fsync_dir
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
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise IphoneBridgeError(
            f"Failed to open app Info.plist at {path}: {exc}",
            hint="Pass --bundle-id <BUNDLE_ID> explicitly to launch the app.",
        ) from exc
    try:
        fstat = os.fstat(fd)
        if not stat.S_ISREG(fstat.st_mode):
            raise IphoneBridgeError(
                f"App Info.plist is not a regular file: {path}",
                hint="Pass --bundle-id <BUNDLE_ID> explicitly to launch the app.",
            )
        if int(fstat.st_size) > _MAX_INFO_PLIST_BYTES:
            raise IphoneBridgeError(
                f"App Info.plist exceeds {_MAX_INFO_PLIST_BYTES} bytes: {path}",
                hint="Pass --bundle-id <BUNDLE_ID> explicitly to launch the app.",
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(_MAX_INFO_PLIST_BYTES + 1)
        if len(data) > _MAX_INFO_PLIST_BYTES:
            raise IphoneBridgeError(
                f"App Info.plist exceeds {_MAX_INFO_PLIST_BYTES} bytes: {path}",
                hint="Pass --bundle-id <BUNDLE_ID> explicitly to launch the app.",
            )
        return data
    except IphoneBridgeError:
        raise
    except OSError as exc:
        raise IphoneBridgeError(
            f"Failed to read app Info.plist at {path}: {exc}",
            hint="Pass --bundle-id <BUNDLE_ID> explicitly to launch the app.",
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)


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
    if filter_type == 1:  # Sub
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
        if raw == zero_row:
            return prev
        if prev == zero_row:
            if length <= bpp:
                return raw
            zt = zero_tail if zero_tail is not None else b"\x00" * (length - bpp)
            if length % bpp == 0 and raw[bpp:] == zt:
                return raw[:bpp] * (length // bpp)
            out = bytearray(raw)
            for i in range(bpp, length):
                out[i] = (out[i] + out[i - bpp]) & 0xFF
            return bytes(out)
        out = bytearray(length)
        limit = min(bpp, length)
        for i in range(limit):
            out[i] = (raw[i] + prev[i]) & 0xFF
        for i in range(bpp, length):
            left = out[i - bpp]
            up = prev[i]
            up_left = prev[i - bpp]
            p = left + up - up_left
            pa = p - left
            if pa < 0:
                pa = -pa
            pb = p - up
            if pb < 0:
                pb = -pb
            pc = p - up_left
            if pc < 0:
                pc = -pc
            if pa <= pb and pa <= pc:
                pred = left
            elif pb <= pc:
                pred = up
            else:
                pred = up_left
            out[i] = (raw[i] + pred) & 0xFF
        return bytes(out)

    raise ValueError(f"Unsupported PNG filter type {filter_type}")


def _inspect_scanline(  # noqa: C901
    cur_row: bytes,
    *,
    width: int,
    color_type: int,
    bit_depth: int,
    bpp: int,
    palette: list[tuple[int, int, int]] | None,
    trns_palette: bytes | None,
    trns_gray: int | None,
    trns_rgb: tuple[int, int, int] | None,
    unique_colors: set[tuple[int, ...]],
    unique_colors_capped: bool,
    min_val: int,
    max_val: int,
    min_alpha: int,
    max_alpha: int,
    early_exit_spread: int,
) -> tuple[int, int, int, int, bool]:
    """Decode every pixel in an unfiltered scanline and update unique_colors/min/max bounds."""
    max_sample = 65535 if bit_depth == 16 else 255

    def _record_witness(pixel: tuple[int, ...]) -> bool:
        nonlocal unique_colors_capped
        if pixel not in unique_colors:
            if len(unique_colors) < _MAX_UNIQUE_COLOR_WITNESSES:
                unique_colors.add(pixel)
            else:
                unique_colors_capped = True
        return unique_colors_capped

    def _reached_early_exit() -> bool:
        if len(unique_colors) < 16:
            return False
        spread = max(max(0, max_val - min_val), max(0, max_alpha - min_alpha))
        return spread >= early_exit_spread

    if color_type == 3:
        if palette is None:
            raise ValueError("Indexed PNG scanline missing PLTE palette")
        pal_len = len(palette)
        trns_len = len(trns_palette) if trns_palette is not None else 0
        if bit_depth == 8:
            row_slice = cur_row[:width]
            if row_slice:
                unique_idxs = set(row_slice)
                if max(unique_idxs) >= pal_len:
                    raise ValueError("palette_index_out_of_range")
                for idx in unique_idxs:
                    alpha = (
                        trns_palette[idx] if trns_palette is not None and idx < trns_len else 255
                    )
                    if alpha == 0:
                        _record_witness((0, 0, 0, 0))
                        if min_alpha > 0:
                            min_alpha = 0
                        if max_alpha < 0:
                            max_alpha = 0
                    else:
                        r, g, b = palette[idx]
                        _record_witness((r, g, b, alpha))
                        min_val = min(min_val, r, g, b)
                        max_val = max(max_val, r, g, b)
                        if alpha < min_alpha:
                            min_alpha = alpha
                        if alpha > max_alpha:
                            max_alpha = alpha
        else:
            ppb = 8 // bit_depth
            mask = (1 << bit_depth) - 1
            for x in range(width):
                byte_val = cur_row[x // ppb]
                shift = 8 - bit_depth * ((x % ppb) + 1)
                idx = (byte_val >> shift) & mask
                if idx >= pal_len:
                    raise ValueError("palette_index_out_of_range")
                alpha = trns_palette[idx] if trns_palette is not None and idx < trns_len else 255
                if alpha == 0:
                    _record_witness((0, 0, 0, 0))
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    r, g, b = palette[idx]
                    _record_witness((r, g, b, alpha))
                    min_val = min(min_val, r, g, b)
                    max_val = max(max_val, r, g, b)
                    min_alpha = min(min_alpha, alpha)
                    max_alpha = max(max_alpha, alpha)
        return min_val, max_val, min_alpha, max_alpha, unique_colors_capped

    if color_type == 0:
        if bit_depth < 8:
            ppb = 8 // bit_depth
            mask = (1 << bit_depth) - 1
            for x in range(width):
                byte_val = cur_row[x // ppb]
                shift = 8 - bit_depth * ((x % ppb) + 1)
                sample = (byte_val >> shift) & mask
                if trns_gray is not None and sample == trns_gray:
                    pixel_g = (0, 0)
                    if pixel_g in unique_colors:
                        continue
                    _record_witness(pixel_g)
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    scaled = (sample * 255) // mask
                    pixel_g = (scaled, 255)
                    if pixel_g in unique_colors:
                        continue
                    _record_witness(pixel_g)
                    min_val = min(min_val, scaled)
                    max_val = max(max_val, scaled)
                    min_alpha = min(min_alpha, 255)
                    max_alpha = max(max_alpha, 255)
                if _reached_early_exit():
                    break
        elif bit_depth == 8:
            for sample in cur_row[:width]:
                if trns_gray is not None and sample == trns_gray:
                    pixel_g = (0, 0)
                    if pixel_g in unique_colors:
                        continue
                    _record_witness(pixel_g)
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    pixel_g = (sample, 255)
                    if pixel_g in unique_colors:
                        continue
                    _record_witness(pixel_g)
                    if sample < min_val:
                        min_val = sample
                    if sample > max_val:
                        max_val = sample
                    if min_alpha > 255:
                        min_alpha = 255
                    if max_alpha < 255:
                        max_alpha = 255
                if _reached_early_exit():
                    break
        else:  # 16-bit grayscale (preserve full 16-bit precision)
            for (v16,) in struct.iter_unpack(">H", cur_row[: width * 2]):
                if trns_gray is not None and v16 == trns_gray:
                    pixel_g = (0, 0)
                    if pixel_g in unique_colors:
                        continue
                    _record_witness(pixel_g)
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    pixel_g = (v16, max_sample)
                    if pixel_g in unique_colors:
                        continue
                    _record_witness(pixel_g)
                    if v16 < min_val:
                        min_val = v16
                    if v16 > max_val:
                        max_val = v16
                    if max_sample < min_alpha:
                        min_alpha = max_sample
                    if max_sample > max_alpha:
                        max_alpha = max_sample
                if _reached_early_exit():
                    break
        return min_val, max_val, min_alpha, max_alpha, unique_colors_capped

    if color_type == 4:
        if bit_depth == 8:
            for g, a in struct.iter_unpack("BB", cur_row[: width * 2]):
                if a == 0:
                    pixel_ga = (0, 0)
                    if pixel_ga in unique_colors:
                        continue
                    _record_witness(pixel_ga)
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    pixel_ga = (g, a)
                    if pixel_ga in unique_colors:
                        continue
                    _record_witness(pixel_ga)
                    if g < min_val:
                        min_val = g
                    if g > max_val:
                        max_val = g
                    if a < min_alpha:
                        min_alpha = a
                    if a > max_alpha:
                        max_alpha = a
                if _reached_early_exit():
                    break
        else:  # 16-bit grayscale + alpha (preserve full 16-bit precision)
            for g, a in struct.iter_unpack(">HH", cur_row[: width * 4]):
                if a == 0:
                    pixel_ga = (0, 0)
                    if pixel_ga in unique_colors:
                        continue
                    _record_witness(pixel_ga)
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    pixel_ga = (g, a)
                    if pixel_ga in unique_colors:
                        continue
                    _record_witness(pixel_ga)
                    if g < min_val:
                        min_val = g
                    if g > max_val:
                        max_val = g
                    if a < min_alpha:
                        min_alpha = a
                    if a > max_alpha:
                        max_alpha = a
                if _reached_early_exit():
                    break
        return min_val, max_val, min_alpha, max_alpha, unique_colors_capped

    # color_type in (2, 6): RGB or RGBA
    has_alpha = color_type == 6
    if bit_depth == 8:
        if has_alpha:
            for r, g, b, a in struct.iter_unpack("BBBB", cur_row[: width * 4]):
                if a == 0:
                    pixel_rgba = (0, 0, 0, 0)
                    if pixel_rgba in unique_colors:
                        continue
                    _record_witness(pixel_rgba)
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    pixel_rgba = (r, g, b, a)
                    if pixel_rgba in unique_colors:
                        continue
                    _record_witness(pixel_rgba)
                    min_val = min(min_val, r, g, b)
                    max_val = max(max_val, r, g, b)
                    if a < min_alpha:
                        min_alpha = a
                    if a > max_alpha:
                        max_alpha = a
                if _reached_early_exit():
                    break
        else:
            for r, g, b in struct.iter_unpack("BBB", cur_row[: width * 3]):
                if trns_rgb is not None and (r, g, b) == trns_rgb:
                    pixel_rgba = (0, 0, 0, 0)
                    if pixel_rgba in unique_colors:
                        continue
                    _record_witness(pixel_rgba)
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    pixel_rgba = (r, g, b, 255)
                    if pixel_rgba in unique_colors:
                        continue
                    _record_witness(pixel_rgba)
                    min_val = min(min_val, r, g, b)
                    max_val = max(max_val, r, g, b)
                    if min_alpha > 255:
                        min_alpha = 255
                    if max_alpha < 255:
                        max_alpha = 255
                if _reached_early_exit():
                    break
    else:  # 16-bit RGB / RGBA (preserve full 16-bit precision)
        if has_alpha:
            for r, g, b, a in struct.iter_unpack(">HHHH", cur_row[: width * 8]):
                if a == 0:
                    pixel_rgba = (0, 0, 0, 0)
                    if pixel_rgba in unique_colors:
                        continue
                    _record_witness(pixel_rgba)
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    pixel_rgba = (r, g, b, a)
                    if pixel_rgba in unique_colors:
                        continue
                    _record_witness(pixel_rgba)
                    min_val = min(min_val, r, g, b)
                    max_val = max(max_val, r, g, b)
                    if a < min_alpha:
                        min_alpha = a
                    if a > max_alpha:
                        max_alpha = a
                if _reached_early_exit():
                    break
        else:
            for r, g, b in struct.iter_unpack(">HHH", cur_row[: width * 6]):
                if trns_rgb is not None and (r, g, b) == trns_rgb:
                    pixel_rgba = (0, 0, 0, 0)
                    if pixel_rgba in unique_colors:
                        continue
                    _record_witness(pixel_rgba)
                    min_alpha = min(min_alpha, 0)
                    max_alpha = max(max_alpha, 0)
                else:
                    pixel_rgba = (r, g, b, max_sample)
                    if pixel_rgba in unique_colors:
                        continue
                    _record_witness(pixel_rgba)
                    min_val = min(min_val, r, g, b)
                    max_val = max(max_val, r, g, b)
                    if max_sample < min_alpha:
                        min_alpha = max_sample
                    if max_sample > max_alpha:
                        max_alpha = max_sample
                if _reached_early_exit():
                    break
    return min_val, max_val, min_alpha, max_alpha, unique_colors_capped


def is_png_non_blank(png_path: Path) -> tuple[bool, dict[str, Any]]:
    """Validate a PNG file per RFC 2083 with stdlib struct+zlib and verify non-blank content."""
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
    palette = parsed.palette
    trns_palette = parsed.trns_palette
    trns_gray = parsed.trns_gray
    trns_rgb = parsed.trns_rgb
    passes = parsed.passes
    raw_pixels = parsed.raw_pixels
    meta = dict(parsed.meta)

    bpp = max(1, (channels * bit_depth + 7) // 8)
    max_sample = 65535 if bit_depth == 16 else 255
    early_exit_spread = 8 * 257 if bit_depth == 16 else 8
    unique_colors: set[tuple[int, ...]] = set()
    unique_colors_capped = False
    min_val = max_sample
    max_val = 0
    min_alpha = max_sample
    max_alpha = 0
    cursor = 0
    early_exited = False

    for pw, ph in passes:
        stride = (pw * channels * bit_depth + 7) // 8
        row_step = 1 + stride
        pass_end = cursor + ph * row_step

        if early_exited:
            cursor = pass_end
            continue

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
            if color_type != 3 and len(unique_colors) >= 16:
                cur_spread = max(max(0, max_val - min_val), max(0, max_alpha - min_alpha))
                if cur_spread >= early_exit_spread:
                    early_exited = True
                    cursor = pass_end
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
            except ValueError as exc:
                return False, {**meta, "reason": str(exc)}
            prev_row = cur_row

            if cur_row == prev_inspected_row:
                continue

            if bit_depth in (8, 16) and stride == pw * bpp:
                first_px = cur_row[:bpp]
                if pw == 1 or cur_row == first_px * pw:
                    prev_uniform_px = first_px
                    inspect_row = first_px
                    inspect_width = 1
                else:
                    prev_uniform_px = None
                    inspect_row = cur_row
                    inspect_width = pw
            else:
                prev_uniform_px = None
                inspect_row = cur_row
                inspect_width = pw

            if inspect_width > 1 and zero_alpha_row is not None and cur_row[3::4] == zero_alpha_row:
                trans_px = (0, 0, 0, 0)
                if trans_px not in unique_colors:
                    if len(unique_colors) < _MAX_UNIQUE_COLOR_WITNESSES:
                        unique_colors.add(trans_px)
                    else:
                        unique_colors_capped = True
                if min_alpha > 0:
                    min_alpha = 0
                if max_alpha < 0:
                    max_alpha = 0
                prev_inspected_row = cur_row
                continue

            try:
                min_val, max_val, min_alpha, max_alpha, unique_colors_capped = _inspect_scanline(
                    inspect_row,
                    width=inspect_width,
                    color_type=color_type,
                    bit_depth=bit_depth,
                    bpp=bpp,
                    palette=palette,
                    trns_palette=trns_palette,
                    trns_gray=trns_gray,
                    trns_rgb=trns_rgb,
                    unique_colors=unique_colors,
                    unique_colors_capped=unique_colors_capped,
                    min_val=min_val,
                    max_val=max_val,
                    min_alpha=min_alpha,
                    max_alpha=max_alpha,
                    early_exit_spread=early_exit_spread,
                )
            except ValueError as exc:
                return False, {**meta, "reason": str(exc)}

            prev_inspected_row = cur_row

    spread = max(max(0, max_val - min_val), max(0, max_alpha - min_alpha))
    meta["unique_pixels"] = len(unique_colors)
    meta["channel_spread"] = spread
    if unique_colors_capped:
        meta["unique_colors_capped"] = True
    if len(unique_colors) < 2 or spread == 0:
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

    def _fail(step_name: str, message: str) -> SmokeTestResult:
        _cleanup_unverified_capture()
        steps.append({"step": step_name, "ok": False, "detail": message})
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
            passed=False,
            error=message,
        )

    current_step = "check_environment"
    try:
        prefetched_devices: list[SimulatorDevice] | None = None
        if type(bridge) is IphoneBridge:
            env, prefetched_devices = bridge.probe_environment_and_devices()
        else:
            env = bridge.check_environment()
        if not env.simctl_available:
            return _fail(
                "check_environment",
                "xcrun simctl is unavailable in guest (install Xcode and iOS Simulator runtime)",
            )
        steps.append(
            {
                "step": "check_environment",
                "ok": True,
                "detail": (
                    f"macOS {env.macos_version or '?'} ({env.arch or '?'}), "
                    f"{env.xcode_version or 'Xcode'}, {len(env.runtimes)} runtime(s)"
                ),
            }
        )

        current_step = "list_devices"
        devices = prefetched_devices if prefetched_devices is not None else bridge.list_devices()
        selected = _select_simulator_device(devices, device)
        steps.append(
            {
                "step": "list_devices",
                "ok": True,
                "detail": f"Selected {selected.name} ({selected.udid}, state={selected.state})",
            }
        )

        boot_kwargs: dict[str, Any] = (
            {"timeout": clean_boot_timeout} if clean_boot_timeout is not None else {}
        )
        action_kwargs: dict[str, Any] = (
            {"timeout": clean_action_timeout} if clean_action_timeout is not None else {}
        )

        state_lower = selected.state.lower()
        if state_lower not in ("booted", "booting"):
            current_step = "boot"
            boot_msg = bridge.boot(selected.udid, **boot_kwargs)
            steps.append({"step": "boot", "ok": True, "detail": boot_msg})
        current_step = "bootstatus"
        status_msg = bridge.wait_booted(selected.udid, **boot_kwargs)
        steps.append({"step": "bootstatus", "ok": True, "detail": status_msg})

        if validated_app is not None:
            current_step = "install_app"
            install_msg = bridge.install_app(selected.udid, validated_app, **action_kwargs)
            steps.append({"step": "install_app", "ok": True, "detail": install_msg})

        launched_or_opened = False
        if clean_bundle_id is not None:
            current_step = "launch_app"
            launch_msg = bridge.launch_app(selected.udid, clean_bundle_id, **action_kwargs)
            steps.append({"step": "launch_app", "ok": True, "detail": launch_msg})
            launched_or_opened = True

        if clean_url is not None:
            current_step = "open_url"
            open_msg = bridge.open_url(selected.udid, clean_url, **action_kwargs)
            url_opened = clean_url
            steps.append({"step": "open_url", "ok": True, "detail": open_msg})
            launched_or_opened = True

        if launched_or_opened and clean_settle > 0.0:
            current_step = "settle"
            _sleep(clean_settle)

        raw_capture_dir = final_out.parent if final_out is not None else SimboxPaths().logs_dir
        raw_capture_dir.mkdir(parents=True, exist_ok=True)
        capture_dir = raw_capture_dir.resolve()
        tmp_prefix = ".simbox-smoke-" if final_out is not None else f"smoke-{clean_vm}-"

        max_capture_attempts = (1 + _BLANK_FRAME_RETRIES) if clean_settle > 0.0 else 1
        png_meta: dict[str, Any] = {}
        capture_attempt = 0

        for attempt in range(1, max_capture_attempts + 1):
            capture_attempt = attempt
            current_step = "screenshot"
            fd, tmp_name = tempfile.mkstemp(prefix=tmp_prefix, suffix=".png", dir=str(capture_dir))
            os.close(fd)
            captured_tmp = Path(tmp_name)

            if clean_display is not None:
                captured_actual = bridge.screenshot(
                    selected.udid, captured_tmp, display=clean_display, **action_kwargs
                )
            else:
                captured_actual = bridge.screenshot(selected.udid, captured_tmp, **action_kwargs)
            try:
                screenshot_bytes = int(captured_actual.stat().st_size)
            except OSError:
                screenshot_bytes = 0

            current_step = "verify_png"
            non_blank, png_meta = is_png_non_blank(captured_actual)
            if non_blank:
                break

            reason = str(png_meta.get("reason", "blank_frame"))
            if reason == "blank_uniform_frame" and attempt < max_capture_attempts:
                _cleanup_unverified_capture()
                _sleep(_BLANK_FRAME_RETRY_DELAY)
                continue

            attempt_note = f" (attempt {attempt})" if attempt > 1 else ""
            steps.append(
                {
                    "step": "screenshot",
                    "ok": True,
                    "detail": f"Captured {screenshot_bytes} bytes{attempt_note}",
                }
            )
            return _fail(
                "verify_png",
                f"Simulator screenshot failed non-blank validation ({reason})",
            )

        if captured_actual is None or captured_tmp is None:
            raise IphoneBridgeError("Screenshot capture finished without producing a PNG artifact")
        attempt_note = f" (attempt {capture_attempt})" if capture_attempt > 1 else ""
        steps.append(
            {
                "step": "screenshot",
                "ok": True,
                "detail": f"Captured {screenshot_bytes} bytes{attempt_note}",
            }
        )

        if final_out is not None:
            os.replace(captured_actual, final_out)
            _fsync_dir(final_out.parent)
            saved_path = final_out
            if not _is_same_path(captured_tmp, captured_actual) and not _is_same_path(
                captured_tmp, saved_path
            ):
                with contextlib.suppress(OSError):
                    captured_tmp.unlink(missing_ok=True)
            captured_tmp = None
            captured_actual = None
        else:
            saved_path = captured_actual
            if not _is_same_path(captured_tmp, saved_path):
                with contextlib.suppress(OSError):
                    captured_tmp.unlink(missing_ok=True)
            captured_tmp = None
            captured_actual = None

        steps.append(
            {
                "step": "verify_png",
                "ok": True,
                "detail": (
                    f"{png_meta.get('width')}x{png_meta.get('height')} PNG verified non-blank"
                ),
            }
        )
    except (SimboxError, OSError) as exc:
        msg = exc.message if isinstance(exc, SimboxError) else str(exc)
        return _fail(current_step, msg)
    except BaseException:
        _cleanup_unverified_capture()
        raise

    return SmokeTestResult(
        vm_name=clean_vm,
        device_udid=selected.udid,
        device_name=selected.name,
        runtime=selected.runtime,
        url_opened=url_opened,
        screenshot_path=saved_path,
        screenshot_bytes=screenshot_bytes,
        non_blank=non_blank,
        elapsed_seconds=round(max(0.0, time.monotonic() - started), 3),
        steps=steps,
        passed=True,
        error=None,
    )

from __future__ import annotations

import os
import stat
import struct
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simbox.errors import IphoneBridgeError, SimboxError
from simbox.iphone import (
    IphoneBridge,
    SimulatorDevice,
    validate_bundle_id,
    validate_open_url,
)
from simbox.paths import SimboxPaths
from simbox.vm import validate_vm_name

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_MIN_PNG_BYTES = 67
_MAX_PNG_FILE_BYTES = 100 * 1024 * 1024  # 100 MiB
_MAX_PNG_PIXELS = 64_000_000  # 64 MP cap
_MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024  # 256 MiB cap
_DEFAULT_SMOKE_URL = "https://example.com"

_COLOR_TYPE_CHANNELS: dict[int, int] = {
    0: 1,  # Grayscale
    2: 3,  # RGB
    3: 1,  # Indexed (PLTE)
    4: 2,  # Grayscale + Alpha
    6: 4,  # RGBA
}
_VALID_BIT_DEPTHS: dict[int, frozenset[int]] = {
    0: frozenset({1, 2, 4, 8, 16}),
    2: frozenset({8, 16}),
    3: frozenset({1, 2, 4, 8}),
    4: frozenset({8, 16}),
    6: frozenset({8, 16}),
}
_ADAM7_PASSES: tuple[tuple[int, int, int, int], ...] = (
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_local_path(path: Path | str, label: str) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw or _has_control_chars(raw):
        raise IphoneBridgeError(f"Invalid {label} path: {raw!r}")
    return Path(raw)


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
    steps: list[dict[str, Any]]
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


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter_scanline(
    filter_type: int,
    raw: bytes,
    prev: bytes,
    bpp: int,
    zero_row: bytes,
) -> bytes:
    if filter_type == 0:
        return raw
    if filter_type == 2 and raw == zero_row:
        return prev

    length = len(raw)
    out = bytearray(length)
    if filter_type == 1:  # Sub
        for i in range(length):
            left = out[i - bpp] if i >= bpp else 0
            out[i] = (raw[i] + left) & 0xFF
    elif filter_type == 2:  # Up
        for i in range(length):
            out[i] = (raw[i] + prev[i]) & 0xFF
    elif filter_type == 3:  # Average
        for i in range(length):
            left = out[i - bpp] if i >= bpp else 0
            out[i] = (raw[i] + ((left + prev[i]) >> 1)) & 0xFF
    elif filter_type == 4:  # Paeth
        for i in range(length):
            left = out[i - bpp] if i >= bpp else 0
            up = prev[i]
            up_left = prev[i - bpp] if i >= bpp else 0
            out[i] = (raw[i] + _paeth_predictor(left, up, up_left)) & 0xFF
    else:
        raise ValueError(f"Unsupported PNG filter type {filter_type}")
    return bytes(out)


def _png_pass_dimensions(width: int, height: int, interlace: int) -> list[tuple[int, int]]:
    if interlace == 0:
        return [(width, height)]
    specs: list[tuple[int, int]] = []
    for x0, y0, dx, dy in _ADAM7_PASSES:
        pw = (width - x0 + dx - 1) // dx
        ph = (height - y0 + dy - 1) // dy
        if pw > 0 and ph > 0:
            specs.append((pw, ph))
    return specs


def _read_regular_png_bytes(path: Path) -> tuple[bytes | None, dict[str, Any]]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, {"reason": f"file_unreadable: {exc}"}

    try:
        fstat = os.fstat(fd)
        if not stat.S_ISREG(fstat.st_mode):
            return None, {"reason": "not_regular_file"}
        file_size = int(fstat.st_size)
        if file_size < _MIN_PNG_BYTES:
            return None, {"reason": "file_too_small", "file_size": file_size}
        if file_size > _MAX_PNG_FILE_BYTES:
            return None, {"reason": "file_too_large", "file_size": file_size}

        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(_MAX_PNG_FILE_BYTES + 1)
    except OSError as exc:
        return None, {"reason": f"read_error: {exc}"}
    finally:
        if fd >= 0:
            os.close(fd)

    if len(data) > _MAX_PNG_FILE_BYTES:
        return None, {"reason": "file_too_large", "file_size": len(data)}
    if len(data) < _MIN_PNG_BYTES:
        return None, {"reason": "file_too_small", "file_size": len(data)}
    return data, {}


def _inspect_scanline(
    cur_row: bytes,
    *,
    width: int,
    color_type: int,
    bit_depth: int,
    bpp: int,
    palette: list[tuple[int, int, int]] | None,
    unique_colors: set[tuple[int, ...]],
    min_val: int,
    max_val: int,
) -> tuple[int, int]:
    """Decode every pixel in an unfiltered scanline and update unique_colors/min_val/max_val."""
    if color_type == 3:
        assert palette is not None
        pal_len = len(palette)
        if bit_depth == 8:
            for idx in cur_row[:width]:
                if idx >= pal_len:
                    raise ValueError("palette_index_out_of_range")
                rgb = palette[idx]
                if rgb not in unique_colors:
                    unique_colors.add(rgb)
                    for ch in rgb:
                        min_val = min(min_val, ch)
                        max_val = max(max_val, ch)
        else:
            ppb = 8 // bit_depth
            mask = (1 << bit_depth) - 1
            for x in range(width):
                byte_val = cur_row[x // ppb]
                shift = 8 - bit_depth * ((x % ppb) + 1)
                idx = (byte_val >> shift) & mask
                if idx >= pal_len:
                    raise ValueError("palette_index_out_of_range")
                rgb = palette[idx]
                if rgb not in unique_colors:
                    unique_colors.add(rgb)
                    for ch in rgb:
                        min_val = min(min_val, ch)
                        max_val = max(max_val, ch)
        return min_val, max_val

    if color_type == 0:
        if bit_depth < 8:
            ppb = 8 // bit_depth
            mask = (1 << bit_depth) - 1
            for x in range(width):
                byte_val = cur_row[x // ppb]
                shift = 8 - bit_depth * ((x % ppb) + 1)
                sample = (byte_val >> shift) & mask
                scaled = (sample * 255) // mask
                color = (scaled,)
                if color not in unique_colors:
                    unique_colors.add(color)
                    min_val = min(min_val, scaled)
                    max_val = max(max_val, scaled)
                    if len(unique_colors) >= 16 and (max_val - min_val) >= 8:
                        break
        elif bit_depth == 8:
            for sample in cur_row[:width]:
                color = (sample,)
                if color not in unique_colors:
                    unique_colors.add(color)
                    min_val = min(min_val, sample)
                    max_val = max(max_val, sample)
                    if len(unique_colors) >= 16 and (max_val - min_val) >= 8:
                        break
        else:  # 16-bit grayscale
            for off in range(0, width * 2, 2):
                v8 = ((cur_row[off] << 8) | cur_row[off + 1]) >> 8
                color = (v8,)
                if color not in unique_colors:
                    unique_colors.add(color)
                    min_val = min(min_val, v8)
                    max_val = max(max_val, v8)
                    if len(unique_colors) >= 16 and (max_val - min_val) >= 8:
                        break
        return min_val, max_val

    if color_type == 4:
        if bit_depth == 8:
            for off in range(0, width * 2, 2):
                g = cur_row[off]
                color = (g,)
                if color not in unique_colors:
                    unique_colors.add(color)
                    min_val = min(min_val, g)
                    max_val = max(max_val, g)
                    if len(unique_colors) >= 16 and (max_val - min_val) >= 8:
                        break
        else:  # 16-bit grayscale + alpha
            for off in range(0, width * 4, 4):
                g = ((cur_row[off] << 8) | cur_row[off + 1]) >> 8
                color = (g,)
                if color not in unique_colors:
                    unique_colors.add(color)
                    min_val = min(min_val, g)
                    max_val = max(max_val, g)
                    if len(unique_colors) >= 16 and (max_val - min_val) >= 8:
                        break
        return min_val, max_val

    # color_type in (2, 6): RGB or RGBA
    if bit_depth == 8:
        for off in range(0, width * bpp, bpp):
            rgb = (cur_row[off], cur_row[off + 1], cur_row[off + 2])
            if rgb not in unique_colors:
                unique_colors.add(rgb)
                for ch in rgb:
                    min_val = min(min_val, ch)
                    max_val = max(max_val, ch)
                if len(unique_colors) >= 16 and (max_val - min_val) >= 8:
                    break
    else:  # 16-bit RGB / RGBA
        for off in range(0, width * bpp, bpp):
            r = ((cur_row[off] << 8) | cur_row[off + 1]) >> 8
            g = ((cur_row[off + 2] << 8) | cur_row[off + 3]) >> 8
            b = ((cur_row[off + 4] << 8) | cur_row[off + 5]) >> 8
            rgb = (r, g, b)
            if rgb not in unique_colors:
                unique_colors.add(rgb)
                for ch in rgb:
                    min_val = min(min_val, ch)
                    max_val = max(max_val, ch)
                if len(unique_colors) >= 16 and (max_val - min_val) >= 8:
                    break
    return min_val, max_val


def is_png_non_blank(png_path: Path) -> tuple[bool, dict[str, Any]]:
    """Validate a PNG file per RFC 2083 with stdlib struct+zlib and verify non-blank content."""
    try:
        clean_path = _validate_local_path(png_path, "png_path").expanduser()
    except IphoneBridgeError as exc:
        return False, {"reason": str(exc)}

    data, read_err = _read_regular_png_bytes(clean_path)
    if data is None:
        return False, read_err

    if not data.startswith(_PNG_SIGNATURE):
        return False, {"reason": "invalid_png_signature", "file_size": len(data)}

    offset = len(_PNG_SIGNATURE)
    ihdr: tuple[int, int, int, int, int, int, int] | None = None
    palette: list[tuple[int, int, int]] | None = None
    idat_parts: list[bytes] = []
    seen_idat = False
    idat_finished = False
    saw_iend = False
    chunk_index = 0

    while offset < len(data):
        if offset + 12 > len(data):
            return False, {"reason": "truncated_chunk_header", "file_size": len(data)}
        chunk_len = struct.unpack_from(">I", data, offset)[0]
        chunk_type = data[offset + 4 : offset + 8]
        data_start = offset + 8
        data_end = data_start + chunk_len
        crc_end = data_end + 4
        if crc_end > len(data):
            return False, {"reason": "truncated_chunk_data", "file_size": len(data)}

        chunk_payload = data[data_start:data_end]
        expected_crc = struct.unpack_from(">I", data, data_end)[0]
        actual_crc = zlib.crc32(chunk_type + chunk_payload) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            return False, {"reason": "invalid_chunk_crc", "file_size": len(data)}

        if chunk_index == 0:
            if chunk_type != b"IHDR" or chunk_len != 13:
                return False, {"reason": "missing_or_invalid_ihdr", "file_size": len(data)}
            ihdr = struct.unpack(">IIBBBBB", chunk_payload)
        elif chunk_type == b"IHDR":
            return False, {"reason": "duplicate_ihdr", "file_size": len(data)}
        elif chunk_type == b"PLTE":
            if seen_idat:
                return False, {"reason": "invalid_plte_order", "file_size": len(data)}
            if palette is not None:
                return False, {"reason": "duplicate_plte", "file_size": len(data)}
            if ihdr is not None and ihdr[3] in (0, 4):
                return False, {"reason": "invalid_plte_for_color_type", "file_size": len(data)}
            if chunk_len < 3 or chunk_len > 768 or chunk_len % 3 != 0:
                return False, {"reason": "invalid_plte_length", "file_size": len(data)}
            palette = [
                (chunk_payload[i], chunk_payload[i + 1], chunk_payload[i + 2])
                for i in range(0, chunk_len, 3)
            ]
        elif chunk_type == b"IDAT":
            if idat_finished:
                return False, {"reason": "non_consecutive_idat", "file_size": len(data)}
            seen_idat = True
            idat_parts.append(chunk_payload)
        elif chunk_type == b"IEND":
            if chunk_len != 0:
                return False, {"reason": "invalid_iend_length", "file_size": len(data)}
            saw_iend = True
            break
        else:
            if seen_idat:
                idat_finished = True

        offset = crc_end
        chunk_index += 1

    if ihdr is None or not idat_parts or not saw_iend:
        return False, {"reason": "incomplete_png_chunks", "file_size": len(data)}

    width, height, bit_depth, color_type, compression, filter_method, interlace = ihdr
    channels = _COLOR_TYPE_CHANNELS.get(color_type)
    valid_depths = _VALID_BIT_DEPTHS.get(color_type)
    if (
        width <= 0
        or height <= 0
        or width * height > _MAX_PNG_PIXELS
        or channels is None
        or valid_depths is None
        or bit_depth not in valid_depths
        or compression != 0
        or filter_method != 0
        or interlace not in (0, 1)
    ):
        return False, {
            "reason": "invalid_ihdr_metadata",
            "width": width,
            "height": height,
            "bit_depth": bit_depth,
            "color_type": color_type,
            "file_size": len(data),
        }

    meta: dict[str, Any] = {
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "interlace": interlace,
        "file_size": len(data),
    }

    if color_type == 3 and palette is None:
        return False, {**meta, "reason": "missing_plte"}

    passes = _png_pass_dimensions(width, height, interlace)
    expected_raw_bytes = 0
    for pw, ph in passes:
        stride = (pw * channels * bit_depth + 7) // 8
        expected_raw_bytes += ph * (1 + stride)

    if expected_raw_bytes <= 0 or expected_raw_bytes > _MAX_DECOMPRESSED_BYTES:
        return False, {**meta, "reason": "decompressed_size_exceeded"}

    compressed = b"".join(idat_parts)
    try:
        decomp = zlib.decompressobj()
        raw_pixels = decomp.decompress(compressed, expected_raw_bytes + 1)
        if len(raw_pixels) > expected_raw_bytes or decomp.unconsumed_tail:
            return False, {**meta, "reason": "decompressed_size_exceeded"}
        if not decomp.eof:
            tail = decomp.flush()
            if not decomp.eof:
                return False, {**meta, "reason": "truncated_zlib_stream"}
            if len(raw_pixels) + len(tail) > expected_raw_bytes:
                return False, {**meta, "reason": "decompressed_size_exceeded"}
            raw_pixels += tail
        if decomp.unused_data:
            return False, {**meta, "reason": "trailing_zlib_data"}
    except zlib.error as exc:
        return False, {**meta, "reason": f"zlib_error: {exc}"}

    if len(raw_pixels) != expected_raw_bytes:
        return False, {**meta, "reason": "unexpected_pixel_byte_count"}

    bpp = max(1, (channels * bit_depth + 7) // 8)
    unique_colors: set[tuple[int, ...]] = set()
    min_val = 255
    max_val = 0
    cursor = 0

    for pw, ph in passes:
        stride = (pw * channels * bit_depth + 7) // 8
        zero_row = b"\x00" * stride
        prev_row = zero_row
        uniform_row: bytes | None = None

        for row_idx in range(ph):
            filter_type = raw_pixels[cursor]
            row_raw = raw_pixels[cursor + 1 : cursor + 1 + stride]
            cursor += 1 + stride

            if filter_type not in (0, 1, 2, 3, 4):
                return False, {**meta, "reason": f"Unsupported PNG filter type {filter_type}"}

            # Once confirmed non-blank on non-indexed PNGs, still check remaining filter bytes.
            if color_type != 3 and len(unique_colors) >= 16 and (max_val - min_val) >= 8:
                continue

            try:
                cur_row = _unfilter_scanline(filter_type, row_raw, prev_row, bpp, zero_row)
            except ValueError as exc:
                return False, {**meta, "reason": str(exc)}
            prev_row = cur_row

            if uniform_row is not None and cur_row == uniform_row:
                continue

            try:
                min_val, max_val = _inspect_scanline(
                    cur_row,
                    width=pw,
                    color_type=color_type,
                    bit_depth=bit_depth,
                    bpp=bpp,
                    palette=palette,
                    unique_colors=unique_colors,
                    min_val=min_val,
                    max_val=max_val,
                )
            except ValueError as exc:
                return False, {**meta, "reason": str(exc)}

            if row_idx == 0 and bit_depth in (8, 16) and len(cur_row) >= bpp:
                # Safe to skip identical future rows once row 0 (and its palette index) validated.
                candidate_uniform = cur_row[:bpp] * pw
                if cur_row == candidate_uniform:
                    uniform_row = candidate_uniform

    spread = max(0, max_val - min_val)
    meta["unique_pixels"] = len(unique_colors)
    meta["channel_spread"] = spread
    if len(unique_colors) < 2 or spread == 0:
        return False, {**meta, "reason": "blank_uniform_frame"}
    return True, meta


def _select_simulator_device(
    devices: list[SimulatorDevice],
    requested: str | None,
) -> SimulatorDevice:
    available = [dev for dev in devices if dev.is_available]
    if not available:
        raise IphoneBridgeError(
            "No available iOS Simulator devices found on guest",
            hint="Install an iOS Simulator runtime in Xcode and run 'simbox vm bootstrap <VM>'.",
        )

    if requested is not None:
        if requested == "booted":
            booted = [dev for dev in available if dev.state.lower() == "booted"]
            if not booted:
                raise IphoneBridgeError(
                    "No currently booted iOS Simulator found",
                    hint="Pass a specific device name/UDID or omit --device to auto-select.",
                )
            return booted[0]

        for dev in available:
            if dev.udid == requested:
                return dev

        by_name = [dev for dev in available if dev.name == requested]
        if by_name:
            booted_match = [dev for dev in by_name if dev.state.lower() == "booted"]
            return booted_match[0] if booted_match else by_name[0]

        preview = ", ".join(sorted({dev.name for dev in available})[:6])
        raise IphoneBridgeError(
            f"Requested iOS Simulator {requested!r} not found among available devices",
            hint=f"Available simulators: {preview}.",
        )

    booted_iphones = [
        dev for dev in available if dev.state.lower() == "booted" and "iphone" in dev.name.lower()
    ]
    if booted_iphones:
        return booted_iphones[0]

    booted_any = [dev for dev in available if dev.state.lower() == "booted"]
    if booted_any:
        return booted_any[0]

    iphones = [dev for dev in available if "iphone" in dev.name.lower()]
    if iphones:
        return iphones[0]

    return available[0]


def run_iphone_smoke_test(
    bridge: IphoneBridge,
    vm_name: str,
    *,
    device: str | None = None,
    test_url: str | None = None,
    screenshot_out: Path | None = None,
    app_bundle: Path | None = None,
    bundle_id: str | None = None,
) -> SmokeTestResult:
    """Run an end-to-end Virtual iPhone Simulator check: env -> boot -> launch/URL -> PNG verify."""
    clean_vm = validate_vm_name(vm_name)
    if test_url is not None:
        clean_url: str | None = validate_open_url(test_url)
    elif app_bundle is None and bundle_id is None:
        clean_url = _DEFAULT_SMOKE_URL
    else:
        clean_url = None
    clean_bundle_id = validate_bundle_id(bundle_id) if bundle_id is not None else None
    if device is not None and (not isinstance(device, str) or not device.strip()):
        raise IphoneBridgeError("device must be a non-empty simulator name, UDID, or 'booted'")

    target_out = (
        _validate_local_path(screenshot_out, "screenshot_out").expanduser()
        if screenshot_out is not None
        else SimboxPaths().logs_dir / f"smoke-{clean_vm}.png"
    )
    validated_app = (
        _validate_local_path(app_bundle, "app_bundle").expanduser()
        if app_bundle is not None
        else None
    )

    started = time.monotonic()
    steps: list[dict[str, Any]] = []
    selected: SimulatorDevice | None = None
    url_opened: str | None = None
    saved_path: Path | None = None
    screenshot_bytes = 0
    non_blank = False

    def _fail(step_name: str, message: str) -> SmokeTestResult:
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
        devices = bridge.list_devices()
        selected = _select_simulator_device(devices, device)
        steps.append(
            {
                "step": "list_devices",
                "ok": True,
                "detail": f"Selected {selected.name} ({selected.udid}, state={selected.state})",
            }
        )

        if selected.state.lower() != "booted":
            current_step = "boot"
            boot_msg = bridge.boot(selected.udid)
            steps.append({"step": "boot", "ok": True, "detail": boot_msg})
            current_step = "bootstatus"
            status_msg = bridge.wait_booted(selected.udid)
            steps.append({"step": "bootstatus", "ok": True, "detail": status_msg})

        if validated_app is not None:
            current_step = "install_app"
            install_msg = bridge.install_app(selected.udid, validated_app)
            steps.append({"step": "install_app", "ok": True, "detail": install_msg})

        if clean_bundle_id is not None:
            current_step = "launch_app"
            launch_msg = bridge.launch_app(selected.udid, clean_bundle_id)
            steps.append({"step": "launch_app", "ok": True, "detail": launch_msg})

        if clean_url is not None:
            current_step = "open_url"
            open_msg = bridge.open_url(selected.udid, clean_url)
            url_opened = clean_url
            steps.append({"step": "open_url", "ok": True, "detail": open_msg})

        current_step = "screenshot"
        saved_path = bridge.screenshot(selected.udid, target_out)
        try:
            screenshot_bytes = int(saved_path.stat().st_size)
        except OSError:
            screenshot_bytes = 0
        steps.append(
            {
                "step": "screenshot",
                "ok": True,
                "detail": f"Saved {screenshot_bytes} bytes to {saved_path}",
            }
        )

        current_step = "verify_png"
        non_blank, png_meta = is_png_non_blank(saved_path)
        if not non_blank:
            reason = str(png_meta.get("reason", "blank_frame"))
            return _fail(
                "verify_png",
                f"Simulator screenshot failed non-blank validation ({reason})",
            )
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

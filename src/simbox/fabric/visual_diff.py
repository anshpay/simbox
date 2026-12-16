"""Pure-stdlib RFC 2083 PNG pixel decoder, visual diff engine, and diff PNG encoder."""

from __future__ import annotations

import array
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from simbox._png import (
    ADAM7_PASSES,
    PNG_SIGNATURE,
    ParsedPng,
    parse_and_validate_png_bytes,
    parse_and_validate_png_file,
)
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    validate_finite_float,
    validate_int_range,
)
from simbox.errors import FabricError

MAX_DIFF_PIXELS = 16_777_216  # 16 MP cap per image to bound decoded RAM
DEFAULT_CHANNEL_TOLERANCE = 2  # 8-bit 0..255 scale (-> tolerance * 257 in 16-bit)
DEFAULT_MAX_DIFF_RATIO = 0.02

_MAX_16BIT = 65535
_SCALE_8_TO_16 = 257
_SUB_BYTE_SCALE_16: dict[int, int] = {
    1: 65535,  # 65535 // 1
    2: 21845,  # 65535 // 3
    4: 4369,  # 65535 // 15
}
_DIFF_HIGHLIGHT_RGBA8 = (255, 0, 180, 255)


@dataclass(frozen=True)
class DecodedRgbaImage:
    """Decoded PNG image normalized to compact 16-bit RGBA channels (0..65535)."""

    width: int
    height: int
    bit_depth: int
    color_type: int
    rgba16: array.array[int]

    def __post_init__(self) -> None:
        validate_int_range(
            self.width,
            label="DecodedRgbaImage.width",
            minimum=1,
            maximum=MAX_DIFF_PIXELS,
            error_cls=FabricError,
        )
        validate_int_range(
            self.height,
            label="DecodedRgbaImage.height",
            minimum=1,
            maximum=MAX_DIFF_PIXELS,
            error_cls=FabricError,
        )
        if self.width * self.height > MAX_DIFF_PIXELS:
            raise FabricError(
                f"Decoded image exceeds maximum pixel budget "
                f"({self.width}x{self.height} > {MAX_DIFF_PIXELS})"
            )
        if not isinstance(self.rgba16, array.array) or self.rgba16.typecode != "H":
            raise FabricError("DecodedRgbaImage.rgba16 must be an array.array('H')")
        expected_len = self.width * self.height * 4
        if len(self.rgba16) != expected_len:
            raise FabricError(
                f"DecodedRgbaImage.rgba16 length {len(self.rgba16)} != expected {expected_len}"
            )


@dataclass(frozen=True)
class VisualDiffReport:
    """Structured pixel-comparison report between a baseline and candidate PNG."""

    comparable: bool
    baseline_size: tuple[int, int]
    candidate_size: tuple[int, int]
    total_pixels: int
    differing_pixels: int
    diff_ratio: float
    max_channel_delta_8bit: float
    mean_abs_error_8bit: float
    channel_tolerance: int
    max_diff_ratio: float
    passed: bool
    reason: str
    diff_png: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dict omitting raw diff PNG bytes."""
        return {
            "comparable": self.comparable,
            "baseline_size": [self.baseline_size[0], self.baseline_size[1]],
            "candidate_size": [self.candidate_size[0], self.candidate_size[1]],
            "total_pixels": self.total_pixels,
            "differing_pixels": self.differing_pixels,
            "diff_ratio": self.diff_ratio,
            "max_channel_delta_8bit": self.max_channel_delta_8bit,
            "mean_abs_error_8bit": self.mean_abs_error_8bit,
            "channel_tolerance": self.channel_tolerance,
            "max_diff_ratio": self.max_diff_ratio,
            "passed": self.passed,
            "reason": self.reason,
            "has_diff_png": self.diff_png is not None,
        }


def _validate_png_path(path: Path | str, label: str) -> Path:
    if not isinstance(path, (Path, str)):
        raise FabricError(f"{label} must be a Path or str, got {type(path).__name__}")
    raw = str(path)
    if (
        not raw
        or "\x00" in raw
        or "\n" in raw
        or "\r" in raw
        or has_control_chars(raw)
        or has_surrogates(raw)
    ):
        raise FabricError(f"Invalid {label}: {raw!r}")
    try:
        return Path(raw).expanduser()
    except (RuntimeError, OSError) as exc:
        raise FabricError(f"Failed to expand {label} {raw!r}: {exc}") from exc


def _unfilter_scanline(
    filter_type: int,
    raw: bytes,
    prev: bytes,
    bpp: int,
    zero_row: bytes,
    swar_masks: tuple[int, int] | None,
) -> bytes:
    """Reconstruct a single PNG scanline for filter types 0 (None) through 4 (Paeth)."""
    if filter_type == 0:
        return raw

    length = len(raw)
    if filter_type == 1:  # Sub
        if length <= bpp:
            return raw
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
        a_int = int.from_bytes(raw, "little")
        b_int = int.from_bytes(prev, "little")
        return (((a_int & mask7f) + (b_int & mask7f)) ^ ((a_int ^ b_int) & mask80)).to_bytes(
            length, "little"
        )

    if filter_type == 3:  # Average
        if raw == zero_row and prev == zero_row:
            return zero_row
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

    raise FabricError(f"Unsupported PNG filter type {filter_type}")


def _decode_scanline_into_rgba16(
    cur_row: bytes,
    rgba16: array.array[int],
    *,
    width: int,
    pw: int,
    x0: int,
    dx: int,
    dst_y: int,
    color_type: int,
    bit_depth: int,
    palette_rgba16: list[tuple[int, int, int, int]] | None,
    trns_gray: int | None,
    trns_rgb: tuple[int, int, int] | None,
) -> None:
    """Decode one unfiltered PNG scanline directly into ``rgba16`` at pass coordinates."""
    row_base = dst_y * width * 4

    if color_type == 6:  # RGBA
        if bit_depth == 8:
            if dx == 1 and x0 == 0:
                rgba16[row_base : row_base + pw * 4] = array.array(
                    "H", (b * _SCALE_8_TO_16 for b in cur_row[: pw * 4])
                )
                return
            for px, (r, g, b, a) in enumerate(struct.iter_unpack("BBBB", cur_row[: pw * 4])):
                off = row_base + (x0 + px * dx) * 4
                rgba16[off] = r * _SCALE_8_TO_16
                rgba16[off + 1] = g * _SCALE_8_TO_16
                rgba16[off + 2] = b * _SCALE_8_TO_16
                rgba16[off + 3] = a * _SCALE_8_TO_16
            return
        # 16-bit RGBA
        if dx == 1 and x0 == 0:
            row_arr = array.array("H")
            row_arr.frombytes(cur_row[: pw * 8])
            if struct.pack("@H", 1) != struct.pack(">H", 1):
                row_arr.byteswap()
            rgba16[row_base : row_base + pw * 4] = row_arr
            return
        for px, (r, g, b, a) in enumerate(struct.iter_unpack(">HHHH", cur_row[: pw * 8])):
            off = row_base + (x0 + px * dx) * 4
            rgba16[off] = r
            rgba16[off + 1] = g
            rgba16[off + 2] = b
            rgba16[off + 3] = a
        return

    if color_type == 2:  # RGB
        if bit_depth == 8:
            for px, (r, g, b) in enumerate(struct.iter_unpack("BBB", cur_row[: pw * 3])):
                a16 = 0 if (trns_rgb is not None and (r, g, b) == trns_rgb) else _MAX_16BIT
                off = row_base + (x0 + px * dx) * 4
                rgba16[off] = r * _SCALE_8_TO_16
                rgba16[off + 1] = g * _SCALE_8_TO_16
                rgba16[off + 2] = b * _SCALE_8_TO_16
                rgba16[off + 3] = a16
            return
        # 16-bit RGB
        for px, (r, g, b) in enumerate(struct.iter_unpack(">HHH", cur_row[: pw * 6])):
            a16 = 0 if (trns_rgb is not None and (r, g, b) == trns_rgb) else _MAX_16BIT
            off = row_base + (x0 + px * dx) * 4
            rgba16[off] = r
            rgba16[off + 1] = g
            rgba16[off + 2] = b
            rgba16[off + 3] = a16
        return

    if color_type == 3:  # Indexed (PLTE + optional tRNS)
        if palette_rgba16 is None:
            raise FabricError("Indexed PNG missing PLTE palette")
        pal_len = len(palette_rgba16)
        if bit_depth == 8:
            for px, idx in enumerate(cur_row[:pw]):
                if idx >= pal_len:
                    raise FabricError(
                        f"PNG palette index {idx} out of range (palette size {pal_len})"
                    )
                r16, g16, b16, a16 = palette_rgba16[idx]
                off = row_base + (x0 + px * dx) * 4
                rgba16[off] = r16
                rgba16[off + 1] = g16
                rgba16[off + 2] = b16
                rgba16[off + 3] = a16
            return
        ppb = 8 // bit_depth
        mask = (1 << bit_depth) - 1
        for px in range(pw):
            byte_val = cur_row[px // ppb]
            shift = 8 - bit_depth * ((px % ppb) + 1)
            idx = (byte_val >> shift) & mask
            if idx >= pal_len:
                raise FabricError(f"PNG palette index {idx} out of range (palette size {pal_len})")
            r16, g16, b16, a16 = palette_rgba16[idx]
            off = row_base + (x0 + px * dx) * 4
            rgba16[off] = r16
            rgba16[off + 1] = g16
            rgba16[off + 2] = b16
            rgba16[off + 3] = a16
        return

    if color_type == 0:  # Grayscale
        if bit_depth < 8:
            ppb = 8 // bit_depth
            mask = (1 << bit_depth) - 1
            scale = _SUB_BYTE_SCALE_16[bit_depth]
            for px in range(pw):
                byte_val = cur_row[px // ppb]
                shift = 8 - bit_depth * ((px % ppb) + 1)
                sample = (byte_val >> shift) & mask
                # Exact raw sample comparison against tRNS BEFORE scaling.
                a16 = 0 if (trns_gray is not None and sample == trns_gray) else _MAX_16BIT
                v16 = sample * scale
                off = row_base + (x0 + px * dx) * 4
                rgba16[off] = v16
                rgba16[off + 1] = v16
                rgba16[off + 2] = v16
                rgba16[off + 3] = a16
            return
        if bit_depth == 8:
            for px, sample in enumerate(cur_row[:pw]):
                a16 = 0 if (trns_gray is not None and sample == trns_gray) else _MAX_16BIT
                v16 = sample * _SCALE_8_TO_16
                off = row_base + (x0 + px * dx) * 4
                rgba16[off] = v16
                rgba16[off + 1] = v16
                rgba16[off + 2] = v16
                rgba16[off + 3] = a16
            return
        # 16-bit Grayscale
        for px, (sample,) in enumerate(struct.iter_unpack(">H", cur_row[: pw * 2])):
            a16 = 0 if (trns_gray is not None and sample == trns_gray) else _MAX_16BIT
            off = row_base + (x0 + px * dx) * 4
            rgba16[off] = sample
            rgba16[off + 1] = sample
            rgba16[off + 2] = sample
            rgba16[off + 3] = a16
        return

    if color_type == 4:  # Grayscale + Alpha
        if bit_depth == 8:
            for px, (g, a) in enumerate(struct.iter_unpack("BB", cur_row[: pw * 2])):
                g16 = g * _SCALE_8_TO_16
                off = row_base + (x0 + px * dx) * 4
                rgba16[off] = g16
                rgba16[off + 1] = g16
                rgba16[off + 2] = g16
                rgba16[off + 3] = a * _SCALE_8_TO_16
            return
        # 16-bit Grayscale + Alpha
        for px, (g, a) in enumerate(struct.iter_unpack(">HH", cur_row[: pw * 4])):
            off = row_base + (x0 + px * dx) * 4
            rgba16[off] = g
            rgba16[off + 1] = g
            rgba16[off + 2] = g
            rgba16[off + 3] = a
        return

    raise FabricError(f"Unsupported PNG color type {color_type}")


def _decode_parsed_png_rgba16(
    parsed: ParsedPng,
    *,
    max_pixels: int = MAX_DIFF_PIXELS,
) -> DecodedRgbaImage:
    """Decode an already-validated :class:`ParsedPng` into a 16-bit RGBA image."""
    validate_int_range(
        max_pixels,
        label="max_pixels",
        minimum=1,
        maximum=MAX_DIFF_PIXELS,
        error_cls=FabricError,
    )
    width = parsed.width
    height = parsed.height
    total_pixels = width * height
    if total_pixels > max_pixels:
        raise FabricError(
            f"PNG image exceeds maximum pixel budget ({width}x{height} = "
            f"{total_pixels} pixels > {max_pixels})"
        )

    bit_depth = parsed.bit_depth
    color_type = parsed.color_type
    channels = parsed.channels
    bpp = max(1, (channels * bit_depth + 7) // 8)

    palette_rgba16: list[tuple[int, int, int, int]] | None = None
    if color_type == 3:
        if parsed.palette is None:
            raise FabricError("Indexed PNG missing PLTE palette")
        trns_pal = parsed.trns_palette
        trns_len = len(trns_pal) if trns_pal is not None else 0
        palette_rgba16 = [
            (
                r * _SCALE_8_TO_16,
                g * _SCALE_8_TO_16,
                b * _SCALE_8_TO_16,
                (trns_pal[idx] if trns_pal is not None and idx < trns_len else 255)
                * _SCALE_8_TO_16,
            )
            for idx, (r, g, b) in enumerate(parsed.palette)
        ]

    if parsed.interlace == 0:
        pass_specs: list[tuple[int, int, int, int, int, int]] = [(0, 0, 1, 1, width, height)]
    else:
        pass_specs = []
        for x0, y0, dx, dy in ADAM7_PASSES:
            pw = (width - x0 + dx - 1) // dx
            ph = (height - y0 + dy - 1) // dy
            if pw > 0 and ph > 0:
                pass_specs.append((x0, y0, dx, dy, pw, ph))

    if [(pw, ph) for _, _, _, _, pw, ph in pass_specs] != parsed.passes:
        raise FabricError("PNG interlace pass geometry does not match parsed pass table")

    rgba16 = array.array("H", [0]) * (total_pixels * 4)
    raw_pixels = parsed.raw_pixels
    cursor = 0

    for x0, y0, dx, dy, pw, ph in pass_specs:
        stride = (pw * channels * bit_depth + 7) // 8
        row_step = 1 + stride
        zero_row = b"\x00" * stride
        prev_row = zero_row
        swar_masks: tuple[int, int] | None = None

        for py in range(ph):
            filter_type = raw_pixels[cursor]
            row_raw = raw_pixels[cursor + 1 : cursor + row_step]
            cursor += row_step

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

            cur_row = _unfilter_scanline(
                filter_type,
                row_raw,
                prev_row,
                bpp,
                zero_row,
                swar_masks,
            )
            prev_row = cur_row

            _decode_scanline_into_rgba16(
                cur_row,
                rgba16,
                width=width,
                pw=pw,
                x0=x0,
                dx=dx,
                dst_y=y0 + py * dy,
                color_type=color_type,
                bit_depth=bit_depth,
                palette_rgba16=palette_rgba16,
                trns_gray=parsed.trns_gray,
                trns_rgb=parsed.trns_rgb,
            )

    return DecodedRgbaImage(
        width=width,
        height=height,
        bit_depth=bit_depth,
        color_type=color_type,
        rgba16=rgba16,
    )


def _raise_png_parse_error(
    err: dict[str, Any],
    *,
    max_pixels: int,
    prefix: str | None = None,
) -> NoReturn:
    reason = err.get("reason", "invalid_png")
    if reason == "image_too_large":
        width = err.get("width")
        height = err.get("height")
        cap = err.get("max_pixels", max_pixels)
        if isinstance(width, int) and isinstance(height, int):
            detail = f"{width}x{height} = {width * height} pixels > {cap}"
        else:
            detail = f"> {cap}"
        msg = f"PNG image exceeds maximum pixel budget ({detail})"
        raise FabricError(f"{prefix}: {msg}" if prefix is not None else msg)
    if prefix is not None:
        raise FabricError(f"{prefix}: {reason}")
    raise FabricError(f"Invalid PNG image: {reason}")


def decode_png_rgba16(
    data: bytes,
    *,
    max_pixels: int = MAX_DIFF_PIXELS,
) -> DecodedRgbaImage:
    """Validate and decode raw RFC 2083 PNG bytes into a 16-bit RGBA image."""
    pixels_cap = validate_int_range(
        max_pixels,
        label="max_pixels",
        minimum=1,
        maximum=MAX_DIFF_PIXELS,
        error_cls=FabricError,
    )
    if not isinstance(data, bytes):
        raise FabricError(f"PNG payload must be bytes, got {type(data).__name__}")
    parsed, err = parse_and_validate_png_bytes(data, max_pixels=pixels_cap)
    if parsed is None:
        _raise_png_parse_error(err, max_pixels=pixels_cap)
    return _decode_parsed_png_rgba16(parsed, max_pixels=pixels_cap)


def decode_parsed_png_rgba16(
    parsed: ParsedPng,
    *,
    max_pixels: int = MAX_DIFF_PIXELS,
) -> DecodedRgbaImage:
    """Decode an already-parsed PNG without re-parsing headers or chunks."""
    pixels_cap = validate_int_range(
        max_pixels,
        label="max_pixels",
        minimum=1,
        maximum=MAX_DIFF_PIXELS,
        error_cls=FabricError,
    )
    return _decode_parsed_png_rgba16(parsed, max_pixels=pixels_cap)


def _png_chunk(chunk_type: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(chunk_type)
    crc = zlib.crc32(payload, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + chunk_type + payload + struct.pack(">I", crc)


def encode_rgba8_png(width: int, height: int, rgba8: bytes | bytearray) -> bytes:
    """Encode an 8-bit RGBA pixel buffer into a deterministic RFC 2083 PNG."""
    validate_int_range(
        width,
        label="width",
        minimum=1,
        maximum=MAX_DIFF_PIXELS,
        error_cls=FabricError,
    )
    validate_int_range(
        height,
        label="height",
        minimum=1,
        maximum=MAX_DIFF_PIXELS,
        error_cls=FabricError,
    )
    if width * height > MAX_DIFF_PIXELS:
        raise FabricError(
            f"PNG dimensions exceed maximum pixel budget ({width}x{height} > {MAX_DIFF_PIXELS})"
        )
    if not isinstance(rgba8, (bytes, bytearray)):
        raise FabricError(f"rgba8 must be bytes or bytearray, got {type(rgba8).__name__}")
    expected_len = width * height * 4
    if len(rgba8) != expected_len:
        raise FabricError(
            f"rgba8 length {len(rgba8)} does not match {width}x{height}x4 ({expected_len})"
        )

    row_bytes = width * 4
    view = memoryview(rgba8)
    raw = bytearray(height * (1 + row_bytes))
    dst = 0
    for y in range(height):
        raw[dst] = 0  # Filter type 0 (None)
        dst += 1
        src_start = y * row_bytes
        raw[dst : dst + row_bytes] = view[src_start : src_start + row_bytes]
        dst += row_bytes

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(raw), level=6)
    return (
        PNG_SIGNATURE
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def _validate_compare_params(
    *,
    channel_tolerance: int,
    max_diff_ratio: float,
    include_diff_png: bool,
    max_pixels: int,
) -> tuple[int, float, bool, int]:
    tol = validate_int_range(
        channel_tolerance,
        label="channel_tolerance",
        minimum=0,
        maximum=255,
        error_cls=FabricError,
    )
    ratio = validate_finite_float(
        max_diff_ratio,
        label="max_diff_ratio",
        minimum=0.0,
        maximum=1.0,
        error_cls=FabricError,
    )
    if not isinstance(include_diff_png, bool):
        raise FabricError(f"include_diff_png must be a bool, got {type(include_diff_png).__name__}")
    pixels_cap = validate_int_range(
        max_pixels,
        label="max_pixels",
        minimum=1,
        maximum=MAX_DIFF_PIXELS,
        error_cls=FabricError,
    )
    return tol, ratio, include_diff_png, pixels_cap


def _build_dimmed_rgba8(rgba16: array.array[int], total_pixels: int) -> bytearray:
    out = bytearray(total_pixels * 4)
    for p in range(total_pixels):
        off = p * 4
        a16 = rgba16[off + 3]
        if a16 == 0:
            continue
        out[off] = (rgba16[off] >> 8) // 3
        out[off + 1] = (rgba16[off + 1] >> 8) // 3
        out[off + 2] = (rgba16[off + 2] >> 8) // 3
        out[off + 3] = a16 >> 8
    return out


def _compare_decoded_images(
    baseline: DecodedRgbaImage,
    candidate: DecodedRgbaImage,
    *,
    channel_tolerance: int,
    max_diff_ratio: float,
    include_diff_png: bool,
) -> VisualDiffReport:
    base_size = (baseline.width, baseline.height)
    cand_size = (candidate.width, candidate.height)
    if base_size != cand_size:
        return VisualDiffReport(
            comparable=False,
            baseline_size=base_size,
            candidate_size=cand_size,
            total_pixels=0,
            differing_pixels=0,
            diff_ratio=1.0,
            max_channel_delta_8bit=0.0,
            mean_abs_error_8bit=0.0,
            channel_tolerance=channel_tolerance,
            max_diff_ratio=max_diff_ratio,
            passed=False,
            reason="dimension_mismatch",
            diff_png=None,
        )

    width = baseline.width
    height = baseline.height
    total_pixels = width * height
    base_rgba = baseline.rgba16
    cand_rgba = candidate.rgba16

    if base_rgba == cand_rgba:
        diff_png = (
            encode_rgba8_png(width, height, _build_dimmed_rgba8(base_rgba, total_pixels))
            if include_diff_png
            else None
        )
        return VisualDiffReport(
            comparable=True,
            baseline_size=base_size,
            candidate_size=cand_size,
            total_pixels=total_pixels,
            differing_pixels=0,
            diff_ratio=0.0,
            max_channel_delta_8bit=0.0,
            mean_abs_error_8bit=0.0,
            channel_tolerance=channel_tolerance,
            max_diff_ratio=max_diff_ratio,
            passed=True,
            reason="identical",
            diff_png=diff_png,
        )

    tol16 = channel_tolerance * _SCALE_8_TO_16
    differing_pixels = 0
    global_max_delta16 = 0
    total_abs_delta16 = 0
    diff_buf = bytearray(total_pixels * 4) if include_diff_png else None
    hl_r, hl_g, hl_b, hl_a = _DIFF_HIGHLIGHT_RGBA8

    for p in range(total_pixels):
        off = p * 4
        a1 = base_rgba[off + 3]
        a2 = cand_rgba[off + 3]
        if a1 == 0 and a2 == 0:
            # Fully transparent pixels are visually identical regardless of hidden RGB channels.
            continue

        r1 = base_rgba[off]
        g1 = base_rgba[off + 1]
        b1 = base_rgba[off + 2]
        dr = abs(r1 - cand_rgba[off])
        dg = abs(g1 - cand_rgba[off + 1])
        db = abs(b1 - cand_rgba[off + 2])
        da = abs(a1 - a2)

        px_max = dr
        if dg > px_max:
            px_max = dg
        if db > px_max:
            px_max = db
        if da > px_max:
            px_max = da

        if px_max > global_max_delta16:
            global_max_delta16 = px_max
        total_abs_delta16 += dr + dg + db + da

        if px_max > tol16:
            differing_pixels += 1
            if diff_buf is not None:
                diff_buf[off] = hl_r
                diff_buf[off + 1] = hl_g
                diff_buf[off + 2] = hl_b
                diff_buf[off + 3] = hl_a
        elif diff_buf is not None and a1 != 0:
            diff_buf[off] = (r1 >> 8) // 3
            diff_buf[off + 1] = (g1 >> 8) // 3
            diff_buf[off + 2] = (b1 >> 8) // 3
            diff_buf[off + 3] = a1 >> 8

    diff_ratio = differing_pixels / total_pixels
    max_channel_delta_8bit = global_max_delta16 / float(_SCALE_8_TO_16)
    mean_abs_error_8bit = (total_abs_delta16 / float(total_pixels * 4)) / float(_SCALE_8_TO_16)
    passed = diff_ratio <= max_diff_ratio
    if global_max_delta16 == 0:
        reason = "identical"
    elif passed:
        reason = "within_tolerance"
    else:
        reason = "diff_ratio_exceeded"

    diff_png = encode_rgba8_png(width, height, diff_buf) if diff_buf is not None else None
    return VisualDiffReport(
        comparable=True,
        baseline_size=base_size,
        candidate_size=cand_size,
        total_pixels=total_pixels,
        differing_pixels=differing_pixels,
        diff_ratio=diff_ratio,
        max_channel_delta_8bit=max_channel_delta_8bit,
        mean_abs_error_8bit=mean_abs_error_8bit,
        channel_tolerance=channel_tolerance,
        max_diff_ratio=max_diff_ratio,
        passed=passed,
        reason=reason,
        diff_png=diff_png,
    )


def compare_png_bytes(
    baseline_png: bytes,
    candidate_png: bytes,
    *,
    channel_tolerance: int = DEFAULT_CHANNEL_TOLERANCE,
    max_diff_ratio: float = DEFAULT_MAX_DIFF_RATIO,
    include_diff_png: bool = False,
    max_pixels: int = MAX_DIFF_PIXELS,
) -> VisualDiffReport:
    """Compare two in-memory PNG payloads and produce a :class:`VisualDiffReport`."""
    tol, ratio, want_diff, pixels_cap = _validate_compare_params(
        channel_tolerance=channel_tolerance,
        max_diff_ratio=max_diff_ratio,
        include_diff_png=include_diff_png,
        max_pixels=max_pixels,
    )
    baseline = decode_png_rgba16(baseline_png, max_pixels=pixels_cap)
    candidate = decode_png_rgba16(candidate_png, max_pixels=pixels_cap)
    return _compare_decoded_images(
        baseline,
        candidate,
        channel_tolerance=tol,
        max_diff_ratio=ratio,
        include_diff_png=want_diff,
    )


def compare_decoded_rgba_images(
    baseline: DecodedRgbaImage,
    candidate: DecodedRgbaImage,
    *,
    channel_tolerance: int = DEFAULT_CHANNEL_TOLERANCE,
    max_diff_ratio: float = DEFAULT_MAX_DIFF_RATIO,
    include_diff_png: bool = False,
    max_pixels: int = MAX_DIFF_PIXELS,
) -> VisualDiffReport:
    """Compare two already-decoded 16-bit RGBA images without re-inflating PNGs."""
    tol, ratio, want_diff, pixels_cap = _validate_compare_params(
        channel_tolerance=channel_tolerance,
        max_diff_ratio=max_diff_ratio,
        include_diff_png=include_diff_png,
        max_pixels=max_pixels,
    )
    if baseline.width * baseline.height > pixels_cap:
        raise FabricError(
            f"Baseline image exceeds maximum pixel budget "
            f"({baseline.width}x{baseline.height} > {pixels_cap})"
        )
    if candidate.width * candidate.height > pixels_cap:
        raise FabricError(
            f"Candidate image exceeds maximum pixel budget "
            f"({candidate.width}x{candidate.height} > {pixels_cap})"
        )
    return _compare_decoded_images(
        baseline,
        candidate,
        channel_tolerance=tol,
        max_diff_ratio=ratio,
        include_diff_png=want_diff,
    )


def compare_png_files(
    baseline_path: Path | str,
    candidate_path: Path | str,
    *,
    channel_tolerance: int = DEFAULT_CHANNEL_TOLERANCE,
    max_diff_ratio: float = DEFAULT_MAX_DIFF_RATIO,
    include_diff_png: bool = False,
    max_pixels: int = MAX_DIFF_PIXELS,
) -> VisualDiffReport:
    """Compare two PNG files on disk after strict RFC 2083 validation."""
    tol, ratio, want_diff, pixels_cap = _validate_compare_params(
        channel_tolerance=channel_tolerance,
        max_diff_ratio=max_diff_ratio,
        include_diff_png=include_diff_png,
        max_pixels=max_pixels,
    )
    base_clean = _validate_png_path(baseline_path, "baseline_path")
    cand_clean = _validate_png_path(candidate_path, "candidate_path")

    parsed_base, base_err = parse_and_validate_png_file(base_clean, max_pixels=pixels_cap)
    if parsed_base is None:
        _raise_png_parse_error(
            base_err,
            max_pixels=pixels_cap,
            prefix=f"Invalid baseline PNG {base_clean}",
        )
    baseline = _decode_parsed_png_rgba16(parsed_base, max_pixels=pixels_cap)
    del parsed_base

    parsed_cand, cand_err = parse_and_validate_png_file(cand_clean, max_pixels=pixels_cap)
    if parsed_cand is None:
        _raise_png_parse_error(
            cand_err,
            max_pixels=pixels_cap,
            prefix=f"Invalid candidate PNG {cand_clean}",
        )
    candidate = _decode_parsed_png_rgba16(parsed_cand, max_pixels=pixels_cap)
    del parsed_cand

    return _compare_decoded_images(
        baseline,
        candidate,
        channel_tolerance=tol,
        max_diff_ratio=ratio,
        include_diff_png=want_diff,
    )


__all__ = [
    "DEFAULT_CHANNEL_TOLERANCE",
    "DEFAULT_MAX_DIFF_RATIO",
    "MAX_DIFF_PIXELS",
    "DecodedRgbaImage",
    "VisualDiffReport",
    "compare_png_bytes",
    "compare_png_files",
    "decode_png_rgba16",
    "encode_rgba8_png",
]

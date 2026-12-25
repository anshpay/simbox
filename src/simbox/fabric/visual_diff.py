"""Pure-stdlib RFC 2083 PNG pixel decoder, visual diff engine, and diff PNG encoder."""

from __future__ import annotations

import array
import struct
import sys
import zlib
from dataclasses import dataclass
from itertools import accumulate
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

_SCALE_8_TO_16 = 257
_HIGH_BYTE = 0 if sys.byteorder == "big" else 1  # of a 16-bit sample in memory
_DIFF_HIGHLIGHT_RGBA8 = bytes((255, 0, 180, 255))
_DIMMED = bytes(value // 3 for value in range(256))


def _validate_count(value: int, label: str) -> int:
    return validate_int_range(
        value, label=label, minimum=1, maximum=MAX_DIFF_PIXELS, error_cls=FabricError
    )


@dataclass(frozen=True)
class DecodedRgbaImage:
    """Decoded PNG image normalized to compact 16-bit RGBA channels (0..65535)."""

    width: int
    height: int
    bit_depth: int
    color_type: int
    rgba16: array.array[int]

    def __post_init__(self) -> None:
        _validate_count(self.width, "DecodedRgbaImage.width")
        _validate_count(self.height, "DecodedRgbaImage.height")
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
        out = {
            name: list(value) if isinstance(value, tuple) else value
            for name, value in vars(self).items()
            if name != "diff_png"
        }
        out["has_diff_png"] = self.diff_png is not None
        return out


def _validate_png_path(path: Path | str, label: str) -> Path:
    if not isinstance(path, (Path, str)):
        raise FabricError(f"{label} must be a Path or str, got {type(path).__name__}")
    raw = str(path)
    if not raw or has_control_chars(raw) or has_surrogates(raw):
        raise FabricError(f"Invalid {label}: {raw!r}")
    try:
        return Path(raw).expanduser()
    except (RuntimeError, OSError) as exc:
        raise FabricError(f"Failed to expand {label} {raw!r}: {exc}") from exc


def _unfilter_scanline(
    filter_type: int, raw: bytes, prev: bytes, bpp: int, masks: tuple[int, int]
) -> bytes:
    """Reconstruct a single PNG scanline for filter types 0 (None) through 4 (Paeth)."""
    if filter_type == 0:
        return raw
    length = len(raw)
    blank = bytes(length)
    # A blank row filtered by Up or Paeth repeats the row above it, and below a blank row
    # Up changes nothing and Paeth is the same as Sub.
    if filter_type in (2, 4) and raw == blank:
        return prev
    if filter_type == 1 or (filter_type == 4 and prev == blank):  # Sub
        out = bytearray(length)
        for channel in range(min(bpp, length)):
            out[channel::bpp] = bytes([v & 0xFF for v in accumulate(raw[channel::bpp])])
        return bytes(out)
    if filter_type == 2:  # Up, adding every byte at once inside one large integer
        low7, high1 = masks
        a = int.from_bytes(raw, "little")
        b = int.from_bytes(prev, "little")
        return (((a & low7) + (b & low7)) ^ ((a ^ b) & high1)).to_bytes(length, "little")

    # ``bpp`` zero bytes stand in for the pixel to the left of the first one.
    out = bytearray(bpp + length)
    if filter_type == 3:  # Average
        for i, (value, up) in enumerate(zip(raw, prev, strict=True)):
            out[i + bpp] = (value + ((out[i] + up) >> 1)) & 0xFF
    elif filter_type == 4:  # Paeth
        for i, (value, up, up_left) in enumerate(zip(raw, prev, bytes(bpp) + prev, strict=False)):
            left = out[i]
            pa = up - up_left
            pb = left - up_left
            pc = pa + pb
            if pa < 0:
                pa = -pa
            if pb < 0:
                pb = -pb
            if pc < 0:
                pc = -pc
            if pa <= pb and pa <= pc:
                value += left
            else:
                value += up if pb <= pc else up_left
            out[i + bpp] = value & 0xFF
    else:
        raise FabricError(f"Unsupported PNG filter type {filter_type}")
    return bytes(out[bpp:])


def _lookup_colors(parsed: ParsedPng) -> list[tuple[int, int, int, int]] | None:
    """Return the 8-bit RGBA color of every sample if a pixel is one sample of up to 8 bits."""
    if parsed.color_type == 3:
        if parsed.palette is None:
            raise FabricError("Indexed PNG missing PLTE palette")
        alphas = (parsed.trns_palette or b"").ljust(len(parsed.palette), b"\xff")
        return [(*rgb, alpha) for rgb, alpha in zip(parsed.palette, alphas, strict=False)]
    if parsed.color_type == 0 and parsed.bit_depth <= 8:
        top = (1 << parsed.bit_depth) - 1
        # Exact raw sample comparison against tRNS BEFORE scaling.
        return [
            (v * 255 // top, v * 255 // top, v * 255 // top, 0 if v == parsed.trns_gray else 255)
            for v in range(top + 1)
        ]
    return None


def _split_direct_channels(row: bytes, parsed: ParsedPng) -> list[tuple[bytes, bytes]]:
    """Return the high and low bytes of the RGBA channels of a row that stores them directly."""
    size = parsed.bit_depth // 8
    step = parsed.channels * size
    channels = [(row[at::step], row[at + size - 1 :: step]) for at in range(0, step, size)]
    if parsed.color_type in (0, 2):
        clear = parsed.trns_rgb if parsed.trns_gray is None else (parsed.trns_gray,)
        if clear is None:
            alpha = b"\xff" * (len(row) // step)
        else:
            key = b"".join(sample.to_bytes(size, "big") for sample in clear)
            pixels = (row[at : at + step] for at in range(0, len(row), step))
            alpha = bytes([0 if pixel == key else 255 for pixel in pixels])
        channels.append((alpha, alpha))
    return channels[:1] * (4 - len(channels)) + channels


def decode_parsed_png_rgba16(
    parsed: ParsedPng, *, max_pixels: int = MAX_DIFF_PIXELS
) -> DecodedRgbaImage:
    """Decode an already-parsed PNG without re-parsing headers or chunks."""
    _validate_count(max_pixels, "max_pixels")
    width, height, bit_depth = parsed.width, parsed.height, parsed.bit_depth
    total_pixels = width * height
    if total_pixels > max_pixels:
        raise FabricError(
            f"PNG image exceeds maximum pixel budget ({width}x{height} = "
            f"{total_pixels} pixels > {max_pixels})"
        )

    colors = _lookup_colors(parsed)
    tables = [bytes(column).ljust(256, b"\0") for column in zip(*colors or (), strict=True)]
    bits_per_pixel = parsed.channels * bit_depth
    rgba16 = array.array("H", [0]) * (total_pixels * 4)
    out = memoryview(rgba16).cast("B")
    cursor = 0

    for x0, y0, dx, dy in ADAM7_PASSES if parsed.interlace else ((0, 0, 1, 1),):
        pw = (width - x0 + dx - 1) // dx
        if pw <= 0:
            continue
        stride = (pw * bits_per_pixel + 7) // 8
        masks = (
            int.from_bytes(b"\x7f" * stride, "little"),
            int.from_bytes(b"\x80" * stride, "little"),
        )
        row = bytes(stride)
        for y in range(y0, height, dy):
            filter_type = parsed.raw_pixels[cursor]
            raw = parsed.raw_pixels[cursor + 1 : cursor + 1 + stride]
            cursor += 1 + stride
            row = _unfilter_scanline(filter_type, raw, row, max(1, bits_per_pixel // 8), masks)
            if colors is None:
                channels = _split_direct_channels(row, parsed)
            else:
                samples = row
                if bit_depth < 8:
                    top = (1 << bit_depth) - 1
                    shifts = range(8 - bit_depth, -1, -bit_depth)
                    samples = bytes([byte >> shift & top for byte in row for shift in shifts][:pw])
                if max(samples) >= len(colors):
                    bad = next(index for index in samples if index >= len(colors))
                    raise FabricError(
                        f"PNG palette index {bad} out of range (palette size {len(colors)})"
                    )
                planes = [samples.translate(table) for table in tables]
                channels = list(zip(planes, planes, strict=True))
            line = bytearray(pw * 8)
            for at, (high, low) in enumerate(channels):
                line[at * 2 + _HIGH_BYTE :: 8] = high
                line[at * 2 + 1 - _HIGH_BYTE :: 8] = low
            start = (y * width + x0) * 8
            end = (y + 1) * width * 8
            if dx == 1:
                out[start:end] = line
            else:
                for at in range(8):
                    out[start + at : end : dx * 8] = line[at::8]

    return DecodedRgbaImage(width, height, bit_depth, parsed.color_type, rgba16)


def _raise_png_parse_error(
    err: dict[str, Any], *, max_pixels: int, prefix: str | None = None
) -> NoReturn:
    reason = err.get("reason", "invalid_png")
    if reason == "image_too_large":
        width, height = err["width"], err["height"]
        reason = (
            f"PNG image exceeds maximum pixel budget "
            f"({width}x{height} = {width * height} pixels > {max_pixels})"
        )
    elif prefix is None:
        prefix = "Invalid PNG image"
    raise FabricError(f"{prefix}: {reason}" if prefix is not None else reason)


def decode_png_rgba16(data: bytes, *, max_pixels: int = MAX_DIFF_PIXELS) -> DecodedRgbaImage:
    """Validate and decode raw RFC 2083 PNG bytes into a 16-bit RGBA image."""
    _validate_count(max_pixels, "max_pixels")
    if not isinstance(data, bytes):
        raise FabricError(f"PNG payload must be bytes, got {type(data).__name__}")
    parsed, err = parse_and_validate_png_bytes(data, max_pixels=max_pixels)
    if parsed is None:
        _raise_png_parse_error(err, max_pixels=max_pixels)
    return decode_parsed_png_rgba16(parsed, max_pixels=max_pixels)


def _decode_png_file(path: Path, role: str, max_pixels: int) -> DecodedRgbaImage:
    parsed, err = parse_and_validate_png_file(path, max_pixels=max_pixels)
    if parsed is None:
        _raise_png_parse_error(err, max_pixels=max_pixels, prefix=f"Invalid {role} PNG {path}")
    return decode_parsed_png_rgba16(parsed, max_pixels=max_pixels)


def _png_chunk(chunk_type: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(payload, zlib.crc32(chunk_type))
    return struct.pack(">I", len(payload)) + chunk_type + payload + struct.pack(">I", crc)


def encode_rgba8_png(width: int, height: int, rgba8: bytes | bytearray) -> bytes:
    """Encode an 8-bit RGBA pixel buffer into a deterministic RFC 2083 PNG."""
    _validate_count(width, "width")
    _validate_count(height, "height")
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

    view = memoryview(rgba8)
    row_bytes = width * 4
    # Every row starts with filter type 0 (None).
    raw = b"".join(
        part
        for at in range(0, expected_len, row_bytes)
        for part in (b"\0", view[at : at + row_bytes])
    )
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    compressed = zlib.compress(raw, level=6)
    return (
        PNG_SIGNATURE
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def _validate_compare_params(
    channel_tolerance: int, max_diff_ratio: float, include_diff_png: bool, max_pixels: int
) -> float:
    validate_int_range(
        channel_tolerance,
        label="channel_tolerance",
        minimum=0,
        maximum=255,
        error_cls=FabricError,
    )
    ratio = validate_finite_float(
        max_diff_ratio, label="max_diff_ratio", minimum=0.0, maximum=1.0, error_cls=FabricError
    )
    if not isinstance(include_diff_png, bool):
        raise FabricError(f"include_diff_png must be a bool, got {type(include_diff_png).__name__}")
    _validate_count(max_pixels, "max_pixels")
    return ratio


def _dim_row(row: array.array[int]) -> bytearray:
    """Return a row as 8-bit RGBA at a third of its brightness, blank where it is transparent."""
    high = row.tobytes()[_HIGH_BYTE::2]
    dimmed = bytearray(high.translate(_DIMMED))
    dimmed[3::4] = alphas = high[3::4]
    x = alphas.find(0)
    while x >= 0:
        if row[x * 4 + 3] == 0:
            dimmed[x * 4 : x * 4 + 4] = bytes(4)
        x = alphas.find(0, x + 1)
    return dimmed


def _compare_decoded_images(
    baseline: DecodedRgbaImage,
    candidate: DecodedRgbaImage,
    channel_tolerance: int,
    max_diff_ratio: float,
    include_diff_png: bool,
) -> VisualDiffReport:
    width, height = baseline.width, baseline.height
    comparable = (width, height) == (candidate.width, candidate.height)
    total_pixels = width * height if comparable else 0
    tolerance = channel_tolerance * _SCALE_8_TO_16
    differing_pixels = max_delta = total_delta = 0
    diff = bytearray()

    for start in range(0, total_pixels * 4, width * 4):
        base_row = baseline.rgba16[start : start + width * 4]
        cand_row = candidate.rgba16[start : start + width * 4]
        if include_diff_png:
            diff += _dim_row(base_row)
        if base_row == cand_row:
            continue
        base, cand = iter(base_row), iter(cand_row)
        pixels = zip(base, base, base, base, cand, cand, cand, cand, strict=True)
        for at, (r1, g1, b1, a1, r2, g2, b2, a2) in enumerate(pixels):
            if a1 == 0 and a2 == 0:
                # Fully transparent pixels look identical regardless of hidden RGB channels.
                continue
            dr, dg, db, da = abs(r1 - r2), abs(g1 - g2), abs(b1 - b2), abs(a1 - a2)
            delta = max(dr, dg, db, da)
            if delta == 0:
                continue
            total_delta += dr + dg + db + da
            if delta > max_delta:
                max_delta = delta
            if delta > tolerance:
                differing_pixels += 1
                if include_diff_png:
                    diff[start + at * 4 : start + at * 4 + 4] = _DIFF_HIGHLIGHT_RGBA8

    diff_ratio = differing_pixels / total_pixels if comparable else 1.0
    passed = comparable and diff_ratio <= max_diff_ratio
    if not comparable:
        reason = "dimension_mismatch"
    elif max_delta == 0:
        reason = "identical"
    else:
        reason = "within_tolerance" if passed else "diff_ratio_exceeded"
    return VisualDiffReport(
        comparable=comparable,
        baseline_size=(width, height),
        candidate_size=(candidate.width, candidate.height),
        total_pixels=total_pixels,
        differing_pixels=differing_pixels,
        diff_ratio=diff_ratio,
        max_channel_delta_8bit=max_delta / _SCALE_8_TO_16,
        mean_abs_error_8bit=total_delta / max(1, total_pixels * 4) / _SCALE_8_TO_16,
        channel_tolerance=channel_tolerance,
        max_diff_ratio=max_diff_ratio,
        passed=passed,
        reason=reason,
        diff_png=encode_rgba8_png(width, height, diff) if diff else None,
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
    ratio = _validate_compare_params(
        channel_tolerance, max_diff_ratio, include_diff_png, max_pixels
    )
    baseline = decode_png_rgba16(baseline_png, max_pixels=max_pixels)
    candidate = decode_png_rgba16(candidate_png, max_pixels=max_pixels)
    return _compare_decoded_images(baseline, candidate, channel_tolerance, ratio, include_diff_png)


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
    ratio = _validate_compare_params(
        channel_tolerance, max_diff_ratio, include_diff_png, max_pixels
    )
    for role, image in (("Baseline", baseline), ("Candidate", candidate)):
        if image.width * image.height > max_pixels:
            raise FabricError(
                f"{role} image exceeds maximum pixel budget "
                f"({image.width}x{image.height} > {max_pixels})"
            )
    return _compare_decoded_images(baseline, candidate, channel_tolerance, ratio, include_diff_png)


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
    ratio = _validate_compare_params(
        channel_tolerance, max_diff_ratio, include_diff_png, max_pixels
    )
    base_clean = _validate_png_path(baseline_path, "baseline_path")
    cand_clean = _validate_png_path(candidate_path, "candidate_path")

    baseline = _decode_png_file(base_clean, "baseline", max_pixels)
    candidate = _decode_png_file(cand_clean, "candidate", max_pixels)
    return _compare_decoded_images(baseline, candidate, channel_tolerance, ratio, include_diff_png)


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

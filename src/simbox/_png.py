from __future__ import annotations

import os
import stat
import struct
import zlib
from dataclasses import dataclass
from itertools import accumulate, chain
from pathlib import Path
from typing import Any

MAX_PNG_FILE_BYTES = 100 * 1024 * 1024  # 100 MiB
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MIN_PNG_BYTES = 67
MAX_PNG_PIXELS = 64_000_000  # 64 MP cap
MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024  # 256 MiB cap
VALID_FILTER_BYTES = b"\x00\x01\x02\x03\x04"

COLOR_TYPE_CHANNELS: dict[int, int] = {
    0: 1,  # Grayscale
    2: 3,  # RGB
    3: 1,  # Indexed (PLTE)
    4: 2,  # Grayscale + Alpha
    6: 4,  # RGBA
}
VALID_BIT_DEPTHS: dict[int, frozenset[int]] = {
    0: frozenset({1, 2, 4, 8, 16}),
    2: frozenset({8, 16}),
    3: frozenset({1, 2, 4, 8}),
    4: frozenset({8, 16}),
    6: frozenset({8, 16}),
}
ADAM7_PASSES: tuple[tuple[int, int, int, int], ...] = (
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
)


@dataclass(frozen=True)
class ParsedPng:
    """Structurally validated RFC 2083 PNG payload ready for pixel inspection."""

    width: int
    height: int
    bit_depth: int
    color_type: int
    interlace: int
    channels: int
    file_size: int
    palette: list[tuple[int, int, int]] | None
    trns_palette: bytes | None
    trns_gray: int | None
    trns_rgb: tuple[int, int, int] | None
    passes: list[tuple[int, int]]
    raw_pixels: bytes
    meta: dict[str, Any]


def png_pass_dimensions(width: int, height: int, interlace: int) -> list[tuple[int, int]]:
    if interlace == 0:
        return [(width, height)]
    specs: list[tuple[int, int]] = []
    for x0, y0, dx, dy in ADAM7_PASSES:
        pw = (width - x0 + dx - 1) // dx
        ph = (height - y0 + dy - 1) // dy
        if pw > 0 and ph > 0:
            specs.append((pw, ph))
    return specs


_FILTER_BLOCK_BYTES = 64 * 1024


def png_up_masks(stride: int) -> tuple[int, int]:
    """Split off the high bits to add bytes in parallel without carries between them."""
    stride = min(stride, _FILTER_BLOCK_BYTES)
    return int.from_bytes(b"\x7f" * stride, "little"), int.from_bytes(b"\x80" * stride, "little")


def _add_up(raw: bytes, prev: bytes, masks: tuple[int, int]) -> bytes:
    low7, high1 = masks
    a = int.from_bytes(raw, "little")
    b = int.from_bytes(prev, "little")
    return (((a & low7) + (b & low7)) ^ ((a ^ b) & high1)).to_bytes(len(raw), "little")


def unfilter_scanline(
    filter_type: int,
    raw: bytes,
    prev: bytes,
    bpp: int,
    zero_row: bytes,
    *,
    zero_tail: bytes | memoryview,
    prev_uniform_px: bytes | None = None,
    swar_masks: tuple[int, int] | None = None,
) -> bytes:
    """Reconstruct a single PNG scanline for filter types 0 (None) through 4 (Paeth)."""
    if filter_type == 0:
        return raw
    length = len(raw)
    if filter_type in (2, 4) and raw == zero_row:
        return prev
    # Below an all-zero row, Paeth predicts the left byte just like Sub.
    if filter_type == 1 or (filter_type == 4 and prev == zero_row):
        if length <= bpp:
            return raw
        if raw.endswith(zero_tail):
            return raw[:bpp] * (length // bpp)
        out = bytearray(raw)
        # End each block on a pixel boundary and carry each channel's last sample forward.
        block = _FILTER_BLOCK_BYTES // bpp * bpp
        for channel in range(bpp):
            for start in range(channel, length, block):
                if start >= block:
                    out[start] = (out[start] + out[start - bpp]) & 0xFF
                samples = slice(start, start + block, bpp)
                out[samples] = bytes([v & 0xFF for v in accumulate(out[samples])])
        return bytes(out)
    if filter_type == 2:
        if prev == zero_row:
            return raw
        masks = swar_masks or png_up_masks(length)
        block = _FILTER_BLOCK_BYTES
        if length <= block:
            return _add_up(raw, prev, masks)
        return b"".join(
            _add_up(raw[i : i + block], prev[i : i + block], masks) for i in range(0, length, block)
        )

    if filter_type == 3 and raw == zero_row and prev == zero_row:
        return zero_row
    if (
        filter_type == 3
        and prev_uniform_px is not None
        and raw.endswith(zero_tail)
        and bytes((raw[i] + (prev[i] >> 1)) & 0xFF for i in range(bpp)) == prev_uniform_px
    ):
        return prev

    # ``bpp`` zero bytes stand in for the pixel to the left of the first one.
    out = bytearray(bpp + length)
    if filter_type == 3:  # Average
        for i, (value, up) in enumerate(zip(raw, prev, strict=True)):
            out[i + bpp] = (value + ((out[i] + up) >> 1)) & 0xFF
    elif filter_type == 4:  # Paeth
        for i, (value, up, up_left) in enumerate(
            zip(raw, prev, chain(bytes(bpp), prev), strict=False)
        ):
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
        raise ValueError(f"Unsupported PNG filter type {filter_type}")
    return bytes(memoryview(out)[bpp:])


def read_regular_png_bytes_with_identity(
    path: Path | str,
    *,
    dir_fd: int | None = None,
) -> tuple[bytes | None, dict[str, Any], tuple[int, int, int, int, int] | None]:
    """Read a regular PNG file and return ``(bytes, err, (dev, ino, size, mtime_ns, ctime_ns))``."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(path, flags)
    except OSError as exc:
        return None, {"reason": f"file_unreadable: {exc}"}, None

    try:
        fstat_before = os.fstat(fd)
        if not stat.S_ISREG(fstat_before.st_mode):
            return None, {"reason": "not_regular_file"}, None
        file_size = int(fstat_before.st_size)
        if file_size < MIN_PNG_BYTES:
            return None, {"reason": "file_too_small", "file_size": file_size}, None
        if file_size > MAX_PNG_FILE_BYTES:
            return None, {"reason": "file_too_large", "file_size": file_size}, None

        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(MAX_PNG_FILE_BYTES + 1)
            fstat_after = os.fstat(fh.fileno())
    except OSError as exc:
        return None, {"reason": f"read_error: {exc}"}, None
    finally:
        if fd >= 0:
            os.close(fd)

    if len(data) > MAX_PNG_FILE_BYTES:
        return None, {"reason": "file_too_large", "file_size": len(data)}, None
    if len(data) < MIN_PNG_BYTES:
        return None, {"reason": "file_too_small", "file_size": len(data)}, None
    if (
        len(data) != file_size
        or int(fstat_after.st_size) != file_size
        or int(fstat_after.st_mtime_ns) != int(fstat_before.st_mtime_ns)
        or int(fstat_after.st_ctime_ns) != int(fstat_before.st_ctime_ns)
    ):
        return None, {"reason": "file_changed_during_read"}, None
    identity = (
        int(fstat_after.st_dev),
        int(fstat_after.st_ino),
        int(fstat_after.st_size),
        int(fstat_after.st_mtime_ns),
        int(fstat_after.st_ctime_ns),
    )
    return data, {}, identity


def read_regular_png_bytes(
    path: Path | str,
    *,
    dir_fd: int | None = None,
) -> tuple[bytes | None, dict[str, Any]]:
    data, err, _identity = read_regular_png_bytes_with_identity(path, dir_fd=dir_fd)
    return data, err


def parse_and_validate_png_bytes(  # noqa: C901
    data: bytes,
    *,
    max_pixels: int | None = None,
) -> tuple[ParsedPng | None, dict[str, Any]]:
    """Validate raw PNG bytes per RFC 2083 (structure, CRCs, zlib, scanline filter bytes)."""
    if max_pixels is None:
        effective_max_pixels = MAX_PNG_PIXELS
    else:
        if isinstance(max_pixels, bool) or not isinstance(max_pixels, int) or max_pixels <= 0:
            return None, {"reason": "invalid_max_pixels"}
        effective_max_pixels = min(MAX_PNG_PIXELS, max_pixels)

    if len(data) < MIN_PNG_BYTES:
        return None, {"reason": "file_too_small", "file_size": len(data)}
    if len(data) > MAX_PNG_FILE_BYTES:
        return None, {"reason": "file_too_large", "file_size": len(data)}
    if not data.startswith(PNG_SIGNATURE):
        return None, {"reason": "invalid_png_signature", "file_size": len(data)}

    mv = memoryview(data)
    offset = len(PNG_SIGNATURE)
    ihdr: tuple[int, int, int, int, int, int, int] | None = None
    palette: list[tuple[int, int, int]] | None = None
    seen_trns = False
    trns_palette: bytes | None = None
    trns_gray: int | None = None
    trns_rgb: tuple[int, int, int] | None = None
    first_idat: memoryview | None = None
    idat_buf: bytearray | None = None
    seen_idat = False
    idat_finished = False
    saw_iend = False
    chunk_index = 0

    while offset < len(data):
        if offset + 12 > len(data):
            return None, {"reason": "truncated_chunk_header", "file_size": len(data)}
        chunk_len = struct.unpack_from(">I", mv, offset)[0]
        chunk_type = data[offset + 4 : offset + 8]
        data_start = offset + 8
        data_end = data_start + chunk_len
        crc_end = data_end + 4
        if crc_end > len(data):
            return None, {"reason": "truncated_chunk_data", "file_size": len(data)}

        expected_crc = struct.unpack_from(">I", mv, data_end)[0]
        actual_crc = zlib.crc32(mv[offset + 4 : data_end]) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            return None, {"reason": "invalid_chunk_crc", "file_size": len(data)}

        if not all((65 <= b <= 90) or (97 <= b <= 122) for b in chunk_type):
            return None, {"reason": "invalid_chunk_type", "file_size": len(data)}

        if chunk_index == 0:
            if chunk_type != b"IHDR" or chunk_len != 13:
                return None, {"reason": "missing_or_invalid_ihdr", "file_size": len(data)}
            ihdr = struct.unpack_from(">IIBBBBB", mv, data_start)
        elif chunk_type == b"IHDR":
            return None, {"reason": "duplicate_ihdr", "file_size": len(data)}
        elif chunk_type == b"PLTE":
            if seen_idat or seen_trns:
                return None, {"reason": "invalid_plte_order", "file_size": len(data)}
            if palette is not None:
                return None, {"reason": "duplicate_plte", "file_size": len(data)}
            if ihdr is not None and ihdr[3] in (0, 4):
                return None, {"reason": "invalid_plte_for_color_type", "file_size": len(data)}
            if chunk_len < 3 or chunk_len > 768 or chunk_len % 3 != 0:
                return None, {"reason": "invalid_plte_length", "file_size": len(data)}
            chunk_payload = data[data_start:data_end]
            palette = [
                (chunk_payload[i], chunk_payload[i + 1], chunk_payload[i + 2])
                for i in range(0, chunk_len, 3)
            ]
        elif chunk_type == b"tRNS":
            if seen_idat:
                return None, {"reason": "invalid_trns_order", "file_size": len(data)}
            if seen_trns:
                return None, {"reason": "duplicate_trns", "file_size": len(data)}
            seen_trns = True
            if ihdr is None:
                return None, {"reason": "trns_before_ihdr", "file_size": len(data)}
            bd = ihdr[2]
            ct = ihdr[3]
            max_trns_sample = (1 << bd) - 1 if bd in (1, 2, 4, 8, 16) else None
            if ct == 0:
                if chunk_len != 2:
                    return None, {"reason": "invalid_trns_length", "file_size": len(data)}
                trns_gray = struct.unpack_from(">H", mv, data_start)[0]
                if max_trns_sample is not None and trns_gray > max_trns_sample:
                    return None, {"reason": "invalid_trns_value", "file_size": len(data)}
            elif ct == 2:
                if chunk_len != 6:
                    return None, {"reason": "invalid_trns_length", "file_size": len(data)}
                trns_rgb = struct.unpack_from(">HHH", mv, data_start)
                if max_trns_sample is not None and any(v > max_trns_sample for v in trns_rgb):
                    return None, {"reason": "invalid_trns_value", "file_size": len(data)}
            elif ct == 3:
                if palette is None:
                    return None, {"reason": "invalid_trns_order", "file_size": len(data)}
                if chunk_len == 0 or chunk_len > len(palette):
                    return None, {"reason": "invalid_trns_length", "file_size": len(data)}
                trns_palette = data[data_start:data_end]
            else:
                return None, {"reason": "invalid_trns_for_color_type", "file_size": len(data)}
        elif chunk_type == b"IDAT":
            if idat_finished:
                return None, {"reason": "non_consecutive_idat", "file_size": len(data)}
            seen_idat = True
            if chunk_len > 0:
                chunk_view = mv[data_start:data_end]
                if idat_buf is not None:
                    idat_buf.extend(chunk_view)
                elif first_idat is None:
                    first_idat = chunk_view
                else:
                    idat_buf = bytearray(first_idat)
                    idat_buf.extend(chunk_view)
                    first_idat = None
        elif chunk_type == b"IEND":
            if chunk_len != 0:
                return None, {"reason": "invalid_iend_length", "file_size": len(data)}
            if crc_end != len(data):
                return None, {"reason": "trailing_data_after_iend", "file_size": len(data)}
            saw_iend = True
            offset = crc_end
            break
        else:
            if (chunk_type[0] & 0x20) == 0:
                chunk_name = chunk_type.decode("ascii", errors="replace")
                return None, {
                    "reason": f"unknown_critical_chunk:{chunk_name}",
                    "file_size": len(data),
                }
            if seen_idat:
                idat_finished = True

        offset = crc_end
        chunk_index += 1

    if ihdr is None or not seen_idat or not saw_iend:
        return None, {"reason": "incomplete_png_chunks", "file_size": len(data)}

    width, height, bit_depth, color_type, compression, filter_method, interlace = ihdr
    channels = COLOR_TYPE_CHANNELS.get(color_type)
    valid_depths = VALID_BIT_DEPTHS.get(color_type)
    if (
        width <= 0
        or height <= 0
        or channels is None
        or valid_depths is None
        or bit_depth not in valid_depths
        or compression != 0
        or filter_method != 0
        or interlace not in (0, 1)
    ):
        return None, {
            "reason": "invalid_ihdr_metadata",
            "width": width,
            "height": height,
            "bit_depth": bit_depth,
            "color_type": color_type,
            "file_size": len(data),
        }

    if width * height > effective_max_pixels:
        return None, {
            "reason": "image_too_large",
            "width": width,
            "height": height,
            "max_pixels": effective_max_pixels,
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

    if color_type == 3:
        if palette is None:
            return None, {**meta, "reason": "missing_plte"}
        if len(palette) > (1 << bit_depth):
            return None, {**meta, "reason": "invalid_plte_length"}

    passes = png_pass_dimensions(width, height, interlace)
    expected_raw_bytes = 0
    for pw, ph in passes:
        stride = (pw * channels * bit_depth + 7) // 8
        expected_raw_bytes += ph * (1 + stride)

    if expected_raw_bytes <= 0 or expected_raw_bytes > MAX_DECOMPRESSED_BYTES:
        return None, {**meta, "reason": "decompressed_size_exceeded"}

    compressed: bytes | bytearray | memoryview
    if idat_buf is not None:
        compressed = idat_buf
    elif first_idat is not None:
        compressed = first_idat
    else:
        compressed = b""

    try:
        decomp = zlib.decompressobj()
        raw_pixels = decomp.decompress(compressed, expected_raw_bytes + 1)
        if len(raw_pixels) > expected_raw_bytes or decomp.unconsumed_tail:
            return None, {**meta, "reason": "decompressed_size_exceeded"}
        if not decomp.eof:
            tail = decomp.flush()
            if not decomp.eof:
                return None, {**meta, "reason": "truncated_zlib_stream"}
            if len(raw_pixels) + len(tail) > expected_raw_bytes:
                return None, {**meta, "reason": "decompressed_size_exceeded"}
            raw_pixels += tail
        if decomp.unused_data:
            return None, {**meta, "reason": "trailing_zlib_data"}
    except zlib.error as exc:
        return None, {**meta, "reason": f"zlib_error: {exc}"}

    if len(raw_pixels) != expected_raw_bytes:
        return None, {**meta, "reason": "unexpected_pixel_byte_count"}

    raw_mv = memoryview(raw_pixels)
    cursor = 0
    for pw, ph in passes:
        stride = (pw * channels * bit_depth + 7) // 8
        row_step = 1 + stride
        pass_end = cursor + ph * row_step
        bad_filters = bytes(raw_mv[cursor:pass_end:row_step]).lstrip(VALID_FILTER_BYTES)
        if bad_filters:
            return None, {**meta, "reason": f"Unsupported PNG filter type {bad_filters[0]}"}
        cursor = pass_end

    return (
        ParsedPng(
            width=width,
            height=height,
            bit_depth=bit_depth,
            color_type=color_type,
            interlace=interlace,
            channels=channels,
            file_size=len(data),
            palette=palette,
            trns_palette=trns_palette,
            trns_gray=trns_gray,
            trns_rgb=trns_rgb,
            passes=passes,
            raw_pixels=raw_pixels,
            meta=meta,
        ),
        {},
    )


def parse_and_validate_png_file(
    path: Path | str,
    *,
    dir_fd: int | None = None,
    max_pixels: int | None = None,
) -> tuple[ParsedPng | None, dict[str, Any]]:
    """Read a regular PNG file (<= 100 MiB) and perform full RFC 2083 structural validation."""
    if max_pixels is not None and (
        isinstance(max_pixels, bool) or not isinstance(max_pixels, int) or max_pixels <= 0
    ):
        return None, {"reason": "invalid_max_pixels"}
    data, read_err = read_regular_png_bytes(path, dir_fd=dir_fd)
    if data is None:
        return None, read_err
    return parse_and_validate_png_bytes(data, max_pixels=max_pixels)


def validate_png_file_with_identity(
    path: Path | str,
    *,
    dir_fd: int | None = None,
) -> tuple[bool, dict[str, Any], tuple[int, int, int, int, int] | None]:
    """Validate a regular PNG file and return ``(is_valid, meta_or_err, file_identity)``."""
    data, read_err, identity = read_regular_png_bytes_with_identity(path, dir_fd=dir_fd)
    if data is None:
        return False, read_err, None
    parsed, err = parse_and_validate_png_bytes(data)
    if parsed is None:
        return False, err, None
    return True, dict(parsed.meta), identity

"""Host-isolated unit tests for pure-stdlib PNG decoding and visual diffing."""

from __future__ import annotations

import array
import json
import math
import random
import struct
import zlib
from pathlib import Path

import pytest

from simbox import _png as png_mod
from simbox._png import (
    ADAM7_PASSES,
    MAX_PNG_PIXELS,
    PNG_SIGNATURE,
    parse_and_validate_png_bytes,
    parse_and_validate_png_file,
)
from simbox.errors import FabricError
from simbox.fabric.visual_diff import (
    DEFAULT_CHANNEL_TOLERANCE,
    DEFAULT_MAX_DIFF_RATIO,
    MAX_DIFF_PIXELS,
    DecodedRgbaImage,
    VisualDiffReport,
    compare_png_bytes,
    compare_png_files,
    decode_png_rgba16,
    encode_rgba8_png,
)


def _chunk(chunk_type: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(chunk_type)
    crc = zlib.crc32(payload, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + chunk_type + payload + struct.pack(">I", crc)


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _apply_filter(filter_type: int, row: bytes, prev: bytes, bpp: int) -> bytes:
    if filter_type == 0:
        return row
    out = bytearray(len(row))
    if filter_type == 1:
        for i, val in enumerate(row):
            left = row[i - bpp] if i >= bpp else 0
            out[i] = (val - left) & 0xFF
        return bytes(out)
    if filter_type == 2:
        for i, val in enumerate(row):
            out[i] = (val - prev[i]) & 0xFF
        return bytes(out)
    if filter_type == 3:
        for i, val in enumerate(row):
            left = row[i - bpp] if i >= bpp else 0
            out[i] = (val - ((left + prev[i]) >> 1)) & 0xFF
        return bytes(out)
    if filter_type == 4:
        for i, val in enumerate(row):
            left = row[i - bpp] if i >= bpp else 0
            up = prev[i]
            up_left = prev[i - bpp] if i >= bpp else 0
            out[i] = (val - _paeth(left, up, up_left)) & 0xFF
        return bytes(out)
    raise AssertionError(f"Unexpected filter {filter_type}")


def _pack_scanline(
    row_pixels: list[tuple[int, ...]],
    *,
    color_type: int,
    bit_depth: int,
) -> bytes:
    pw = len(row_pixels)
    if color_type in (0, 3) and bit_depth < 8:
        ppb = 8 // bit_depth
        stride = (pw * bit_depth + 7) // 8
        buf = bytearray(stride)
        mask = (1 << bit_depth) - 1
        for x, px in enumerate(row_pixels):
            shift = 8 - bit_depth * ((x % ppb) + 1)
            buf[x // ppb] |= (px[0] & mask) << shift
        return bytes(buf)

    fmt_map: dict[tuple[int, int], str] = {
        (0, 8): "B",
        (0, 16): ">H",
        (2, 8): "BBB",
        (2, 16): ">HHH",
        (3, 8): "B",
        (4, 8): "BB",
        (4, 16): ">HH",
        (6, 8): "BBBB",
        (6, 16): ">HHHH",
    }
    fmt = fmt_map[(color_type, bit_depth)]
    return b"".join(struct.pack(fmt, *px) for px in row_pixels)


def _encode_general_png(
    width: int,
    height: int,
    pixels: list[list[tuple[int, ...]]],
    *,
    color_type: int,
    bit_depth: int,
    interlace: int = 0,
    filter_types: tuple[int, ...] = (0,),
    palette: list[tuple[int, int, int]] | None = None,
    trns: bytes | None = None,
) -> bytes:
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    bpp = max(1, (channels * bit_depth + 7) // 8)
    raw = bytearray()

    if interlace == 0:
        passes = [(0, 0, 1, 1, width, height)]
    else:
        passes = []
        for x0, y0, dx, dy in ADAM7_PASSES:
            pw = (width - x0 + dx - 1) // dx
            ph = (height - y0 + dy - 1) // dy
            if pw > 0 and ph > 0:
                passes.append((x0, y0, dx, dy, pw, ph))

    row_counter = 0
    for x0, y0, dx, dy, pw, ph in passes:
        stride = (pw * channels * bit_depth + 7) // 8
        prev = b"\x00" * stride
        for py in range(ph):
            y = y0 + py * dy
            row_px = [pixels[y][x0 + px * dx] for px in range(pw)]
            unfiltered = _pack_scanline(row_px, color_type=color_type, bit_depth=bit_depth)
            ftype = filter_types[row_counter % len(filter_types)]
            row_counter += 1
            filtered = _apply_filter(ftype, unfiltered, prev, bpp)
            raw.append(ftype)
            raw.extend(filtered)
            prev = unfiltered

    chunks = [
        _chunk(
            b"IHDR", struct.pack(">IIBBBBB", width, height, bit_depth, color_type, 0, 0, interlace)
        )
    ]
    if palette is not None:
        chunks.append(_chunk(b"PLTE", b"".join(bytes(rgb) for rgb in palette)))
    if trns is not None:
        chunks.append(_chunk(b"tRNS", trns))
    chunks.append(_chunk(b"IDAT", zlib.compress(bytes(raw), level=6)))
    chunks.append(_chunk(b"IEND", b""))
    return PNG_SIGNATURE + b"".join(chunks)


def _pixel_at(img: DecodedRgbaImage, x: int, y: int) -> tuple[int, int, int, int]:
    off = (y * img.width + x) * 4
    return (img.rgba16[off], img.rgba16[off + 1], img.rgba16[off + 2], img.rgba16[off + 3])


def _solid_rgba8_png(width: int, height: int, rgba: tuple[int, int, int, int]) -> bytes:
    buf = bytes(rgba) * (width * height)
    return encode_rgba8_png(width, height, buf)


class TestDecodeAllRfc2083Formats:
    @pytest.mark.parametrize(
        ("color_type", "bit_depth"),
        [
            (0, 1),
            (0, 2),
            (0, 4),
            (0, 8),
            (0, 16),
            (2, 8),
            (2, 16),
            (3, 1),
            (3, 2),
            (3, 4),
            (3, 8),
            (4, 8),
            (4, 16),
            (6, 8),
            (6, 16),
        ],
    )
    @pytest.mark.parametrize("interlace", [0, 1])
    def test_all_valid_color_types_and_bit_depths(
        self, color_type: int, bit_depth: int, interlace: int
    ) -> None:
        rng = random.Random(1000 + color_type * 100 + bit_depth * 3 + interlace)
        width, height = 7, 5
        max_sample = (1 << bit_depth) - 1
        palette: list[tuple[int, int, int]] | None = None
        if color_type == 3:
            pal_len = min(1 << bit_depth, 16)
            palette = [
                (rng.randrange(256), rng.randrange(256), rng.randrange(256)) for _ in range(pal_len)
            ]

        pixels: list[list[tuple[int, ...]]] = []
        expected: list[list[tuple[int, int, int, int]]] = []
        scale = 65535 // max_sample
        for _y in range(height):
            row: list[tuple[int, ...]] = []
            exp_row: list[tuple[int, int, int, int]] = []
            for _x in range(width):
                if color_type == 0:
                    g = rng.randint(0, max_sample)
                    row.append((g,))
                    v16 = g * scale
                    exp_row.append((v16, v16, v16, 65535))
                elif color_type == 2:
                    r, g, b = (rng.randint(0, max_sample) for _ in range(3))
                    row.append((r, g, b))
                    exp_row.append((r * scale, g * scale, b * scale, 65535))
                elif color_type == 3:
                    assert palette is not None
                    idx = rng.randrange(len(palette))
                    row.append((idx,))
                    pr, pg, pb = palette[idx]
                    exp_row.append((pr * 257, pg * 257, pb * 257, 65535))
                elif color_type == 4:
                    g = rng.randint(0, max_sample)
                    a = rng.randint(0, max_sample)
                    row.append((g, a))
                    v16 = g * scale
                    exp_row.append((v16, v16, v16, a * scale))
                else:  # color_type == 6
                    r, g, b, a = (rng.randint(0, max_sample) for _ in range(4))
                    row.append((r, g, b, a))
                    exp_row.append((r * scale, g * scale, b * scale, a * scale))
            pixels.append(row)
            expected.append(exp_row)

        png_bytes = _encode_general_png(
            width,
            height,
            pixels,
            color_type=color_type,
            bit_depth=bit_depth,
            interlace=interlace,
            filter_types=(0, 1, 2, 3, 4),
            palette=palette,
        )
        decoded = decode_png_rgba16(png_bytes)
        assert decoded.width == width
        assert decoded.height == height
        assert decoded.bit_depth == bit_depth
        assert decoded.color_type == color_type
        assert isinstance(decoded.rgba16, array.array)
        assert decoded.rgba16.typecode == "H"
        assert len(decoded.rgba16) == width * height * 4
        for y in range(height):
            for x in range(width):
                assert _pixel_at(decoded, x, y) == expected[y][x]

    @pytest.mark.parametrize(
        ("filter_type", "width", "height"),
        [(kind, 11, 9) for kind in range(5)] + [(1, 16_385, 2), (2, 16_385, 2)],
    )
    def test_each_png_filter_type_individually(
        self, filter_type: int, width: int, height: int
    ) -> None:
        rng = random.Random(42 + filter_type)
        pixels = [
            [
                (rng.randrange(256), rng.randrange(256), rng.randrange(256), rng.randrange(256))
                for _ in range(width)
            ]
            for _ in range(height)
        ]
        png_ref = _encode_general_png(
            width, height, pixels, color_type=6, bit_depth=8, filter_types=(0,)
        )
        png_filtered = _encode_general_png(
            width, height, pixels, color_type=6, bit_depth=8, filter_types=(filter_type,)
        )
        dec_ref = decode_png_rgba16(png_ref)
        dec_filt = decode_png_rgba16(png_filtered)
        assert dec_filt.rgba16 == dec_ref.rgba16

    @pytest.mark.parametrize(("width", "height"), [(1, 1), (3, 2), (2, 3), (5, 5), (9, 7)])
    def test_adam7_tiny_and_non_multiple_dimensions(self, width: int, height: int) -> None:
        rng = random.Random(900 + width * 17 + height)
        pixels = [
            [
                (rng.randrange(256), rng.randrange(256), rng.randrange(256), rng.randrange(256))
                for _ in range(width)
            ]
            for _ in range(height)
        ]
        plain = _encode_general_png(
            width, height, pixels, color_type=6, bit_depth=8, interlace=0, filter_types=(4,)
        )
        adam7 = _encode_general_png(
            width,
            height,
            pixels,
            color_type=6,
            bit_depth=8,
            interlace=1,
            filter_types=(0, 1, 2, 3, 4),
        )
        dec_plain = decode_png_rgba16(plain)
        dec_adam7 = decode_png_rgba16(adam7)
        assert dec_adam7.rgba16 == dec_plain.rgba16
        report = compare_png_bytes(plain, adam7, channel_tolerance=0, max_diff_ratio=0.0)
        assert report.passed is True
        assert report.diff_ratio == 0.0
        assert report.max_channel_delta_8bit == 0.0


class TestTransparencyAnd16BitPrecision:
    def test_trns_grayscale_raw_sample_comparison_before_scaling(self) -> None:
        # 4-bit grayscale: sample 5 is transparent (tRNS=5); samples 0, 5, 10, 15.
        pixels = [[(0,), (5,), (10,), (15,)]]
        png_bytes = _encode_general_png(
            4,
            1,
            pixels,
            color_type=0,
            bit_depth=4,
            trns=struct.pack(">H", 5),
        )
        dec = decode_png_rgba16(png_bytes)
        assert _pixel_at(dec, 0, 0) == (0, 0, 0, 65535)
        assert _pixel_at(dec, 1, 0) == (5 * 4369, 5 * 4369, 5 * 4369, 0)
        assert _pixel_at(dec, 2, 0) == (10 * 4369, 10 * 4369, 10 * 4369, 65535)
        assert _pixel_at(dec, 3, 0) == (65535, 65535, 65535, 65535)

    def test_trns_rgb_and_indexed_partial_alpha(self) -> None:
        # 8-bit RGB with tRNS=(10, 20, 30)
        rgb_pixels = [[(10, 20, 30), (10, 20, 31)]]
        rgb_png = _encode_general_png(
            2,
            1,
            rgb_pixels,
            color_type=2,
            bit_depth=8,
            trns=struct.pack(">HHH", 10, 20, 30),
        )
        dec_rgb = decode_png_rgba16(rgb_png)
        assert _pixel_at(dec_rgb, 0, 0)[3] == 0
        assert _pixel_at(dec_rgb, 1, 0)[3] == 65535

        # Indexed 2-bit with 4-entry palette and 2-entry tRNS
        pal = [(255, 0, 0), (0, 255, 0), (0, 0, 255), (128, 128, 128)]
        idx_pixels = [[(0,), (1,), (2,), (3,)]]
        idx_png = _encode_general_png(
            4,
            1,
            idx_pixels,
            color_type=3,
            bit_depth=2,
            palette=pal,
            trns=bytes([0, 128]),
        )
        dec_idx = decode_png_rgba16(idx_png)
        assert _pixel_at(dec_idx, 0, 0) == (65535, 0, 0, 0)
        assert _pixel_at(dec_idx, 1, 0) == (0, 65535, 0, 128 * 257)
        assert _pixel_at(dec_idx, 2, 0) == (0, 0, 65535, 65535)
        assert _pixel_at(dec_idx, 3, 0) == (128 * 257, 128 * 257, 128 * 257, 65535)

    def test_fully_transparent_pixels_ignore_hidden_rgb(self) -> None:
        base = encode_rgba8_png(
            2,
            1,
            bytes([255, 0, 0, 0, 10, 20, 30, 255]),
        )
        cand = encode_rgba8_png(
            2,
            1,
            bytes([0, 255, 128, 0, 10, 20, 30, 255]),
        )
        report = compare_png_bytes(base, cand, channel_tolerance=0, max_diff_ratio=0.0)
        assert report.comparable is True
        assert report.differing_pixels == 0
        assert report.diff_ratio == 0.0
        assert report.max_channel_delta_8bit == 0.0
        assert report.mean_abs_error_8bit == 0.0
        assert report.passed is True
        assert report.reason == "identical"

    def test_transparent_vs_opaque_counts_as_diff(self) -> None:
        base = encode_rgba8_png(1, 1, bytes([10, 20, 30, 0]))
        cand = encode_rgba8_png(1, 1, bytes([10, 20, 30, 5]))
        report = compare_png_bytes(base, cand, channel_tolerance=2, max_diff_ratio=0.0)
        assert report.differing_pixels == 1
        assert report.diff_ratio == 1.0
        assert report.max_channel_delta_8bit == pytest.approx(5.0)
        assert report.passed is False

    def test_16bit_subtle_delta_preserved(self) -> None:
        # 1000 vs 1001 in 16-bit (both would collapse to 3 if truncated to 8-bit!)
        base_16 = _encode_general_png(
            2,
            1,
            [[(1000, 2000, 3000, 65535), (4000, 5000, 6000, 65535)]],
            color_type=6,
            bit_depth=16,
        )
        cand_16 = _encode_general_png(
            2,
            1,
            [[(1001, 2000, 3000, 65535), (4000, 5000, 6000, 65535)]],
            color_type=6,
            bit_depth=16,
        )
        strict_report = compare_png_bytes(base_16, cand_16, channel_tolerance=0, max_diff_ratio=0.0)
        assert strict_report.differing_pixels == 1
        assert strict_report.diff_ratio == pytest.approx(0.5)
        assert strict_report.max_channel_delta_8bit == pytest.approx(1.0 / 257.0)
        assert strict_report.mean_abs_error_8bit == pytest.approx((1.0 / 8.0) / 257.0)
        assert strict_report.passed is False

        # Tolerance 1 -> 257 in 16-bit absorbs the 1-unit delta
        tol_report = compare_png_bytes(base_16, cand_16, channel_tolerance=1, max_diff_ratio=0.0)
        assert tol_report.differing_pixels == 0
        assert tol_report.passed is True
        assert tol_report.reason == "within_tolerance"

    def test_16bit_trns_and_cross_format_visual_equality(self) -> None:
        # 16-bit grayscale with tRNS=0x1234
        gray16 = _encode_general_png(
            2,
            1,
            [[(0x1234,), (0x8080,)]],
            color_type=0,
            bit_depth=16,
            trns=struct.pack(">H", 0x1234),
        )
        # Equivalent 8-bit RGBA: pixel 0 transparent, pixel 1 (0x80, 0x80, 0x80, 255)
        rgba8 = encode_rgba8_png(2, 1, bytes([99, 11, 22, 0, 0x80, 0x80, 0x80, 255]))
        report = compare_png_bytes(gray16, rgba8, channel_tolerance=0, max_diff_ratio=0.0)
        assert report.passed is True
        assert report.differing_pixels == 0
        assert report.max_channel_delta_8bit == 0.0

        # 16-bit RGB with tRNS=(0x0101, 0x0202, 0x0303)
        rgb16 = _encode_general_png(
            2,
            1,
            [[(0x0101, 0x0202, 0x0303), (0x8080, 0x8080, 0x8080)]],
            color_type=2,
            bit_depth=16,
            interlace=1,
            trns=struct.pack(">HHH", 0x0101, 0x0202, 0x0303),
        )
        report2 = compare_png_bytes(rgb16, rgba8, channel_tolerance=0, max_diff_ratio=0.0)
        assert report2.passed is True
        assert report2.differing_pixels == 0


class TestVisualDiffReportsAndEncoding:
    def test_dimension_mismatch_report(self) -> None:
        base = _solid_rgba8_png(4, 3, (10, 20, 30, 255))
        cand = _solid_rgba8_png(5, 3, (10, 20, 30, 255))
        report = compare_png_bytes(base, cand, include_diff_png=True)
        assert isinstance(report, VisualDiffReport)
        assert report.comparable is False
        assert report.baseline_size == (4, 3)
        assert report.candidate_size == (5, 3)
        assert report.diff_ratio == 1.0
        assert report.passed is False
        assert report.reason == "dimension_mismatch"
        assert report.diff_png is None
        as_dict = report.to_dict()
        assert as_dict["has_diff_png"] is False
        assert "diff_png" not in as_dict
        json.dumps(as_dict, allow_nan=False)

    def test_encode_rgba8_png_and_include_diff_png_magenta_overlay(self) -> None:
        base_buf = bytearray(
            [
                90,
                60,
                30,
                255,  # unchanged opaque
                10,
                20,
                30,
                255,  # changed pixel
                0,
                0,
                0,
                0,  # unchanged transparent
                120,
                90,
                60,
                255,  # within tolerance (+1)
            ]
        )
        cand_buf = bytearray(
            [
                90,
                60,
                30,
                255,
                200,
                20,
                30,
                255,
                255,
                255,
                255,
                0,
                121,
                90,
                60,
                255,
            ]
        )
        base_png = encode_rgba8_png(2, 2, base_buf)
        cand_png = encode_rgba8_png(2, 2, cand_buf)
        assert encode_rgba8_png(2, 2, base_buf) == base_png  # deterministic

        parsed_base, err_base = parse_and_validate_png_bytes(base_png)
        assert parsed_base is not None and err_base == {}

        report = compare_png_bytes(
            base_png,
            cand_png,
            channel_tolerance=DEFAULT_CHANNEL_TOLERANCE,
            max_diff_ratio=DEFAULT_MAX_DIFF_RATIO,
            include_diff_png=True,
        )
        assert report.comparable is True
        assert report.total_pixels == 4
        assert report.differing_pixels == 1
        assert report.diff_ratio == pytest.approx(0.25)
        assert report.passed is False
        assert report.reason == "diff_ratio_exceeded"
        assert report.diff_png is not None

        parsed_diff, diff_err = parse_and_validate_png_bytes(report.diff_png)
        assert parsed_diff is not None and diff_err == {}
        assert (parsed_diff.width, parsed_diff.height) == (2, 2)

        dec_diff = decode_png_rgba16(report.diff_png)
        # Pixel (0,0): dimmed baseline (90//3=30, 60//3=20, 30//3=10, 255)
        assert _pixel_at(dec_diff, 0, 0) == (30 * 257, 20 * 257, 10 * 257, 65535)
        # Pixel (1,0): magenta highlight (255, 0, 180, 255)
        assert _pixel_at(dec_diff, 1, 0) == (255 * 257, 0, 180 * 257, 65535)
        # Pixel (0,1): transparent
        assert _pixel_at(dec_diff, 0, 1) == (0, 0, 0, 0)
        # Pixel (1,1): within tolerance -> dimmed baseline (40, 30, 20, 255)
        assert _pixel_at(dec_diff, 1, 1) == (40 * 257, 30 * 257, 20 * 257, 65535)

        as_dict = report.to_dict()
        assert as_dict["has_diff_png"] is True
        assert "diff_png" not in as_dict
        json.dumps(as_dict, allow_nan=False)

    def test_compare_png_files_and_error_handling(self, tmp_path: Path) -> None:
        base_file = tmp_path / "base.png"
        cand_file = tmp_path / "cand.png"
        base_file.write_bytes(_solid_rgba8_png(3, 2, (40, 50, 60, 255)))
        cand_file.write_bytes(_solid_rgba8_png(3, 2, (40, 50, 60, 255)))

        report = compare_png_files(base_file, cand_file, include_diff_png=True)
        assert report.passed is True
        assert report.reason == "identical"
        assert report.diff_png is not None
        parsed, err = parse_and_validate_png_bytes(report.diff_png)
        assert parsed is not None and err == {}

        # Symlink target rejected by read_regular_png_bytes (O_NOFOLLOW)
        sym = tmp_path / "link.png"
        sym.symlink_to(base_file)
        with pytest.raises(FabricError, match="Invalid baseline PNG"):
            compare_png_files(sym, cand_file)

        # Control character in path rejected before filesystem access
        with pytest.raises(FabricError, match="Invalid baseline_path"):
            compare_png_files("bad\x00.png", cand_file)


class TestValidationAndLimits:
    def test_pixel_budget_rejection(self) -> None:
        img_4x4 = _solid_rgba8_png(4, 4, (1, 2, 3, 255))
        with pytest.raises(FabricError, match="pixel budget"):
            decode_png_rgba16(img_4x4, max_pixels=15)
        with pytest.raises(FabricError, match="pixel budget"):
            compare_png_bytes(img_4x4, img_4x4, max_pixels=15)
        # Exact budget passes
        dec = decode_png_rgba16(img_4x4, max_pixels=16)
        assert dec.width == 4 and dec.height == 4

    def test_pixel_budget_rejected_before_zlib_inflation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        img_4x4 = _solid_rgba8_png(4, 4, (1, 2, 3, 255))
        img_file = tmp_path / "img_4x4.png"
        img_file.write_bytes(img_4x4)

        # Construct a syntactically valid 5000x5000 (25 MP > MAX_DIFF_PIXELS, <= MAX_PNG_PIXELS)
        # PNG header + dummy compressed IDAT + IEND without allocating 25 MP in RAM.
        dummy_idat = zlib.compress(b"\x00" * 64)
        ihdr_25mp = struct.pack(">IIBBBBB", 5000, 5000, 8, 6, 0, 0, 0)
        png_25mp = (
            PNG_SIGNATURE
            + _chunk(b"IHDR", ihdr_25mp)
            + _chunk(b"IDAT", dummy_idat)
            + _chunk(b"IEND", b"")
        )
        file_25mp = tmp_path / "big_25mp.png"
        file_25mp.write_bytes(png_25mp)

        # Also construct an 8001x8001 (> MAX_PNG_PIXELS = 64 MP) PNG.
        ihdr_64mp_plus = struct.pack(">IIBBBBB", 8001, 8001, 8, 6, 0, 0, 0)
        png_64mp_plus = (
            PNG_SIGNATURE
            + _chunk(b"IHDR", ihdr_64mp_plus)
            + _chunk(b"IDAT", dummy_idat)
            + _chunk(b"IEND", b"")
        )

        def _forbid_zlib_decompress(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("zlib.decompressobj must not be invoked when pixel cap exceeded")

        monkeypatch.setattr(png_mod.zlib, "decompressobj", _forbid_zlib_decompress)

        parsed, err = parse_and_validate_png_bytes(img_4x4, max_pixels=15)
        assert parsed is None
        assert err == {
            "reason": "image_too_large",
            "width": 4,
            "height": 4,
            "max_pixels": 15,
            "file_size": len(img_4x4),
        }

        parsed_file, err_file = parse_and_validate_png_file(img_file, max_pixels=15)
        assert parsed_file is None
        assert err_file == err

        # Clamping above MAX_PNG_PIXELS enforces MAX_PNG_PIXELS before zlib inflation.
        parsed_huge, err_huge = parse_and_validate_png_bytes(
            png_64mp_plus, max_pixels=MAX_PNG_PIXELS + 100
        )
        assert parsed_huge is None
        assert err_huge == {
            "reason": "image_too_large",
            "width": 8001,
            "height": 8001,
            "max_pixels": MAX_PNG_PIXELS,
            "file_size": len(png_64mp_plus),
        }

        # visual_diff entrypoints reject BEFORE zlib inflation for explicit & default caps.
        with pytest.raises(FabricError, match="pixel budget"):
            decode_png_rgba16(img_4x4, max_pixels=15)
        with pytest.raises(FabricError, match="pixel budget"):
            compare_png_bytes(img_4x4, img_4x4, max_pixels=15)
        with pytest.raises(FabricError, match="pixel budget"):
            compare_png_files(img_file, img_file, max_pixels=15)
        with pytest.raises(FabricError, match="pixel budget"):
            decode_png_rgba16(png_25mp)
        with pytest.raises(FabricError, match="pixel budget"):
            compare_png_files(file_25mp, img_file)

    @pytest.mark.parametrize("bad_max_pixels", [True, False, 0, -1, 1.5, "16"])
    def test_png_parser_rejects_invalid_max_pixels(
        self, tmp_path: Path, bad_max_pixels: object
    ) -> None:
        img = _solid_rgba8_png(2, 2, (1, 2, 3, 255))
        img_file = tmp_path / "img.png"
        img_file.write_bytes(img)

        parsed_b, err_b = parse_and_validate_png_bytes(
            img,
            max_pixels=bad_max_pixels,  # type: ignore[arg-type]
        )
        assert parsed_b is None
        assert err_b == {"reason": "invalid_max_pixels"}

        parsed_f, err_f = parse_and_validate_png_file(
            img_file,
            max_pixels=bad_max_pixels,  # type: ignore[arg-type]
        )
        assert parsed_f is None
        assert err_f == {"reason": "invalid_max_pixels"}

    @pytest.mark.parametrize(
        "bad_tolerance",
        [True, False, -1, 256, 1.5, "2", pytest.param(10**5000, id="huge_int")],
    )
    def test_invalid_channel_tolerance_rejected(self, bad_tolerance: object) -> None:
        png = _solid_rgba8_png(2, 2, (0, 0, 0, 255))
        with pytest.raises(FabricError):
            compare_png_bytes(png, png, channel_tolerance=bad_tolerance)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "bad_ratio",
        [
            True,
            False,
            math.nan,
            math.inf,
            -math.inf,
            -0.001,
            1.001,
            "0.02",
            pytest.param(10**5000, id="huge_int"),
        ],
    )
    def test_invalid_max_diff_ratio_rejected(self, bad_ratio: object) -> None:
        png = _solid_rgba8_png(2, 2, (0, 0, 0, 255))
        with pytest.raises(FabricError):
            compare_png_bytes(png, png, max_diff_ratio=bad_ratio)  # type: ignore[arg-type]

    def test_invalid_png_and_palette_index_out_of_range(self) -> None:
        with pytest.raises(FabricError, match="Invalid PNG"):
            decode_png_rgba16(b"not a png")

        # Valid 2-entry palette, pixel references index 2 (out of range)
        bad_pal_png = _encode_general_png(
            1,
            1,
            [[(2,)]],
            color_type=3,
            bit_depth=8,
            palette=[(255, 0, 0), (0, 255, 0)],
        )
        with pytest.raises(FabricError, match="palette index"):
            decode_png_rgba16(bad_pal_png)

    def test_encode_rgba8_png_validation(self) -> None:
        with pytest.raises(FabricError):
            encode_rgba8_png(True, 1, b"\x00\x00\x00\x00")
        with pytest.raises(FabricError):
            encode_rgba8_png(0, 1, b"")
        with pytest.raises(FabricError):
            encode_rgba8_png(2, 2, b"\x00" * 12)
        with pytest.raises(FabricError):
            encode_rgba8_png(MAX_DIFF_PIXELS, 2, b"")

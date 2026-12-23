from __future__ import annotations

import json
import os
import plistlib
import random
import struct
import subprocess
import zlib
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import simbox.smoke as smoke_mod
from simbox.errors import IphoneBridgeError, SshError, VmError
from simbox.iphone import (
    _ENV_AND_DEVICES_PROBE_CMD,
    GuestEnvironmentInfo,
    GuestSshClient,
    IphoneBridge,
    SimulatorDevice,
    SshConfig,
)
from simbox.smoke import (
    _ADAM7_PASSES,
    _MAX_UNIQUE_COLOR_WITNESSES,
    _resolve_app_bundle_id,
    _select_simulator_device,
    _unfilter_scanline,
    is_png_non_blank,
    run_iphone_smoke_test,
)


def _make_png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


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


def _filter_scanlines(rows: list[bytes], bpp: int, filter_type: int) -> bytes:
    raw_scanlines = bytearray()
    stride = len(rows[0]) if rows else 0
    prev = bytes(stride)
    for row in rows:
        raw_scanlines.append(filter_type)
        if filter_type == 0:
            raw_scanlines.extend(row)
        elif filter_type == 1:  # Sub
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                raw_scanlines.append((val - left) & 0xFF)
        elif filter_type == 2:  # Up
            for i, val in enumerate(row):
                raw_scanlines.append((val - prev[i]) & 0xFF)
        elif filter_type == 3:  # Average
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                raw_scanlines.append((val - ((left + prev[i]) >> 1)) & 0xFF)
        elif filter_type == 4:  # Paeth
            for i, val in enumerate(row):
                left = row[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                raw_scanlines.append((val - _paeth_predictor(left, up, up_left)) & 0xFF)
        else:
            raise AssertionError(f"Unsupported test filter {filter_type}")
        prev = row
    return bytes(raw_scanlines)


def _write_png(
    path: Path,
    width: int,
    height: int,
    rows: list[bytes],
    *,
    bit_depth: int = 8,
    color_type: int = 2,
    filter_type: int = 0,
    interlace: int = 0,
    palette: list[tuple[int, int, int]] | None = None,
    trns: bytes | None = None,
    extra_chunks_before_idat: list[tuple[bytes, bytes]] | None = None,
) -> Path:
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    bpp = max(1, (channels * bit_depth + 7) // 8)
    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type, 0, 0, interlace)

    if interlace == 0:
        raw_bytes = _filter_scanlines(rows, bpp, filter_type)
    else:
        # Build Adam7 passes from 8-bit or 16-bit full rows
        assert bit_depth in (8, 16)
        raw_buf = bytearray()
        for x0, y0, dx, dy in _ADAM7_PASSES:
            pw = (width - x0 + dx - 1) // dx
            ph = (height - y0 + dy - 1) // dy
            if pw <= 0 or ph <= 0:
                continue
            pass_rows: list[bytes] = []
            for py in range(ph):
                y = y0 + py * dy
                row_buf = bytearray()
                for px in range(pw):
                    x = x0 + px * dx
                    off = x * bpp
                    row_buf.extend(rows[y][off : off + bpp])
                pass_rows.append(bytes(row_buf))
            raw_buf.extend(_filter_scanlines(pass_rows, bpp, filter_type))
        raw_bytes = bytes(raw_buf)

    idat = zlib.compress(raw_bytes)
    chunks = [_make_png_chunk(b"IHDR", ihdr)]
    if palette is not None:
        plte_bytes = bytes(ch for rgb in palette for ch in rgb)
        chunks.append(_make_png_chunk(b"PLTE", plte_bytes))
    if trns is not None:
        chunks.append(_make_png_chunk(b"tRNS", trns))
    if extra_chunks_before_idat:
        for ctype, cdata in extra_chunks_before_idat:
            chunks.append(_make_png_chunk(ctype, cdata))
    chunks.append(_make_png_chunk(b"IDAT", idat))
    chunks.append(_make_png_chunk(b"IEND", b""))
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"".join(chunks))
    return path


class TestPngNonBlankValidator:
    def test_solid_black_png_returns_false(self, tmp_path: Path) -> None:
        w, h = 32, 32
        black_row = b"\x00\x00\x00" * w
        png = _write_png(tmp_path / "black.png", w, h, [black_row] * h, color_type=2)
        ok, meta = is_png_non_blank(png)
        assert ok is False
        assert meta["reason"] == "blank_uniform_frame"
        assert meta["width"] == 32
        assert meta["height"] == 32

    def test_solid_white_png_with_sub_and_up_filters_returns_false(self, tmp_path: Path) -> None:
        w, h = 24, 24
        white_row = b"\xff\xff\xff\xff" * w
        for flt in (0, 1, 2):
            png = _write_png(
                tmp_path / f"white-{flt}.png",
                w,
                h,
                [white_row] * h,
                color_type=6,
                filter_type=flt,
            )
            ok, meta = is_png_non_blank(png)
            assert ok is False
            assert meta["reason"] == "blank_uniform_frame"

    def test_multicolor_gradient_png_returns_true(self, tmp_path: Path) -> None:
        w, h = 32, 32
        rows = []
        for y in range(h):
            row = bytearray()
            for x in range(w):
                row.extend((x * 8 % 256, y * 8 % 256, (x + y) * 4 % 256))
            rows.append(bytes(row))
        for flt in (0, 1, 2, 3, 4):
            png = _write_png(
                tmp_path / f"grad-{flt}.png",
                w,
                h,
                rows,
                color_type=2,
                filter_type=flt,
            )
            ok, meta = is_png_non_blank(png)
            assert ok is True
            assert meta["width"] == 32
            assert meta["height"] == 32
            assert meta["unique_pixels"] >= 2
            assert meta["channel_spread"] > 0

        # Solid blank with Average (3) and Paeth (4) filters must still return False
        solid_row = b"\x20\x40\x60" * w
        for flt in (3, 4):
            blank_png = _write_png(
                tmp_path / f"solid-{flt}.png",
                w,
                h,
                [solid_row] * h,
                color_type=2,
                filter_type=flt,
            )
            ok_b, meta_b = is_png_non_blank(blank_png)
            assert ok_b is False
            assert meta_b["reason"] == "blank_uniform_frame"

    def test_indexed_plte_blank_duplicate_bw_and_out_of_range(self, tmp_path: Path) -> None:
        w, h = 16, 16
        # Alternating indices 0 and 1, but palette maps BOTH to (0,0,0) -> blank!
        alt_row = bytes([0, 1] * (w // 2))
        dup_plte = _write_png(
            tmp_path / "plte-dup.png",
            w,
            h,
            [alt_row] * h,
            color_type=3,
            palette=[(0, 0, 0), (0, 0, 0)],
        )
        ok_dup, meta_dup = is_png_non_blank(dup_plte)
        assert ok_dup is False
        assert meta_dup["reason"] == "blank_uniform_frame"

        # High-contrast B&W palette -> non-blank with channel_spread == 255
        bw_plte = _write_png(
            tmp_path / "plte-bw.png",
            w,
            h,
            [alt_row] * h,
            color_type=3,
            palette=[(0, 0, 0), (255, 255, 255)],
        )
        ok_bw, meta_bw = is_png_non_blank(bw_plte)
        assert ok_bw is True
        assert meta_bw["channel_spread"] == 255

        # Out-of-range palette index -> rejected
        bad_row = bytes([2] * w)
        oob_plte = _write_png(
            tmp_path / "plte-oob.png",
            w,
            h,
            [bad_row] * h,
            color_type=3,
            palette=[(0, 0, 0), (255, 255, 255)],
        )
        ok_oob, meta_oob = is_png_non_blank(oob_plte)
        assert ok_oob is False
        assert meta_oob["reason"] == "palette_index_out_of_range"

    def test_gray_alpha_1bit_16bit_and_adam7_interlaced(self, tmp_path: Path) -> None:
        # color_type 4 (Grayscale + Alpha)
        w, h = 16, 16
        ga_blank = _write_png(tmp_path / "ga-blank.png", w, h, [b"\x80\xff" * w] * h, color_type=4)
        assert is_png_non_blank(ga_blank)[0] is False
        ga_rows = [bytes(b for x in range(w) for b in ((x * 16) % 256, 255)) for _ in range(h)]
        ga_ok = _write_png(tmp_path / "ga-ok.png", w, h, ga_rows, color_type=4)
        assert is_png_non_blank(ga_ok)[0] is True

        # 1-bit Grayscale B&W (0xAA = alternating 1,0,1,0,1,0,1,0) vs all-black (0x00)
        onebit_bw = _write_png(
            tmp_path / "1bit-bw.png", 16, 16, [b"\xaa\xaa"] * 16, bit_depth=1, color_type=0
        )
        ok_1b, meta_1b = is_png_non_blank(onebit_bw)
        assert ok_1b is True
        assert meta_1b["channel_spread"] == 255
        onebit_blank = _write_png(
            tmp_path / "1bit-blank.png", 16, 16, [b"\x00\x00"] * 16, bit_depth=1, color_type=0
        )
        assert is_png_non_blank(onebit_blank)[0] is False

        # 16-bit RGB solid blank vs bottom-half-only content
        black16 = b"\x00\x00\x00\x00\x00\x00" * 16
        white16 = b"\xff\xff\xff\xff\xff\xff" * 16
        solid16 = _write_png(
            tmp_path / "16bit-blank.png", 16, 20, [black16] * 20, bit_depth=16, color_type=2
        )
        assert is_png_non_blank(solid16)[0] is False
        bottom16 = _write_png(
            tmp_path / "16bit-bottom.png",
            16,
            20,
            [black16] * 12 + [white16] * 8,
            bit_depth=16,
            color_type=2,
        )
        ok_16, meta_16 = is_png_non_blank(bottom16)
        assert ok_16 is True
        assert meta_16["channel_spread"] == 65535

        # Full 16-bit precision: shades sharing the same upper byte (0x1000 vs 0x10ff)
        # must NOT collapse to the same pixel under >> 8.
        shade_a = b"\x10\x00\x10\x00\x10\x00" * 16
        shade_b = b"\x10\xff\x10\xff\x10\xff" * 16
        subtle16 = _write_png(
            tmp_path / "16bit-subtle.png",
            16,
            4,
            [shade_a, shade_a, shade_b, shade_b],
            bit_depth=16,
            color_type=2,
        )
        ok_sub16, meta_sub16 = is_png_non_blank(subtle16)
        assert ok_sub16 is True
        assert meta_sub16["channel_spread"] == 0xFF

        # Adam7 interlaced (interlace=1): blank vs non-blank
        adam7_blank = _write_png(
            tmp_path / "adam7-blank.png",
            16,
            16,
            [b"\x10\x20\x30" * 16] * 16,
            color_type=2,
            interlace=1,
        )
        assert is_png_non_blank(adam7_blank)[0] is False
        adam7_rows = [bytes(b for x in range(16) for b in (x * 15, y * 15, 128)) for y in range(16)]
        adam7_ok = _write_png(
            tmp_path / "adam7-ok.png",
            16,
            16,
            adam7_rows,
            color_type=2,
            filter_type=4,
            interlace=1,
        )
        assert is_png_non_blank(adam7_ok)[0] is True

    def test_rejects_malformed_crc_bomb_truncated_zlib_non_consec_idat_bad_ihdr_and_fifo(
        self, tmp_path: Path
    ) -> None:
        # 1. Invalid (color_type, bit_depth): RGB (2) with bit_depth=4
        bad_ihdr_blob = (
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", struct.pack(">IIBBBBB", 8, 8, 4, 2, 0, 0, 0))
            + _make_png_chunk(b"IDAT", zlib.compress(b"\x00" * 100))
            + _make_png_chunk(b"IEND", b"")
        )
        bad_ihdr = tmp_path / "bad-ihdr.png"
        bad_ihdr.write_bytes(bad_ihdr_blob)
        ok, meta = is_png_non_blank(bad_ihdr)
        assert ok is False
        assert meta["reason"] == "invalid_ihdr_metadata"

        # 2. CRC mismatch
        good_png = _write_png(
            tmp_path / "good.png",
            8,
            8,
            [bytes(b for x in range(8) for b in (x * 30, 0, 255))] * 8,
        )
        raw = bytearray(good_png.read_bytes())
        raw[16] ^= 0xFF  # Corrupt IHDR payload without updating CRC
        bad_crc = tmp_path / "bad-crc.png"
        bad_crc.write_bytes(bytes(raw))
        ok_crc, meta_crc = is_png_non_blank(bad_crc)
        assert ok_crc is False
        assert meta_crc["reason"] == "invalid_chunk_crc"

        # 3. Non-consecutive IDAT chunks
        ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0)
        zdata = zlib.compress(b"\x00" + b"\x00\x01\x02" * 4 + (b"\x00" + b"\xff\x00\x00" * 4) * 3)
        non_consec = tmp_path / "non-consec.png"
        non_consec.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr)
            + _make_png_chunk(b"IDAT", zdata[:10])
            + _make_png_chunk(b"tEXt", b"k\x00v")
            + _make_png_chunk(b"IDAT", zdata[10:])
            + _make_png_chunk(b"IEND", b"")
        )
        ok_nc, meta_nc = is_png_non_blank(non_consec)
        assert ok_nc is False
        assert meta_nc["reason"] == "non_consecutive_idat"

        # 4. Non-empty IEND
        bad_iend = tmp_path / "bad-iend.png"
        bad_iend.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr)
            + _make_png_chunk(b"IDAT", zdata)
            + _make_png_chunk(b"IEND", b"junk")
        )
        ok_ie, meta_ie = is_png_non_blank(bad_iend)
        assert ok_ie is False
        assert meta_ie["reason"] == "invalid_iend_length"

        # 5. Truncated zlib stream (missing Adler-32 trailer)
        trunc_z = tmp_path / "trunc-zlib.png"
        trunc_z.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr)
            + _make_png_chunk(b"IDAT", zdata[:-4])
            + _make_png_chunk(b"IEND", b"")
        )
        ok_tz, meta_tz = is_png_non_blank(trunc_z)
        assert ok_tz is False
        assert meta_tz["reason"] == "truncated_zlib_stream"

        # 6. Zlib decompression bomb (uncompressed > expected_raw_bytes)
        bomb = tmp_path / "bomb.png"
        bomb.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr)
            + _make_png_chunk(b"IDAT", zlib.compress(b"\x00" * 100_000))
            + _make_png_chunk(b"IEND", b"")
        )
        ok_b, meta_b = is_png_non_blank(bomb)
        assert ok_b is False
        assert meta_b["reason"] == "decompressed_size_exceeded"

        # 7. FIFO non-regular file rejected without blocking
        fifo = tmp_path / "pipe.png"
        os.mkfifo(fifo)
        ok_f, meta_f = is_png_non_blank(fifo)
        assert ok_f is False
        assert meta_f["reason"] == "not_regular_file"

    def test_truncated_and_non_png_files_return_false(self, tmp_path: Path) -> None:
        not_png = tmp_path / "fake.png"
        not_png.write_bytes(b"NOT A PNG FILE AT ALL" * 10)
        ok, meta = is_png_non_blank(not_png)
        assert ok is False
        assert meta["reason"] == "invalid_png_signature"

        grad_rows = [
            bytes(b for x in range(32) for b in ((x * 7) % 256, (y * 9) % 256, (x ^ y) * 5 % 256))
            for y in range(32)
        ]
        valid = _write_png(tmp_path / "valid.png", 32, 32, grad_rows)
        truncated = tmp_path / "trunc.png"
        truncated.write_bytes(valid.read_bytes()[:-10])
        ok_t, meta_t = is_png_non_blank(truncated)
        assert ok_t is False
        assert "truncated" in meta_t["reason"] or "incomplete" in meta_t["reason"]

        ok_missing, _ = is_png_non_blank(tmp_path / "missing.png")
        assert ok_missing is False

    def test_alpha_trns_plte_limit_trailing_iend_and_unknown_critical_chunks(
        self, tmp_path: Path
    ) -> None:
        w, h = 8, 8
        # 1. RGBA with alpha == 0 everywhere and differing hidden RGB -> blank!
        hidden_rgb_rows = [
            bytes(b for x in range(w) for b in ((x * 30) % 256, 200, 100, 0)) for _ in range(h)
        ]
        rgba_trans = _write_png(tmp_path / "rgba-trans.png", w, h, hidden_rgb_rows, color_type=6)
        ok_rt, meta_rt = is_png_non_blank(rgba_trans)
        assert ok_rt is False
        assert meta_rt["reason"] == "blank_uniform_frame"

        # RGBA with opaque black + fully transparent -> non-blank!
        rgba_shape = _write_png(
            tmp_path / "rgba-shape.png",
            w,
            h,
            [b"\x00\x00\x00\xff" * w] * 4 + [b"\x00\x00\x00\x00" * w] * 4,
            color_type=6,
        )
        assert is_png_non_blank(rgba_shape)[0] is True

        # 2. Gray+Alpha with alpha == 0 everywhere and differing hidden gray -> blank!
        ga_trans = _write_png(
            tmp_path / "ga-trans.png",
            w,
            h,
            [bytes(b for x in range(w) for b in ((x * 25) % 256, 0)) for _ in range(h)],
            color_type=4,
        )
        assert is_png_non_blank(ga_trans)[0] is False

        # 3. Indexed (color_type=3) with tRNS setting alpha=0 for both palette entries -> blank!
        alt_row = bytes([0, 1] * (w // 2))
        idx_trans = _write_png(
            tmp_path / "idx-trns.png",
            w,
            h,
            [alt_row] * h,
            color_type=3,
            palette=[(255, 0, 0), (0, 255, 0)],
            trns=b"\x00\x00",
        )
        assert is_png_non_blank(idx_trans)[0] is False

        # 4. RGB (color_type=2) with tRNS marking the only color transparent -> blank!
        rgb_trns = _write_png(
            tmp_path / "rgb-trns.png",
            w,
            h,
            [b"\x01\x02\x03" * w] * h,
            color_type=2,
            trns=struct.pack(">HHH", 1, 2, 3),
        )
        assert is_png_non_blank(rgb_trns)[0] is False

        # 5. Grayscale (color_type=0) with tRNS making half transparent, half opaque -> non-blank!
        gray_trns = _write_png(
            tmp_path / "gray-trns.png",
            w,
            h,
            [b"\x00" * w] * 4 + [b"\x01" * w] * 4,
            color_type=0,
            trns=struct.pack(">H", 0),
        )
        assert is_png_non_blank(gray_trns)[0] is True

        # 6. PLTE with > (1 << bit_depth) entries (1-bit indexed with 3 entries) -> rejected
        over_plte = _write_png(
            tmp_path / "over-plte.png",
            8,
            8,
            [b"\xaa"] * 8,
            bit_depth=1,
            color_type=3,
            palette=[(0, 0, 0), (255, 255, 255), (128, 0, 0)],
        )
        ok_op, meta_op = is_png_non_blank(over_plte)
        assert ok_op is False
        assert meta_op["reason"] == "invalid_plte_length"

        # 7. Trailing bytes after IEND -> rejected
        valid = _write_png(
            tmp_path / "base-valid.png",
            8,
            8,
            [b"\x00\x00\x00" * 8] * 4 + [b"\xff\xff\xff" * 8] * 4,
            color_type=2,
        )
        trailing = tmp_path / "trailing-iend.png"
        trailing.write_bytes(valid.read_bytes() + b"JUNK")
        ok_tr, meta_tr = is_png_non_blank(trailing)
        assert ok_tr is False
        assert meta_tr["reason"] == "trailing_data_after_iend"

        # 8. Unknown critical chunk (uppercase first byte) rejected; unknown ancillary allowed
        crit_png = _write_png(
            tmp_path / "unknown-crit.png",
            8,
            8,
            [b"\x00\x00\x00" * 8] * 4 + [b"\xff\xff\xff" * 8] * 4,
            color_type=2,
            extra_chunks_before_idat=[(b"FAKE", b"1234")],
        )
        ok_cr, meta_cr = is_png_non_blank(crit_png)
        assert ok_cr is False
        assert meta_cr["reason"].startswith("unknown_critical_chunk")

        anc_png = _write_png(
            tmp_path / "unknown-anc.png",
            8,
            8,
            [b"\x00\x00\x00" * 8] * 4 + [b"\xff\xff\xff" * 8] * 4,
            color_type=2,
            extra_chunks_before_idat=[(b"fAKe", b"1234")],
        )
        assert is_png_non_blank(anc_png)[0] is True

    def test_handcrafted_paeth_and_adam7_pass7_independent_fixtures(self, tmp_path: Path) -> None:
        # Hand-crafted 2x2 8-bit grayscale Paeth-filtered PNG WITHOUT calling production helpers.
        # Target pixels:
        #   Row 0: [10, 40] -> prev=[0,0]
        #     x=0: a=0, b=0, c=0 => pred=0 => raw=10
        #     x=1: a=10, b=0, c=0 => p=10, pa=0, pb=10, pc=10 => pred=10 => raw=(40-10)=30
        #   Row 1: [50, 50] -> prev=[10,40]
        #     x=0: a=0, b=10, c=0 => p=10, pa=10, pb=0, pc=10 => pred=10 => raw=(50-10)=40
        #     x=1: a=50, b=40, c=10 => p=80, pa=30, pb=40, pc=70 => pred=50 => raw=(50-50)=0
        # Also include a solid uniform 2x2 Paeth PNG where all pixels = 50:
        #   Row 0: filter=4, raw=[50, 0]
        #   Row 1: filter=4, raw=[0, 0]  (x=0: a=0,b=50,c=0->50; x=1: a=50,b=50,c=50->50)
        ihdr_2x2_gray = struct.pack(">IIBBBBB", 2, 2, 8, 0, 0, 0, 0)
        paeth_nonblank_raw = bytes([4, 10, 30, 4, 40, 0])
        paeth_nonblank = tmp_path / "handcrafted-paeth-nonblank.png"
        paeth_nonblank.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr_2x2_gray)
            + _make_png_chunk(b"IDAT", zlib.compress(paeth_nonblank_raw))
            + _make_png_chunk(b"IEND", b"")
        )
        ok_p, meta_p = is_png_non_blank(paeth_nonblank)
        assert ok_p is True
        assert meta_p["channel_spread"] == 40

        paeth_solid_raw = bytes([4, 50, 0, 4, 0, 0])
        paeth_solid = tmp_path / "handcrafted-paeth-solid.png"
        paeth_solid.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr_2x2_gray)
            + _make_png_chunk(b"IDAT", zlib.compress(paeth_solid_raw))
            + _make_png_chunk(b"IEND", b"")
        )
        ok_ps, meta_ps = is_png_non_blank(paeth_solid)
        assert ok_ps is False
        assert meta_ps["reason"] == "blank_uniform_frame"

        # Hand-crafted 2x2 8-bit grayscale Adam7 interlaced PNG (interlace=1):
        # For 2x2, populated RFC 2083 Adam7 passes are:
        #   Pass 1 (x0=0,y0=0,dx=8,dy=8): 1x1 -> (0,0) = 0x00 -> scanline: [0, 0x00]
        #   Pass 2 (x0=4,y0=0): empty
        #   Pass 3 (x0=0,y0=4): empty
        #   Pass 4 (x0=2,y0=0): empty
        #   Pass 5 (x0=0,y0=2): empty
        #   Pass 6 (x0=1,y0=0,dx=2,dy=2): 1x1 -> (1,0) = 0x00 -> scanline: [0, 0x00]
        #   Pass 7 (x0=0,y0=1,dx=1,dy=2): 2x1 -> (0,1)=0x00, (1,1)=0xFF -> scanline: [0, 0x00, 0xFF]
        # Only pass 7 contains the white pixel 0xFF!
        ihdr_2x2_adam7 = struct.pack(">IIBBBBB", 2, 2, 8, 0, 0, 0, 1)
        adam7_pass7_raw = bytes([0, 0x00, 0, 0x00, 0, 0x00, 0xFF])
        adam7_pass7 = tmp_path / "handcrafted-adam7-pass7.png"
        adam7_pass7.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr_2x2_adam7)
            + _make_png_chunk(b"IDAT", zlib.compress(adam7_pass7_raw))
            + _make_png_chunk(b"IEND", b"")
        )
        ok_a7, meta_a7 = is_png_non_blank(adam7_pass7)
        assert ok_a7 is True
        assert meta_a7["channel_spread"] == 255


class TestRunIphoneSmokeTest:
    @pytest.fixture(autouse=True)
    def _patch_smoke_sleep(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(smoke_mod, "_sleep", lambda _secs: None)

    def _make_mock_bridge(self, *, simctl_ok: bool = True, booted: bool = False) -> MagicMock:
        bridge = MagicMock(spec=IphoneBridge)
        bridge.check_environment.return_value = GuestEnvironmentInfo(
            macos_version="27.2.1",
            macos_build="26B131",
            arch="arm64",
            xcode_version="Xcode 18.0",
            simctl_available=simctl_ok,
            runtimes=["iOS 27.2"],
        )
        bridge.list_devices.return_value = [
            SimulatorDevice(
                udid="12345678-1234-1234-1234-1234567890AB",
                name="iPhone 17 Pro",
                state="Booted" if booted else "Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            )
        ]
        bridge.boot.return_value = "Booted simulator"
        bridge.wait_booted.return_value = "Simulator boot completed"
        bridge.install_app.return_value = "Installed app"
        bridge.launch_app.return_value = "com.x10x.app: 42"
        bridge.open_url.return_value = "Opened URL"
        return bridge

    def test_full_smoke_test_passes_on_non_blank_png(self, tmp_path: Path) -> None:
        bridge = self._make_mock_bridge(booted=False)
        out_png = tmp_path / "smoke.png"
        app_dir = tmp_path / "Demo.app"
        app_dir.mkdir()

        def fake_screenshot(_udid: str, dest: Path) -> Path:
            w, h = 16, 16
            grad_rows = [
                bytes(b for x in range(w) for b in (x * 15, y * 15, 200)) for y in range(h)
            ]
            return _write_png(dest, w, h, grad_rows, color_type=2)

        bridge.screenshot.side_effect = fake_screenshot

        res = run_iphone_smoke_test(
            bridge,
            "ios27",
            test_url="exp://127.0.0.1:8081",
            screenshot_out=out_png,
            app_bundle=app_dir,
            bundle_id="com.x10x.app",
        )

        assert res.passed is True
        assert res.non_blank is True
        assert res.error is None
        assert res.device_udid == "12345678-1234-1234-1234-1234567890AB"
        assert res.url_opened == "exp://127.0.0.1:8081"
        assert res.screenshot_path == out_png
        assert res.screenshot_bytes > 0
        bridge.wait_booted.assert_called_once_with("12345678-1234-1234-1234-1234567890AB")
        step_names = [s["step"] for s in res.steps]
        assert step_names == [
            "check_environment",
            "list_devices",
            "boot",
            "bootstatus",
            "install_app",
            "launch_app",
            "open_url",
            "screenshot",
            "verify_png",
        ]
        res_dict = res.to_dict()
        assert res_dict["ok"] is True
        assert res_dict["passed"] is True

    def test_app_or_bundle_id_without_url_does_not_open_example_com(self, tmp_path: Path) -> None:
        bridge = self._make_mock_bridge(booted=True)
        out_png = tmp_path / "app-smoke.png"

        def fake_screenshot(_udid: str, dest: Path) -> Path:
            grad_rows = [
                bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)
            ]
            return _write_png(dest, 16, 16, grad_rows, color_type=2)

        bridge.screenshot.side_effect = fake_screenshot

        res = run_iphone_smoke_test(
            bridge,
            "ios27",
            bundle_id="com.x10x.app",
            screenshot_out=out_png,
        )
        assert res.passed is True
        assert res.url_opened is None
        bridge.open_url.assert_not_called()
        assert "open_url" not in [s["step"] for s in res.steps]

    def test_bridge_wait_booted_runs_simctl_bootstatus_b(self) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        ssh.run.return_value = MagicMock(stdout="Boot complete\n")
        bridge = IphoneBridge(ssh)
        udid = "12345678-1234-1234-1234-1234567890AB"
        out = bridge.wait_booted(udid, timeout=45.0)
        assert out == "Boot complete"
        ssh.run.assert_called_once()
        cmd = ssh.run.call_args.args[0]
        assert f"xcrun simctl bootstatus {udid} -b" in cmd
        assert "exit 124" in cmd
        assert ssh.run.call_args.kwargs["timeout"] == 55.0
        assert SshConfig().host == "127.0.0.1"

    def test_smoke_test_fails_on_blank_black_screenshot(self, tmp_path: Path) -> None:
        bridge = self._make_mock_bridge(booted=True)
        out_png = tmp_path / "blank.png"

        def fake_blank(_udid: str, dest: Path) -> Path:
            return _write_png(dest, 16, 16, [b"\x00\x00\x00" * 16] * 16, color_type=2)

        bridge.screenshot.side_effect = fake_blank

        res = run_iphone_smoke_test(bridge, "ios27", screenshot_out=out_png)
        assert res.passed is False
        assert res.non_blank is False
        assert res.error is not None
        assert "blank_uniform_frame" in res.error
        bridge.boot.assert_not_called()

    def test_smoke_test_fails_cleanly_when_simctl_unavailable(self, tmp_path: Path) -> None:
        bridge = self._make_mock_bridge(simctl_ok=False)
        res = run_iphone_smoke_test(bridge, "ios27", screenshot_out=tmp_path / "s.png")
        assert res.passed is False
        assert res.error is not None
        assert "simctl" in res.error.lower()

    def test_validates_upfront_arguments(self) -> None:
        bridge = self._make_mock_bridge()
        with pytest.raises(VmError):
            run_iphone_smoke_test(bridge, "--evil")
        with pytest.raises(IphoneBridgeError):
            run_iphone_smoke_test(bridge, "ios27", test_url="not a url")

    def test_preexisting_valid_out_file_not_mistaken_or_clobbered_on_blank_capture(
        self, tmp_path: Path
    ) -> None:
        bridge = self._make_mock_bridge(booted=True)
        out_png = tmp_path / "existing.png"
        grad_rows = [bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)]
        _write_png(out_png, 16, 16, grad_rows, color_type=2)
        stale_bytes = out_png.read_bytes()

        seen_capture_dests: list[Path] = []

        def fake_blank(_udid: str, dest: Path) -> Path:
            seen_capture_dests.append(dest)
            assert dest != out_png
            assert dest.parent == out_png.parent
            return _write_png(dest, 16, 16, [b"\x00\x00\x00" * 16] * 16, color_type=2)

        bridge.screenshot.side_effect = fake_blank

        res = run_iphone_smoke_test(bridge, "ios27", screenshot_out=out_png)
        assert res.passed is False
        assert res.screenshot_path is None
        assert len(seen_capture_dests) == 3  # initial capture + 2 blank-frame retries
        assert all(not p.exists() for p in seen_capture_dests)
        assert out_png.read_bytes() == stale_bytes

    def test_blank_uniform_frame_retries_succeed_and_clean_up_blank_temps(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bridge = self._make_mock_bridge(booted=True)
        out_png = tmp_path / "recovered.png"
        grad_rows = [bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)]

        sleep_calls: list[float] = []
        monkeypatch.setattr("simbox.smoke._sleep", lambda s: sleep_calls.append(s))

        capture_dests: list[Path] = []

        def fake_screenshot(_udid: str, dest: Path) -> Path:
            capture_dests.append(dest)
            if len(capture_dests) == 1:
                return _write_png(dest, 16, 16, [b"\x00\x00\x00" * 16] * 16, color_type=2)
            return _write_png(dest, 16, 16, grad_rows, color_type=2)

        bridge.screenshot.side_effect = fake_screenshot
        res = run_iphone_smoke_test(bridge, "ios27", screenshot_out=out_png, settle_seconds=2.0)

        assert res.passed is True
        assert res.screenshot_path == out_png
        assert out_png.is_file()
        assert len(capture_dests) == 2
        assert not capture_dests[0].exists()
        assert sleep_calls == [2.0, 1.5]

    def test_blank_frame_not_retried_when_settle_zero_or_non_blank_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sleep_calls: list[float] = []
        monkeypatch.setattr("simbox.smoke._sleep", lambda s: sleep_calls.append(s))

        # 1. settle_seconds == 0 disables blank-frame retries
        bridge1 = self._make_mock_bridge(booted=True)
        bridge1.screenshot.side_effect = lambda _u, d: _write_png(
            d, 16, 16, [b"\x00\x00\x00" * 16] * 16, color_type=2
        )
        res1 = run_iphone_smoke_test(
            bridge1, "ios27", screenshot_out=tmp_path / "zero.png", settle_seconds=0.0
        )
        assert res1.passed is False
        assert bridge1.screenshot.call_count == 1
        assert sleep_calls == []

        # 2. Corrupt PNG (non-blank_uniform_frame reason) does not retry even with settle > 0
        bridge2 = self._make_mock_bridge(booted=True)

        def fake_corrupt(_u: str, d: Path) -> Path:
            d.write_bytes(b"not a png at all")
            return d

        bridge2.screenshot.side_effect = fake_corrupt
        res2 = run_iphone_smoke_test(
            bridge2, "ios27", screenshot_out=tmp_path / "corrupt.png", settle_seconds=2.0
        )
        assert res2.passed is False
        assert bridge2.screenshot.call_count == 1
        assert sleep_calls == [2.0]

    def test_app_only_auto_resolves_bundle_id_and_rejects_missing_info_plist_before_boot(
        self, tmp_path: Path
    ) -> None:
        # 1. Valid iOS .app with Info.plist auto-resolves CFBundleIdentifier and launches
        bridge = self._make_mock_bridge(booted=True)
        app_ios = tmp_path / "IosDemo.app"
        app_ios.mkdir()
        with (app_ios / "Info.plist").open("wb") as fh:
            plistlib.dump({"CFBundleIdentifier": "com.x10x.iosdemo"}, fh)

        def fake_screenshot(_udid: str, dest: Path) -> Path:
            grad_rows = [
                bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)
            ]
            return _write_png(dest, 16, 16, grad_rows, color_type=2)

        bridge.screenshot.side_effect = fake_screenshot
        res = run_iphone_smoke_test(
            bridge, "ios27", app_bundle=app_ios, screenshot_out=tmp_path / "ios.png"
        )
        assert res.passed is True
        bridge.install_app.assert_called_once_with("12345678-1234-1234-1234-1234567890AB", app_ios)
        bridge.launch_app.assert_called_once_with(
            "12345678-1234-1234-1234-1234567890AB", "com.x10x.iosdemo"
        )
        bridge.open_url.assert_not_called()

        # 2. Valid macOS-style Contents/Info.plist also resolves
        bridge2 = self._make_mock_bridge(booted=True)
        bridge2.screenshot.side_effect = fake_screenshot
        app_mac = tmp_path / "MacDemo.app"
        (app_mac / "Contents").mkdir(parents=True)
        with (app_mac / "Contents" / "Info.plist").open("wb") as fh:
            plistlib.dump({"CFBundleIdentifier": "com.x10x.macdemo"}, fh)
        res2 = run_iphone_smoke_test(
            bridge2, "ios27", app_bundle=app_mac, screenshot_out=tmp_path / "mac.png"
        )
        assert res2.passed is True
        bridge2.launch_app.assert_called_once_with(
            "12345678-1234-1234-1234-1234567890AB", "com.x10x.macdemo"
        )

        # 3. Missing Info.plist fails BEFORE touching the bridge/simulator
        bridge3 = self._make_mock_bridge(booted=False)
        empty_app = tmp_path / "Broken.app"
        empty_app.mkdir()
        with pytest.raises(IphoneBridgeError, match="CFBundleIdentifier"):
            run_iphone_smoke_test(bridge3, "ios27", app_bundle=empty_app)
        bridge3.check_environment.assert_not_called()
        bridge3.boot.assert_not_called()

    def test_device_selection_case_insensitive_udid_ambiguity_and_booting_state(
        self, tmp_path: Path
    ) -> None:
        dev_a = SimulatorDevice(
            udid="AAAAAAAA-1111-2222-3333-444444444444",
            name="iPhone 17 Pro",
            state="Shutdown",
            runtime="iOS-27-2",
            is_available=True,
        )
        dev_b = SimulatorDevice(
            udid="BBBBBBBB-1111-2222-3333-444444444444",
            name="iPhone 17 Pro",
            state="Booted",
            runtime="iOS-27-2",
            is_available=True,
        )
        dev_c = SimulatorDevice(
            udid="CCCCCCCC-1111-2222-3333-444444444444",
            name="iPhone 17",
            state="Booted",
            runtime="iOS-27-2",
            is_available=True,
        )
        dev_simbox = SimulatorDevice(
            udid="DDDDDDDD-1111-2222-3333-444444444444",
            name="simbox-iphone",
            state="Shutdown",
            runtime="iOS-27-2",
            is_available=True,
        )

        # Case-insensitive UDID returns canonical UDID
        matched = _select_simulator_device([dev_a, dev_b], "aaaaaaaa-1111-2222-3333-444444444444")
        assert matched.udid == "AAAAAAAA-1111-2222-3333-444444444444"

        # Ambiguous name raises IphoneBridgeError
        with pytest.raises(IphoneBridgeError, match="Ambiguous"):
            _select_simulator_device([dev_a, dev_b], "iPhone 17 Pro")

        # Multiple booted devices raises IphoneBridgeError (both requested=None and "booted")
        with pytest.raises(IphoneBridgeError, match="Multiple booted"):
            _select_simulator_device([dev_b, dev_c], None)
        with pytest.raises(IphoneBridgeError, match="Multiple booted"):
            _select_simulator_device([dev_b, dev_c], "booted")

        # Multiple shutdown devices with no simbox-iphone raises IphoneBridgeError
        dev_a2 = SimulatorDevice(
            udid="EEEEEEEE-1111-2222-3333-444444444444",
            name="iPhone 17",
            state="Shutdown",
            runtime="iOS-27-2",
            is_available=True,
        )
        with pytest.raises(IphoneBridgeError, match="Multiple available"):
            _select_simulator_device([dev_a, dev_a2], None)

        # Multiple shutdown devices with sole "simbox-iphone" selects it
        assert _select_simulator_device([dev_a, dev_simbox], None).udid == dev_simbox.udid

        # Device already in "Booting" state skips bridge.boot() but still calls wait_booted()
        bridge = self._make_mock_bridge(booted=False)
        bridge.list_devices.return_value = [
            SimulatorDevice(
                udid="12345678-1234-1234-1234-1234567890AB",
                name="iPhone 17 Pro",
                state="Booting",
                runtime="iOS-27-2",
                is_available=True,
            )
        ]

        def fake_screenshot(_udid: str, dest: Path) -> Path:
            grad_rows = [
                bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)
            ]
            return _write_png(dest, 16, 16, grad_rows, color_type=2)

        bridge.screenshot.side_effect = fake_screenshot
        res = run_iphone_smoke_test(bridge, "ios27", screenshot_out=tmp_path / "booting.png")
        assert res.passed is True
        bridge.boot.assert_not_called()
        bridge.wait_booted.assert_called_once_with("12345678-1234-1234-1234-1234567890AB")

    def test_wait_booted_ssh_error_fails_at_bootstatus_without_subsequent_steps(
        self, tmp_path: Path
    ) -> None:
        bridge = self._make_mock_bridge(booted=False)
        bridge.wait_booted.side_effect = SshError("bootstatus timed out")
        app_dir = tmp_path / "Demo.app"
        app_dir.mkdir()

        res = run_iphone_smoke_test(
            bridge,
            "ios27",
            app_bundle=app_dir,
            bundle_id="com.x10x.app",
            test_url="https://example.com",
            screenshot_out=tmp_path / "never.png",
        )
        assert res.passed is False
        assert res.steps[-1]["step"] == "bootstatus"
        assert res.steps[-1]["ok"] is False
        assert res.error == "bootstatus timed out"
        bridge.install_app.assert_not_called()
        bridge.launch_app.assert_not_called()
        bridge.open_url.assert_not_called()
        bridge.screenshot.assert_not_called()

    def test_omitted_out_through_symlinked_simbox_home_preserves_verified_screenshot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_home = tmp_path / "real-simbox-home"
        real_home.mkdir()
        link_home = tmp_path / "symlink-simbox-home"
        link_home.symlink_to(real_home)
        monkeypatch.setenv("SIMBOX_HOME", str(link_home))

        bridge = self._make_mock_bridge(booted=True)

        def fake_screenshot(_udid: str, dest: Path) -> Path:
            resolved = dest.expanduser().resolve()
            grad_rows = [
                bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)
            ]
            return _write_png(resolved, 16, 16, grad_rows, color_type=2)

        bridge.screenshot.side_effect = fake_screenshot
        res = run_iphone_smoke_test(bridge, "ios27")
        assert res.passed is True
        assert res.screenshot_path is not None
        assert res.screenshot_path.exists()
        assert res.screenshot_path.resolve().parent == real_home / "logs"
        assert res.screenshot_bytes > 0
        shot_step = next(s for s in res.steps if s["step"] == "screenshot")
        assert shot_step["detail"] == f"Captured {res.screenshot_bytes} bytes"
        assert str(real_home) not in shot_step["detail"]
        assert str(link_home) not in shot_step["detail"]

    def test_png_plte_after_trns_trns_bounds_chunk_type_letters_and_unique_color_cap(
        self, tmp_path: Path
    ) -> None:
        # 1. PLTE after tRNS on RGB (color_type=2) rejected; RGB/Gray with tRNS & no PLTE valid
        ihdr_rgb8 = struct.pack(">IIBBBBB", 4, 2, 8, 2, 0, 0, 0)
        rgb_raw = b"\x00" + b"\x00\x00\x00\x10\x20\x30\x40\x50\x60\xff\xff\xff"
        rgb_z = zlib.compress(rgb_raw * 2)
        plte_after_trns = tmp_path / "plte-after-trns.png"
        plte_after_trns.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr_rgb8)
            + _make_png_chunk(b"tRNS", struct.pack(">HHH", 0, 0, 0))
            + _make_png_chunk(b"PLTE", b"\x00\x00\x00\xff\xff\xff")
            + _make_png_chunk(b"IDAT", rgb_z)
            + _make_png_chunk(b"IEND", b"")
        )
        ok_pat, meta_pat = is_png_non_blank(plte_after_trns)
        assert ok_pat is False
        assert meta_pat["reason"] == "invalid_plte_order"

        # Valid RGB with tRNS and no PLTE
        rgb_trns_ok = _write_png(
            tmp_path / "rgb-trns-ok.png",
            4,
            2,
            [b"\x00\x00\x00\x10\x20\x30\x40\x50\x60\xff\xff\xff"] * 2,
            color_type=2,
            trns=struct.pack(">HHH", 0, 0, 0),
        )
        assert is_png_non_blank(rgb_trns_ok)[0] is True

        # 2. tRNS sample values > (1 << bit_depth) - 1 rejected at 8-bit & 1-bit, allowed at 16-bit
        gray8_bad_trns = _write_png(
            tmp_path / "gray8-bad-trns.png",
            4,
            2,
            [b"\x00\x40\x80\xff"] * 2,
            bit_depth=8,
            color_type=0,
            trns=struct.pack(">H", 256),
        )
        ok_g8, meta_g8 = is_png_non_blank(gray8_bad_trns)
        assert ok_g8 is False
        assert meta_g8["reason"] == "invalid_trns_value"

        rgb8_bad_trns = _write_png(
            tmp_path / "rgb8-bad-trns.png",
            4,
            2,
            [b"\x00\x00\x00\x10\x20\x30\x40\x50\x60\xff\xff\xff"] * 2,
            bit_depth=8,
            color_type=2,
            trns=struct.pack(">HHH", 0, 256, 0),
        )
        ok_r8, meta_r8 = is_png_non_blank(rgb8_bad_trns)
        assert ok_r8 is False
        assert meta_r8["reason"] == "invalid_trns_value"

        gray1_bad_trns = _write_png(
            tmp_path / "gray1-bad-trns.png",
            8,
            2,
            [b"\xaa"] * 2,
            bit_depth=1,
            color_type=0,
            trns=struct.pack(">H", 2),
        )
        ok_g1, meta_g1 = is_png_non_blank(gray1_bad_trns)
        assert ok_g1 is False
        assert meta_g1["reason"] == "invalid_trns_value"

        # 256 IS valid at 16-bit for both grayscale and RGB
        gray16_trns_ok = _write_png(
            tmp_path / "gray16-trns-ok.png",
            4,
            2,
            [struct.pack(">HHHH", 256, 512, 1024, 65535)] * 2,
            bit_depth=16,
            color_type=0,
            trns=struct.pack(">H", 256),
        )
        assert is_png_non_blank(gray16_trns_ok)[0] is True

        rgb16_trns_ok = _write_png(
            tmp_path / "rgb16-trns-ok.png",
            2,
            2,
            [struct.pack(">HHHHHH", 256, 0, 0, 65535, 32768, 1024)] * 2,
            bit_depth=16,
            color_type=2,
            trns=struct.pack(">HHH", 256, 0, 0),
        )
        assert is_png_non_blank(rgb16_trns_ok)[0] is True

        # 3. Non-ASCII-letter chunk name b"f1Ke" rejected; valid ancillary b"fAKe" accepted
        grad_rows = [bytes(b for x in range(8) for b in (x * 30, 0, 255))] * 4
        bad_ctype = _write_png(
            tmp_path / "bad-ctype.png",
            8,
            4,
            grad_rows,
            extra_chunks_before_idat=[(b"f1Ke", b"abc")],
        )
        ok_ct, meta_ct = is_png_non_blank(bad_ctype)
        assert ok_ct is False
        assert meta_ct["reason"] == "invalid_chunk_type"

        good_ancillary = _write_png(
            tmp_path / "good-ancillary.png",
            8,
            4,
            grad_rows,
            extra_chunks_before_idat=[(b"fAKe", b"abc")],
        )
        assert is_png_non_blank(good_ancillary)[0] is True

        # 4. unique_colors witness set caps at _MAX_UNIQUE_COLOR_WITNESSES while min/max
        #    continues tracking pixels beyond the cap (16-bit subtle ramp across 300 distinct shades
        #    whose spread stays below 16-bit early_exit_spread = 2056).
        row_300 = b"".join(struct.pack(">H", i) for i in range(300))
        capped_png = _write_png(
            tmp_path / "capped-16bit.png",
            300,
            2,
            [row_300, row_300],
            bit_depth=16,
            color_type=0,
        )
        ok_cap, meta_cap = is_png_non_blank(capped_png)
        assert ok_cap is True
        assert meta_cap["unique_pixels"] == _MAX_UNIQUE_COLOR_WITNESSES
        assert meta_cap["unique_colors_capped"] is True
        # Channel spread reflects pixel #299 even though unique_colors capped at 256!
        assert meta_cap["channel_spread"] == 299

    def test_resolve_app_bundle_id_bad_plist_date_and_screenshot_step_hides_tmp_path(
        self, tmp_path: Path
    ) -> None:
        # 1. Malformed plist <date> tag (AttributeError in plistlib.loads) -> IphoneBridgeError
        app_dir = tmp_path / "BadDate.app"
        app_dir.mkdir()
        (app_dir / "Info.plist").write_bytes(
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<plist version="1.0"><dict>'
            b"<key>CFBundleIdentifier</key><string>com.x10x.baddate</string>"
            b"<key>BuildDate</key><date>not-a-date</date>"
            b"</dict></plist>"
        )
        with pytest.raises(IphoneBridgeError) as exc_info:
            _resolve_app_bundle_id(app_dir)
        assert "Info.plist" in exc_info.value.message
        assert "--bundle-id" in (exc_info.value.hint or "")

        # 2. Explicit screenshot_out does not leak temporary .simbox-smoke-*.png path in step detail
        bridge = self._make_mock_bridge(booted=True)

        def fake_screenshot(_udid: str, dest: Path) -> Path:
            grad_rows = [
                bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)
            ]
            return _write_png(dest, 16, 16, grad_rows, color_type=2)

        bridge.screenshot.side_effect = fake_screenshot
        out_png = tmp_path / "final-shot.png"
        res = run_iphone_smoke_test(bridge, "ios27", screenshot_out=out_png)
        assert res.passed is True
        assert res.screenshot_path == out_png.resolve()
        shot_step = next(s for s in res.steps if s["step"] == "screenshot")
        assert shot_step["detail"] == f"Captured {res.screenshot_bytes} bytes"
        assert ".simbox-smoke-" not in shot_step["detail"]
        assert str(tmp_path) not in shot_step["detail"]

        # 3. Malformed top-level <key> Info.plist (CPython IndexError) -> IphoneBridgeError
        bad_key_app = tmp_path / "BadKey.app"
        bad_key_app.mkdir()
        (bad_key_app / "Info.plist").write_bytes(
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<plist version="1.0"><key>CFBundleIdentifier</key><string>x</string></plist>'
        )
        with pytest.raises(IphoneBridgeError) as key_exc:
            _resolve_app_bundle_id(bad_key_app)
        assert "Info.plist" in key_exc.value.message
        assert "--bundle-id" in (key_exc.value.hint or "")

    def test_booted_device_still_waits_for_bootstatus_before_launch_and_open(
        self, tmp_path: Path
    ) -> None:
        bridge = self._make_mock_bridge(booted=True)
        out_png = tmp_path / "booted-settle.png"
        events: list[str] = []

        def fake_wait_booted(udid: str) -> str:
            events.append(f"wait_booted:{udid}")
            return "Simulator boot completed"

        def fake_open_url(udid: str, url: str) -> str:
            events.append(f"open_url:{url}")
            return f"Opened {url} on {udid}"

        def fake_screenshot(_udid: str, dest: Path) -> Path:
            events.append("screenshot")
            grad_rows = [
                bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)
            ]
            return _write_png(dest, 16, 16, grad_rows, color_type=2)

        bridge.wait_booted.side_effect = fake_wait_booted
        bridge.open_url.side_effect = fake_open_url
        bridge.screenshot.side_effect = fake_screenshot

        res = run_iphone_smoke_test(bridge, "ios27", screenshot_out=out_png)
        assert res.passed is True
        bridge.boot.assert_not_called()
        bridge.wait_booted.assert_called_once_with("12345678-1234-1234-1234-1234567890AB")
        assert [s["step"] for s in res.steps] == [
            "check_environment",
            "list_devices",
            "bootstatus",
            "open_url",
            "screenshot",
            "verify_png",
        ]
        assert events == [
            "wait_booted:12345678-1234-1234-1234-1234567890AB",
            "open_url:https://example.com",
            "screenshot",
        ]

        # If wait_booted fails on an already-Booted simulator, smoke test fails at bootstatus.
        bridge_fail = self._make_mock_bridge(booted=True)
        bridge_fail.wait_booted.side_effect = SshError("SpringBoard still starting")
        res_fail = run_iphone_smoke_test(bridge_fail, "ios27", screenshot_out=tmp_path / "f.png")
        assert res_fail.passed is False
        assert res_fail.steps[-1]["step"] == "bootstatus"
        assert res_fail.steps[-1]["ok"] is False
        bridge_fail.boot.assert_not_called()
        bridge_fail.open_url.assert_not_called()
        bridge_fail.screenshot.assert_not_called()

    @pytest.mark.parametrize(
        "bad_settle",
        [
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf"),
            -0.01,
            -1,
            60.1,
            61,
            10**400,
            -(10**400),
            "2.0",
            None,
        ],
    )
    def test_settle_seconds_rejects_invalid_values_before_touching_bridge(
        self, bad_settle: object
    ) -> None:
        bridge = self._make_mock_bridge(booted=True)
        with pytest.raises(IphoneBridgeError, match="settle_seconds"):
            run_iphone_smoke_test(
                bridge,
                "ios27",
                settle_seconds=bad_settle,  # type: ignore[arg-type]
            )
        bridge.check_environment.assert_not_called()
        bridge.list_devices.assert_not_called()

    def test_settle_seconds_sleeps_between_open_url_or_launch_app_and_screenshot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def make_gradient_screenshot(events_log: list[str]) -> object:
            def fake_screenshot(_udid: str, dest: Path) -> Path:
                events_log.append("screenshot")
                grad_rows = [
                    bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)
                ]
                return _write_png(dest, 16, 16, grad_rows, color_type=2)

            return fake_screenshot

        # 1. open_url -> _sleep(settle_seconds) -> screenshot
        events_url: list[str] = []
        monkeypatch.setattr(smoke_mod, "_sleep", lambda dt: events_url.append(f"sleep:{dt}"))
        bridge_url = self._make_mock_bridge(booted=True)
        bridge_url.open_url.side_effect = lambda _u, url: (
            events_url.append(f"open_url:{url}") or "Opened"
        )
        bridge_url.screenshot.side_effect = make_gradient_screenshot(events_url)

        res_url = run_iphone_smoke_test(
            bridge_url,
            "ios27",
            test_url="https://example.com",
            screenshot_out=tmp_path / "url.png",
            settle_seconds=2.5,
        )
        assert res_url.passed is True
        assert events_url == ["open_url:https://example.com", "sleep:2.5", "screenshot"]

        # 2. launch_app (no URL) -> _sleep(settle_seconds) -> screenshot
        events_app: list[str] = []
        monkeypatch.setattr(smoke_mod, "_sleep", lambda dt: events_app.append(f"sleep:{dt}"))
        bridge_app = self._make_mock_bridge(booted=True)
        bridge_app.launch_app.side_effect = lambda _u, bid: (
            events_app.append(f"launch_app:{bid}") or f"{bid}: 1"
        )
        bridge_app.screenshot.side_effect = make_gradient_screenshot(events_app)

        res_app = run_iphone_smoke_test(
            bridge_app,
            "ios27",
            bundle_id="com.x10x.app",
            screenshot_out=tmp_path / "app.png",
            settle_seconds=60,
        )
        assert res_app.passed is True
        assert events_app == ["launch_app:com.x10x.app", "sleep:60.0", "screenshot"]

        # 3. settle_seconds=0 skips _sleep completely
        events_zero: list[str] = []
        monkeypatch.setattr(smoke_mod, "_sleep", lambda dt: events_zero.append(f"sleep:{dt}"))
        bridge_zero = self._make_mock_bridge(booted=True)
        bridge_zero.open_url.side_effect = lambda _u, url: (
            events_zero.append(f"open_url:{url}") or "Opened"
        )
        bridge_zero.screenshot.side_effect = make_gradient_screenshot(events_zero)

        res_zero = run_iphone_smoke_test(
            bridge_zero,
            "ios27",
            screenshot_out=tmp_path / "zero.png",
            settle_seconds=0,
        )
        assert res_zero.passed is True
        assert events_zero == ["open_url:https://example.com", "screenshot"]

        # 4. If open_url fails, _sleep is not called
        events_fail: list[str] = []
        monkeypatch.setattr(smoke_mod, "_sleep", lambda dt: events_fail.append(f"sleep:{dt}"))
        bridge_fail = self._make_mock_bridge(booted=True)
        bridge_fail.open_url.side_effect = IphoneBridgeError("openurl timed out")

        res_fail = run_iphone_smoke_test(
            bridge_fail,
            "ios27",
            screenshot_out=tmp_path / "fail.png",
            settle_seconds=2.0,
        )
        assert res_fail.passed is False
        assert events_fail == []

    def test_real_iphone_bridge_uses_single_compound_probe_call(self, tmp_path: Path) -> None:
        ssh = MagicMock(spec=GuestSshClient)
        udid = "12345678-1234-1234-1234-1234567890AB"
        compound_out = (
            "MACOS_VERSION=27.2.1\n"
            "MACOS_BUILD=26B131\n"
            "ARCH=arm64\n"
            "XCODE_VERSION=Xcode 18.0\n"
            "SIMCTL_AVAILABLE=1\n"
            "SIMCTL_JSON_BEGIN\n"
            + json.dumps(
                {
                    "runtimes": [{"name": "iOS 27.2", "isAvailable": True}],
                    "devices": {
                        "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
                            {
                                "udid": udid,
                                "name": "iPhone Duo",
                                "state": "Booted",
                                "isAvailable": True,
                            }
                        ]
                    },
                }
            )
            + "\nSIMCTL_JSON_END\n"
        )
        grad_rows = [bytes(b for x in range(16) for b in (x * 15, y * 15, 200)) for y in range(16)]
        sample_png_path = _write_png(tmp_path / "sample.png", 16, 16, grad_rows, color_type=2)
        sample_png_bytes = sample_png_path.read_bytes()

        ssh.run.side_effect = [
            subprocess.CompletedProcess(args=["ssh"], returncode=0, stdout=compound_out, stderr=""),
            subprocess.CompletedProcess(args=["ssh"], returncode=0, stdout="ready\n", stderr=""),
            subprocess.CompletedProcess(args=["ssh"], returncode=0, stdout="opened\n", stderr=""),
        ]

        def fake_stdout_to_file(
            _cmd: str, dest_path: Path, *, max_bytes: int, timeout: float = 60.0
        ) -> int:
            assert max_bytes == 100 * 1024 * 1024
            dest_path.write_bytes(sample_png_bytes)
            return len(sample_png_bytes)

        ssh.run_stdout_to_file.side_effect = fake_stdout_to_file

        bridge = IphoneBridge(ssh)
        out_png = tmp_path / "compound-out.png"
        res = run_iphone_smoke_test(bridge, "ios27", screenshot_out=out_png, settle_seconds=0.0)
        assert res.passed is True
        assert res.device_udid == udid
        assert [s["step"] for s in res.steps] == [
            "check_environment",
            "list_devices",
            "bootstatus",
            "open_url",
            "screenshot",
            "verify_png",
        ]
        # Probe used ONE compound SSH command wrapped in guest watchdog.
        from simbox.iphone import _SIMCTL_LIST_TIMEOUT, _wrap_guest_timeout

        probe_cmd = ssh.run.call_args_list[0].args[0]
        assert probe_cmd == _wrap_guest_timeout(_ENV_AND_DEVICES_PROBE_CMD, _SIMCTL_LIST_TIMEOUT)
        assert ssh.run.call_args_list[0].kwargs.get("retry_on_stale_mux") is True
        assert ssh.run.call_count == 3
        ssh.run_stdout_to_file.assert_called_once()


class TestPngOptimizerEquivalenceAndPerformance:
    @staticmethod
    def _ref_unfilter(filter_type: int, raw: bytes, prev: bytes, bpp: int) -> bytes:
        length = len(raw)
        out = bytearray(length)
        if filter_type == 0:
            return raw
        if filter_type == 1:
            for i in range(length):
                left = out[i - bpp] if i >= bpp else 0
                out[i] = (raw[i] + left) & 0xFF
        elif filter_type == 2:
            for i in range(length):
                out[i] = (raw[i] + prev[i]) & 0xFF
        elif filter_type == 3:
            for i in range(length):
                left = out[i - bpp] if i >= bpp else 0
                out[i] = (raw[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif filter_type == 4:
            for i in range(length):
                left = out[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                out[i] = (raw[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        return bytes(out)

    def test_unfilter_differential_equivalence_across_all_filters_and_bpps(self) -> None:
        rng = random.Random(2083)
        for bpp in (1, 2, 3, 4, 6, 8):
            stride = bpp * 19
            zero_row = b"\x00" * stride
            zero_tail = b"\x00" * (stride - bpp)
            swar_masks = (
                int.from_bytes(b"\x7f" * stride, "little"),
                int.from_bytes(b"\x80" * stride, "little"),
            )
            uniform_px = bytes(rng.randrange(256) for _ in range(bpp))
            uniform_row = uniform_px * 19
            rand_row_a = bytes(rng.randrange(256) for _ in range(stride))
            rand_row_b = bytes(rng.randrange(256) for _ in range(stride))

            prev_cases: list[tuple[bytes, bytes | None]] = [
                (zero_row, b"\x00" * bpp),
                (uniform_row, uniform_px),
                (rand_row_a, None),
            ]
            raw_cases = [
                zero_row,
                uniform_px + zero_tail,
                bytes((uniform_px[i] - (uniform_px[i] >> 1)) & 0xFF for i in range(bpp))
                + zero_tail,
                rand_row_b,
                b"\xff" * stride,
            ]
            for flt in (0, 1, 2, 3, 4):
                for prev, prev_uni in prev_cases:
                    for raw in raw_cases:
                        expected = self._ref_unfilter(flt, raw, prev, bpp)
                        actual = _unfilter_scanline(
                            flt,
                            raw,
                            prev,
                            bpp,
                            zero_row,
                            zero_tail=zero_tail,
                            prev_uniform_px=prev_uni,
                            swar_masks=swar_masks,
                        )
                        assert actual == expected, (
                            f"Mismatch for filter={flt}, bpp={bpp}, prev_uni={prev_uni!r}"
                        )

    def test_near_blank_last_pixel_and_invalid_filter_after_early_exit(
        self, tmp_path: Path
    ) -> None:
        # 1. Near-blank 32x32 RGBA PNG where ONLY the very last pixel differs across all 5 filters.
        w, h = 32, 32
        solid_row = b"\x22\x22\x22\xff" * w
        last_row = b"\x22\x22\x22\xff" * (w - 1) + b"\x22\x22\x23\xff"
        rows = [solid_row] * (h - 1) + [last_row]
        for flt in (0, 1, 2, 3, 4):
            p = _write_png(
                tmp_path / f"last-px-{flt}.png", w, h, rows, color_type=6, filter_type=flt
            )
            ok, meta = is_png_non_blank(p)
            assert ok is True
            assert meta["unique_pixels"] == 2
            assert meta["channel_spread"] == 1

        # 2. Invalid filter byte AFTER early-exit triggers on row 0 (non-interlaced).
        ihdr = struct.pack(">IIBBBBB", 32, 8, 8, 2, 0, 0, 0)
        row0 = bytes(b for x in range(32) for b in ((x * 8) % 256, (x * 5) % 256, 255 - x * 7))
        good_row = b"\x00" + row0
        bad_row = b"\x09" + row0  # invalid filter type 9 on row 5 (after early exit!)
        raw_stream = good_row * 5 + bad_row + good_row * 2
        bad_after_ee = tmp_path / "bad-filter-after-early-exit.png"
        bad_after_ee.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr)
            + _make_png_chunk(b"IDAT", zlib.compress(raw_stream))
            + _make_png_chunk(b"IEND", b"")
        )
        ok_ee, meta_ee = is_png_non_blank(bad_after_ee)
        assert ok_ee is False
        assert meta_ee["reason"] == "Unsupported PNG filter type 9"

        # 3. Invalid filter byte in a LATER Adam7 pass after early-exit triggers in pass 1.
        ihdr_a7 = struct.pack(">IIBBBBB", 160, 16, 8, 2, 0, 0, 1)
        a7_buf = bytearray()
        for pass_idx, (x0, y0, dx, dy) in enumerate(_ADAM7_PASSES):
            pw = (160 - x0 + dx - 1) // dx
            ph = (16 - y0 + dy - 1) // dy
            if pw <= 0 or ph <= 0:
                continue
            for py in range(ph):
                flt_byte = 7 if (pass_idx == 6 and py == ph - 1) else 0
                a7_buf.append(flt_byte)
                for px in range(pw):
                    a7_buf.extend(((px * 13) % 256, (py * 29) % 256, ((px + py) * 7) % 256))
        bad_a7 = tmp_path / "bad-adam7-later-pass.png"
        bad_a7.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr_a7)
            + _make_png_chunk(b"IDAT", zlib.compress(bytes(a7_buf)))
            + _make_png_chunk(b"IEND", b"")
        )
        ok_a7, meta_a7 = is_png_non_blank(bad_a7)
        assert ok_a7 is False
        assert meta_a7["reason"] == "Unsupported PNG filter type 7"

    def test_zero_length_idat_chunks_valid_and_only_empty_idat_fails_cleanly(
        self, tmp_path: Path
    ) -> None:
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
        row0 = b"\x00" + b"\x00\x00\x00" + b"\xff\xff\xff"
        row1 = b"\x00" + b"\x10\x20\x30" + b"\x40\x50\x60"
        zdata = zlib.compress(row0 + row1)
        mid = len(zdata) // 2

        # (a) Valid PNG with empty IDAT chunks interspersed consecutively with non-empty IDATs.
        interspersed = tmp_path / "empty-idat-interspersed.png"
        interspersed.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr)
            + _make_png_chunk(b"IDAT", b"")
            + _make_png_chunk(b"IDAT", zdata[:mid])
            + _make_png_chunk(b"IDAT", b"")
            + _make_png_chunk(b"IDAT", zdata[mid:])
            + _make_png_chunk(b"IDAT", b"")
            + _make_png_chunk(b"IEND", b"")
        )
        ok, meta = is_png_non_blank(interspersed)
        assert ok is True
        assert meta["width"] == 2
        assert meta["height"] == 2

        # (b) PNG with ONLY empty IDAT chunk(s) passes chunk-completeness and fails zlib cleanly.
        only_empty = tmp_path / "only-empty-idat.png"
        only_empty.write_bytes(
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr)
            + _make_png_chunk(b"IDAT", b"")
            + _make_png_chunk(b"IDAT", b"")
            + _make_png_chunk(b"IEND", b"")
        )
        ok_empty, meta_empty = is_png_non_blank(only_empty)
        assert ok_empty is False
        assert meta_empty["reason"] == "truncated_zlib_stream"

    def test_many_tiny_and_empty_idat_chunks_coalesce_without_view_list(
        self, tmp_path: Path
    ) -> None:
        from simbox._png import parse_and_validate_png_bytes

        # 16x16 pseudo-random RGB image produces hundreds of compressed bytes.
        rng = random.Random(2083)
        w, h = 16, 16
        ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
        raw_rows = b"".join(b"\x00" + rng.randbytes(w * 3) for _ in range(h))
        zdata = zlib.compress(raw_rows)
        assert len(zdata) > 400

        seen_payload_types: list[type[object]] = []
        real_decompressobj = zlib.decompressobj

        class _SpyDecomp:
            def __init__(self) -> None:
                self._inner = real_decompressobj()

            def decompress(self, data: object, max_length: int = 0) -> bytes:
                seen_payload_types.append(type(data))
                return self._inner.decompress(data, max_length)  # type: ignore[arg-type]

            def flush(self) -> bytes:
                return self._inner.flush()

            @property
            def eof(self) -> bool:
                return self._inner.eof

            @property
            def unconsumed_tail(self) -> bytes:
                return self._inner.unconsumed_tail

            @property
            def unused_data(self) -> bytes:
                return self._inner.unused_data

        # 1. Single non-empty IDAT (even surrounded by empty IDATs) stays zero-copy memoryview.
        single_png = (
            b"\x89PNG\r\n\x1a\n"
            + _make_png_chunk(b"IHDR", ihdr)
            + _make_png_chunk(b"IDAT", b"")
            + _make_png_chunk(b"IDAT", zdata)
            + _make_png_chunk(b"IDAT", b"")
            + _make_png_chunk(b"IEND", b"")
        )
        with patch("simbox._png.zlib.decompressobj", side_effect=_SpyDecomp):
            parsed_single, err_single = parse_and_validate_png_bytes(single_png)
        assert err_single == {}
        assert parsed_single is not None
        assert parsed_single.raw_pixels == raw_rows
        assert seen_payload_types[-1] is memoryview

        # 2. Hundreds of consecutive 1-byte + empty IDAT chunks coalesce into a single bytearray.
        tiny_chunks = [b"\x89PNG\r\n\x1a\n", _make_png_chunk(b"IHDR", ihdr)]
        for idx in range(len(zdata)):
            tiny_chunks.append(_make_png_chunk(b"IDAT", b""))
            tiny_chunks.append(_make_png_chunk(b"IDAT", zdata[idx : idx + 1]))
        tiny_chunks.append(_make_png_chunk(b"IDAT", b""))
        tiny_chunks.append(_make_png_chunk(b"IEND", b""))
        many_tiny_png = b"".join(tiny_chunks)

        with patch("simbox._png.zlib.decompressobj", side_effect=_SpyDecomp):
            parsed_tiny, err_tiny = parse_and_validate_png_bytes(many_tiny_png)
        assert err_tiny == {}
        assert parsed_tiny is not None
        assert parsed_tiny.raw_pixels == raw_rows
        assert seen_payload_types[-1] is bytearray

        tiny_file = tmp_path / "many-tiny-idats.png"
        tiny_file.write_bytes(many_tiny_png)
        ok, meta = is_png_non_blank(tiny_file)
        assert ok is True
        assert meta["width"] == w
        assert meta["height"] == h

    def test_large_1206x2622_blank_paeth_sub_average_png_fast_path(self, tmp_path: Path) -> None:
        # Realistic iPhone 16 Pro / iPhone Duo resolution (1206x2622 RGBA, 12.6 MB raw).
        w, h = 1206, 2622
        stride = w * 4
        ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
        pixel = b"\x20\x40\x60\xff"
        zero_tail = b"\x00" * (stride - 4)
        zero_row = b"\x00" * stride

        # Build exact filtered streams in O(1) without slow Python loops.
        # Filter 4 (Paeth): row 0 = [4, px, 0...0], rows 1..h-1 = [4, 0...0]
        paeth_raw = (b"\x04" + pixel + zero_tail) + (b"\x04" + zero_row) * (h - 1)
        # Filter 1 (Sub): every row = [1, px, 0...0]
        sub_raw = (b"\x01" + pixel + zero_tail) * h
        # Filter 3 (Average): row 0 uses Filter 0 (solid), rows 1..h-1 use Filter 3.
        avg_delta = bytes((pixel[i] - (pixel[i] >> 1)) & 0xFF for i in range(4))
        avg_raw = (b"\x00" + pixel * w) + (b"\x03" + avg_delta + zero_tail) * (h - 1)

        real_unfilter = smoke_mod._unfilter_scanline
        for name, raw_stream in (("paeth", paeth_raw), ("sub", sub_raw), ("avg", avg_raw)):
            png_path = tmp_path / f"blank-iphone-{name}.png"
            png_path.write_bytes(
                b"\x89PNG\r\n\x1a\n"
                + _make_png_chunk(b"IHDR", ihdr)
                + _make_png_chunk(b"IDAT", zlib.compress(raw_stream, level=1))
                + _make_png_chunk(b"IEND", b"")
            )
            unfilter_records: list[tuple[bool, bytes | None]] = []

            def spy_unfilter(
                filter_type: int,
                raw: bytes,
                prev: bytes,
                bpp: int,
                zero_row_arg: bytes,
                *,
                zero_tail: bytes | None = None,
                prev_uniform_px: bytes | None = None,
                swar_masks: tuple[int, int] | None = None,
                _records: list[tuple[bool, bytes | None]] = unfilter_records,
            ) -> bytes:
                res = real_unfilter(
                    filter_type,
                    raw,
                    prev,
                    bpp,
                    zero_row_arg,
                    zero_tail=zero_tail,
                    prev_uniform_px=prev_uniform_px,
                    swar_masks=swar_masks,
                )
                _records.append((res is prev, prev_uniform_px))
                return res

            with (
                patch.object(smoke_mod, "_unfilter_scanline", side_effect=spy_unfilter),
                patch.object(
                    smoke_mod, "_inspect_scanline", wraps=smoke_mod._inspect_scanline
                ) as spy_inspect,
            ):
                ok, meta = is_png_non_blank(png_path)
            assert ok is False
            assert meta["reason"] == "blank_uniform_frame"
            assert meta["width"] == w
            assert meta["height"] == h
            assert len(unfilter_records) == h
            # Rows 1..h-1 must carry prev_uniform_px populated from row 0.
            assert all(px == pixel for _, px in unfilter_records[1:])
            # Paeth and Average rows 1..h-1 must return the exact same object (result is prev_row)
            # via the O(1) fast path without byte-by-byte reallocation.
            if name in ("paeth", "avg"):
                assert all(is_same for is_same, _ in unfilter_records[1:])
            assert spy_inspect.call_count == 1
            assert spy_inspect.call_args.kwargs["width"] == 1


class TestWave4SmokeDisplaySelection:
    def test_run_iphone_smoke_test_passes_display_and_rejects_all_or_invalid(
        self, tmp_path: Path
    ) -> None:
        bridge = MagicMock(spec=IphoneBridge)
        bridge.check_environment.return_value = GuestEnvironmentInfo(
            macos_version="27.2.1",
            macos_build="27D1",
            arch="arm64",
            xcode_version="Xcode 27.2",
            simctl_available=True,
            runtimes=["iOS 27.2"],
        )
        udid = "12345678-1234-1234-1234-1234567890AB"
        bridge.list_devices.return_value = [
            SimulatorDevice(
                udid=udid,
                name="iPhone Duo",
                state="Booted",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            )
        ]
        bridge.wait_booted.return_value = "booted"
        bridge.open_url.return_value = "opened"
        seen_display: list[str | None] = []

        def fake_shot(_udid: str, dest: Path, *, display: str | None = None) -> Path:
            seen_display.append(display)
            return _write_png(
                dest,
                2,
                2,
                [
                    b"\x00\x00\x00\xff\xff\xff",
                    b"\x10\x20\x30\x40\x50\x60",
                ],
                color_type=2,
            )

        bridge.screenshot.side_effect = fake_shot
        out_png = tmp_path / "duo-inner-smoke.png"
        res = run_iphone_smoke_test(
            bridge,
            "macos27",
            screenshot_out=out_png,
            settle_seconds=0.0,
            display="inner",
        )
        assert res.passed is True
        assert seen_display == ["inner"]

        with pytest.raises(IphoneBridgeError, match="cannot be 'all'"):
            run_iphone_smoke_test(bridge, "macos27", display="all")
        with pytest.raises(IphoneBridgeError, match="Invalid display selector"):
            run_iphone_smoke_test(bridge, "macos27", display="--evil")

    def test_smoke_test_forwards_boot_and_action_timeouts_and_aliases(self, tmp_path: Path) -> None:
        bridge = MagicMock(spec=IphoneBridge)
        bridge.check_environment.return_value = GuestEnvironmentInfo(
            macos_version="27.2.1",
            macos_build="26B131",
            arch="arm64",
            xcode_version="Xcode 27.2",
            simctl_available=True,
            runtimes=["iOS 27.2"],
        )
        ipad_udid = "1E4FC7FE-2C2F-49B5-8773-3B87A070FFFC"
        bridge.list_devices.return_value = [
            SimulatorDevice(
                udid=ipad_udid,
                name="iPad Pro 13-inch (M5)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
            SimulatorDevice(
                udid="41C85DFC-60D7-47D3-9408-CAC61DACEB92",
                name="iPad Air 13-inch (M4)",
                state="Shutdown",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                is_available=True,
            ),
        ]
        bridge.boot.return_value = "booted"
        bridge.wait_booted.return_value = "ready"
        bridge.open_url.return_value = "opened"

        def fake_shot(_udid: str, dest: Path, *, timeout: float | None = None) -> Path:
            assert timeout == pytest.approx(120.0)
            return _write_png(
                dest,
                2,
                2,
                [
                    b"\x00\x00\x00\xff\xff\xff",
                    b"\x10\x20\x30\x40\x50\x60",
                ],
                color_type=2,
            )

        bridge.screenshot.side_effect = fake_shot
        out_png = tmp_path / "ipad13-smoke.png"
        res = run_iphone_smoke_test(
            bridge,
            "macos27",
            device="ipad-13",
            screenshot_out=out_png,
            settle_seconds=0.0,
            boot_timeout=360.0,
            action_timeout=120.0,
        )
        assert res.passed is True
        assert res.device_udid == ipad_udid
        bridge.boot.assert_called_once_with(ipad_udid, timeout=360.0)
        bridge.wait_booted.assert_called_once_with(ipad_udid, timeout=360.0)
        bridge.open_url.assert_called_once_with(ipad_udid, "https://example.com", timeout=120.0)

        from simbox.iphone import _MAX_GUEST_TIMEOUT_SECS

        for bad in (
            True,
            0,
            -1.0,
            float("nan"),
            float("inf"),
            _MAX_GUEST_TIMEOUT_SECS + 1,
            10**400,
            10**5000,
        ):
            with pytest.raises(IphoneBridgeError, match="boot_timeout"):
                run_iphone_smoke_test(bridge, "macos27", boot_timeout=bad)  # type: ignore[arg-type]
            with pytest.raises(IphoneBridgeError, match="action_timeout"):
                run_iphone_smoke_test(bridge, "macos27", action_timeout=bad)  # type: ignore[arg-type]

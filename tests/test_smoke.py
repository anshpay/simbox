from __future__ import annotations

import os
import struct
import zlib
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from simbox.errors import IphoneBridgeError, VmError
from simbox.iphone import (
    GuestEnvironmentInfo,
    GuestSshClient,
    IphoneBridge,
    SimulatorDevice,
    SshConfig,
)
from simbox.smoke import (
    _ADAM7_PASSES,
    _paeth_predictor,
    is_png_non_blank,
    run_iphone_smoke_test,
)


def _make_png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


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
        assert meta_16["channel_spread"] == 255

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


class TestRunIphoneSmokeTest:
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
        ssh.run.assert_called_once_with(f"xcrun simctl bootstatus {udid} -b", timeout=45.0)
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

"""Unit tests for simbox.core shared infrastructure modules."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import http.client
import io
import os
import socket
import stat
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from simbox.core.archive import (
    parse_sha256sums,
    safe_extract_tar_gz,
    verify_sha256,
)
from simbox.core.fs import (
    LockFileTypeError,
    atomic_write_json,
    atomic_write_text,
    ensure_free_disk_space,
    open_locked,
    read_bounded_regular_bytes,
    unlock_and_close,
)
from simbox.core.host import is_software_vulkan_gpu, parse_mount_fstype
from simbox.core.net import (
    ALLOWED_API_HOSTS,
    ALLOWED_DOWNLOAD_HOSTS,
    download_https_file,
    fetch_github_releases,
    read_bounded_stream,
    validate_https_url,
)
from simbox.core.subproc import c_locale_env, run_argv, run_bounded
from simbox.core.validate import (
    has_control_chars,
    validate_int_range,
    validate_port,
    validate_positive_timeout,
    validate_safe_segment,
    validate_ssh_user,
    validate_vm_name,
)
from simbox.errors import (
    ChecksumMismatchError,
    DiskSpaceError,
    EngineInstallError,
    IphoneBridgeError,
    SubprocessError,
    UnsafeArchiveError,
    VmError,
)


class TestCoreValidate:
    def test_control_chars_and_ports(self) -> None:
        assert has_control_chars("ok") is False
        assert has_control_chars("bad\x00name") is True
        assert has_control_chars("bad\nname") is True
        assert has_control_chars("bad\x7fname") is True

        assert validate_port(2222) == 2222
        assert validate_port(1) == 1
        assert validate_port(65535) == 65535
        for bad_port in (0, 65536, True, "2222"):
            with pytest.raises((ValueError, VmError)):
                validate_port(bad_port)  # type: ignore[arg-type]

    def test_vm_name_and_safe_segment(self) -> None:
        assert validate_vm_name("macos27-arm64") == "macos27-arm64"
        with pytest.raises(VmError, match="Invalid VM name"):
            validate_vm_name("../escape")
        with pytest.raises(VmError, match="Invalid VM name"):
            validate_vm_name("-leading-dash")

        assert validate_safe_segment("v0.12.6", label="tag") == "v0.12.6"
        with pytest.raises(EngineInstallError, match="tag"):
            validate_safe_segment("a/b", label="tag")
        with pytest.raises(EngineInstallError, match="tag"):
            validate_safe_segment("..", label="tag")

    def test_int_range_timeout_and_ssh_user(self) -> None:
        assert validate_int_range(4, label="cpus", minimum=1, maximum=64) == 4
        with pytest.raises(IphoneBridgeError, match="cpus"):
            validate_int_range(True, label="cpus", minimum=1, maximum=64)
        with pytest.raises(IphoneBridgeError, match="cpus"):
            validate_int_range(0, label="cpus", minimum=1, maximum=64)

        assert validate_positive_timeout(12.5, label="timeout") == 12.5
        for bad in (0, -1, float("nan"), float("inf"), True):
            with pytest.raises(VmError, match="timeout"):
                validate_positive_timeout(bad, label="timeout")  # type: ignore[arg-type]

        assert validate_ssh_user("simbox") == "simbox"
        with pytest.raises(VmError, match="SSH"):
            validate_ssh_user("bad user")


class TestCoreFs:
    def test_atomic_write_text_and_json_and_bounded_read(self, tmp_path: Path) -> None:
        txt = tmp_path / "sub" / "hello.txt"
        atomic_write_text(txt, "world\n")
        assert read_bounded_regular_bytes(txt, 1024) == b"world\n"

        with pytest.raises(OSError, match="exceeds"):
            read_bounded_regular_bytes(txt, 3)

        js = tmp_path / "data.json"
        atomic_write_json(js, {"ok": True, "count": 2})
        assert b'"ok": true' in read_bounded_regular_bytes(js, 1024)

        with pytest.raises(ValueError, match=r"NaN|JSON"):
            atomic_write_json(js, {"bad": float("nan")})

    def test_bounded_read_rejects_pipes_and_symlinks_by_default(self, tmp_path: Path) -> None:
        target = tmp_path / "real.txt"
        target.write_text("secret", encoding="utf-8")
        link = tmp_path / "link.txt"
        link.symlink_to(target)

        with pytest.raises(OSError, match=r"(?i)too many levels|symlink|loop"):
            read_bounded_regular_bytes(link, 1024)
        assert read_bounded_regular_bytes(link, 1024, follow_symlinks=True) == b"secret"
        pipe = tmp_path / "pipe"
        os.mkfifo(pipe)
        with pytest.raises(OSError, match="Not a regular file"):
            read_bounded_regular_bytes(pipe, 1024)
        with (
            patch("os.fstat", side_effect=OSError(errno.EINVAL, "disk fault")),
            pytest.raises(OSError, match="disk fault") as fault,
        ):
            read_bounded_regular_bytes(target, 1024)
        assert fault.value.errno == errno.EIO

    def test_ensure_disk_space_guard(self, tmp_path: Path) -> None:
        ensure_free_disk_space(tmp_path, 1)
        with pytest.raises(DiskSpaceError, match="Insufficient free disk space"):
            ensure_free_disk_space(tmp_path, 10**18)


class TestCoreNetAndArchive:
    def test_validate_https_url_allowlist(self) -> None:
        url = "https://api.github.com/repos/x86sim/x86sim/releases"
        assert validate_https_url(url, allowed_hosts=ALLOWED_API_HOSTS) == url

        with pytest.raises(EngineInstallError, match="HTTPS"):
            validate_https_url(
                "http://api.github.com/repos/x86sim/x86sim/releases",
                allowed_hosts=ALLOWED_API_HOSTS,
            )
        with pytest.raises(EngineInstallError, match="untrusted host"):
            validate_https_url(
                "https://evil.example.com/payload.tar.gz",
                allowed_hosts=ALLOWED_DOWNLOAD_HOSTS,
            )

    def test_validate_https_url_rejects_non_default_and_malformed_ports(self) -> None:
        default_port_url = "https://api.github.com:443/repos/x86sim/x86sim/releases"
        assert validate_https_url(default_port_url, allowed_hosts=ALLOWED_API_HOSTS) == (
            default_port_url
        )

        for bad_url in (
            "https://api.github.com:8443/repos/x86sim/x86sim/releases",
            "https://api.github.com:80/repos/x86sim/x86sim/releases",
            "https://api.github.com:bad/repos/x86sim/x86sim/releases",
            "https://api.github.com:99999/repos/x86sim/x86sim/releases",
        ):
            with pytest.raises(EngineInstallError, match=r"[Pp]ort"):
                validate_https_url(bad_url, allowed_hosts=ALLOWED_API_HOSTS)

    def test_sha256_and_safe_extract(self, tmp_path: Path) -> None:
        payload = tmp_path / "artifact.bin"
        payload.write_bytes(b"simbox-core-payload")
        digest = hashlib.sha256(b"simbox-core-payload").hexdigest()

        parsed = parse_sha256sums(f"{digest}  artifact.bin\n")
        assert parsed == {"artifact.bin": digest}
        assert verify_sha256(payload, digest) == digest

        with pytest.raises(ChecksumMismatchError, match="SHA-256 mismatch"):
            verify_sha256(payload, "0" * 64)

        tar_path = tmp_path / "good.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tf:
            info = tarfile.TarInfo("bin/tool")
            data = b"#!/bin/sh\necho ok\n"
            info.size = len(data)
            info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))

        out_dir = tmp_path / "out"
        safe_extract_tar_gz(tar_path, out_dir)
        extracted = out_dir / "bin" / "tool"
        assert extracted.is_file()
        assert stat.S_IMODE(os.lstat(extracted).st_mode) == 0o755

        bad_tar = tmp_path / "traversal.tar.gz"
        with tarfile.open(bad_tar, "w:gz") as tf:
            info = tarfile.TarInfo("../escape.txt")
            data = b"nope"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(bad_tar, tmp_path / "bad_out")

    def test_content_length_truncation_exact_and_cleanup(self, tmp_path: Path) -> None:
        class _StreamResp:
            def __init__(self, chunks: list[bytes], headers: Any = None) -> None:
                self._chunks = list(chunks)
                self.headers = headers
                self.read_calls = 0

            def read(self, _size: int = -1) -> bytes:
                self.read_calls += 1
                return self._chunks.pop(0) if self._chunks else b""

            def __enter__(self) -> _StreamResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        class _StaticOpener:
            def __init__(self, resp: _StreamResp) -> None:
                self._resp = resp

            def open(self, *_args: object, **_kwargs: object) -> _StreamResp:
                return self._resp

        url = "https://github.com/x86sim/x86sim/releases/download/v0.12.6/archive.tar.gz"
        dest = tmp_path / "archive.tar.gz"

        # 1. Truncated binary file download is rejected and partial file is unlinked.
        with pytest.raises(EngineInstallError, match="received 5 of 64 bytes"):
            download_https_file(
                url,
                dest,
                max_bytes=1024,
                opener_factory=lambda _hosts: _StaticOpener(
                    _StreamResp([b"short"], headers={"Content-Length": "64"})
                ),
            )
        assert not dest.exists()

        # 2. Truncated JSON releases response is rejected.
        with pytest.raises(EngineInstallError, match="truncated"):
            fetch_github_releases(
                "https://api.github.com/repos/x86sim/x86sim/releases",
                opener_factory=lambda _hosts: _StaticOpener(
                    _StreamResp([b'[{"tag_name": "v1.0.0"}]'], headers={"Content-Length": "4096"})
                ),
            )

        # 3. Exact matching Content-Length (dict, lowercase key, HTTPMessage, 0-byte) succeeds.
        download_https_file(
            url,
            dest,
            max_bytes=1024,
            opener_factory=lambda _hosts: _StaticOpener(
                _StreamResp([b"full", b"-body"], headers={"content-length": " 9\t"})
            ),
        )
        assert dest.read_bytes() == b"full-body"

        msg_exact = http.client.HTTPMessage()
        msg_exact.add_header("Content-Length", "0")
        assert (
            read_bounded_stream(
                _StreamResp([], headers=msg_exact),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b""
        )

        # 4. Oversized declared Content-Length fails fast BEFORE calling resp.read()
        # and does not create or clobber dest_path.
        oversized_resp = _StreamResp([b"should-not-read"], headers={"Content-Length": "2048"})
        dest_oversized = tmp_path / "oversized.bin"
        with pytest.raises(EngineInstallError, match="exceeding size limit of 1024 bytes"):
            download_https_file(
                url,
                dest_oversized,
                max_bytes=1024,
                opener_factory=lambda _hosts: _StaticOpener(oversized_resp),
            )
        assert oversized_resp.read_calls == 0
        assert not dest_oversized.exists()

        existing_dest = tmp_path / "existing.bin"
        existing_dest.write_bytes(b"preserve-me")
        oversized_resp_existing = _StreamResp(
            [b"should-not-read"], headers={"Content-Length": "2048"}
        )
        with pytest.raises(EngineInstallError, match="exceeding size limit of 1024 bytes"):
            download_https_file(
                url,
                existing_dest,
                max_bytes=1024,
                opener_factory=lambda _hosts: _StaticOpener(oversized_resp_existing),
            )
        assert oversized_resp_existing.read_calls == 0
        assert existing_dest.read_bytes() == b"preserve-me"

        # 5. Body larger than declared Content-Length fails fast inside the read loop
        # before draining subsequent chunks, and unlinks the partial file.
        over_resp = _StreamResp(
            [b"0123456789", b"should-not-read"], headers={"Content-Length": "5"}
        )
        dest_over = tmp_path / "over.bin"
        with pytest.raises(EngineInstallError, match="exceeded declared Content-Length"):
            download_https_file(
                url,
                dest_over,
                max_bytes=1024,
                opener_factory=lambda _hosts: _StaticOpener(over_resp),
            )
        assert over_resp.read_calls == 1
        assert not dest_over.exists()

    @pytest.mark.parametrize(
        ("bad_header", "expected_match"),
        [
            ("", "Invalid Content-Length"),
            ("   ", "Invalid Content-Length"),
            ("abc", "Invalid Content-Length"),
            ("-5", "Invalid Content-Length"),
            ("+5", "Invalid Content-Length"),
            ("1_000", "Invalid Content-Length"),
            (
                "\u0661\u0662\u0663",  # Arabic-Indic Unicode digits ("١٢٣") must NOT parse as 123
                "Invalid Content-Length",
            ),
            ("9\n", "Invalid Content-Length"),
            ("9, ", "Invalid Content-Length"),
            ("9, abc", "Invalid Content-Length"),
            ("9, 18, bogus", "Invalid Content-Length"),
            ("bogus, 9, 18", "Invalid Content-Length"),
            (True, "Invalid Content-Length"),
            (False, "Invalid Content-Length"),
            (-5, "Invalid Content-Length"),
            (12.5, "Invalid Content-Length"),
            pytest.param("9" * 65, "oversized Content-Length", id="65-digit-str"),
            pytest.param("9" * 5000, "oversized Content-Length", id="huge-digit-str"),
            pytest.param(10**5000, "oversized Content-Length", id="huge-int"),
        ],
    )
    def test_content_length_malformed_non_ascii_and_oversized_fail_closed(
        self, tmp_path: Path, bad_header: object, expected_match: str
    ) -> None:
        url = "https://github.com/x86sim/x86sim/releases/download/v0.12.6/a.bin"

        class _Resp:
            def __init__(self, payload: bytes, headers: Any) -> None:
                self._chunks = [payload]
                self.headers = headers
                self.read_calls = 0

            def read(self, _size: int = -1) -> bytes:
                self.read_calls += 1
                return self._chunks.pop(0) if self._chunks else b""

            def __enter__(self) -> _Resp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        class _Opener:
            def __init__(self, resp: _Resp) -> None:
                self._resp = resp

            def open(self, *_args: object, **_kwargs: object) -> _Resp:
                return self._resp

        resp = _Resp(b"short", {"Content-Length": bad_header})
        with pytest.raises(EngineInstallError, match=expected_match):
            read_bounded_stream(
                resp,
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
        assert resp.read_calls == 0

        dest = tmp_path / "bad.bin"
        dl_resp = _Resp(b"short", {"Content-Length": bad_header})
        with pytest.raises(EngineInstallError, match=expected_match):
            download_https_file(
                url,
                dest,
                max_bytes=1024,
                opener_factory=lambda _hosts: _Opener(dl_resp),
            )
        assert dl_resp.read_calls == 0
        assert not dest.exists()

    def test_content_length_missing_headers_transfer_encoding_and_repeated_vs_conflicting(
        self, tmp_path: Path
    ) -> None:
        url = "https://github.com/x86sim/x86sim/releases/download/v0.12.6/a.bin"

        class _NoHeadersResp:
            def __init__(self, payload: bytes) -> None:
                self._chunks = [payload]

            def read(self, _size: int = -1) -> bytes:
                return self._chunks.pop(0) if self._chunks else b""

        class _HeadersResp:
            def __init__(self, payload: bytes, headers: Any) -> None:
                self._chunks = [payload]
                self.headers = headers

            def read(self, _size: int = -1) -> bytes:
                return self._chunks.pop(0) if self._chunks else b""

            def __enter__(self) -> _HeadersResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        # Object without .headers attribute, headers=None, or Content-Length: None succeeds.
        assert (
            read_bounded_stream(
                _NoHeadersResp(b"ok"),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b"ok"
        )
        assert (
            read_bounded_stream(
                _HeadersResp(b"ok", None),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b"ok"
        )
        assert (
            read_bounded_stream(
                _HeadersResp(b"ok", {"Content-Length": None}),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b"ok"
        )

        # Leading zeros beyond 64 chars still normalize to their valid value.
        assert (
            read_bounded_stream(
                _HeadersResp(b"full-body", {"Content-Length": ("0" * 64) + "9"}),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b"full-body"
        )

        # Minimal header objects exposing only .get() enforce truncation on exact/lowercase keys.
        class _GetOnlyHeaders:
            def __init__(self, key: str) -> None:
                self._key = key

            def get(self, name: str) -> str | None:
                return "64" if name == self._key else None

        for key_name in ("Content-Length", "content-length"):
            with pytest.raises(EngineInstallError, match="truncated"):
                read_bounded_stream(
                    _HeadersResp(b"short", _GetOnlyHeaders(key_name)),
                    max_bytes=1024,
                    deadline=time.monotonic() + 10.0,
                    url=url,
                )

        # Transfer-Encoding: chunked overrides Content-Length when decoded by HTTPResponse,
        # while unsupported/undecoded transfer codings fail closed before opening dest_path,
        # and empty/comma-only Transfer-Encoding does NOT disable Content-Length.
        class _RawHttpSocket:
            def __init__(self, raw_wire: bytes) -> None:
                self._raw_wire = raw_wire

            def makefile(self, _mode: str, _buffering: int = -1) -> io.BytesIO:
                return io.BytesIO(self._raw_wire)

        def _make_http_response(raw_wire: bytes) -> http.client.HTTPResponse:
            response = http.client.HTTPResponse(_RawHttpSocket(raw_wire))  # type: ignore[arg-type]
            response.begin()
            return response

        chunked_resp = _make_http_response(
            b"HTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Length: 9999\r\n"
            b"\r\n"
            b"5\r\nchunk\r\n0\r\n\r\n"
        )
        assert (
            read_bounded_stream(
                chunked_resp,
                max_bytes=64,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b"chunk"
        )

        # CPython's HTTPResponse does NOT decode `gzip, chunked` (leaves chunked=False)
        # or a second header after an empty Transfer-Encoding header, nor duplicate chunked.
        for bad_wire in (
            b"HTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: gzip, chunked\r\n"
            b"Content-Length: 0\r\n"
            b"\r\n"
            b"5\r\nhello\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: \r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Content-Length: 0\r\n"
            b"\r\n"
            b"5\r\nhello\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: chunked, chunked\r\n"
            b"\r\n"
            b"5\r\nhello\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\npayload",
        ):
            dest_te = tmp_path / "unsupported-te.bin"
            dest_te.write_bytes(b"keep-existing")

            class _HttpRespOpener:
                def __init__(self, wire: bytes) -> None:
                    self._wire = wire

                def open(self, *_args: object, **_kwargs: object) -> http.client.HTTPResponse:
                    return _make_http_response(self._wire)

            with pytest.raises(EngineInstallError, match="Unsupported Transfer-Encoding"):
                download_https_file(
                    url,
                    dest_te,
                    max_bytes=1024,
                    opener_factory=lambda _hosts, w=bad_wire: _HttpRespOpener(w),
                )
            assert dest_te.read_bytes() == b"keep-existing"

        # Injected response declaring Transfer-Encoding: chunked without affirmative
        # resp.chunked=True must fail closed (never skipping Content-Length blindly).
        with pytest.raises(EngineInstallError, match="Unsupported Transfer-Encoding"):
            read_bounded_stream(
                _HeadersResp(b"5\r\nhello\r\n0\r\n\r\n", {"Transfer-Encoding": "chunked"}),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )

        # Real HTTPResponse with repeated Content-Length ("9, 9") leaves resp.length=None;
        # read_bounded_stream must apply the normalized length before the first read so a
        # keep-alive peer that does not signal EOF after byte 9 still completes cleanly.
        class _KeepAliveStream(io.RawIOBase):
            def __init__(self, wire: bytes) -> None:
                self._buf = wire
                self._pos = 0

            def readable(self) -> bool:
                return True

            def readinto(self, b: Any) -> int:
                if self._pos >= len(self._buf):
                    raise TimeoutError("peer kept connection open without EOF")
                n = min(len(b), len(self._buf) - self._pos)
                b[:n] = self._buf[self._pos : self._pos + n]
                self._pos += n
                return n

        class _KeepAliveSocket:
            def __init__(self, wire: bytes) -> None:
                self._wire = wire

            def makefile(self, _mode: str, _buffering: int = -1) -> io.BufferedReader:
                return io.BufferedReader(_KeepAliveStream(self._wire), buffer_size=1)

        keepalive_resp = http.client.HTTPResponse(
            _KeepAliveSocket(  # type: ignore[arg-type]
                b"HTTP/1.1 200 OK\r\nContent-Length: 9, 9\r\n\r\nfull-body"
            )
        )
        keepalive_resp.begin()
        assert keepalive_resp.length is None
        assert (
            read_bounded_stream(
                keepalive_resp,
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b"full-body"
        )

        # Real HTTPResponse leading-zero padding: supported length (65 digits) succeeds;
        # padding beyond CPython's 4300-digit int-str limit fails closed as EngineInstallError.
        padded_ok_resp = _make_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: " + (b"0" * 64) + b"9\r\n\r\nfull-body"
        )
        assert (
            read_bounded_stream(
                padded_ok_resp,
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b"full-body"
        )

        class _OverLimitPaddedOpener:
            def open(self, *_args: object, **_kwargs: object) -> http.client.HTTPResponse:
                return _make_http_response(
                    b"HTTP/1.1 200 OK\r\nContent-Length: " + (b"0" * 4305) + b"9\r\n\r\nfull-body"
                )

        dest_padded = tmp_path / "overlimit-padded.bin"
        with pytest.raises(EngineInstallError, match=r"Invalid Content-Length|Exceeds the limit"):
            download_https_file(
                url,
                dest_padded,
                max_bytes=1024,
                opener_factory=lambda _hosts: _OverLimitPaddedOpener(),
            )
        assert not dest_padded.exists()

        for empty_te in ("", "   ", ",", " , "):
            msg_empty_te = http.client.HTTPMessage()
            msg_empty_te.add_header("Transfer-Encoding", empty_te)
            msg_empty_te.add_header("Content-Length", "64")
            with pytest.raises(EngineInstallError, match="truncated"):
                read_bounded_stream(
                    _HeadersResp(b"short", msg_empty_te),
                    max_bytes=1024,
                    deadline=time.monotonic() + 10.0,
                    url=url,
                )

        # Repeated identical Content-Length (HTTPMessage & comma-separated) succeeds and enforces.
        msg_dup = http.client.HTTPMessage()
        msg_dup.add_header("Content-Length", "9")
        msg_dup.add_header("Content-Length", "09")
        assert (
            read_bounded_stream(
                _HeadersResp(b"full-body", msg_dup),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b"full-body"
        )
        with pytest.raises(EngineInstallError, match="truncated"):
            read_bounded_stream(
                _HeadersResp(b"short", msg_dup),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )

        assert (
            read_bounded_stream(
                _HeadersResp(b"full-body", {"Content-Length": " 9 , 9 "}),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )
            == b"full-body"
        )
        with pytest.raises(EngineInstallError, match="truncated"):
            read_bounded_stream(
                _HeadersResp(b"short", {"Content-Length": "9, 9"}),
                max_bytes=1024,
                deadline=time.monotonic() + 10.0,
                url=url,
            )

        # Mixed valid+malformed and conflicting+malformed HTTPMessage headers fail closed.
        msg_mixed = http.client.HTTPMessage()
        msg_mixed.add_header("Content-Length", "9")
        msg_mixed.add_header("Content-Length", "bogus")

        msg_conflict_malformed = http.client.HTTPMessage()
        msg_conflict_malformed.add_header("Content-Length", "9")
        msg_conflict_malformed.add_header("Content-Length", "18")
        msg_conflict_malformed.add_header("Content-Length", "bogus")

        msg_malformed_conflict = http.client.HTTPMessage()
        msg_malformed_conflict.add_header("Content-Length", "bogus")
        msg_malformed_conflict.add_header("Content-Length", "9")
        msg_malformed_conflict.add_header("Content-Length", "18")

        for bad_msg in (msg_mixed, msg_conflict_malformed, msg_malformed_conflict):
            dest_bad = tmp_path / "bad_msg.bin"

            class _BadMsgOpener:
                def __init__(self, hdrs: Any) -> None:
                    self._hdrs = hdrs

                def open(self, *_args: object, **_kwargs: object) -> _HeadersResp:
                    return _HeadersResp(b"full-body", self._hdrs)

            with pytest.raises(EngineInstallError, match="Invalid Content-Length"):
                download_https_file(
                    url,
                    dest_bad,
                    max_bytes=1024,
                    opener_factory=lambda _hosts, h=bad_msg: _BadMsgOpener(h),
                )
            assert not dest_bad.exists()

        # Conflicting Content-Length headers (HTTPMessage, comma-separated, mixed-case dict)
        # raise EngineInstallError and download_https_file leaves destination untouched.
        msg_conflict = http.client.HTTPMessage()
        msg_conflict.add_header("Content-Length", "9")
        msg_conflict.add_header("Content-Length", "18")

        for conflict_headers in (
            msg_conflict,
            {"Content-Length": "9, 18"},
            {"Content-Length": "9", "content-length": "18"},
        ):
            dest_conflict = tmp_path / "conflict.bin"

            class _ConflictOpener:
                def __init__(self, hdrs: Any) -> None:
                    self._hdrs = hdrs

                def open(self, *_args: object, **_kwargs: object) -> _HeadersResp:
                    return _HeadersResp(b"full-body", self._hdrs)

            with pytest.raises(EngineInstallError, match="Conflicting Content-Length"):
                download_https_file(
                    url,
                    dest_conflict,
                    max_bytes=1024,
                    opener_factory=lambda _hosts, h=conflict_headers: _ConflictOpener(h),
                )
            assert not dest_conflict.exists()

    @pytest.mark.parametrize(
        ("socket_timeout", "budget"), [(2.0, 0.2), (0.1, 2.0)], ids=["deadline", "shorter-socket"]
    )
    def test_deadline_bounds_blocking_socket_read(
        self, socket_timeout: float, budget: float
    ) -> None:
        server, client = socket.socketpair()
        with server, client, http.client.HTTPResponse(client) as resp:
            client.settimeout(socket_timeout)
            # Leave the peer open without sending the promised body.
            server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")
            resp.begin()
            started = time.monotonic()
            with pytest.raises(EngineInstallError, match="deadline"):
                read_bounded_stream(resp, max_bytes=1024, deadline=started + budget, url="console")
            assert time.monotonic() - started < 0.8
            assert client.gettimeout() == socket_timeout

    @pytest.mark.parametrize("original", [12.0, None, 0.0])
    def test_reused_connection_preserves_timeout(self, original: float | None) -> None:
        server, client = socket.socketpair()
        with server, client:
            client.settimeout(original)
            for body in (b"{}", b"[]"):
                server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n" + body)
                with http.client.HTTPResponse(client) as resp:
                    resp.begin()
                    result = read_bounded_stream(
                        resp, max_bytes=2, deadline=time.monotonic() + 0.2, url="console"
                    )
                    assert result == body
                    assert client.gettimeout() == original

    def test_size_limit_restores_explicit_socket_timeout(self) -> None:
        server, client = socket.socketpair()
        with server, client, client.makefile("rb") as stream:
            client.settimeout(12.0)
            server.sendall(b"abc")
            with pytest.raises(EngineInstallError, match="size limit"):
                read_bounded_stream(
                    stream, max_bytes=2, deadline=time.monotonic() + 0.2, url="console", sock=client
                )
            assert client.gettimeout() == 12.0

    def test_nonblocking_socket_waits_for_delayed_undeclared_length_body(self) -> None:
        server, client = socket.socketpair()
        headers_sent = threading.Event()

        def peer() -> None:
            server.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            headers_sent.set()
            time.sleep(0.05)
            server.sendall(b"delayed-body")
            server.shutdown(socket.SHUT_WR)

        writer = threading.Thread(target=peer, daemon=True)
        writer.start()
        try:
            with server, client, http.client.HTTPResponse(client) as resp:
                assert headers_sent.wait(timeout=1.0)
                client.settimeout(2.0)
                resp.begin()
                client.settimeout(0.0)
                body = read_bounded_stream(
                    resp, max_bytes=1024, deadline=time.monotonic() + 1.0, url="console"
                )
                assert body == b"delayed-body"
                assert client.gettimeout() == 0.0
        finally:
            writer.join(timeout=2.0)

    def test_nonblocking_socket_stalled_undeclared_length_body_times_out(self) -> None:
        server, client = socket.socketpair()
        with server, client, http.client.HTTPResponse(client) as resp:
            server.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            client.settimeout(2.0)
            resp.begin()
            client.settimeout(0.0)
            with pytest.raises(EngineInstallError, match="deadline"):
                read_bounded_stream(
                    resp, max_bytes=1024, deadline=time.monotonic() + 0.15, url="console"
                )
            assert client.gettimeout() == 0.0

    def test_nonblocking_stream_returning_none_raises_instead_of_truncating(self) -> None:
        class _NoneStream:
            def __init__(self) -> None:
                self.headers: dict[str, str] = {}

            def read1(self, _n: int) -> bytes | None:
                return None

        with pytest.raises(EngineInstallError, match="nonblocking stream"):
            read_bounded_stream(
                _NoneStream(), max_bytes=1024, deadline=time.monotonic() + 1.0, url="console"
            )


class TestCoreSubprocAndHost:
    def test_bounded_capture_drains_both_pipes_and_keeps_exit_status(self) -> None:
        script = (
            "import sys\n"
            "for stream in (sys.stdout, sys.stderr):\n"
            "    stream.buffer.write(b'x' * 1_000_000 + b'end')\n"
            "    stream.flush()\n"
            "sys.exit(7)"
        )
        result = run_bounded(
            [sys.executable, "-c", script], env={}, cwd=None, timeout=10, max_bytes=64
        )
        assert result.returncode == 7
        assert result.stdout == result.stderr == "[output truncated]\n" + "x" * 61 + "end"

    def test_bounded_capture_normalizes_text_and_times_out(self) -> None:
        script = r"import sys; sys.stdout.buffer.write(b'a\r\nb\xff')"
        result = run_bounded(
            [sys.executable, "-c", script], env={}, cwd=None, timeout=10, max_bytes=5
        )
        assert result.stdout == "a\nb\ufffd"
        assert result.stderr == ""
        with pytest.raises(subprocess.TimeoutExpired):
            run_bounded(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                env={},
                cwd=None,
                timeout=0.1,
                max_bytes=64,
            )

    def test_run_bounded_stage_out_distinguishes_pre_launch_from_post_launch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import errno
        import selectors

        from simbox.core import subproc as core_subproc

        # Invalid max_bytes fails before entering Popen ("pre_launch").
        stage_bad_bytes: list[str] = []
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            run_bounded(
                [sys.executable, "-c", "pass"],
                env={},
                cwd=None,
                timeout=5.0,
                max_bytes=0,
                stage_out=stage_bad_bytes,
            )
        assert stage_bad_bytes == ["pre_launch"]

        # Selector creation failure happens before entering Popen ("pre_launch").
        stage_selector: list[str] = []
        real_selector = core_subproc.selectors.DefaultSelector
        monkeypatch.setattr(
            core_subproc.selectors,
            "DefaultSelector",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.EMFILE, "selector EMFILE")),
        )
        with pytest.raises(OSError, match="selector EMFILE"):
            run_bounded(
                [sys.executable, "-c", "pass"],
                env={},
                cwd=None,
                timeout=5.0,
                max_bytes=64,
                stage_out=stage_selector,
            )
        assert stage_selector == ["pre_launch"]
        monkeypatch.setattr(core_subproc.selectors, "DefaultSelector", real_selector)

        # Popen raising EMFILE or EIO reports "spawning" so callers can distinguish confirmed
        # pre-exec/pipe-setup errors from ambiguous post-fork errpipe errors.
        real_popen = core_subproc.subprocess.Popen
        for err_no, msg in ((errno.EMFILE, "Too many open files"), (errno.EIO, "errpipe EIO")):
            stage_spawn: list[str] = []
            monkeypatch.setattr(
                core_subproc.subprocess,
                "Popen",
                lambda *_a, _e=err_no, _m=msg, **_kw: (_ for _ in ()).throw(OSError(_e, _m)),
            )
            with pytest.raises(OSError, match=msg):
                run_bounded(
                    [sys.executable, "-c", "pass"],
                    env={},
                    cwd=None,
                    timeout=5.0,
                    max_bytes=64,
                    stage_out=stage_spawn,
                )
            assert stage_spawn == ["spawning"]
        monkeypatch.setattr(core_subproc.subprocess, "Popen", real_popen)

        # Post-launch selector.register raising ValueError reports "launched".
        stage_post_val: list[str] = []
        monkeypatch.setattr(
            selectors.DefaultSelector,
            "register",
            lambda *_a, **_kw: (_ for _ in ()).throw(ValueError("bad fd")),
        )
        with pytest.raises(ValueError, match="bad fd"):
            run_bounded(
                [sys.executable, "-c", "pass"],
                env={},
                cwd=None,
                timeout=5.0,
                max_bytes=64,
                stage_out=stage_post_val,
            )
        assert stage_post_val == ["launched"]

        # Normal run reports "launched".
        monkeypatch.undo()
        stage_ok: list[str] = []
        res = run_bounded(
            [sys.executable, "-c", "print('ok')"],
            env={},
            cwd=None,
            timeout=5.0,
            max_bytes=64,
            stage_out=stage_ok,
        )
        assert res.returncode == 0
        assert stage_ok == ["launched"]

    def test_c_locale_env_and_run_argv(self) -> None:
        env = c_locale_env()
        assert env["LC_ALL"] == "C"

        proc = run_argv([sys.executable, "-c", "print('hello')"], timeout=10)
        assert proc.returncode == 0
        assert proc.stdout.strip() == "hello"

        with pytest.raises(SubprocessError, match="timed out"):
            run_argv([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)

    def test_vulkan_gpu_and_mount_fstype_helpers(self) -> None:
        assert (
            is_software_vulkan_gpu({"device_name": "llvmpipe (LLVM 19.1.0)", "device_type": "CPU"})
            is True
        )
        assert (
            is_software_vulkan_gpu(
                {"device_name": "NVIDIA GeForce RTX 4080", "device_type": "DISCRETE_GPU"}
            )
            is False
        )

        mounts = (
            "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n"
            "/dev/nvme0n1p3 /home btrfs rw,compress=zstd:3 0 0\n"
        )
        assert parse_mount_fstype(mounts, Path("/home/user/vms")) == "btrfs"
        assert parse_mount_fstype(mounts, Path("/var/lib")) == "ext4"

    def test_remove_tree_writable_ignores_a_link_swapped_in_before_chmod(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.core.fs import remove_tree_writable

        outside = tmp_path / "outside"
        outside.mkdir()
        outside.chmod(0o755)
        (tmp_path / "tree" / "child").mkdir(parents=True)
        real_chmod = os.chmod

        def swap_then_chmod(path: Path | str, mode: int, **kwargs: Any) -> None:
            child = tmp_path / "tree" / "child"
            if Path(path).name == "child" and not child.is_symlink():
                child.rmdir()
                child.symlink_to(outside)
            real_chmod(path, mode, **kwargs)

        monkeypatch.setattr(os, "chmod", swap_then_chmod)
        remove_tree_writable(tmp_path / "tree")

        assert not (tmp_path / "tree").exists()
        assert outside.stat().st_mode & 0o777 == 0o755

    def test_review_fixes_long_names_empty_argv_timeout_and_download_cleanup(
        self, tmp_path: Path
    ) -> None:
        from simbox.core.fs import atomic_update_symlink

        # 240-char filename must not hit ENAMETOOLONG when staging temp file/symlink.
        long_file = tmp_path / ("a" * 240)
        atomic_write_text(long_file, "ok")
        assert long_file.read_text(encoding="utf-8") == "ok"

        long_link = tmp_path / ("b" * 240)
        atomic_update_symlink(long_link, long_file)
        assert long_link.is_symlink() and long_link.readlink() == long_file

        # Empty argv raises cleanly instead of IndexError.
        with pytest.raises(SubprocessError, match="must not be empty"):
            run_argv([])

        # Timeout preserves stdout emitted before timeout.
        with pytest.raises(SubprocessError) as excinfo:
            run_argv(
                [
                    sys.executable,
                    "-c",
                    "import sys, time; print('partial', flush=True); time.sleep(5)",
                ],
                timeout=0.3,
            )
        assert "partial" in excinfo.value.stdout

        # Failed opener.open() must NOT delete an existing dest_path.
        existing = tmp_path / "existing.bin"
        existing.write_bytes(b"keep-me")

        class _BoomOpener:
            def open(self, *_args: object, **_kwargs: object) -> object:
                raise OSError("network unreachable")

        with pytest.raises(EngineInstallError, match="Failed to download"):
            download_https_file(
                "https://github.com/x86sim/x86sim/releases/download/v0.12.6/a.AppImage",
                existing,
                opener_factory=lambda _hosts: _BoomOpener(),
            )
        assert existing.read_bytes() == b"keep-me"

    def test_download_https_file_range_resume_and_progress(self, tmp_path: Path) -> None:
        import urllib.error

        url = "https://github.com/x86sim/x86sim/releases/download/v0.12.6/a.AppImage"

        class _Resp:
            def __init__(
                self, chunks: list[bytes], headers: dict[str, str], status: int = 200
            ) -> None:
                self._chunks = list(chunks)
                self.headers = headers
                self.status = status

            def read(self, _size: int = -1) -> bytes:
                return self._chunks.pop(0) if self._chunks else b""

            def __enter__(self) -> _Resp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        class _QueueOpener:
            def __init__(self, responses: list[object]) -> None:
                self._responses = list(responses)
                self.ranges: list[str | None] = []
                self.if_ranges: list[str | None] = []

            def open(self, req: Any, **_kwargs: object) -> Any:
                self.ranges.append(req.get_header("Range"))
                self.if_ranges.append(req.get_header("If-range"))
                item = self._responses.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item

        def _meta(path: Path) -> Path:
            digest = hashlib.sha256(path.name.encode("utf-8")).hexdigest()[:24]
            return path.with_name(f".simbox-dl-{digest}.meta")

        # 1. Truncated stream keeps .part + meta; next call sends Range + If-Range.
        dest = tmp_path / "resume.bin"
        ticks: list[tuple[int, int | None]] = []
        opener = _QueueOpener(
            [
                _Resp([b"hello"], {"Content-Length": "11", "ETag": '"v1"'}, status=200),
                _Resp(
                    [b" ", b"world"],
                    {"Content-Length": "6", "Content-Range": "bytes 5-10/11"},
                    status=206,
                ),
            ]
        )
        with pytest.raises(EngineInstallError, match="truncated"):
            download_https_file(url, dest, max_bytes=1024, opener_factory=lambda _h: opener)
        assert not dest.exists()
        assert dest.with_name(".resume.bin.part").read_bytes() == b"hello"
        assert _meta(dest).read_text(encoding="utf-8") == '"v1"'
        download_https_file(
            url,
            dest,
            max_bytes=1024,
            opener_factory=lambda _h: opener,
            progress=lambda done, total: ticks.append((done, total)),
        )
        assert opener.ranges == [None, "bytes=5-"]
        assert opener.if_ranges == [None, '"v1"']
        assert dest.read_bytes() == b"hello world"
        assert ticks == [(6, 11), (11, 11)]
        assert not dest.with_name(".resume.bin.part").exists()
        assert not _meta(dest).exists()

        # 2. Server replying 200 OK to Range+If-Range safely truncates .part and writes fresh body.
        dest2 = tmp_path / "restart.bin"
        dest2.with_name(".restart.bin.part").write_bytes(b"stale-prefix")
        _meta(dest2).write_text('"old"', encoding="utf-8")
        opener2 = _QueueOpener([_Resp([b"fresh"], {"Content-Length": "5"}, status=200)])
        download_https_file(url, dest2, max_bytes=1024, opener_factory=lambda _h: opener2)
        assert opener2.ranges == ["bytes=12-"]
        assert opener2.if_ranges == ['"old"']
        assert dest2.read_bytes() == b"fresh"
        assert not _meta(dest2).exists()

        # 3. Existing .part without validator (or weak ETag) restarts cleanly without Range.
        dest_no_meta = tmp_path / "no-meta.bin"
        dest_no_meta.with_name(".no-meta.bin.part").write_bytes(b"orphan")
        opener_no_meta = _QueueOpener(
            [
                _Resp([b"part1"], {"Content-Length": "10", "ETag": 'W/"weak"'}, status=200),
                _Resp(
                    [b"fresh-body"],
                    {"Content-Length": "10", "Last-Modified": "Mon, 01 Jan 2026 00:00:00 GMT"},
                    status=200,
                ),
            ]
        )
        with pytest.raises(EngineInstallError, match="truncated"):
            download_https_file(
                url, dest_no_meta, max_bytes=1024, opener_factory=lambda _h: opener_no_meta
            )
        assert not _meta(dest_no_meta).exists()
        download_https_file(
            url, dest_no_meta, max_bytes=1024, opener_factory=lambda _h: opener_no_meta
        )
        assert opener_no_meta.ranges == [None, None]
        assert opener_no_meta.if_ranges == [None, None]
        assert dest_no_meta.read_bytes() == b"fresh-body"

        # 4. Mismatched Content-Range and 416 fail closed and discard .part and meta.
        dest3 = tmp_path / "bad-range.bin"
        part3 = dest3.with_name(".bad-range.bin.part")
        meta3 = _meta(dest3)
        part3.write_bytes(b"abcde")
        meta3.write_text('"v1"', encoding="utf-8")
        bad_opener = _QueueOpener(
            [_Resp([b"xyz"], {"Content-Length": "3", "Content-Range": "bytes 0-2/8"}, status=206)]
        )
        with pytest.raises(EngineInstallError, match="Mismatched Content-Range"):
            download_https_file(url, dest3, max_bytes=1024, opener_factory=lambda _h: bad_opener)
        assert not dest3.exists() and not part3.exists() and not meta3.exists()

        part3.write_bytes(b"abcde")
        meta3.write_text('"v1"', encoding="utf-8")
        err_416 = urllib.error.HTTPError(
            url, 416, "Range Not Satisfiable", http.client.HTTPMessage(), None
        )
        with pytest.raises(EngineInstallError, match="416"):
            download_https_file(
                url, dest3, max_bytes=1024, opener_factory=lambda _h: _QueueOpener([err_416])
            )
        assert not dest3.exists() and not part3.exists() and not meta3.exists()

        # 5. resume=False removes .part and meta on failure; long basename stays bounded.
        dest4 = tmp_path / ("a" * 245)
        part4 = dest4.with_name(f".{dest4.name}.part")
        meta4 = _meta(dest4)
        opener4 = _QueueOpener(
            [_Resp([b"half"], {"Content-Length": "8", "ETag": '"v4"'}, status=200)]
        )
        with pytest.raises(EngineInstallError, match="truncated"):
            download_https_file(
                url,
                dest4,
                max_bytes=1024,
                opener_factory=lambda _h: opener4,
                resume=False,
            )
        assert not dest4.exists() and not part4.exists() and not meta4.exists()


def test_open_locked_refuses_unsafe_files_and_tightens_private_ones(tmp_path: Path) -> None:
    lock = tmp_path / "lock"
    os.mkfifo(lock)
    with pytest.raises(LockFileTypeError):
        open_locked(lock)
    lock.unlink()
    lock.touch()
    lock.chmod(0o666)

    fd = open_locked(lock, private=True)
    try:
        assert stat.S_IMODE(lock.stat().st_mode) == 0o600
        with pytest.raises(BlockingIOError):
            open_locked(lock, blocking=False)
    finally:
        unlock_and_close(fd)
    unlock_and_close(open_locked(lock, blocking=False))


def test_open_locked_refuses_a_lock_file_replaced_while_waiting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = tmp_path / "lock"
    real_flock = fcntl.flock

    def flock_after_removal(fd: int, operation: int) -> None:
        monkeypatch.setattr(fcntl, "flock", real_flock)
        lock.unlink()
        lock.touch()
        real_flock(fd, operation)

    monkeypatch.setattr(fcntl, "flock", flock_after_removal)
    with pytest.raises(OSError, match="Lock file was replaced"):
        open_locked(lock)
    unlock_and_close(open_locked(lock, blocking=False))

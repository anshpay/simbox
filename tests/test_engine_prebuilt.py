from __future__ import annotations

import http.client
import json
import os
import stat
import subprocess
import tarfile
import urllib.request
from pathlib import Path
from unittest.mock import patch

import pytest
from _engine_helpers import (
    _build_tar_gz,
    _FakeHttpResponse,
    _make_exec,
    _sha256_bytes,
)

from simbox.engine import (
    _AllowlistedRedirectHandler,
    check_engine_libs,
    detect_spice_openssl_mismatch,
    get_engine_status,
    install_engine_from_source,
    install_prebuilt_engine,
    parse_ldd_missing,
    parse_sha256sums,
    safe_extract_tar_gz,
    select_linux_x86_64_release,
    should_disable_spice_for_source_build,
    verify_sha256,
)
from simbox.engine.libs import _parse_ldconfig_spice_path
from simbox.engine.patches import (
    _patch_install_ctl_disable_spice,
)
from simbox.engine.prebuilt import (
    _ALLOWED_API_HOSTS,
    _ALLOWED_DOWNLOAD_HOSTS,
    _atomic_update_symlink,
    _download_to_file,
    _fetch_releases,
    _normalize_extracted_release,
    _validate_https_url,
)
from simbox.engine.source_build import _validate_git_ref
from simbox.errors import (
    ChecksumMismatchError,
    DiskSpaceError,
    EngineInstallError,
    SubprocessError,
    UnsafeArchiveError,
)
from simbox.paths import (
    SimboxPaths,
    atomic_write_json,
    atomic_write_text,
    find_engine_tool,
    find_qemu_binary,
    find_reims_ctl,
    xdg_data_home,
)


class TestPathsAndAtomicWrites:
    def test_simbox_home_env_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "custom-home"))
        paths = SimboxPaths()
        assert paths.home == tmp_path / "custom-home"
        assert paths.engine_current_link == tmp_path / "custom-home" / "engine" / "current"
        assert paths.state_file == tmp_path / "custom-home" / "state.json"

    def test_atomic_write_text_preserves_permissions_and_applies_mode(self, tmp_path: Path) -> None:
        txt = tmp_path / "nested" / "hello.txt"
        atomic_write_text(txt, "first\n", mode=0o640)
        assert stat.S_IMODE(txt.stat().st_mode) == 0o640

        atomic_write_text(txt, "second\n")
        assert txt.read_text(encoding="utf-8") == "second\n"
        assert stat.S_IMODE(txt.stat().st_mode) == 0o640

        js = tmp_path / "nested" / "state.json"
        atomic_write_json(js, {"b": 2, "a": 1})
        assert json.loads(js.read_text(encoding="utf-8")) == {"a": 1, "b": 2}
        # No stray temp files left behind
        assert sorted(p.name for p in js.parent.iterdir()) == ["hello.txt", "state.json"]

        with pytest.raises(ValueError, match=r"NaN|JSON"):
            atomic_write_json(js, {"bad": float("nan")})

    def test_find_reims_ctl_qemu_and_compile_tool_real_layouts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        release_dir = paths.engine_releases_dir / "1.2.3"
        _make_exec(release_dir / "bin" / "reims-ctl")
        _make_exec(release_dir / "qemu" / "bin" / "qemu-system-x86_64")
        _make_exec(release_dir / "qemu" / "bin" / "reims-vgpu-compile")
        _make_exec(release_dir / "qemu" / "qemu-system-aarch64")
        _atomic_update_symlink(paths.engine_current_link, Path("releases") / "1.2.3")

        assert find_reims_ctl(paths) == paths.engine_current_link / "bin" / "reims-ctl"
        assert (
            find_qemu_binary("x86_64", paths)
            == paths.engine_current_link / "qemu" / "bin" / "qemu-system-x86_64"
        )
        assert (
            find_qemu_binary("arm64", paths)
            == paths.engine_current_link / "qemu" / "qemu-system-aarch64"
        )
        assert (
            find_engine_tool("reims-vgpu-compile", paths)
            == paths.engine_current_link / "qemu" / "bin" / "reims-vgpu-compile"
        )

    def test_find_qemu_and_compile_respect_xdg_data_home_precedence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "home"
        fake_xdg = tmp_path / "custom_xdg"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg))

        paths = SimboxPaths(home=tmp_path / "simbox")
        # Source install puts reims-ctl in ~/.cargo/bin and qemu + reims-vgpu-compile in XDG cache.
        _make_exec(fake_home / ".cargo" / "bin" / "reims-ctl")
        xdg_qemu = _make_exec(
            fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-x86_64"
        )
        xdg_compile = _make_exec(
            fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "reims-vgpu-compile"
        )
        # Put a decoy qemu in ~/.cargo/bin and PATH to verify XDG patched QEMU wins!
        _make_exec(fake_home / ".cargo" / "bin" / "qemu-system-x86_64")
        monkeypatch.setattr(
            "simbox.paths.shutil.which",
            lambda name: "/usr/bin/qemu-system-x86_64" if name == "qemu-system-x86_64" else None,
        )

        assert find_qemu_binary("x86_64", paths) == xdg_qemu
        assert find_engine_tool("reims-vgpu-compile", paths) == xdg_compile

    def test_get_engine_status_ignores_engine_current_when_reims_ctl_is_external(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "home"
        monkeypatch.setenv("HOME", str(fake_home))
        paths = SimboxPaths(home=tmp_path / "simbox")

        # Empty/broken current dir with a prebuilt manifest, while real reims-ctl is in ~/.cargo/bin
        broken_rel = paths.engine_releases_dir / "0.9.0"
        broken_rel.mkdir(parents=True)
        atomic_write_json(
            broken_rel / "engine-manifest.json",
            {"version": "0.9.0", "source": "prebuilt"},
        )
        _atomic_update_symlink(paths.engine_current_link, Path("releases") / "0.9.0")
        cargo_ctl = _make_exec(fake_home / ".cargo" / "bin" / "reims-ctl")

        status = get_engine_status(paths)
        assert status.installed is True
        assert status.reims_ctl == cargo_ctl
        assert status.engine_root is None
        assert status.version is None
        assert status.source is None


class TestSha256SumsAndVerification:
    def test_parse_standard_and_star_formats(self) -> None:
        h1 = "a" * 64
        h2 = "B" * 64
        text = f"""\
# Comment line
{h1}  reims-vgpu-v1.0.0-linux-x86_64.tar.gz
{h2} *./reims-vgpu-v1.0.0-darwin-arm64.tar.gz
"""
        parsed = parse_sha256sums(text)
        assert parsed == {
            "reims-vgpu-v1.0.0-linux-x86_64.tar.gz": h1,
            "reims-vgpu-v1.0.0-darwin-arm64.tar.gz": h2.lower(),
        }

    @pytest.mark.parametrize(
        "bad_text",
        [
            "",
            "# only comments\n",
            "not-a-hash  file.tar.gz\n",
            f"{'g' * 64}  file.tar.gz\n",
            f"{'a' * 63}  file.tar.gz\n",
            f"{'a' * 64}\n",
            f"{'a' * 64}  same.tar.gz\n{'b' * 64}  same.tar.gz\n",
        ],
    )
    def test_parse_malformed_checksums_fails(self, bad_text: str) -> None:
        with pytest.raises(EngineInstallError):
            parse_sha256sums(bad_text)

    def test_verify_sha256_streaming_and_mismatch_with_hint(self, tmp_path: Path) -> None:
        blob = b"x" * (1024 * 1024 + 137)  # > 1 MiB to exercise multi-chunk loop
        target = tmp_path / "payload.bin"
        target.write_bytes(blob)
        digest = _sha256_bytes(blob)

        assert verify_sha256(target, digest.upper()) == digest

        with pytest.raises(ChecksumMismatchError) as exc_info:
            verify_sha256(target, "0" * 64)
        assert exc_info.value.expected == "0" * 64
        assert exc_info.value.actual == digest
        assert exc_info.value.hint is not None


class TestReleaseSelectionAndNetworkHardening:
    def _release(
        self,
        tag: str,
        *,
        published_at: str,
        draft: bool = False,
        prerelease: bool = False,
        include_archive: bool = True,
        include_sums: bool = True,
        archive_name: str | None = None,
        sums_name: str = "SHA256SUMS",
    ) -> dict:
        assets = []
        if include_archive:
            assets.append(
                {
                    "name": archive_name or f"reims-vgpu-{tag}-linux-x86_64.tar.gz",
                    "browser_download_url": f"https://github.com/steelbrain/reims-vgpu/releases/download/{tag}/archive.tar.gz",
                    "size": 1024,
                }
            )
        if include_sums:
            assets.append(
                {
                    "name": sums_name,
                    "browser_download_url": f"https://github.com/steelbrain/reims-vgpu/releases/download/{tag}/SHA256SUMS",
                    "size": 128,
                }
            )
        return {
            "tag_name": tag,
            "name": f"Release {tag}",
            "draft": draft,
            "prerelease": prerelease,
            "published_at": published_at,
            "assets": assets,
        }

    def test_selects_newest_valid_stable_release_excluding_prerelease(self) -> None:
        releases = [
            self._release("v3.0.0-rc1", published_at="2026-12-09T00:00:00Z", prerelease=True),
            self._release("v2.0.0", published_at="2026-12-08T00:00:00Z", draft=True),
            self._release("v1.9.0", published_at="2026-12-07T00:00:00Z", include_sums=False),
            self._release("v1.5.0", published_at=""),
            self._release("v1.8.0", published_at="2026-12-01T00:00:00Z"),
        ]
        selected = select_linux_x86_64_release(releases)
        assert selected.tag == "v1.8.0"
        assert selected.version == "1.8.0"

        selected_pre = select_linux_x86_64_release(releases, include_prerelease=True)
        assert selected_pre.tag == "v3.0.0-rc1"

    def test_only_prerelease_raises_helpful_error(self) -> None:
        releases = [
            self._release("v2.0.0-beta1", published_at="2026-12-08T00:00:00Z", prerelease=True),
        ]
        with pytest.raises(EngineInstallError, match="--prerelease"):
            select_linux_x86_64_release(releases)

    def test_strict_asset_matching_and_safe_segment_validation(self) -> None:
        bad_prefix = [
            self._release(
                "v1.0.0",
                published_at="2026-12-01T00:00:00Z",
                archive_name="other-tool-v1.0.0-linux-x86_64.tar.gz",
            )
        ]
        with pytest.raises(EngineInstallError):
            select_linux_x86_64_release(bad_prefix)

        bad_sums_name = [
            self._release(
                "v1.0.0",
                published_at="2026-12-01T00:00:00Z",
                sums_name="foo.SHA256SUMS",
            )
        ]
        with pytest.raises(EngineInstallError):
            select_linux_x86_64_release(bad_sums_name)

        bad_tag = [self._release("../../etc", published_at="2026-12-01T00:00:00Z")]
        with pytest.raises(EngineInstallError, match="Unsafe"):
            select_linux_x86_64_release(bad_tag, tag="../../etc")

        bad_asset = [
            self._release(
                "v1.0.0",
                published_at="2026-12-01T00:00:00Z",
                archive_name="reims-vgpu-../evil-linux-x86_64.tar.gz",
            )
        ]
        with pytest.raises(EngineInstallError, match="Unsafe"):
            select_linux_x86_64_release(bad_asset)

    def test_select_specific_tag_and_errors(self) -> None:
        releases = [
            self._release("v1.5.0", published_at="2026-11-01T00:00:00Z"),
            self._release("v1.6.0", published_at="2026-12-01T00:00:00Z", include_archive=False),
        ]
        assert select_linux_x86_64_release(releases, tag="v1.5.0").version == "1.5.0"

        with pytest.raises(EngineInstallError, match="missing required"):
            select_linux_x86_64_release(releases, tag="v1.6.0")

        with pytest.raises(EngineInstallError, match="was not found"):
            select_linux_x86_64_release(releases, tag="v9.9.9")

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://github.com/steelbrain/reims-vgpu/releases",
            "file:///etc/passwd",
            "https://user:pass@github.com/file",
            "https://evil.example.com/file.tar.gz",
            "https://github.com.evil.com/file.tar.gz",
        ],
    )
    def test_validate_https_url_rejects_untrusted_or_insecure_urls(self, bad_url: str) -> None:
        with pytest.raises(EngineInstallError):
            _validate_https_url(bad_url, allowed_hosts=_ALLOWED_DOWNLOAD_HOSTS)

    def test_redirect_handler_enforces_allowlist_and_hop_limit(self) -> None:
        handler = _AllowlistedRedirectHandler(_ALLOWED_DOWNLOAD_HOSTS, max_redirects=2)
        req = urllib.request.Request("https://github.com/a")

        # Allowed redirect to objects.githubusercontent.com
        redirected = handler.redirect_request(
            req,
            None,
            302,
            "Found",
            {},
            "https://objects.githubusercontent.com/blob",
        )
        assert redirected is not None
        assert redirected.full_url == "https://objects.githubusercontent.com/blob"

        # Disallowed redirect to untrusted host
        with pytest.raises(EngineInstallError, match="untrusted host"):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.com/x")

        # Exceeds max_redirects
        with pytest.raises(EngineInstallError, match="Too many HTTP redirects"):
            handler.redirect_request(
                req, None, 302, "Found", {}, "https://release-assets.githubusercontent.com/blob"
            )

    def test_fetch_releases_uses_per_page_and_direct_tag_endpoint(self) -> None:
        seen_urls: list[str] = []

        class FakeOpener:
            def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _FakeHttpResponse:
                seen_urls.append(req.full_url)
                if "/tags/" in req.full_url:
                    return _FakeHttpResponse([b'{"tag_name": "v1.0.0+rc1"}'])
                return _FakeHttpResponse([b'[{"tag_name": "v1.0.0"}]'])

        with patch("simbox.engine.prebuilt._build_url_opener", return_value=FakeOpener()):
            listed = _fetch_releases()
            tagged = _fetch_releases(tag="v1.0.0+rc1")

        assert seen_urls[0].endswith("/releases?per_page=50")
        assert seen_urls[1].endswith("/releases/tags/v1.0.0%2Brc1")
        assert listed == [{"tag_name": "v1.0.0"}]
        assert tagged == [{"tag_name": "v1.0.0+rc1"}]

    def test_download_to_file_enforces_size_cap_deadline_and_cleanup_on_interrupt(
        self, tmp_path: Path
    ) -> None:
        url = "https://github.com/steelbrain/reims-vgpu/releases/download/v1.0.0/a.tar.gz"
        dest = tmp_path / "a.tar.gz"

        # Exceeds max_bytes -> raises EngineInstallError and cleans up partial file
        class OversizeOpener:
            def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _FakeHttpResponse:
                return _FakeHttpResponse([b"a" * 64, b"b" * 64])

        with (
            patch("simbox.engine.prebuilt._build_url_opener", return_value=OversizeOpener()),
            pytest.raises(EngineInstallError, match="size limit"),
        ):
            _download_to_file(url, dest, max_bytes=100)
        assert not dest.exists()

        # KeyboardInterrupt mid-stream -> cleans up partial file
        class InterruptOpener:
            def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _FakeHttpResponse:
                return _FakeHttpResponse([b"partial", b"more"], interrupt_after=1)

        with (
            patch("simbox.engine.prebuilt._build_url_opener", return_value=InterruptOpener()),
            pytest.raises(KeyboardInterrupt),
        ):
            _download_to_file(url, dest, max_bytes=1024)
        assert not dest.exists()

        # Wall-clock deadline exceeded -> raises EngineInstallError and cleans up
        with (
            patch("simbox.engine.prebuilt._build_url_opener", return_value=OversizeOpener()),
            patch("time.monotonic", side_effect=[100.0, 200.0]),
            pytest.raises(EngineInstallError, match="wall-clock deadline"),
        ):
            _download_to_file(url, dest, timeout=10.0, max_bytes=1024)
        assert not dest.exists()

    def test_read_bounded_stream_rejects_truncated_content_length_bodies(
        self, tmp_path: Path
    ) -> None:
        url = "https://github.com/steelbrain/reims-vgpu/releases/download/v1.0.0/a.tar.gz"
        dest = tmp_path / "a.tar.gz"

        class TruncatedOpener:
            def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _FakeHttpResponse:
                return _FakeHttpResponse([b"short"], content_length=64)

        with (
            patch("simbox.engine.prebuilt._build_url_opener", return_value=TruncatedOpener()),
            pytest.raises(EngineInstallError, match="truncated"),
        ):
            _download_to_file(url, dest, max_bytes=1024)
        assert not dest.exists()

        class TruncatedJsonOpener:
            def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _FakeHttpResponse:
                return _FakeHttpResponse([b'[{"tag_name": "v1.0.0"}]'], content_length=4096)

        with (
            patch("simbox.engine.prebuilt._build_url_opener", return_value=TruncatedJsonOpener()),
            pytest.raises(EngineInstallError, match="truncated"),
        ):
            _fetch_releases()

        class CompleteOpener:
            def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _FakeHttpResponse:
                return _FakeHttpResponse([b"full-body"], content_length=9)

        with patch("simbox.engine.prebuilt._build_url_opener", return_value=CompleteOpener()):
            _download_to_file(url, dest, max_bytes=1024)
        assert dest.read_bytes() == b"full-body"

    def test_fetch_releases_catches_invalid_utf8(self) -> None:
        class BadUtf8Opener:
            def open(self, req: urllib.request.Request, timeout: float = 30.0) -> _FakeHttpResponse:
                return _FakeHttpResponse([b"\xff\xfe\xfd"])

        with (
            patch("simbox.engine.prebuilt._build_url_opener", return_value=BadUtf8Opener()),
            pytest.raises(EngineInstallError),
        ):
            _fetch_releases()
        assert "api.github.com" in _ALLOWED_API_HOSTS


class TestSafeExtractTarGz:
    def test_clean_archive_extracts_preserves_exec_bit_and_strips_suid_and_allows_dot_dir(
        self, tmp_path: Path
    ) -> None:
        archive = tmp_path / "good.tar.gz"
        dot_dir = tarfile.TarInfo("./")
        dot_dir.type = tarfile.DIRTYPE
        dot_dir.mode = 0o755
        ro_dir = tarfile.TarInfo("reims")
        ro_dir.type = tarfile.DIRTYPE
        ro_dir.mode = 0o555
        bin_info = tarfile.TarInfo("reims/bin/reims-ctl")
        bin_info.mode = 0o4755  # suid bit must be stripped by filter="data"
        link_info = tarfile.TarInfo("reims/bin/reims-ctl-alias")
        link_info.type = tarfile.SYMTYPE
        link_info.linkname = "reims-ctl"

        _build_tar_gz(
            archive,
            [
                (dot_dir, None),
                (ro_dir, None),
                (bin_info, b"#!/bin/sh\necho ok\n"),
                (link_info, None),
            ],
        )

        dest = tmp_path / "out"
        safe_extract_tar_gz(archive, dest)
        extracted = dest / "reims" / "bin" / "reims-ctl"
        assert extracted.is_file()
        mode = extracted.stat().st_mode
        assert bool(mode & stat.S_IXUSR)
        assert not bool(mode & stat.S_ISUID)
        # 0o555 dir is made writable by filter="data" so manifest writes succeed
        (dest / "reims" / "engine-manifest.json").write_text("{}", encoding="utf-8")
        assert (dest / "reims" / "bin" / "reims-ctl-alias").is_symlink()

    def test_rejects_backslash_in_member_name_and_linkname(self, tmp_path: Path) -> None:
        arch_name = tmp_path / "bs-name.tar.gz"
        _build_tar_gz(arch_name, [(tarfile.TarInfo(r"bin\evil"), b"x")])
        with pytest.raises(UnsafeArchiveError, match="backslash"):
            safe_extract_tar_gz(arch_name, tmp_path / "d1")

        arch_sym = tmp_path / "bs-sym.tar.gz"
        sym = tarfile.TarInfo("bin/link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = r"..\evil"
        _build_tar_gz(arch_sym, [(sym, None)])
        with pytest.raises(UnsafeArchiveError, match="backslash"):
            safe_extract_tar_gz(arch_sym, tmp_path / "d2")

    def test_rejects_dot_non_directory(self, tmp_path: Path) -> None:
        archive = tmp_path / "dot-sym.tar.gz"
        dot_sym = tarfile.TarInfo(".")
        dot_sym.type = tarfile.SYMTYPE
        dot_sym.linkname = "/tmp"
        _build_tar_gz(archive, [(dot_sym, None)])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(archive, tmp_path / "dest")

    def test_rejects_duplicate_normalized_member_paths(self, tmp_path: Path) -> None:
        archive = tmp_path / "dup.tar.gz"
        first = tarfile.TarInfo("reims/bin/reims-ctl")
        second = tarfile.TarInfo("./reims/bin/reims-ctl")
        _build_tar_gz(archive, [(first, b"one"), (second, b"two")])
        with pytest.raises(UnsafeArchiveError, match="duplicate"):
            safe_extract_tar_gz(archive, tmp_path / "dest")

    def test_rejects_forward_multihop_symlink_escape(self, tmp_path: Path) -> None:
        # Member order puts a/b -> ../c/d BEFORE c/d -> ../../etc/passwd so only
        # post-extraction resolution sees the combined multi-hop escape.
        archive = tmp_path / "forward-sym.tar.gz"
        hop1 = tarfile.TarInfo("a/b")
        hop1.type = tarfile.SYMTYPE
        hop1.linkname = "../c/d"
        hop2 = tarfile.TarInfo("c/d")
        hop2.type = tarfile.SYMTYPE
        hop2.linkname = "../../etc/passwd"
        _build_tar_gz(archive, [(hop1, None), (hop2, None)])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(archive, tmp_path / "dest")

    def test_enforces_member_count_and_uncompressed_size_caps(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        archive_many = tmp_path / "many.tar.gz"
        entries = [(tarfile.TarInfo(f"f{i}.txt"), b"x") for i in range(5)]
        _build_tar_gz(archive_many, entries)
        monkeypatch.setattr("simbox.core.archive.MAX_ARCHIVE_MEMBERS", 3)
        with pytest.raises(UnsafeArchiveError, match="exceeding limit"):
            safe_extract_tar_gz(archive_many, tmp_path / "d1")

        archive_big = tmp_path / "big.tar.gz"
        _build_tar_gz(archive_big, [(tarfile.TarInfo("big.bin"), b"x" * 200)])
        monkeypatch.setattr("simbox.core.archive.MAX_ARCHIVE_MEMBERS", 100)
        monkeypatch.setattr("simbox.core.archive.MAX_ARCHIVE_UNCOMPRESSED_BYTES", 100)
        with pytest.raises(UnsafeArchiveError, match="uncompressed size"):
            safe_extract_tar_gz(archive_big, tmp_path / "d2")

    def test_rejects_parent_traversal(self, tmp_path: Path) -> None:
        archive = tmp_path / "slip.tar.gz"
        evil = tarfile.TarInfo("sub/../../escape.txt")
        _build_tar_gz(archive, [(evil, b"pwned")])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(archive, tmp_path / "dest")

    def test_rejects_absolute_member_path(self, tmp_path: Path) -> None:
        archive = tmp_path / "abs.tar.gz"
        evil = tarfile.TarInfo("/tmp/escape.txt")
        _build_tar_gz(archive, [(evil, b"pwned")])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(archive, tmp_path / "dest")

    def test_rejects_escaping_relative_symlink(self, tmp_path: Path) -> None:
        archive = tmp_path / "sym-escape.tar.gz"
        sym = tarfile.TarInfo("bin/evil")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "../../../etc/passwd"
        _build_tar_gz(archive, [(sym, None)])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(archive, tmp_path / "dest")

    def test_rejects_absolute_symlink(self, tmp_path: Path) -> None:
        archive = tmp_path / "sym-abs.tar.gz"
        sym = tarfile.TarInfo("bin/evil")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        _build_tar_gz(archive, [(sym, None)])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(archive, tmp_path / "dest")

    def test_rejects_chained_symlink_escape(self, tmp_path: Path) -> None:
        archive = tmp_path / "chained-sym.tar.gz"
        sym = tarfile.TarInfo("dir/link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = ".."
        nested_sym = tarfile.TarInfo("dir/link/escape")
        nested_sym.type = tarfile.SYMTYPE
        nested_sym.linkname = "../../etc/passwd"
        _build_tar_gz(archive, [(sym, None), (nested_sym, None)])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(archive, tmp_path / "dest")

    def test_rejects_escaping_hardlink(self, tmp_path: Path) -> None:
        archive = tmp_path / "hardlink.tar.gz"
        lnk = tarfile.TarInfo("bin/evil")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "../../etc/shadow"
        _build_tar_gz(archive, [(lnk, None)])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(archive, tmp_path / "dest")

    def test_rejects_fifo_and_device_nodes(self, tmp_path: Path) -> None:
        fifo_archive = tmp_path / "fifo.tar.gz"
        fifo = tarfile.TarInfo("pipe")
        fifo.type = tarfile.FIFOTYPE
        _build_tar_gz(fifo_archive, [(fifo, None)])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(fifo_archive, tmp_path / "dest1")

        dev_archive = tmp_path / "dev.tar.gz"
        dev = tarfile.TarInfo("null")
        dev.type = tarfile.CHRTYPE
        _build_tar_gz(dev_archive, [(dev, None)])
        with pytest.raises(UnsafeArchiveError):
            safe_extract_tar_gz(dev_archive, tmp_path / "dest2")


class TestNormalizeExtractedRelease:
    def test_rejects_symlink_entries_and_non_exec_reims_ctl(self, tmp_path: Path) -> None:
        # Symlink bin/
        stage1 = tmp_path / "s1"
        real_bin = stage1 / "real_bin"
        _make_exec(real_bin / "reims-ctl")
        os.symlink(real_bin, stage1 / "bin")
        with pytest.raises(EngineInstallError, match="symlink"):
            _normalize_extracted_release(stage1)

        # Symlink reims-ctl
        stage2 = tmp_path / "s2"
        real_ctl = _make_exec(stage2 / "bin" / "real-ctl")
        os.symlink(real_ctl, stage2 / "bin" / "reims-ctl")
        with pytest.raises(EngineInstallError, match="symlink"):
            _normalize_extracted_release(stage2)

        # Non-executable reims-ctl
        stage3 = tmp_path / "s3"
        ctl = stage3 / "bin" / "reims-ctl"
        ctl.parent.mkdir(parents=True)
        ctl.write_text("#!/bin/sh\n", encoding="utf-8")
        ctl.chmod(0o644)
        with pytest.raises(EngineInstallError, match="not executable"):
            _normalize_extracted_release(stage3)

    def test_does_not_relocate_reims_vgpu_compile_out_of_qemu_bin(self, tmp_path: Path) -> None:
        stage = tmp_path / "stage"
        _make_exec(stage / "reims-ctl")
        _make_exec(stage / "reims-restore")
        compile_bin = _make_exec(stage / "qemu" / "bin" / "reims-vgpu-compile")

        root = _normalize_extracted_release(stage)
        assert (root / "bin" / "reims-ctl").is_file()
        assert (root / "bin" / "reims-restore").is_file()
        assert compile_bin.is_file()
        assert not (root / "bin" / "reims-vgpu-compile").exists()


class TestLddParsingAndChecks:
    def test_parse_ldd_missing(self) -> None:
        sample = """\
\tlinux-vdso.so.1 (0x00007fff12340000)
\tlibvulkan.so.1 => /usr/lib/libvulkan.so.1 (0x00007f000001)
\tlibslirp.so.0 => not found
\tlibfdt.so.1 => not found
\tlibslirp.so.0 => not found
"""
        assert parse_ldd_missing(sample) == ["libslirp.so.0", "libfdt.so.1"]
        assert parse_ldd_missing("\tlibc.so.6 => /usr/lib/libc.so.6 (0x0)\n") == []

    def test_check_engine_libs_reports_missing_shared_libs_with_c_locale(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path)
        ctl = _make_exec(paths.engine_releases_dir / "1.0.0" / "bin" / "reims-ctl")
        _atomic_update_symlink(paths.engine_current_link, Path("releases") / "1.0.0")

        monkeypatch.setattr(
            "shutil.which",
            lambda name: "/usr/bin/ldd" if name == "ldd" else None,
        )
        fake_proc = subprocess.CompletedProcess(
            args=["/usr/bin/ldd", str(ctl)],
            returncode=0,
            stdout="\tlibslirp.so.0 => not found\n",
            stderr="",
        )
        with patch("subprocess.run", return_value=fake_proc) as mock_run:
            results = check_engine_libs(paths)

        ctl_res = next(r for r in results if r.binary_name == "reims-ctl")
        assert ctl_res.present is True
        assert ctl_res.ok is False
        assert ctl_res.missing_libs == ("libslirp.so.0",)
        assert mock_run.call_args.kwargs["env"]["LC_ALL"] == "C"


class TestEngineInstallLifecycle:
    def _make_fake_release_archive(
        self, path: Path, *, wrapped: bool = True, marker: bytes = b"v1"
    ) -> tuple[Path, str]:
        prefix = "reims-vgpu-v1.0.0/" if wrapped else ""
        ctl_info = tarfile.TarInfo(f"{prefix}{'bin/' if wrapped else ''}reims-ctl")
        ctl_info.mode = 0o755
        qemu_info = tarfile.TarInfo(f"{prefix}qemu/bin/qemu-system-x86_64")
        qemu_info.mode = 0o755
        compile_info = tarfile.TarInfo(f"{prefix}qemu/bin/reims-vgpu-compile")
        compile_info.mode = 0o755
        _build_tar_gz(
            path,
            [
                (ctl_info, b"#!/bin/sh\necho " + marker + b"\n"),
                (qemu_info, b"#!/bin/sh\necho qemu\n"),
                (compile_info, b"#!/bin/sh\necho compile\n"),
            ],
        )
        return path, _sha256_bytes(path.read_bytes())

    def test_install_prebuilt_atomic_upgrade_dangling_symlink_and_rollback(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        archive_v1, sha_v1 = self._make_fake_release_archive(
            tmp_path / "v1.tar.gz", wrapped=True, marker=b"v1"
        )
        archive_v2, sha_v2 = self._make_fake_release_archive(
            tmp_path / "v2.tar.gz", wrapped=False, marker=b"v2"
        )
        archive_v2_new, sha_v2_new = self._make_fake_release_archive(
            tmp_path / "v2new.tar.gz", wrapped=True, marker=b"v2-new"
        )

        releases = [
            {
                "tag_name": "v1.0.0",
                "name": "v1.0.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-11-01T00:00:00Z",
                "assets": [
                    {
                        "name": "reims-vgpu-v1.0.0-linux-x86_64.tar.gz",
                        "browser_download_url": "https://github.com/steelbrain/reims-vgpu/releases/download/v1.0.0/v1.tar.gz",
                        "size": archive_v1.stat().st_size,
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/steelbrain/reims-vgpu/releases/download/v1.0.0/SHA256SUMS",
                        "size": 100,
                    },
                ],
            },
            {
                "tag_name": "v2.0.0",
                "name": "v2.0.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-01T00:00:00Z",
                "assets": [
                    {
                        "name": "reims-vgpu-v2.0.0-linux-x86_64.tar.gz",
                        "browser_download_url": "https://github.com/steelbrain/reims-vgpu/releases/download/v2.0.0/v2.tar.gz",
                        "size": archive_v2.stat().st_size,
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/steelbrain/reims-vgpu/releases/download/v2.0.0/SHA256SUMS",
                        "size": 100,
                    },
                ],
            },
        ]

        current_v2_blob = {"archive": archive_v2, "sha": sha_v2}

        def fake_download(
            url: str, dest: Path, timeout: float = 120.0, *, max_bytes: int = 0
        ) -> Path:
            if url.endswith("v1.tar.gz"):
                dest.write_bytes(archive_v1.read_bytes())
            elif "v1.0.0/SHA256SUMS" in url:
                dest.write_text(
                    f"{sha_v1}  reims-vgpu-v1.0.0-linux-x86_64.tar.gz\n", encoding="utf-8"
                )
            elif url.endswith("v2.tar.gz"):
                dest.write_bytes(current_v2_blob["archive"].read_bytes())
            elif "v2.0.0/SHA256SUMS" in url:
                dest.write_text(
                    f"{current_v2_blob['sha']}  reims-vgpu-v2.0.0-linux-x86_64.tar.gz\n",
                    encoding="utf-8",
                )
            else:
                raise AssertionError(f"Unexpected URL {url}")
            return dest

        with (
            patch("simbox.engine.prebuilt.ensure_free_disk_space"),
            patch("simbox.engine.prebuilt._fetch_releases", return_value=releases),
            patch("simbox.engine.prebuilt._download_to_file", side_effect=fake_download),
        ):
            status_v1 = install_prebuilt_engine(paths, tag="v1.0.0")
            assert status_v1.installed is True
            assert status_v1.version == "1.0.0"
            assert status_v1.sha256 == sha_v1
            assert status_v1.tools["reims-vgpu-compile"] is not None
            assert os.readlink(paths.engine_current_link) == "releases/1.0.0"

            # Dangling symlink at releases/2.0.0 is detected via lexists and needs --force
            os.symlink("/nonexistent/target", paths.engine_releases_dir / "2.0.0")
            with pytest.raises(EngineInstallError, match="--force"):
                install_prebuilt_engine(paths, tag="v2.0.0", force=False)

            # With --force, dangling symlink is replaced cleanly
            status_v2 = install_prebuilt_engine(paths, tag="v2.0.0", force=True)
            assert status_v2.installed is True
            assert status_v2.version == "2.0.0"
            assert status_v2.sha256 == sha_v2
            assert os.readlink(paths.engine_current_link) == "releases/2.0.0"

            # Rollback when _atomic_update_symlink fails during --force reinstall
            current_v2_blob["archive"] = archive_v2_new
            current_v2_blob["sha"] = sha_v2_new
            with (
                patch(
                    "simbox.engine.prebuilt._atomic_update_symlink",
                    side_effect=EngineInstallError("symlink failed"),
                ),
                pytest.raises(EngineInstallError, match="symlink failed"),
            ):
                install_prebuilt_engine(paths, tag="v2.0.0", force=True)

            # Original v2 contents restored and zero backup/stage/failed dirs leaked
            ctl_text = (paths.engine_releases_dir / "2.0.0" / "bin" / "reims-ctl").read_text(
                encoding="utf-8"
            )
            assert "v2\n" in ctl_text
            assert sorted(p.name for p in paths.engine_releases_dir.iterdir()) == [
                "1.0.0",
                "2.0.0",
            ]

    def test_checksum_mismatch_never_touches_releases_dir(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        archive, _ = self._make_fake_release_archive(tmp_path / "v1.tar.gz")
        releases = [
            {
                "tag_name": "v1.0.0",
                "name": "v1.0.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-01T00:00:00Z",
                "assets": [
                    {
                        "name": "reims-vgpu-v1.0.0-linux-x86_64.tar.gz",
                        "browser_download_url": "https://github.com/steelbrain/reims-vgpu/releases/download/v1.0.0/v1.tar.gz",
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/steelbrain/reims-vgpu/releases/download/v1.0.0/SHA256SUMS",
                    },
                ],
            }
        ]

        def fake_download(
            url: str, dest: Path, timeout: float = 120.0, *, max_bytes: int = 0
        ) -> Path:
            if url.endswith("v1.tar.gz"):
                dest.write_bytes(archive.read_bytes())
            else:
                dest.write_text(
                    f"{'f' * 64}  reims-vgpu-v1.0.0-linux-x86_64.tar.gz\n", encoding="utf-8"
                )
            return dest

        with (
            patch("simbox.engine.prebuilt.ensure_free_disk_space"),
            patch("simbox.engine.prebuilt._fetch_releases", return_value=releases),
            patch("simbox.engine.prebuilt._download_to_file", side_effect=fake_download),
            pytest.raises(ChecksumMismatchError),
        ):
            install_prebuilt_engine(paths)

        assert list(paths.engine_releases_dir.iterdir()) == []
        assert not paths.engine_current_link.exists()

    def test_disk_space_guard_raises(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path)
        low_disk = type("Usage", (), {"free": 1024**3})()
        with (
            patch("shutil.disk_usage", return_value=low_disk),
            pytest.raises(DiskSpaceError),
        ):
            install_prebuilt_engine(paths)

    @pytest.mark.parametrize(
        "bad_ref",
        [
            "",
            "-master",
            "--upload-pack=evil",
            "foo..bar",
            "a//b",
            "main@{0}",
            "branch.",
            "branch.lock",
            "branch/",
            "dir/.hidden",
            "a b",
        ],
    )
    def test_validate_git_ref_rejects_injection_and_invalid_refs(self, bad_ref: str) -> None:
        with pytest.raises(EngineInstallError, match="Invalid git ref"):
            _validate_git_ref(bad_ref)

    def test_install_from_source_requires_bash_and_git(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: "/usr/bin/git" if name == "git" else None,
            ),
            pytest.raises(EngineInstallError, match="bash is required"),
        ):
            install_engine_from_source(paths, ref="master")

    def test_install_from_source_shallow_clone_removes_stale_current_and_reports_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "home"
        monkeypatch.setenv("HOME", str(fake_home))
        paths = SimboxPaths(home=tmp_path / "simbox")

        # Pre-existing prebuilt symlink that must be removed on source install
        old_rel = paths.engine_releases_dir / "1.0.0"
        _make_exec(old_rel / "bin" / "reims-ctl")
        _atomic_update_symlink(paths.engine_current_link, Path("releases") / "1.0.0")

        calls: list[tuple[list[str], dict[str, str] | None]] = []

        def fake_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            calls.append((cmd, env))
            if cmd[1] == "clone":
                script = paths.engine_source_dir / "scripts" / "install-ctl.sh"
                script.parent.mkdir(parents=True, exist_ok=True)
                script.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
            elif Path(cmd[0]).name == "bash":
                _make_exec(fake_home / ".cargo" / "bin" / "reims-ctl")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run),
        ):
            status = install_engine_from_source(paths, ref="master")

        assert len(calls) == 2
        clone_cmd, _ = calls[0]
        assert "--depth" in clone_cmd
        assert "--recursive" not in clone_cmd
        assert "--" in clone_cmd
        install_cmd, install_env = calls[1]
        assert Path(install_cmd[0]).name == "bash"
        assert install_cmd[-1] == "--yes"
        assert install_env is not None
        assert install_env["REIMS_INSTALL_SKIP_HOST_CHECKS"] == "1"
        assert not os.path.lexists(paths.engine_current_link)
        assert status.installed is True
        assert status.reims_ctl == fake_home / ".cargo" / "bin" / "reims-ctl"
        assert status.source == "source"
        assert status.tag == "master"

    def test_install_from_source_supports_full_commit_sha_and_updates_existing_checkout(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        sha = "a" * 40
        recorded: list[list[str]] = []

        def fake_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            recorded.append(cmd)
            if "checkout" in cmd:
                script = paths.engine_source_dir / "scripts" / "install-ctl.sh"
                script.parent.mkdir(parents=True, exist_ok=True)
                script.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
                (paths.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run),
        ):
            install_engine_from_source(paths, ref=sha)

        assert recorded[0][3] == "init"
        assert recorded[1][3:6] == ["remote", "add", "origin"]
        assert "--" in recorded[1]
        assert recorded[2][3] == "fetch"
        assert recorded[2][-2:] == ["--", sha]
        assert recorded[3][3] == "checkout"

        # Second call updates existing checkout with `-- <ref>`
        recorded.clear()
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run),
        ):
            install_engine_from_source(paths, ref="v0.5.0")

        assert len(recorded) == 3
        assert recorded[0][3] == "fetch"
        assert recorded[0][-2:] == ["--", "v0.5.0"]
        assert recorded[1][3] == "checkout"
        assert Path(recorded[2][0]).name == "bash"

    def test_http_exception_translated_in_fetch_and_download(self, tmp_path: Path) -> None:
        from simbox.engine.prebuilt import _download_to_file, _fetch_releases

        class BadOpener:
            def open(self, req: object, timeout: float = 0.0) -> object:
                raise http.client.BadStatusLine("HTTP/1.1 garbage")

        with (
            patch("simbox.engine.prebuilt._build_url_opener", return_value=BadOpener()),
            pytest.raises(EngineInstallError, match="Failed to fetch"),
        ):
            _fetch_releases()

        dest = tmp_path / "partial.tar.gz"
        with (
            patch("simbox.engine.prebuilt._build_url_opener", return_value=BadOpener()),
            pytest.raises(EngineInstallError, match="Failed to download"),
        ):
            _download_to_file(
                "https://github.com/steelbrain/reims-vgpu/releases/download/v1/a.tar.gz",
                dest,
            )
        assert not dest.exists()

    def test_ensure_dirs_permission_error_translated_to_engine_install_error(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "ro")
        with (
            patch("simbox.engine.prebuilt.ensure_free_disk_space"),
            patch.object(SimboxPaths, "ensure_dirs", side_effect=PermissionError("denied")),
            pytest.raises(EngineInstallError, match="Failed to prepare simbox directories") as ei,
        ):
            install_prebuilt_engine(paths)
        assert ei.value.hint is not None

        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch.object(SimboxPaths, "ensure_dirs", side_effect=PermissionError("denied")),
            pytest.raises(EngineInstallError, match="Failed to prepare simbox directories") as ei2,
        ):
            install_engine_from_source(paths)
        assert ei2.value.hint is not None

    def test_failed_restore_preserves_previous_engine_backup(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        archive_old, sha_old = self._make_fake_release_archive(
            tmp_path / "old.tar.gz", marker=b"old"
        )
        archive_new, sha_new = self._make_fake_release_archive(
            tmp_path / "new.tar.gz", marker=b"new"
        )
        releases = [
            {
                "tag_name": "v1.0.0",
                "name": "v1.0.0",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-01T00:00:00Z",
                "assets": [
                    {
                        "name": "reims-vgpu-v1.0.0-linux-x86_64.tar.gz",
                        "browser_download_url": "https://github.com/steelbrain/reims-vgpu/releases/download/v1.0.0/a.tar.gz",
                        "size": archive_old.stat().st_size,
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/steelbrain/reims-vgpu/releases/download/v1.0.0/SHA256SUMS",
                        "size": 100,
                    },
                ],
            }
        ]
        blob = {"archive": archive_old, "sha": sha_old}

        def fake_download(
            url: str, dest: Path, timeout: float = 120.0, *, max_bytes: int = 0
        ) -> Path:
            if url.endswith("a.tar.gz"):
                dest.write_bytes(blob["archive"].read_bytes())
            else:
                dest.write_text(
                    f"{blob['sha']}  reims-vgpu-v1.0.0-linux-x86_64.tar.gz\n", encoding="utf-8"
                )
            return dest

        with (
            patch("simbox.engine.prebuilt.ensure_free_disk_space"),
            patch("simbox.engine.prebuilt._fetch_releases", return_value=releases),
            patch("simbox.engine.prebuilt._download_to_file", side_effect=fake_download),
        ):
            install_prebuilt_engine(paths, tag="v1.0.0")

            blob["archive"] = archive_new
            blob["sha"] = sha_new
            real_rename = os.rename
            release_dir = paths.engine_releases_dir / "1.0.0"

            def failing_restore_rename(src: object, dst: object) -> None:
                if Path(str(dst)) == release_dir and ".backup-" in Path(str(src)).name:
                    raise OSError("simulated restore failure")
                real_rename(src, dst)

            with (
                patch("simbox.engine.prebuilt._try_atomic_dir_exchange", return_value=False),
                patch(
                    "simbox.engine.prebuilt._atomic_update_symlink",
                    side_effect=EngineInstallError("symlink failed"),
                ),
                patch("os.rename", side_effect=failing_restore_rename),
                pytest.raises(EngineInstallError, match="remains preserved at") as exc_info,
            ):
                install_prebuilt_engine(paths, tag="v1.0.0", force=True)

            # Previous release backup must still exist on disk and contain original binary
            backups = [
                p for p in paths.engine_releases_dir.iterdir() if p.name.startswith(".backup-")
            ]
            assert len(backups) == 1
            assert str(backups[0]) in str(exc_info.value)
            assert "old\n" in (backups[0] / "bin" / "reims-ctl").read_text(encoding="utf-8")


class TestSpiceOpensslCompatibility:
    def test_detect_spice_openssl_mismatch(self) -> None:
        arch_ldd = (
            "\tlinux-vdso.so.1 (0x00007fff0000)\n"
            "\tlibssl.so.4 => not found\n"
            "\tlibcrypto.so.4 => not found\n"
            "\tlibc.so.6 => /usr/lib/libc.so.6 (0x00007f000001)\n"
        )
        assert detect_spice_openssl_mismatch(arch_ldd) is True
        assert detect_spice_openssl_mismatch("\tlibfoo.so.1 => not found\n") is True
        assert (
            detect_spice_openssl_mismatch("\tlibssl.so.3 => /usr/lib/libssl.so.3 (0x0)\n") is False
        )
        assert detect_spice_openssl_mismatch("") is False

    def test_should_disable_spice_probes_libspice_with_c_locale_and_ldconfig_abi(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Multiarch ldconfig -p parsing filters by native 64-bit ABI qualifier
        ldconfig_out = (
            "\tlibspice-server.so.1 (libc6) => /usr/lib/libspice-server.so.1\n"
            "\tlibspice-server.so.1 (libc6,x86-64) => "
            "/usr/lib/x86_64-linux-gnu/libspice-server.so.1\n"
            "\tlibspice-server.so.1 (libc6,AArch64) => "
            "/usr/lib/aarch64-linux-gnu/libspice-server.so.1\n"
        )
        assert _parse_ldconfig_spice_path(ldconfig_out, machine="x86_64") == Path(
            "/usr/lib/x86_64-linux-gnu/libspice-server.so.1"
        )
        assert _parse_ldconfig_spice_path(ldconfig_out, machine="aarch64") == Path(
            "/usr/lib/aarch64-linux-gnu/libspice-server.so.1"
        )

        # End-to-end probe via ldconfig -p -> ldd
        fake_multiarch = tmp_path / "x86_64-linux-gnu" / "libspice-server.so.1"
        fake_multiarch.parent.mkdir(parents=True)
        fake_multiarch.write_bytes(b"ELF")
        monkeypatch.setattr(
            "shutil.which",
            lambda name: f"/usr/bin/{name}" if name in ("ldd", "ldconfig") else None,
        )

        def fake_subproc(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            env = kwargs.get("env")
            assert isinstance(env, dict) and env.get("LC_ALL") == "C"
            if cmd[0].endswith("ldconfig"):
                return subprocess.CompletedProcess(
                    args=cmd,
                    returncode=0,
                    stdout=f"\tlibspice-server.so.1 (libc6,x86-64) => {fake_multiarch}\n",
                    stderr="",
                )
            assert cmd == ["/usr/bin/ldd", "--", str(fake_multiarch)]
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout="\tlibssl.so.4 => not found\n",
                stderr="",
            )

        with (
            patch("platform.machine", return_value="x86_64"),
            patch("subprocess.run", side_effect=fake_subproc),
        ):
            assert should_disable_spice_for_source_build() is True

        # Fallback static candidate path + non-zero ldd return code -> False
        fake_lib = tmp_path / "libspice-server.so.1"
        fake_lib.write_bytes(b"ELF")
        monkeypatch.setattr("simbox.engine.libs._SPICE_LIB_CANDIDATES", (fake_lib,))
        monkeypatch.setattr(
            "shutil.which",
            lambda name: "/usr/bin/ldd" if name == "ldd" else None,
        )
        fail_proc = subprocess.CompletedProcess(
            args=["/usr/bin/ldd", "--", str(fake_lib)],
            returncode=1,
            stdout="\tlibssl.so.4 => not found\n",
            stderr="error",
        )
        with patch("subprocess.run", return_value=fail_proc):
            assert should_disable_spice_for_source_build() is False

    def test_patch_install_ctl_disable_spice_multiline_boundaries_comments_and_drift(self) -> None:
        sample_script = """\
case "$OS/$ARCH" in
  Linux/x86_64)
    # Note: upstream uses --enable-spice here
    PLATFORM=linux-x86_64
    QEMU_TARGETS=(x86_64-softmmu aarch64-softmmu)
    QEMU_CONFIGURE=(--enable-spice --enable-kvm --disable-sdl --enable-gtk
      --enable-slirp --enable-libusb --enable-gnutls)
    ;;
  Darwin/arm64)
    QEMU_CONFIGURE=(--enable-hvf --enable-spice)
    ;;
esac
"""
        patched, changed = _patch_install_ctl_disable_spice(sample_script)
        assert changed is True
        # Comment outside QEMU_CONFIGURE=(...) must remain untouched
        assert "# Note: upstream uses --enable-spice here" in patched
        # Flag immediately after '(' must be patched cleanly
        assert "QEMU_CONFIGURE=(--disable-spice --enable-spice-protocol --enable-kvm" in patched
        # Non-Linux/x86_64 block remains untouched
        assert "QEMU_CONFIGURE=(--enable-hvf --enable-spice)" in patched

        # Re-running patch is idempotent
        patched2, changed2 = _patch_install_ctl_disable_spice(patched)
        assert changed2 is False
        assert patched2 == patched

        # Upstream drift: missing Linux/x86_64 QEMU_CONFIGURE block must raise EngineInstallError
        with pytest.raises(EngineInstallError, match="Could not locate"):
            _patch_install_ctl_disable_spice("#!/bin/bash\necho changed\n")

        # Block with neither --enable-spice nor --disable-spice appends --disable-spice cleanly
        # (matches upstream Linux/aarch64 and avoids aborting when upstream omits SPICE flags).
        no_spice = (
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm --enable-spice-protocol)\n"
            "    ;;\n"
            "esac\n"
        )
        patched_no_spice, changed_no_spice = _patch_install_ctl_disable_spice(no_spice)
        assert changed_no_spice is True
        assert (
            "QEMU_CONFIGURE=(--enable-kvm --enable-spice-protocol --disable-spice)"
            in patched_no_spice
        )
        assert _patch_install_ctl_disable_spice(patched_no_spice) == (patched_no_spice, False)

    def test_install_from_source_patches_during_build_and_restores_on_success_and_failure(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        install_script_text = (
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm --enable-spice --enable-gnutls)\n"
            "    ;;\n"
            "esac\n"
        )
        observed_during_build: list[str] = []

        def fake_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if len(cmd) > 1 and cmd[1] == "clone":
                script = paths.engine_source_dir / "scripts" / "install-ctl.sh"
                script.parent.mkdir(parents=True, exist_ok=True)
                script.write_text(install_script_text, encoding="utf-8")
                script.chmod(0o755)
            elif cmd[0].endswith("bash"):
                observed_during_build.append(Path(cmd[1]).read_text(encoding="utf-8"))
                _make_exec(Path.home() / ".cargo" / "bin" / "reims-ctl")
                _make_exec(
                    xdg_data_home()
                    / "reims-ctl"
                    / "qemu"
                    / "current"
                    / "bin"
                    / "qemu-system-x86_64"
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run),
            patch(
                "simbox.engine.source_build.should_disable_spice_for_source_build",
                return_value=True,
            ),
        ):
            install_engine_from_source(paths, ref="master")

        # Script WAS patched while install-ctl.sh ran...
        assert len(observed_during_build) == 1
        assert "--disable-spice --enable-spice-protocol" in observed_during_build[0]
        assert "--enable-spice " not in observed_during_build[0]
        # ...and RESTORED afterward so git checkout stays clean!
        script_path = paths.engine_source_dir / "scripts" / "install-ctl.sh"
        assert script_path.read_text(encoding="utf-8") == install_script_text
        manifest_text = (paths.engine_dir / "source-manifest.json").read_text(encoding="utf-8")
        manifest = json.loads(manifest_text)
        assert manifest["spice_disabled"] is True

        # Also restored when build fails!
        (paths.engine_source_dir / ".git").mkdir(exist_ok=True)

        def fake_run_fail(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                assert "--disable-spice" in Path(cmd[1]).read_text(encoding="utf-8")
                raise SubprocessError("build failed", cmd=cmd, returncode=1)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run_fail),
            patch(
                "simbox.engine.source_build.should_disable_spice_for_source_build",
                return_value=True,
            ),
            pytest.raises(SubprocessError, match="build failed"),
        ):
            install_engine_from_source(paths, ref="master")

        assert script_path.read_text(encoding="utf-8") == install_script_text

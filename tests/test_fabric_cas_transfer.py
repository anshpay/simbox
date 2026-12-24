"""Tests for streaming CAS tar.gz transfer, verification, and install materialization."""

from __future__ import annotations

import gzip
import io
import json
import os
import plistlib
import stat
import tarfile
from collections import namedtuple
from pathlib import Path

import pytest
from apk_fixtures import apk_bytes

from simbox.errors import DiskSpaceError, FabricError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.cas_transfer import (
    materialize_artifact_for_install,
    pack_artifact_archive,
    resolve_app_artifact,
    unpack_and_import_artifact_archive,
    validate_cas_artifact_id,
    validate_safe_artifact_filename,
)
from simbox.paths import SimboxPaths


def _make_store(tmp_path: Path, name: str) -> ArtifactStore:
    return ArtifactStore(SimboxPaths(home=tmp_path / name))


def _write_custom_tar_gz(path: Path, members: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with (
        path.open("wb") as raw,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w") as tar,
    ):
        for info, data in members:
            if data is not None:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.addfile(info)
    return path


class TestCasValidators:
    def test_validate_cas_artifact_id_accepts_sha256_and_rejects_bad(self) -> None:
        good = "0123456789abcdef" * 4
        assert validate_cas_artifact_id(good) == good
        for bad in ("", "abc", "A" * 64, "g" * 64, f"{good}\n", "../" + "a" * 61, 123):
            with pytest.raises(FabricError):
                validate_cas_artifact_id(bad)

    def test_validate_safe_artifact_filename(self) -> None:
        assert validate_safe_artifact_filename("Demo App.app") == "Demo App.app"
        for bad in ("", ".", "..", "-flag", "a/b", "a\\b", "a..b", "bad\x00name", " lead", "a\nb"):
            with pytest.raises(FabricError):
                validate_safe_artifact_filename(bad)


class TestCasRoundTrip:
    def test_single_file_round_trip_preserves_exact_artifact_id_and_filename(
        self, tmp_path: Path
    ) -> None:
        src_store = _make_store(tmp_path, "src-home")
        dst_store = _make_store(tmp_path, "dst-home")

        src_file = tmp_path / "Suite.xctestrun"
        src_file.write_bytes(b"<?xml version='1.0'?><plist><dict/></plist>\n")
        os.chmod(src_file, 0o640)

        src_manifest = src_store.put(src_file)
        assert src_manifest.root_type == "file"
        assert src_manifest.kind == "xctestrun"

        archive = tmp_path / "bundle.tar.gz"
        pack_artifact_archive(src_store, src_manifest.artifact_id, archive)
        imported = unpack_and_import_artifact_archive(
            archive, expected_artifact_id=src_manifest.artifact_id, store=dst_store
        )

        assert imported.artifact_id == src_manifest.artifact_id
        assert imported.kind == "xctestrun"
        assert imported.entries == src_manifest.entries
        assert dst_store.verify(src_manifest.artifact_id) is True

    def test_app_bundle_preserves_permissions_readonly_dirs_and_relative_symlinks(
        self, tmp_path: Path
    ) -> None:
        src_store = _make_store(tmp_path, "src-home")
        dst_store = _make_store(tmp_path, "dst-home")

        app = tmp_path / "Demo.app"
        fw_ver = app / "Frameworks" / "Core.framework" / "Versions" / "A"
        fw_ver.mkdir(parents=True)
        (app / "Info.plist").write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<plist><dict><key>CFBundleIdentifier</key>"
            "<string>com.example.demo</string></dict></plist>\n",
            encoding="utf-8",
        )
        exe = app / "Demo"
        exe.write_bytes(b"#!/bin/sh\necho hi\n")
        os.chmod(exe, 0o755)  # noqa: S103
        (fw_ver / "Core").write_bytes(b"framework-bin")
        os.chmod(fw_ver / "Core", 0o755)  # noqa: S103
        os.symlink("A", app / "Frameworks" / "Core.framework" / "Versions" / "Current")
        os.symlink("Versions/Current/Core", app / "Frameworks" / "Core.framework" / "Core")

        ro_dir = app / "ReadOnlyAssets"
        ro_dir.mkdir()
        (ro_dir / "data.bin").write_bytes(b"\x00\x01\x02")
        os.chmod(ro_dir, 0o555)  # noqa: S103
        try:
            src_manifest = src_store.put(app)
            assert src_manifest.kind == "app-bundle"
            assert src_manifest.bundle_id == "com.example.demo"

            archive = tmp_path / "demo.tar.gz"
            pack_artifact_archive(src_store, src_manifest.artifact_id, archive)
            imported = unpack_and_import_artifact_archive(
                archive, expected_artifact_id=src_manifest.artifact_id, store=dst_store
            )
            assert imported.artifact_id == src_manifest.artifact_id
            assert imported.bundle_id == "com.example.demo"
            assert dst_store.verify(imported.artifact_id) is True

            dst_payload = dst_store.payload_path(imported.artifact_id)
            assert (stat.S_IMODE(os.lstat(dst_payload / "Demo").st_mode) & 0o777) == 0o755
            assert (
                os.readlink(dst_payload / "Frameworks" / "Core.framework" / "Versions" / "Current")
                == "A"
            )
            assert (
                os.readlink(dst_payload / "Frameworks" / "Core.framework" / "Core")
                == "Versions/Current/Core"
            )
            assert (stat.S_IMODE(os.lstat(dst_payload / "ReadOnlyAssets").st_mode) & 0o777) == 0o555

            # Materialize for install and ensure .app suffix & non-mutation of CAS blob.
            install_dir = tmp_path / "install-stage"
            mat = materialize_artifact_for_install(
                dst_store,
                imported.artifact_id,
                install_dir,
                artifact_name="CustomName",
            )
            assert mat.name == "CustomName.app"
            assert (stat.S_IMODE(os.lstat(mat / "Demo").st_mode) & 0o777) == 0o755
            assert (
                os.readlink(mat / "Frameworks" / "Core.framework" / "Versions" / "Current") == "A"
            )
        finally:
            os.chmod(ro_dir, 0o755)  # noqa: S103


class TestCasSecurityRejection:
    def test_tampered_payload_fails_closed_without_polluting_store(self, tmp_path: Path) -> None:
        src_store = _make_store(tmp_path, "src")
        dst_store = _make_store(tmp_path, "dst")

        app = tmp_path / "App.app"
        app.mkdir()
        (app / "bin").write_bytes(b"authentic")
        manifest = src_store.put(app)

        # Build a tampered archive carrying the genuine manifest but modified payload bytes.
        m_bytes = json.dumps(manifest.to_dict()).encode("utf-8")
        bad_arc = _write_custom_tar_gz(
            tmp_path / "tampered.tar.gz",
            [
                (tarfile.TarInfo("manifest.json"), m_bytes),
                (tarfile.TarInfo("payload/bin"), b"tampered!"),
            ],
        )
        with pytest.raises(FabricError, match="digest mismatch"):
            unpack_and_import_artifact_archive(
                bad_arc, expected_artifact_id=manifest.artifact_id, store=dst_store
            )
        assert dst_store.verify(manifest.artifact_id) is False

    def test_rejects_traversal_symlink_escape_ancestor_overwrite_and_hardlink(
        self, tmp_path: Path
    ) -> None:
        dst_store = _make_store(tmp_path, "dst")
        aid = "a" * 64
        minimal_manifest = json.dumps(
            {
                "schema_version": 1,
                "artifact_id": aid,
                "kind": "directory",
                "root_type": "directory",
                "name": "Demo.app",
                "bundle_id": None,
                "arch": None,
                "total_bytes": 0,
                "file_count": 0,
                "entries": [],
                "created_at": "",
            }
        ).encode("utf-8")

        # 0. Payload member before manifest.json fails closed before writing staging data
        arc_no_manifest = _write_custom_tar_gz(
            tmp_path / "no-manifest.tar.gz",
            [(tarfile.TarInfo("payload/file.txt"), b"x")],
        )
        with pytest.raises(FabricError, match=r"manifest\.json before payload"):
            unpack_and_import_artifact_archive(
                arc_no_manifest, expected_artifact_id=aid, store=dst_store
            )

        # 1. Path traversal
        arc_trav = _write_custom_tar_gz(
            tmp_path / "trav.tar.gz",
            [(tarfile.TarInfo("payload/../../evil"), b"x")],
        )
        with pytest.raises(FabricError, match="Path traversal"):
            unpack_and_import_artifact_archive(arc_trav, expected_artifact_id=aid, store=dst_store)

        # 2. Symlink escaping payload/
        sym_escape = tarfile.TarInfo("payload/escape")
        sym_escape.type = tarfile.SYMTYPE
        sym_escape.linkname = "../../etc/passwd"
        arc_sym = _write_custom_tar_gz(
            tmp_path / "sym.tar.gz",
            [
                (tarfile.TarInfo("manifest.json"), minimal_manifest),
                (sym_escape, None),
            ],
        )
        with pytest.raises(FabricError, match="escapes CAS payload root"):
            unpack_and_import_artifact_archive(arc_sym, expected_artifact_id=aid, store=dst_store)

        # 3. Symlink-ancestor overwrite attack (contained symlink followed by file beneath it)
        dir_info = tarfile.TarInfo("payload/real")
        dir_info.type = tarfile.DIRTYPE
        sym_contained = tarfile.TarInfo("payload/alias")
        sym_contained.type = tarfile.SYMTYPE
        sym_contained.linkname = "real"
        arc_anc = _write_custom_tar_gz(
            tmp_path / "anc.tar.gz",
            [
                (tarfile.TarInfo("manifest.json"), minimal_manifest),
                (dir_info, None),
                (sym_contained, None),
                (tarfile.TarInfo("payload/alias/overwrite.txt"), b"pwn"),
            ],
        )
        with pytest.raises(FabricError, match="non-directory ancestor"):
            unpack_and_import_artifact_archive(arc_anc, expected_artifact_id=aid, store=dst_store)

        # 4. Hardlink rejected
        hl = tarfile.TarInfo("payload/hard")
        hl.type = tarfile.LNKTYPE
        hl.linkname = "payload/target"
        arc_hl = _write_custom_tar_gz(tmp_path / "hl.tar.gz", [(hl, None)])
        with pytest.raises(FabricError, match="Disallowed tar entry type"):
            unpack_and_import_artifact_archive(arc_hl, expected_artifact_id=aid, store=dst_store)

        # 5. Symlinked archive path rejected via O_NOFOLLOW
        real_arc = tmp_path / "real.tar.gz"
        real_arc.write_bytes(b"x")
        link_arc = tmp_path / "link.tar.gz"
        os.symlink(real_arc, link_arc)
        with pytest.raises(FabricError):
            unpack_and_import_artifact_archive(link_arc, expected_artifact_id=aid, store=dst_store)

    def test_rejects_oversized_uncompressed_and_stray_single_file_entries(
        self, tmp_path: Path
    ) -> None:
        src_store = _make_store(tmp_path, "src")
        dst_store = _make_store(tmp_path, "dst")

        f = tmp_path / "only.ipa"
        f.write_bytes(b"hello")
        m = src_store.put(f)

        # Expanded payload size limit enforced while streaming (5 bytes > 4 byte cap)
        arc = tmp_path / "good.tar.gz"
        pack_artifact_archive(src_store, m.artifact_id, arc)
        with pytest.raises(FabricError, match=r"total_bytes|uncompressed"):
            unpack_and_import_artifact_archive(
                arc,
                expected_artifact_id=m.artifact_id,
                store=dst_store,
                max_uncompressed_bytes=4,
            )

        # Stray extra directory in single-file archive rejected
        extra_dir = tarfile.TarInfo("payload/stray_dir")
        extra_dir.type = tarfile.DIRTYPE
        stray_arc = _write_custom_tar_gz(
            tmp_path / "stray.tar.gz",
            [
                (tarfile.TarInfo("manifest.json"), json.dumps(m.to_dict()).encode("utf-8")),
                (extra_dir, None),
                (tarfile.TarInfo("payload/only.ipa"), b"hello"),
            ],
        )
        with pytest.raises(FabricError, match="unexpected entries"):
            unpack_and_import_artifact_archive(
                stray_arc, expected_artifact_id=m.artifact_id, store=dst_store
            )

    def test_rejects_truncated_gzip_trailer_and_enforces_expanded_limits(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src_store = _make_store(tmp_path, "src")
        dst_store = _make_store(tmp_path, "dst")
        f = tmp_path / "app.ipa"
        f.write_bytes(b"A" * 4096)
        m = src_store.put(f)

        arc = tmp_path / "valid.tar.gz"
        pack_artifact_archive(src_store, m.artifact_id, arc)

        # Finding #20: chopping the 8-byte gzip CRC32/ISIZE trailer MUST fail closed
        raw = arc.read_bytes()
        trunc_arc = tmp_path / "truncated.tar.gz"
        trunc_arc.write_bytes(raw[:-8])
        with pytest.raises(FabricError, match="Corrupt or unreadable"):
            unpack_and_import_artifact_archive(
                trunc_arc, expected_artifact_id=m.artifact_id, store=dst_store
            )
        assert dst_store.verify(m.artifact_id) is False

        # Finding #22: mid-pack wire limit aborts immediately without writing output
        tiny_out = tmp_path / "tiny.tar.gz"
        with pytest.raises(FabricError, match="wire limit"):
            pack_artifact_archive(src_store, m.artifact_id, tiny_out, max_wire_bytes=64)
        assert not tiny_out.exists()

        # Finding #22: disk headroom check uses expanded total_bytes * 2 + 1 MiB
        disk_nt = namedtuple("usage", ["total", "used", "free"])
        monkeypatch.setattr(
            "simbox.fabric.cas_transfer.shutil.disk_usage",
            lambda _path: disk_nt(10_000_000, 9_500_000, 500_000),
        )
        with pytest.raises(DiskSpaceError):
            unpack_and_import_artifact_archive(
                arc, expected_artifact_id=m.artifact_id, store=dst_store
            )

    def test_readonly_dir_import_leaves_zero_staging_dirs_and_supports_plus_and_chained_symlinks(
        self, tmp_path: Path
    ) -> None:
        src_store = _make_store(tmp_path, "src")
        dst_store = _make_store(tmp_path, "dst")

        # Finding #24: valid ArtifactStore single-file names with '+' round-trip cleanly
        xctest = tmp_path / "MyTests+CI.xctestrun"
        xctest.write_text("<plist/>", encoding="utf-8")
        m_plus = src_store.put(xctest)
        arc_plus = tmp_path / "plus.tar.gz"
        pack_artifact_archive(src_store, m_plus.artifact_id, arc_plus)
        imported_plus = unpack_and_import_artifact_archive(
            arc_plus, expected_artifact_id=m_plus.artifact_id, store=dst_store
        )
        assert imported_plus.artifact_id == m_plus.artifact_id
        assert imported_plus.name == "MyTests+CI.xctestrun"

        # Finding #23 + #24: 0o555 readonly dir with child file + multi-hop contained symlink chain
        bundle = tmp_path / "Chained.app"
        ro_dir = bundle / "ReadOnly"
        deep_dir = bundle / "deep" / "nested"
        ro_dir.mkdir(parents=True)
        deep_dir.mkdir(parents=True)
        (ro_dir / "locked.txt").write_text("immutable\n", encoding="utf-8")
        (bundle / "deep" / "target.txt").write_text("reached\n", encoding="utf-8")
        # Multi-hop contained chain: link_dir -> deep/nested, link_file -> link_dir/../target.txt
        os.symlink("deep/nested", bundle / "link_dir")
        os.symlink("link_dir/../target.txt", bundle / "link_file")
        os.chmod(ro_dir, 0o555)  # noqa: S103
        try:
            m_ro = src_store.put(bundle)
            arc_ro = tmp_path / "ro.tar.gz"
            pack_artifact_archive(src_store, m_ro.artifact_id, arc_ro)
            imported_ro = unpack_and_import_artifact_archive(
                arc_ro, expected_artifact_id=m_ro.artifact_id, store=dst_store
            )
            assert imported_ro.artifact_id == m_ro.artifact_id
            assert dst_store.verify(m_ro.artifact_id) is True
            # Non-root regression assertion: ZERO leaked .cas-import-* staging trees!
            leaked = [p for p in dst_store.root.iterdir() if p.name.startswith(".cas-import-")]
            assert leaked == []
        finally:
            os.chmod(ro_dir, 0o700)

    def test_pack_and_unpack_emit_no_gc_unraisable_exceptions(self, tmp_path: Path) -> None:
        import gc
        import io
        import sys

        from simbox.fabric.cas_transfer import _BoundedDecompressedStream, _BoundedWriteStream

        unraisables: list[object] = []
        orig_hook = sys.unraisablehook
        sys.unraisablehook = lambda args: unraisables.append(args)
        try:
            src_store = _make_store(tmp_path, "gc-src")
            dst_store = _make_store(tmp_path, "gc-dst")
            app = tmp_path / "GcTest.app"
            app.mkdir()
            (app / "Info.plist").write_text("<plist/>", encoding="utf-8")
            m = src_store.put(app)
            arc = tmp_path / "gc.tar.gz"
            pack_artifact_archive(src_store, m.artifact_id, arc)
            imported = unpack_and_import_artifact_archive(
                arc, expected_artifact_id=m.artifact_id, store=dst_store
            )
            assert imported.artifact_id == m.artifact_id

            # Directly exercise finalization after inner stream is already closed (Python 3.14 GC)
            closed_buf = io.BytesIO()
            w = _BoundedWriteStream(closed_buf, 1024)
            r = _BoundedDecompressedStream(closed_buf, 1024)
            closed_buf.close()
            del w, r
            gc.collect()
        finally:
            sys.unraisablehook = orig_hook

        assert unraisables == []


def test_resolve_app_artifact_rejects_directory_with_matching_plist(tmp_path: Path) -> None:
    store = _make_store(tmp_path, "home")
    app = tmp_path / "Demo.app"
    app.mkdir()
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.ex.demo"}))
    manifest = store.put(app, kind="directory")
    with pytest.raises(FabricError, match="kind='directory'"):
        resolve_app_artifact(
            store, app_path=None, artifact_id=manifest.artifact_id, bundle_id="com.ex.demo"
        )


@pytest.mark.parametrize("via_cas", [True, False])
def test_android_platform_and_identity(tmp_path: Path, via_cas: bool) -> None:
    store = _make_store(tmp_path, "home")
    apk = tmp_path / "Demo.apk"
    apk.write_bytes(apk_bytes())
    app = tmp_path / "Demo.app"
    app.mkdir()
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.ex.demo"}))
    for source, platform, bundle, error in [
        (apk, "ios", None, "Android APK"),
        (app, "android", None, "Android APK"),
        (apk, "android", "com.ex.other", "does not match"),
    ]:
        with pytest.raises(FabricError, match=error):
            resolve_app_artifact(
                store,
                app_path=None if via_cas else source,
                artifact_id=store.put(source).artifact_id if via_cas else None,
                bundle_id=bundle,
                platform=platform,
            )


def test_apk_transfer_rechecks_identity_and_restores_suffix(tmp_path: Path) -> None:
    src = _make_store(tmp_path, "src")
    dst = _make_store(tmp_path, "dst")
    source = tmp_path / "payload.bin"
    source.write_bytes(apk_bytes())
    manifest = src.put(source, kind="apk")
    archive = tmp_path / "transfer.tar.gz"
    pack_artifact_archive(src, manifest.artifact_id, archive)
    imported = unpack_and_import_artifact_archive(
        archive, expected_artifact_id=manifest.artifact_id, store=dst
    )
    assert imported.bundle_id == "com.ex.demo"
    installed = materialize_artifact_for_install(dst, manifest.artifact_id, tmp_path / "install")
    assert installed.suffix == ".apk" and installed.read_bytes() == source.read_bytes()


def test_apk_materialize_reserves_filename_space_before_appending_suffix(tmp_path: Path) -> None:
    store = _make_store(tmp_path, "store")
    long_name = ("x" * 251) + ".bin"
    source = tmp_path / long_name
    source.write_bytes(apk_bytes())
    manifest = store.put(source, kind="apk")
    installed = materialize_artifact_for_install(store, manifest.artifact_id, tmp_path / "install")
    assert installed.suffix == ".apk"
    assert len(installed.name.encode("utf-8")) <= 255
    assert installed.read_bytes() == source.read_bytes()


@pytest.mark.parametrize("use", ["pack", "materialize"])
@pytest.mark.parametrize("stored_as", ["file", "directory"])
@pytest.mark.parametrize("swapped_for", ["link", "other kind"])
def test_payload_swapped_after_verification_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swapped_for: str, stored_as: str, use: str
) -> None:
    source = tmp_path / "app"
    if stored_as == "file":
        source.write_bytes(b"app")
    else:
        source.mkdir()
    store = ArtifactStore(SimboxPaths(home=tmp_path / "home"))
    manifest = store.put(source)
    swapped = tmp_path / "swapped"
    if swapped_for == "link":
        swapped.symlink_to("app")
    elif stored_as == "file":
        swapped.mkdir()
    else:
        swapped.write_bytes(b"other")
    monkeypatch.setattr(store, "verified_manifest", lambda _artifact_id: manifest)
    monkeypatch.setattr(store, "payload_path", lambda _artifact_id: swapped)

    transfer = pack_artifact_archive if use == "pack" else materialize_artifact_for_install
    with pytest.raises(FabricError, match=r"not (regular|a dir)"):
        transfer(store, manifest.artifact_id, tmp_path / "out")

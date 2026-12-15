"""Unit tests for simbox.fabric.artifacts content-addressed hashing and local store."""

from __future__ import annotations

import ctypes
import dataclasses
import errno
import json
import logging
import os
import plistlib
import struct
import sys
import zipfile
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest
from apk_fixtures import apk_bytes, axml

from simbox.errors import FabricError
from simbox.fabric import artifacts as fabric_artifacts
from simbox.fabric.artifacts import (
    ARTIFACT_SCHEMA_VERSION,
    ArtifactStore,
    fingerprint_artifact,
    verify_artifact_path,
)
from simbox.fabric.models import EMPTY_SHA256
from simbox.paths import SimboxPaths


def _make_macho64_le(cputype: int) -> bytes:
    """Create a synthetic little-endian 64-bit Mach-O header (magic + cputype + padding)."""
    return struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 2, 0, 0, 0, 0)


def _make_macho64_be(cputype: int) -> bytes:
    """Create a synthetic big-endian 64-bit Mach-O header."""
    return struct.pack(">IIIIIIII", 0xFEEDFACF, cputype, 0, 2, 0, 0, 0, 0)


def _make_fat_macho(*, big_endian: bool = True) -> bytes:
    fmt = ">II" if big_endian else "<II"
    return struct.pack(fmt, 0xCAFEBABE, 2) + b"\x00" * 16


def _make_elf64_le(e_machine: int) -> bytes:
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    return ident + struct.pack("<HHI", 2, e_machine, 1)


def _create_app_bundle(
    root: Path,
    *,
    name: str = "Demo.app",
    bundle_id: str | None = "com.example.demo",
    exe_name: str = "Demo",
    exe_bytes: bytes | None = None,
    macos_layout: bool = False,
) -> Path:
    app_dir = root / name
    app_dir.mkdir(parents=True, exist_ok=True)
    plist_data: dict[str, object] = {"CFBundleExecutable": exe_name}
    if bundle_id is not None:
        plist_data["CFBundleIdentifier"] = bundle_id
    plist_bytes = plistlib.dumps(plist_data, fmt=plistlib.FMT_XML)
    if macos_layout:
        contents = app_dir / "Contents"
        macos_dir = contents / "MacOS"
        macos_dir.mkdir(parents=True, exist_ok=True)
        (contents / "Info.plist").write_bytes(plist_bytes)
        exe_path = macos_dir / exe_name
    else:
        (app_dir / "Info.plist").write_bytes(plist_bytes)
        exe_path = app_dir / exe_name
    exe_path.write_bytes(exe_bytes if exe_bytes is not None else _make_macho64_le(0x0100000C))
    exe_path.chmod(0o700)
    return app_dir


class TestFingerprintingAndClassification:
    def test_regular_file_and_extension_kinds(self, tmp_path: Path) -> None:
        cases = [
            ("notes.bin", b"hello-world", "file"),
            ("Suite.xctestrun", b"<plist/>", "xctestrun"),
            ("MyApp.ipa", b"PK\x03\x04ipa-bytes", "ipa"),
        ]
        for filename, payload, expected_kind in cases:
            path = tmp_path / filename
            path.write_bytes(payload)
            os.chmod(path, 0o644)
            manifest = fingerprint_artifact(path)
            assert manifest.schema_version == ARTIFACT_SCHEMA_VERSION
            assert manifest.kind == expected_kind
            assert manifest.root_type == "file"
            assert manifest.name == filename
            assert manifest.bundle_id is None
            assert manifest.arch is None
            assert manifest.total_bytes == len(payload)
            assert manifest.file_count == 1
            assert len(manifest.entries) == 1
            assert manifest.entries[0].rel_path == filename
            assert manifest.entries[0].mode == 0o644
            assert manifest.entries[0].is_symlink is False
            assert manifest.entries[0].is_dir is False
            assert manifest.entries[0].link_target is None
            assert verify_artifact_path(path, manifest) is True

    def test_deterministic_hash_across_locations_and_sensitivity(self, tmp_path: Path) -> None:
        dir_a = tmp_path / "run_a" / "nested"
        dir_b = tmp_path / "run_b" / "nested"
        for d in (dir_a, dir_b):
            (d / "a").mkdir(parents=True)
            (d / "a-b").mkdir(parents=True)
            (d / "a" / "one.txt").write_bytes(b"alpha")
            (d / "a-b" / "two.txt").write_bytes(b"beta")
            os.chmod(d / "a", 0o700)
            os.chmod(d / "a-b", 0o700)
            os.chmod(d / "a" / "one.txt", 0o644)
            os.chmod(d / "a-b" / "two.txt", 0o644)

        m_a = fingerprint_artifact(dir_a)
        m_b = fingerprint_artifact(dir_b)
        assert m_a.kind == "directory"
        assert m_a.root_type == "directory"
        assert m_a.artifact_id == m_b.artifact_id
        assert m_a.entries == m_b.entries
        # Entries must be globally sorted by POSIX rel_path (including directories).
        assert [e.rel_path for e in m_a.entries] == ["a", "a-b", "a-b/two.txt", "a/one.txt"]
        assert [e.is_dir for e in m_a.entries] == [True, True, False, False]

        # Mode change alters canonical artifact_id.
        (dir_b / "a" / "one.txt").chmod(0o700)
        m_b_mode = fingerprint_artifact(dir_b)
        assert m_b_mode.artifact_id != m_a.artifact_id
        assert verify_artifact_path(dir_b, m_a) is False

        # Content change alters canonical artifact_id.
        os.chmod(dir_b / "a" / "one.txt", 0o644)
        (dir_b / "a" / "one.txt").write_bytes(b"gamma")
        m_b_content = fingerprint_artifact(dir_b)
        assert m_b_content.artifact_id != m_a.artifact_id
        assert verify_artifact_path(dir_b, m_a) is False

    @pytest.mark.parametrize(
        ("exe_bytes", "expected_arch"),
        [
            (_make_macho64_le(0x0100000C), "arm64"),
            (_make_macho64_le(0x01000007), "x86_64"),
            (_make_macho64_be(0x0100000C), "arm64"),
            (_make_fat_macho(big_endian=True), "universal"),
            (_make_fat_macho(big_endian=False), "universal"),
            (b"#!/bin/sh\necho hi\n", None),
        ],
    )
    def test_app_bundle_metadata_and_macho_arch_detection(
        self,
        tmp_path: Path,
        exe_bytes: bytes,
        expected_arch: str | None,
    ) -> None:
        app_dir = _create_app_bundle(
            tmp_path,
            name="Sample.app",
            bundle_id="com.example.SampleApp",
            exe_name="Sample",
            exe_bytes=exe_bytes,
        )
        manifest = fingerprint_artifact(app_dir)
        assert manifest.kind == "app-bundle"
        assert manifest.name == "Sample.app"
        assert manifest.bundle_id == "com.example.SampleApp"
        assert manifest.arch == expected_arch
        assert manifest.file_count == 2
        assert verify_artifact_path(app_dir, manifest) is True

    def test_macos_app_bundle_contents_layout(self, tmp_path: Path) -> None:
        app_dir = _create_app_bundle(
            tmp_path,
            name="Desktop.app",
            bundle_id="com.example.Desktop",
            exe_name="Desktop",
            exe_bytes=_make_macho64_le(0x01000007),
            macos_layout=True,
        )
        manifest = fingerprint_artifact(app_dir)
        assert manifest.kind == "app-bundle"
        assert manifest.bundle_id == "com.example.Desktop"
        assert manifest.arch == "x86_64"

    def test_elf_regular_file_arch_detection(self, tmp_path: Path) -> None:
        elf_x64 = tmp_path / "tool_x64"
        elf_x64.write_bytes(_make_elf64_le(62))
        assert fingerprint_artifact(elf_x64).arch == "x86_64"

        elf_arm64 = tmp_path / "tool_arm64"
        elf_arm64.write_bytes(_make_elf64_le(183))
        assert fingerprint_artifact(elf_arm64).arch == "arm64"

    def test_explicit_kind_validation(self, tmp_path: Path) -> None:
        plain_dir = tmp_path / "bundle_dir"
        plain_dir.mkdir()
        (plain_dir / "file.txt").write_bytes(b"ok")
        assert fingerprint_artifact(plain_dir, kind="app-bundle").kind == "app-bundle"

        regular = tmp_path / "data.dat"
        regular.write_bytes(apk_bytes())
        assert fingerprint_artifact(regular, kind="apk").kind == "apk"

        with pytest.raises(FabricError, match="requires a directory"):
            fingerprint_artifact(regular, kind="app-bundle")
        with pytest.raises(FabricError, match="requires a regular file"):
            fingerprint_artifact(plain_dir, kind="apk")
        with pytest.raises(FabricError, match="Invalid artifact kind"):
            fingerprint_artifact(regular, kind="unknown-kind")

    def test_file_vs_single_file_directory_no_collision(self, tmp_path: Path) -> None:
        solo = tmp_path / "solo.txt"
        solo.write_bytes(b"identical-content")
        os.chmod(solo, 0o644)

        wrapped = tmp_path / "wrapped_dir"
        wrapped.mkdir()
        (wrapped / "solo.txt").write_bytes(b"identical-content")
        os.chmod(wrapped / "solo.txt", 0o644)

        m_file = fingerprint_artifact(solo)
        m_dir = fingerprint_artifact(wrapped)
        assert m_file.root_type == "file"
        assert m_dir.root_type == "directory"
        assert m_file.entries == m_dir.entries
        assert m_file.artifact_id != m_dir.artifact_id
        assert verify_artifact_path(solo, m_dir) is False
        assert verify_artifact_path(wrapped, m_file) is False

        store = ArtifactStore(SimboxPaths.resolve(tmp_path / "simbox_home"))
        stored_file = store.put(solo)
        stored_dir = store.put(wrapped)
        assert stored_file.artifact_id == m_file.artifact_id
        assert stored_dir.artifact_id == m_dir.artifact_id
        assert stored_file.artifact_id != stored_dir.artifact_id
        assert store.verify(stored_file.artifact_id) is True
        assert store.verify(stored_dir.artifact_id) is True
        assert store.payload_path(stored_file.artifact_id).is_file()
        assert store.payload_path(stored_dir.artifact_id).is_dir()

    def test_empty_subdirectories_affect_digest_and_are_preserved(self, tmp_path: Path) -> None:
        bundle = tmp_path / "bundle"
        bundle.mkdir()
        (bundle / "file.txt").write_bytes(b"hello")
        os.chmod(bundle / "file.txt", 0o644)

        m_base = fingerprint_artifact(bundle)
        assert [e.rel_path for e in m_base.entries] == ["file.txt"]

        empty_sub = bundle / "empty_sub"
        empty_sub.mkdir()
        os.chmod(empty_sub, 0o700)
        nested_empty = empty_sub / "deep"
        nested_empty.mkdir()
        os.chmod(nested_empty, 0o500)

        m_with_empty = fingerprint_artifact(bundle)
        assert m_with_empty.artifact_id != m_base.artifact_id
        dir_entries = {e.rel_path: e for e in m_with_empty.entries if e.is_dir}
        assert set(dir_entries) == {"empty_sub", "empty_sub/deep"}
        assert dir_entries["empty_sub"].sha256 == EMPTY_SHA256
        assert dir_entries["empty_sub"].size_bytes == 0
        assert dir_entries["empty_sub"].mode == 0o700
        assert dir_entries["empty_sub"].link_target is None
        assert dir_entries["empty_sub/deep"].mode == 0o500

        store = ArtifactStore(SimboxPaths.resolve(tmp_path / "simbox_home"))
        stored = store.put(bundle)
        assert stored.artifact_id == m_with_empty.artifact_id
        payload = store.payload_path(stored.artifact_id)
        assert (payload / "empty_sub").is_dir()
        assert (payload / "empty_sub" / "deep").is_dir()
        assert store.verify(stored.artifact_id) is True

        # Removing an empty directory inside the cached payload must fail verify().
        (payload / "empty_sub" / "deep").rmdir()
        assert store.verify(stored.artifact_id) is False

        # Removing the empty directories from source restores the base digest.
        nested_empty.rmdir()
        empty_sub.rmdir()
        assert fingerprint_artifact(bundle).artifact_id == m_base.artifact_id

        # Completely empty root directory also stores and verifies cleanly.
        completely_empty = tmp_path / "empty_root"
        completely_empty.mkdir()
        m_empty_root = store.put(completely_empty)
        assert m_empty_root.root_type == "directory"
        assert m_empty_root.entries == ()
        assert store.verify(m_empty_root.artifact_id) is True

    def test_explicit_kind_produces_distinct_artifact_ids(self, tmp_path: Path) -> None:
        store = ArtifactStore(SimboxPaths.resolve(tmp_path / "simbox_home"))

        regular = tmp_path / "payload.dat"
        regular.write_bytes(apk_bytes())
        os.chmod(regular, 0o644)

        m_file = store.put(regular, kind="file")
        m_apk = store.put(regular, kind="apk")
        m_ipa = store.put(regular, kind="ipa")
        assert len({m_file.artifact_id, m_apk.artifact_id, m_ipa.artifact_id}) == 3
        for m in (m_file, m_apk, m_ipa):
            assert store.get_manifest(m.artifact_id).kind == m.kind
            assert store.verify(m.artifact_id) is True

        plain_dir = tmp_path / "same_dir"
        plain_dir.mkdir()
        (plain_dir / "a.txt").write_bytes(b"same-dir-bytes")
        os.chmod(plain_dir / "a.txt", 0o644)

        m_dir = store.put(plain_dir, kind="directory")
        m_app = store.put(plain_dir, kind="app-bundle")
        assert m_dir.artifact_id != m_app.artifact_id
        assert store.get_manifest(m_dir.artifact_id).kind == "directory"
        assert store.get_manifest(m_app.artifact_id).kind == "app-bundle"
        assert store.verify(m_dir.artifact_id) is True
        assert store.verify(m_app.artifact_id) is True


class TestMalformedInfoPlistResilience:
    @pytest.mark.parametrize(
        "bad_plist",
        [
            # Malformed <date> triggers AttributeError / ValueError in CPython plistlib.loads
            (
                b'<?xml version="1.0" encoding="UTF-8"?>'
                b'<plist version="1.0"><dict>'
                b"<key>CFBundleIdentifier</key><string>com.example.app</string>"
                b"<key>BuildDate</key><date>not-a-date</date>"
                b"</dict></plist>"
            ),
            # Top-level <key> triggers IndexError in CPython plistlib.loads
            b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><key>orphan</key></plist>',
            # Unknown XML encoding triggers LookupError
            (
                b'<?xml version="1.0" encoding="bogus-unknown-encoding-999"?>'
                b'<plist version="1.0"><dict/></plist>'
            ),
            # Truncated / malformed XML triggers ExpatError
            b"<plist><dict><key>CFBundleIdentifier</key><string>unclosed",
            # Valid XML plist with non-dict root
            (
                b'<?xml version="1.0" encoding="UTF-8"?>'
                b'<plist version="1.0"><array><string>x</string></array></plist>'
            ),
            # Invalid slug characters in CFBundleIdentifier
            (
                b'<?xml version="1.0" encoding="UTF-8"?>'
                b'<plist version="1.0"><dict>'
                b"<key>CFBundleIdentifier</key><string>../evil bundle id</string>"
                b"</dict></plist>"
            ),
        ],
    )
    def test_malformed_info_plist_does_not_crash(
        self,
        tmp_path: Path,
        bad_plist: bytes,
    ) -> None:
        app_dir = tmp_path / "Broken.app"
        app_dir.mkdir()
        (app_dir / "Info.plist").write_bytes(bad_plist)
        (app_dir / "Broken").write_bytes(b"payload")

        manifest = fingerprint_artifact(app_dir)
        assert manifest.kind == "app-bundle"
        assert manifest.bundle_id is None
        assert manifest.arch is None
        assert manifest.file_count == 2


class TestSymlinkAndPathSecurity:
    def test_internal_framework_symlink_chain_succeeds(self, tmp_path: Path) -> None:
        app_dir = _create_app_bundle(tmp_path, name="Linked.app")
        fw_versions_a = app_dir / "Frameworks" / "Foo.framework" / "Versions" / "A"
        (fw_versions_a / "Resources").mkdir(parents=True)
        (fw_versions_a / "Foo").write_bytes(b"framework-binary")
        (fw_versions_a / "Resources" / "data.txt").write_bytes(b"res")

        versions_dir = fw_versions_a.parent
        os.symlink("A", versions_dir / "Current")
        fw_dir = versions_dir.parent
        os.symlink("Versions/Current/Foo", fw_dir / "Foo")
        os.symlink("Versions/Current/Resources", fw_dir / "Resources")

        manifest = fingerprint_artifact(app_dir)
        symlinks = {e.rel_path: e.link_target for e in manifest.entries if e.is_symlink}
        assert symlinks == {
            "Frameworks/Foo.framework/Foo": "Versions/Current/Foo",
            "Frameworks/Foo.framework/Resources": "Versions/Current/Resources",
            "Frameworks/Foo.framework/Versions/Current": "A",
        }
        assert verify_artifact_path(app_dir, manifest) is True

    def test_escaping_symlink_rejected(self, tmp_path: Path) -> None:
        outside = tmp_path / "secret.txt"
        outside.write_text("top-secret", encoding="utf-8")
        app_dir = _create_app_bundle(tmp_path, name="Escape.app")
        os.symlink("../secret.txt", app_dir / "leak")

        with pytest.raises(FabricError, match="escapes root directory"):
            fingerprint_artifact(app_dir)

    def test_absolute_symlink_rejected(self, tmp_path: Path) -> None:
        app_dir = _create_app_bundle(tmp_path, name="AbsLink.app")
        os.symlink(str(app_dir / "Info.plist"), app_dir / "abs_info")

        with pytest.raises(FabricError, match="absolute target"):
            fingerprint_artifact(app_dir)

    def test_escape_and_reenter_symlink_chain_rejected(self, tmp_path: Path) -> None:
        app_dir = _create_app_bundle(tmp_path, name="Reenter.app")
        # Direct escape-and-reenter: leaves Reenter.app then steps back into it.
        os.symlink("../Reenter.app/Info.plist", app_dir / "sneaky")
        with pytest.raises(FabricError, match="escapes root directory"):
            fingerprint_artifact(app_dir)

        # Chained escape-and-reenter via subdir symlink -> top-level symlink -> escape & reenter.
        (app_dir / "sneaky").unlink()
        sub = app_dir / "Sub"
        sub.mkdir()
        os.symlink("../hop", sub / "entry")
        os.symlink("../Reenter.app/Info.plist", app_dir / "hop")
        with pytest.raises(FabricError, match="escapes root directory"):
            fingerprint_artifact(app_dir)

    def test_symlink_loops_rejected(self, tmp_path: Path) -> None:
        # Direct self-loop
        app_self = _create_app_bundle(tmp_path, name="SelfLoop.app")
        os.symlink("self", app_self / "self")
        with pytest.raises(FabricError, match="Symlink loop"):
            fingerprint_artifact(app_self)

        # Mutual A <-> B loop
        app_mutual = _create_app_bundle(tmp_path, name="MutualLoop.app")
        os.symlink("b", app_mutual / "a")
        os.symlink("a", app_mutual / "b")
        with pytest.raises(FabricError, match="Symlink loop"):
            fingerprint_artifact(app_mutual)

        # Expanding loop (a -> a/sub)
        app_expand = _create_app_bundle(tmp_path, name="ExpandLoop.app")
        os.symlink("a/sub", app_expand / "a")
        with pytest.raises(FabricError, match="Symlink loop"):
            fingerprint_artifact(app_expand)

    def test_backslash_in_name_and_symlink_target_rejected(self, tmp_path: Path) -> None:
        app_dir = _create_app_bundle(tmp_path, name="SlashTarget.app")
        os.symlink(r"sub\file", app_dir / "winlink")
        with pytest.raises(FabricError, match="backslashes"):
            fingerprint_artifact(app_dir)

        bad_name_dir = tmp_path / "BadName.app"
        bad_name_dir.mkdir()
        (bad_name_dir / r"bad\file.txt").write_bytes(b"x")
        with pytest.raises(FabricError, match="Invalid path component"):
            fingerprint_artifact(bad_name_dir)

    def test_special_fifo_node_rejected(self, tmp_path: Path) -> None:
        app_dir = _create_app_bundle(tmp_path, name="Fifo.app")
        os.mkfifo(app_dir / "pipe")
        with pytest.raises(FabricError, match="Unsupported special file"):
            fingerprint_artifact(app_dir)

        top_fifo = tmp_path / "top_pipe"
        os.mkfifo(top_fifo)
        with pytest.raises(FabricError, match="regular file or directory"):
            fingerprint_artifact(top_fifo)

    @pytest.mark.parametrize(
        "bad_path",
        [
            "",
            "/tmp/has\x00null.app",
            "/tmp/has\rcr.app",
            "/tmp/has\nlf.app",
            "/tmp/has\x1bctrl.app",
        ],
    )
    def test_control_char_paths_rejected_before_resolve(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        bad_path: str,
    ) -> None:
        monkeypatch.chdir(tmp_path)
        if bad_path == "":
            with pytest.raises(FabricError, match="Artifact path must not be empty"):
                fingerprint_artifact(bad_path)
            return
        with pytest.raises(FabricError, match="Artifact path must not contain"):
            fingerprint_artifact(bad_path)
        with pytest.raises(FabricError, match="Artifact path must not contain"):
            fingerprint_artifact(Path(bad_path))

    def test_nonexistent_path_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(FabricError, match="does not exist"):
            fingerprint_artifact(tmp_path / "missing.app")

    def test_file_count_and_total_bytes_caps_enforced(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        bundle = tmp_path / "Capped.app"
        bundle.mkdir()
        for idx in range(4):
            (bundle / f"f{idx}.txt").write_bytes(b"12345")

        monkeypatch.setattr(fabric_artifacts, "MAX_ARTIFACT_FILES", 3)
        with pytest.raises(FabricError, match="maximum entry count"):
            fingerprint_artifact(bundle)

        monkeypatch.setattr(fabric_artifacts, "MAX_ARTIFACT_FILES", 100)
        monkeypatch.setattr(fabric_artifacts, "MAX_ARTIFACT_TOTAL_BYTES", 10)
        with pytest.raises(FabricError, match="maximum total size"):
            fingerprint_artifact(bundle)


class TestArtifactStore:
    def _make_store(
        self,
        tmp_path: Path,
        *,
        clock: Callable[[], str] | None = None,
    ) -> ArtifactStore:
        paths = SimboxPaths.resolve(tmp_path / "simbox_home")
        return ArtifactStore(paths, clock=clock)

    def test_put_idempotent_get_list_verify_and_delete_app_bundle(self, tmp_path: Path) -> None:
        store = self._make_store(tmp_path)
        app_dir = _create_app_bundle(
            tmp_path,
            name="StoreDemo.app",
            bundle_id="com.example.storedemo",
            exe_bytes=_make_macho64_le(0x0100000C),
        )
        # Include an internal symlink and a read-only (0o500) directory inside the bundle.
        ro_dir = app_dir / "ReadOnly"
        ro_dir.mkdir()
        (ro_dir / "asset.txt").write_bytes(b"immutable-asset")
        os.symlink("Info.plist", app_dir / "InfoLink.plist")
        ro_dir.chmod(0o500)

        try:
            m1 = store.put(app_dir)
            m2 = store.put(app_dir)
        finally:
            ro_dir.chmod(0o700)

        # Idempotent re-put preserves original manifest cleanly.
        assert m1 == m2
        assert m1.kind == "app-bundle"
        assert m1.bundle_id == "com.example.storedemo"
        assert m1.arch == "arm64"
        assert store.get_manifest(m1.artifact_id) == m1
        assert store.verify(m1.artifact_id) is True

        # No leftover staging directories.
        staging_leftovers = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert staging_leftovers == []

        # Payload exists at canonical blobs/<id>/payload path.
        payload = store.payload_path(m1.artifact_id)
        assert payload == store.root / "blobs" / m1.artifact_id / "payload"
        assert payload.is_dir()
        assert (payload / "InfoLink.plist").is_symlink()

        # Mutating original source does NOT corrupt cached artifact.
        (app_dir / "ReadOnly" / "asset.txt").write_bytes(b"mutated-in-workspace")
        assert store.verify(m1.artifact_id) is True

        # Tampering with cached payload is detected by verify().
        (payload / "ReadOnly" / "asset.txt").write_bytes(b"tampered-in-cache")
        assert store.verify(m1.artifact_id) is False

        # Delete removes manifest and blob cleanly; second delete returns False.
        assert store.delete(m1.artifact_id) is True
        assert store.delete(m1.artifact_id) is False
        assert store.verify(m1.artifact_id) is False
        with pytest.raises(FabricError, match="not found"):
            store.get_manifest(m1.artifact_id)

    def test_put_regular_file_tamper_and_self_heal(self, tmp_path: Path) -> None:
        store = self._make_store(tmp_path)
        apk = tmp_path / "release.apk"
        apk.write_bytes(apk_bytes())
        os.chmod(apk, 0o644)

        manifest = store.put(apk)
        assert manifest.kind == "apk"
        assert store.verify(manifest.artifact_id) is True

        # Tamper stored payload file.
        payload = store.payload_path(manifest.artifact_id)
        assert payload.is_file()
        payload.write_bytes(b"PK\x03\x04corrupted-apk")
        assert store.verify(manifest.artifact_id) is False
        # Source file must remain untouched (copy isolation, not mutated via hardlink).
        assert apk.read_bytes() == apk_bytes()

        # Re-putting clean source atomically self-heals the corrupted cache entry.
        healed = store.put(apk)
        assert healed.artifact_id == manifest.artifact_id
        assert store.verify(healed.artifact_id) is True

    def test_list_manifests_deterministic_ordering(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        timestamps = iter(
            [
                "2026-12-13T10:00:00Z",
                "2026-12-13T10:01:00Z",
            ]
        )
        monkeypatch.setattr(fabric_artifacts, "_utc_now_iso", lambda: next(timestamps))
        store = self._make_store(tmp_path)
        assert store.list_manifests() == []

        f1 = tmp_path / "first.xctestrun"
        f1.write_bytes(b"first")
        m1 = store.put(f1)

        f2 = tmp_path / "second.ipa"
        f2.write_bytes(b"second")
        m2 = store.put(f2)

        assert m1.created_at == "2026-12-13T10:00:00Z"
        assert m2.created_at == "2026-12-13T10:01:00Z"

        # Non-manifest temp files inside manifests/ are ignored.
        (store.manifests_dir / ".simbox-ignore.tmp").write_text("junk", encoding="utf-8")
        (store.manifests_dir / "not-a-sha.json").write_text("{}", encoding="utf-8")

        listed = store.list_manifests()
        assert [m.artifact_id for m in listed] == [m2.artifact_id, m1.artifact_id]

    def test_list_manifests_equal_timestamp_tiebreaking(self, tmp_path: Path) -> None:
        fixed_ts = "2026-12-13T12:00:00Z"
        store = self._make_store(tmp_path, clock=lambda: fixed_ts)

        manifests = []
        for idx, payload in enumerate((b"alpha", b"beta", b"gamma")):
            path = tmp_path / f"item_{idx}.bin"
            path.write_bytes(payload)
            manifests.append(store.put(path))

        assert all(m.created_at == fixed_ts for m in manifests)
        listed = store.list_manifests()
        expected_ids = sorted((m.artifact_id for m in manifests), reverse=True)
        assert [m.artifact_id for m in listed] == expected_ids

    def test_manifest_write_failure_rolls_back_fresh_put(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fresh.bin"
        src.write_bytes(b"fresh-payload")
        expected = fingerprint_artifact(src)

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest publish failure")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)
        with pytest.raises(FabricError, match="simulated manifest publish failure"):
            store.put(src)

        assert not (store.blobs_dir / expected.artifact_id).exists()
        assert not (store.manifests_dir / f"{expected.artifact_id}.json").exists()
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    @pytest.mark.parametrize("use_exchange", [True, False], ids=["exchange", "fallback"])
    def test_manifest_write_failure_rolls_back_to_previous_generation(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        use_exchange: bool,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "replace.bin"
        src.write_bytes(b"clean-generation")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        # Tamper payload so put() skips idempotency fast-path and executes replacement.
        payload = store.payload_path(aid)
        payload.write_bytes(b"previous-generation-bytes")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        prior_inode = manifest_path.stat().st_ino

        if not use_exchange:
            monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest write failure")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)
        with pytest.raises(FabricError, match="simulated manifest write failure"):
            store.put(src)

        assert manifest_path.stat().st_ino == prior_inode
        # Previous blob and previous manifest are both restored intact.
        assert payload.read_bytes() == b"previous-generation-bytes"
        assert manifest_path.read_bytes() == prior_manifest_bytes
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    def test_blob_replacement_failure_restores_previous_blob_and_manifest(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "app.bin"
        src.write_bytes(b"expected-bytes")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-corrupted-bytes")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        dest_blob_dir = store.blobs_dir / aid

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)
        real_noreplace = fabric_artifacts._try_rename_noreplace

        def fail_staged_blob_publish(src_p: Path, dst_p: Path) -> bool | None:
            if (
                dst_p == dest_blob_dir
                and src_p.name == "blob"
                and src_p.parent.name.startswith(".staging-")
            ):
                raise OSError("simulated blob replace failure")
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", fail_staged_blob_publish)
        with pytest.raises(FabricError, match="simulated blob replace failure"):
            store.put(src)

        assert payload.read_bytes() == b"prior-corrupted-bytes"
        assert manifest_path.read_bytes() == prior_manifest_bytes
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    @pytest.mark.parametrize(
        "restore_mode", ["noreplace_oserror", "replace_fallback"], ids=["noreplace", "replace"]
    )
    def test_rollback_restoration_failure_preserves_backup_and_reports_exact_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        restore_mode: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "critical.bin"
        src.write_bytes(b"new-clean-bytes")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"precious-prior-blob")
        dest_blob_dir = store.blobs_dir / aid

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)
        real_noreplace = fabric_artifacts._try_rename_noreplace

        def failing_noreplace(src_p: Path, dst_p: Path) -> bool | None:
            if src_p.name.startswith(".noreplace-probe-src-"):
                return real_noreplace(src_p, dst_p)
            if (
                dst_p == dest_blob_dir
                and src_p.name == "blob"
                and src_p.parent.name.startswith(".staging-")
            ):
                raise OSError("simulated publish replace error")
            if dst_p == dest_blob_dir and src_p.parent.name == "backup":
                if restore_mode == "noreplace_oserror":
                    raise OSError("simulated restore rename error")
                return None
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", failing_noreplace)

        real_replace = os.replace
        captured_backup_path: list[Path] = []

        def spy_backup_replace(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]
        ) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if src_path == dest_blob_dir and dst_path.parent.name == "backup":
                captured_backup_path.append(dst_path)
            real_replace(src_p, dst_p)

        monkeypatch.setattr(os, "replace", spy_backup_replace)
        with pytest.raises(FabricError) as exc_info:
            store.put(src)

        assert len(captured_backup_path) == 1
        preserved_blob_backup = captured_backup_path[0]
        # Exact preserved backup path MUST be reported in FabricError and kept intact on disk!
        assert str(preserved_blob_backup) in str(exc_info.value)
        assert preserved_blob_backup.is_dir()
        assert (preserved_blob_backup / "payload").read_bytes() == b"precious-prior-blob"

    @pytest.mark.parametrize("exchange", [False, True])
    @pytest.mark.parametrize("kind", ["file", "symlink", "directory", "inplace"])
    def test_forward_repair_keeps_concurrent_manifest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exchange: bool, kind: str
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "repair.bin"
        src.write_bytes(b"payload")
        aid = store.put(src).artifact_id
        manifest = store.manifests_dir / f"{aid}.json"
        manifest.write_bytes(b"broken")
        publish = ArtifactStore._publish_staged_manifest
        replaced: list[int] = []
        if not exchange:
            monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda a, b: False)

        def race(
            self: ArtifactStore, staged: Path, dest: Path, *, had_existing_manifest: bool
        ) -> None:
            other = tmp_path / "new"
            if kind == "inplace":
                dest.write_bytes(b"concurrent")
            else:
                if kind == "symlink":
                    other.symlink_to("unrelated")
                elif kind == "directory":
                    other.mkdir()
                    (other / "child").write_bytes(b"concurrent")
                    dest.unlink()
                else:
                    other.write_bytes(b"concurrent")
                os.replace(other, dest)
            replaced.append(dest.lstat().st_ino)
            publish(self, staged, dest, had_existing_manifest=had_existing_manifest)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", race)
        with pytest.raises(FabricError, match="oncurrent"):
            store.put(src)
        assert replaced == [manifest.lstat().st_ino]
        if kind == "symlink":
            assert os.readlink(manifest) == "unrelated"
        else:
            node = manifest / "child" if kind == "directory" else manifest
            assert node.read_bytes() == b"concurrent"

    def test_manifest_restore_failure_preserves_backup_and_reports_exact_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "manifest_fail.bin"
        src.write_bytes(b"new-bytes")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()

        publish = ArtifactStore._publish_staged_manifest
        real_noreplace = fabric_artifacts._try_rename_noreplace
        captured_manifest_backup: list[Path] = []

        def fail_manifest_publish(
            self: ArtifactStore, staged: Path, dest: Path, *, had_existing_manifest: bool
        ) -> None:
            publish(self, staged, dest, had_existing_manifest=had_existing_manifest)
            raise OSError("simulated failure after publication")

        def fail_manifest_restore(src_p: Path, dst_p: Path) -> bool | None:
            if dst_p == manifest_path and src_p.parent.name == "backup":
                captured_manifest_backup.append(src_p)
                raise OSError("simulated manifest restore failure")
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest_publish)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", fail_manifest_restore)
        with pytest.raises(FabricError) as exc_info:
            store.put(src)

        assert len(captured_manifest_backup) == 1
        preserved_manifest = captured_manifest_backup[0]
        assert str(preserved_manifest) in str(exc_info.value)
        assert preserved_manifest.is_file()
        assert preserved_manifest.read_bytes() == prior_manifest_bytes
        # Blob rollback still succeeded cleanly.
        assert payload.read_bytes() == b"prior-blob"

    def test_rollback_suppresses_broken_target_cleanup_error_so_restore_runs(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "suppress_cleanup.bin"
        src.write_bytes(b"new-clean")
        os.chmod(src, 0o644)
        orig = store.put(src)
        aid = orig.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen")
        dest_blob_dir = store.blobs_dir / aid

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("manifest publish error")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)

        live_remove_called = False
        isolated_cleanup_called = False
        restore_attempted = False
        real_remove = fabric_artifacts._remove_path_strict
        real_noreplace = fabric_artifacts._try_rename_noreplace
        real_replace = os.replace

        def failing_remove(path: Path) -> None:
            nonlocal live_remove_called, isolated_cleanup_called
            if path == dest_blob_dir:
                live_remove_called = True
            if path.name.startswith("rollback-displaced-") and path.parent.name.startswith(
                ".staging-"
            ):
                isolated_cleanup_called = True
                # Simulate removing the isolated staged blob failing with OSError.
                real_remove(path)
                raise OSError("simulated cleanup permission glitch")
            real_remove(path)

        def spy_noreplace(src_p: Path, dst_p: Path) -> bool | None:
            nonlocal restore_attempted
            if dst_p == dest_blob_dir and src_p.parent.name == "backup":
                restore_attempted = True
            return real_noreplace(src_p, dst_p)

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            nonlocal restore_attempted
            if Path(dst_p) == dest_blob_dir and Path(src_p).parent.name == "backup":
                restore_attempted = True
            real_replace(src_p, dst_p)

        monkeypatch.setattr(fabric_artifacts, "_remove_path_strict", failing_remove)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", spy_noreplace)
        monkeypatch.setattr(os, "replace", spy_replace)

        with pytest.raises(FabricError, match="manifest publish error"):
            store.put(src)

        assert live_remove_called is False
        assert isolated_cleanup_called is True
        assert restore_attempted is True
        assert payload.read_bytes() == b"prior-gen"
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    def test_keyboard_interrupt_during_publication_rolls_back_cleanly(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Case 1: Fresh put interrupted during manifest publication removes newly published blob.
        store_fresh = self._make_store(tmp_path / "fresh_case")
        fresh_src = tmp_path / "interrupt_fresh.bin"
        fresh_src.write_bytes(b"fresh-interrupt")
        expected_fresh = fingerprint_artifact(fresh_src)

        def raise_sigint(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise KeyboardInterrupt

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", raise_sigint)
        with pytest.raises(KeyboardInterrupt):
            store_fresh.put(fresh_src)

        assert not (store_fresh.blobs_dir / expected_fresh.artifact_id).exists()
        assert not (store_fresh.manifests_dir / f"{expected_fresh.artifact_id}.json").exists()
        assert [p for p in store_fresh.root.iterdir() if p.name.startswith(".staging-")] == []

        # Case 2: Replacement put interrupted after blob swap restores both blob & manifest.
        monkeypatch.undo()
        store_replace = self._make_store(tmp_path / "replace_case")
        rep_src = tmp_path / "interrupt_replace.bin"
        rep_src.write_bytes(b"clean-target")
        os.chmod(rep_src, 0o644)
        orig = store_replace.put(rep_src)
        aid = orig.artifact_id

        payload = store_replace.payload_path(aid)
        payload.write_bytes(b"prior-gen")
        manifest_path = store_replace.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", raise_sigint)
        with pytest.raises(KeyboardInterrupt):
            store_replace.put(rep_src)

        assert payload.read_bytes() == b"prior-gen"
        assert manifest_path.read_bytes() == prior_manifest_bytes
        assert [p for p in store_replace.root.iterdir() if p.name.startswith(".staging-")] == []

    @pytest.mark.parametrize("use_exchange", [True, False], ids=["exchange", "fallback"])
    def test_keyboard_interrupt_during_manifest_restoration_preserves_blob_backup(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        use_exchange: bool,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "interrupt_restore.bin"
        src.write_bytes(b"new-clean-bytes")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"precious-prior-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()

        if not use_exchange:
            monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)

        real_replace = os.replace
        real_noreplace = fabric_artifacts._try_rename_noreplace
        captured_blob_backup: list[Path] = []
        captured_manifest_backup: list[Path] = []

        def fail_manifest_publish_capture_blob(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]
        ) -> None:
            dst_path = Path(dst_p)
            if dst_path.parent.name == "backup" and dst_path.name == "blob":
                captured_blob_backup.append(dst_path)
                real_replace(src_p, dst_p)
                return
            real_replace(src_p, dst_p)

        publish = ArtifactStore._publish_staged_manifest

        def fail_after_publish(
            self: ArtifactStore, staged: Path, dest: Path, *, had_existing_manifest: bool
        ) -> None:
            publish(self, staged, dest, had_existing_manifest=had_existing_manifest)
            raise OSError("simulated failure after publication")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_after_publish)

        def interrupt_on_manifest_restore(src_p: Path, dst_p: Path) -> bool | None:
            if dst_p == manifest_path and src_p.parent.name == "backup":
                captured_manifest_backup.append(src_p)
                raise KeyboardInterrupt
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(os, "replace", fail_manifest_publish_capture_blob)
        monkeypatch.setattr(
            fabric_artifacts, "_try_rename_noreplace", interrupt_on_manifest_restore
        )
        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(KeyboardInterrupt),
        ):
            store.put(src)

        assert len(captured_blob_backup) == 1
        assert len(captured_manifest_backup) == 1
        preserved_blob = captured_blob_backup[0]
        preserved_manifest = captured_manifest_backup[0]
        # Neither finally nor rollback cleanup may delete surviving backups on interruption.
        assert preserved_blob.is_dir()
        assert (preserved_blob / "payload").read_bytes() == b"precious-prior-blob"
        assert preserved_manifest.is_file()
        assert preserved_manifest.read_bytes() == prior_manifest_bytes
        assert str(preserved_blob) in caplog.text
        assert str(preserved_manifest) in caplog.text

    def test_fresh_put_rollback_preserves_directory_appearing_at_manifest_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fresh_dir_collision.bin"
        src.write_bytes(b"fresh-dir-collision")
        expected = fingerprint_artifact(src)
        manifest_path = store.manifests_dir / f"{expected.artifact_id}.json"

        real_noreplace = fabric_artifacts._try_rename_noreplace

        def spawn_dir_before_manifest_publish(src_p: Path, dst_p: Path) -> bool | None:
            if dst_p == manifest_path and src_p.parent.name.startswith(".staging-"):
                manifest_path.mkdir(parents=True, exist_ok=False)
                (manifest_path / "keep.txt").write_bytes(b"do-not-delete")
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(
            fabric_artifacts, "_try_rename_noreplace", spawn_dir_before_manifest_publish
        )
        with pytest.raises(FabricError):
            store.put(src)

        # The unrelated directory that appeared at dest_manifest_path MUST remain untouched.
        assert manifest_path.is_dir()
        assert (manifest_path / "keep.txt").read_bytes() == b"do-not-delete"
        # Meanwhile, the fresh blob published by this transaction WAS rolled back.
        assert not (store.blobs_dir / expected.artifact_id).exists()
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    def test_fresh_put_rollback_preserves_unrelated_file_at_manifest_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fresh_file_collision.bin"
        src.write_bytes(b"fresh-file-collision")
        expected = fingerprint_artifact(src)
        manifest_path = store.manifests_dir / f"{expected.artifact_id}.json"
        unrelated_identity: list[tuple[int, int]] = []

        def spawn_unrelated_file_and_fail(
            _self: ArtifactStore,
            _staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            assert dest == manifest_path
            dest.write_bytes(b"unrelated-manifest-content")
            st = os.lstat(dest)
            unrelated_identity.append((int(st.st_dev), int(st.st_ino)))
            raise OSError("simulated publish failure after concurrent file appeared")

        monkeypatch.setattr(
            ArtifactStore, "_publish_staged_manifest", spawn_unrelated_file_and_fail
        )
        with pytest.raises(FabricError, match="simulated publish failure"):
            store.put(src)

        assert len(unrelated_identity) == 1
        assert manifest_path.is_file()
        assert manifest_path.read_bytes() == b"unrelated-manifest-content"
        cur_st = os.lstat(manifest_path)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == unrelated_identity[0]
        assert not (store.blobs_dir / expected.artifact_id).exists()
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    def test_fresh_put_rollback_unlinks_own_manifest_and_preserves_unrelated_blob_dir(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Part 1: When our own staged manifest was published and fsync subsequently fails,
        # fresh-put rollback unlinks our manifest (matching inode) and removes our blob.
        store_own = self._make_store(tmp_path / "own_case")
        src_own = tmp_path / "own_manifest.bin"
        src_own.write_bytes(b"own-manifest-payload")
        expected_own = fingerprint_artifact(src_own)
        manifest_own = store_own.manifests_dir / f"{expected_own.artifact_id}.json"

        def publish_then_fail_fsync(
            _self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            os.replace(staged, dest)
            raise OSError("simulated post-replace fsync failure")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_fail_fsync)
        with pytest.raises(FabricError, match="simulated post-replace fsync failure"):
            store_own.put(src_own)

        assert not manifest_own.exists()
        assert not (store_own.blobs_dir / expected_own.artifact_id).exists()
        assert [p for p in store_own.root.iterdir() if p.name.startswith(".staging-")] == []

        # Part 2: When an unrelated non-empty directory appears at dest_blob_dir during
        # a fresh put, rollback MUST NOT delete or modify that directory.
        monkeypatch.undo()
        store_blob = self._make_store(tmp_path / "blob_collision_case")
        src_blob = tmp_path / "blob_collision.bin"
        src_blob.write_bytes(b"blob-collision-payload")
        expected_blob = fingerprint_artifact(src_blob)
        dest_blob_dir = store_blob.blobs_dir / expected_blob.artifact_id

        real_noreplace = fabric_artifacts._try_rename_noreplace

        def spawn_unrelated_blob_dir(src_p: Path, dst_p: Path) -> bool | None:
            if dst_p == dest_blob_dir and src_p.parent.name.startswith(".staging-"):
                dest_blob_dir.mkdir(parents=True, exist_ok=False)
                (dest_blob_dir / "sentinel.txt").write_bytes(b"external-owner")
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", spawn_unrelated_blob_dir)
        with pytest.raises(FabricError, match="Concurrent artifact blob creation conflict"):
            store_blob.put(src_blob)

        assert dest_blob_dir.is_dir()
        assert (dest_blob_dir / "sentinel.txt").read_bytes() == b"external-owner"
        assert not (store_blob.manifests_dir / f"{expected_blob.artifact_id}.json").exists()
        assert [p for p in store_blob.root.iterdir() if p.name.startswith(".staging-")] == []

    @pytest.mark.parametrize("unrelated_kind", ["file", "symlink", "dir"])
    def test_existing_rollback_preserves_unrelated_manifest_and_backup(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        unrelated_kind: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"existing_manifest_conflict_{unrelated_kind}.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        unrelated_identity: list[tuple[int, int]] = []

        def spawn_unrelated_manifest_and_fail(
            _self: ArtifactStore,
            _staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            assert dest == manifest_path
            if unrelated_kind == "file":
                replacement = dest.parent / ".unrelated-manifest-src"
                replacement.write_bytes(b"unrelated-live-manifest")
                os.replace(replacement, dest)
            else:
                dest.unlink()
                if unrelated_kind == "symlink":
                    os.symlink("nonexistent-unrelated-target", dest)
                else:
                    dest.mkdir()
                    (dest / "keep.txt").write_bytes(b"unrelated-manifest-dir")
            st = os.lstat(dest)
            unrelated_identity.append((int(st.st_dev), int(st.st_ino)))
            raise OSError("simulated publish failure after unrelated manifest appeared")

        monkeypatch.setattr(
            ArtifactStore, "_publish_staged_manifest", spawn_unrelated_manifest_and_fail
        )
        with pytest.raises(FabricError) as exc_info:
            store.put(src)

        assert len(unrelated_identity) == 1
        cur_st = os.lstat(manifest_path)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == unrelated_identity[0]
        if unrelated_kind == "file":
            assert manifest_path.is_file()
            assert manifest_path.read_bytes() == b"unrelated-live-manifest"
        elif unrelated_kind == "symlink":
            assert manifest_path.is_symlink()
            assert os.readlink(manifest_path) == "nonexistent-unrelated-target"
        else:
            assert manifest_path.is_dir()
            assert (manifest_path / "keep.txt").read_bytes() == b"unrelated-manifest-dir"

        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        preserved_manifest_backup = staging_dirs[0] / "backup" / "manifest.json"
        assert preserved_manifest_backup.is_file()
        assert preserved_manifest_backup.read_bytes() == prior_manifest_bytes
        err_text = str(exc_info.value)
        assert str(manifest_path) in err_text
        assert str(preserved_manifest_backup) in err_text
        # Blob rollback still cleanly restored the prior generation.
        assert payload.read_bytes() == b"prior-gen-blob"

    @pytest.mark.parametrize("use_exchange", [True, False], ids=["exchange", "fallback"])
    def test_existing_rollback_preserves_unrelated_blob_dir_and_backup(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        use_exchange: bool,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "existing_blob_conflict.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        dest_blob_dir = store.blobs_dir / aid
        unrelated_identity: list[tuple[int, int]] = []
        rollback_exchange_calls: list[tuple[Path, Path]] = []

        real_exchange = fabric_artifacts.try_atomic_dir_exchange

        def spy_exchange(src_dir: Path, dst_dir: Path) -> bool:
            if src_dir.parent.name == "backup":
                rollback_exchange_calls.append((src_dir, dst_dir))
            if not use_exchange:
                return False
            return real_exchange(src_dir, dst_dir)

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", spy_exchange)

        def spawn_unrelated_blob_dir_and_fail(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            moved_aside = tmp_path / "removed-staged-blob"
            os.replace(dest_blob_dir, moved_aside)
            dest_blob_dir.mkdir(exist_ok=False)
            (dest_blob_dir / "sentinel.txt").write_bytes(b"unrelated-live-blob")
            st = os.lstat(dest_blob_dir)
            unrelated_identity.append((int(st.st_dev), int(st.st_ino)))
            raise OSError("simulated publish failure after unrelated blob dir appeared")

        monkeypatch.setattr(
            ArtifactStore, "_publish_staged_manifest", spawn_unrelated_blob_dir_and_fail
        )
        with pytest.raises(FabricError) as exc_info:
            store.put(src)

        assert rollback_exchange_calls == []
        assert len(unrelated_identity) == 1
        assert dest_blob_dir.is_dir()
        assert (dest_blob_dir / "sentinel.txt").read_bytes() == b"unrelated-live-blob"
        cur_st = os.lstat(dest_blob_dir)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == unrelated_identity[0]

        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        preserved_blob_backup = staging_dirs[0] / "backup" / "blob"
        assert preserved_blob_backup.is_dir()
        assert (preserved_blob_backup / "payload").read_bytes() == b"prior-gen-blob"
        err_text = str(exc_info.value)
        assert str(dest_blob_dir) in err_text
        assert str(preserved_blob_backup) in err_text
        # Manifest rollback still cleanly restored the prior generation.
        assert manifest_path.read_bytes() == prior_manifest_bytes

    @pytest.mark.parametrize("replacement_kind", ["dir", "file"])
    def test_rollback_exchange_preserves_concurrent_replacement_displaced_into_staging(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        replacement_kind: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "exchange_race.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        dest_blob_dir = store.blobs_dir / aid

        real_exchange = fabric_artifacts.try_atomic_dir_exchange
        displaced_identity: list[tuple[int, int]] = []
        captured_active_backup: list[Path] = []
        swap_counter = 0

        def _do_exchange(path_a: Path, path_b: Path) -> bool:
            nonlocal swap_counter
            if real_exchange(path_a, path_b):
                return True
            swap_counter += 1
            tmp_swap = path_a.parent / f".test-swap-{swap_counter}"
            os.replace(path_a, tmp_swap)
            os.replace(path_b, path_a)
            os.replace(tmp_swap, path_b)
            return True

        def race_during_rollback_exchange(src_dir: Path, dst_dir: Path) -> bool:
            # During rollback, simulate a concurrent writer replacing dest_blob_dir
            # in the window between the pre-exchange identity check and renameat2().
            if src_dir.parent.name == "backup" and dst_dir == dest_blob_dir:
                captured_active_backup.append(src_dir)
                os.replace(dest_blob_dir, tmp_path / "staged-moved-aside")
                if replacement_kind == "dir":
                    dest_blob_dir.mkdir(exist_ok=False)
                    (dest_blob_dir / "sentinel.txt").write_bytes(b"concurrent-replacement-dir")
                else:
                    dest_blob_dir.write_bytes(b"concurrent-replacement-file")
                st = os.lstat(dest_blob_dir)
                displaced_identity.append((int(st.st_dev), int(st.st_ino)))
            return _do_exchange(src_dir, dst_dir)

        monkeypatch.setattr(
            fabric_artifacts, "try_atomic_dir_exchange", race_during_rollback_exchange
        )

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest publish failure")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)

        with caplog.at_level(logging.ERROR), pytest.raises(FabricError) as exc_info:
            store.put(src)

        assert len(captured_active_backup) == 1
        assert len(displaced_identity) == 1
        active_blob_backup = captured_active_backup[0]

        # Staging directory MUST NOT be deleted by finally, and the displaced concurrent
        # replacement MUST survive intact at active_blob_backup with identical inode.
        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert active_blob_backup.is_relative_to(staging_dirs[0])
        if replacement_kind == "dir":
            assert active_blob_backup.is_dir()
            assert (active_blob_backup / "sentinel.txt").read_bytes() == (
                b"concurrent-replacement-dir"
            )
        else:
            assert active_blob_backup.is_file()
            assert active_blob_backup.read_bytes() == b"concurrent-replacement-file"
        cur_st = os.lstat(active_blob_backup)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == displaced_identity[0]

        # Prior generation was restored at live paths.
        assert payload.read_bytes() == b"prior-gen-blob"
        assert manifest_path.read_bytes() == prior_manifest_bytes

        # Both the raised FabricError and error log MUST name the preserved displaced path.
        err_text = str(exc_info.value)
        assert str(active_blob_backup) in err_text
        assert str(dest_blob_dir) in err_text
        assert str(active_blob_backup) in caplog.text

    @pytest.mark.parametrize("replacement_kind", ["dir", "file", "symlink"])
    def test_forward_exchange_preserves_concurrent_replacement_displaced_into_staging(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        replacement_kind: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"forward_exchange_race_{replacement_kind}.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        dest_blob_dir = store.blobs_dir / aid

        real_exchange = fabric_artifacts.try_atomic_dir_exchange
        displaced_identity: list[tuple[int, int]] = []
        captured_displaced_path: list[Path] = []
        rollback_exchange_calls: list[tuple[Path, Path]] = []
        swap_counter = 0

        def _do_exchange(path_a: Path, path_b: Path) -> bool:
            nonlocal swap_counter
            if real_exchange(path_a, path_b):
                return True
            swap_counter += 1
            tmp_swap = path_a.parent / f".test-swap-{swap_counter}"
            os.replace(path_a, tmp_swap)
            os.replace(path_b, path_a)
            os.replace(tmp_swap, path_b)
            return True

        def race_before_forward_exchange(src_dir: Path, dst_dir: Path) -> bool:
            if dst_dir == dest_blob_dir and src_dir.parent.name.startswith(".staging-"):
                captured_displaced_path.append(src_dir)
                os.replace(dest_blob_dir, tmp_path / "orig-blob-moved-by-other-writer")
                if replacement_kind == "dir":
                    dest_blob_dir.mkdir(exist_ok=False)
                    (dest_blob_dir / "sentinel.txt").write_bytes(b"concurrent-forward-dir")
                elif replacement_kind == "file":
                    dest_blob_dir.write_bytes(b"concurrent-forward-file")
                else:
                    os.symlink("unrelated-forward-target", dest_blob_dir)
                st = os.lstat(dest_blob_dir)
                displaced_identity.append((int(st.st_dev), int(st.st_ino)))
                return _do_exchange(src_dir, dst_dir)
            rollback_exchange_calls.append((src_dir, dst_dir))
            return _do_exchange(src_dir, dst_dir)

        monkeypatch.setattr(
            fabric_artifacts, "try_atomic_dir_exchange", race_before_forward_exchange
        )

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        assert len(captured_displaced_path) == 1
        assert len(displaced_identity) == 1
        assert rollback_exchange_calls == []
        displaced_path = captured_displaced_path[0]

        # Staging directory MUST NOT be deleted by finally, and the displaced concurrent
        # replacement MUST survive completely intact at displaced_path with identical inode.
        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert displaced_path.is_relative_to(staging_dirs[0])
        if replacement_kind == "dir":
            assert displaced_path.is_dir()
            assert (displaced_path / "sentinel.txt").read_bytes() == b"concurrent-forward-dir"
        elif replacement_kind == "file":
            assert displaced_path.is_file()
            assert displaced_path.read_bytes() == b"concurrent-forward-file"
        else:
            assert displaced_path.is_symlink()
            assert os.readlink(displaced_path) == "unrelated-forward-target"
        cur_st = os.lstat(displaced_path)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == displaced_identity[0]

        # Manifest backup is also preserved and live manifest was never mutated.
        manifest_backup = staging_dirs[0] / "backup" / "manifest.json"
        assert manifest_backup.is_file()
        assert manifest_backup.read_bytes() == prior_manifest_bytes
        assert manifest_path.read_bytes() == prior_manifest_bytes

        # FabricError and error log MUST name the preserved displaced path and manifest backup.
        err_text = str(exc_info.value)
        assert str(displaced_path) in err_text
        assert str(manifest_backup) in err_text
        assert str(dest_blob_dir) in err_text
        assert str(displaced_path) in caplog.text

    @pytest.mark.parametrize("replacement_kind", ["dir", "file"])
    def test_forward_fallback_replace_preserves_concurrent_replacement_displaced_into_backup(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        replacement_kind: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"forward_fallback_race_{replacement_kind}.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        dest_blob_dir = store.blobs_dir / aid

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)
        real_replace = os.replace
        real_noreplace = fabric_artifacts._try_rename_noreplace
        displaced_identity: list[tuple[int, int]] = []
        captured_backup_path: list[Path] = []
        staged_publish_attempted = False

        def race_before_fallback_backup(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]
        ) -> None:
            nonlocal staged_publish_attempted
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if src_path == dest_blob_dir and dst_path.parent.name == "backup":
                captured_backup_path.append(dst_path)
                real_replace(dest_blob_dir, tmp_path / "orig-blob-moved-by-other-writer")
                if replacement_kind == "dir":
                    dest_blob_dir.mkdir(exist_ok=False)
                    (dest_blob_dir / "sentinel.txt").write_bytes(b"concurrent-fallback-forward-dir")
                else:
                    dest_blob_dir.write_bytes(b"concurrent-fallback-forward-file")
                st = os.lstat(dest_blob_dir)
                displaced_identity.append((int(st.st_dev), int(st.st_ino)))
            if dst_path == dest_blob_dir and src_path.parent.name.startswith(".staging-"):
                staged_publish_attempted = True
            real_replace(src_p, dst_p)

        def spy_noreplace_publish(src_p: Path, dst_p: Path) -> bool | None:
            nonlocal staged_publish_attempted
            if (
                dst_p == dest_blob_dir
                and src_p.name == "blob"
                and src_p.parent.name.startswith(".staging-")
            ):
                staged_publish_attempted = True
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(os, "replace", race_before_fallback_backup)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", spy_noreplace_publish)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        assert staged_publish_attempted is False
        assert not os.path.lexists(dest_blob_dir)
        assert len(captured_backup_path) == 1
        assert len(displaced_identity) == 1
        displaced_backup = captured_backup_path[0]

        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert displaced_backup.is_relative_to(staging_dirs[0])
        if replacement_kind == "dir":
            assert displaced_backup.is_dir()
            assert (displaced_backup / "sentinel.txt").read_bytes() == (
                b"concurrent-fallback-forward-dir"
            )
        else:
            assert displaced_backup.is_file()
            assert displaced_backup.read_bytes() == b"concurrent-fallback-forward-file"
        cur_st = os.lstat(displaced_backup)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == displaced_identity[0]

        manifest_backup = staging_dirs[0] / "backup" / "manifest.json"
        assert manifest_backup.is_file()
        assert manifest_backup.read_bytes() == prior_manifest_bytes
        assert manifest_path.read_bytes() == prior_manifest_bytes

        err_text = str(exc_info.value)
        assert str(displaced_backup) in err_text
        assert str(manifest_backup) in err_text
        assert str(dest_blob_dir) in err_text
        assert str(displaced_backup) in caplog.text

    @pytest.mark.parametrize("replacement_kind", ["dir", "file"])
    @pytest.mark.parametrize(
        "restore_slot_occupied", [False, True], ids=["slot_vacant", "slot_occupied"]
    )
    def test_rollback_fallback_preserves_concurrent_replacement_when_exchange_returns_false(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        replacement_kind: str,
        restore_slot_occupied: bool,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"rollback_fallback_race_{replacement_kind}.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        dest_blob_dir = store.blobs_dir / aid

        real_exchange = fabric_artifacts.try_atomic_dir_exchange
        real_remove = fabric_artifacts._remove_path_strict
        real_noreplace = fabric_artifacts._try_rename_noreplace
        displaced_identity: list[tuple[int, int]] = []
        captured_active_backup: list[Path] = []
        removed_paths: list[Path] = []
        swap_counter = 0

        def _do_exchange(path_a: Path, path_b: Path) -> bool:
            nonlocal swap_counter
            if real_exchange(path_a, path_b):
                return True
            swap_counter += 1
            tmp_swap = path_a.parent / f".test-swap-{swap_counter}"
            os.replace(path_a, tmp_swap)
            os.replace(path_b, path_a)
            os.replace(tmp_swap, path_b)
            return True

        def fail_rollback_exchange_after_concurrent_replace(src_dir: Path, dst_dir: Path) -> bool:
            if src_dir.parent.name == "backup" and dst_dir == dest_blob_dir:
                captured_active_backup.append(src_dir)
                # Simulate a concurrent writer replacing dest_blob_dir right as
                # try_atomic_dir_exchange fails and falls back to non-exchange recovery.
                os.replace(dest_blob_dir, tmp_path / "staged-moved-aside")
                if replacement_kind == "dir":
                    dest_blob_dir.mkdir(exist_ok=False)
                    (dest_blob_dir / "sentinel.txt").write_bytes(b"concurrent-fallback-dir")
                else:
                    dest_blob_dir.write_bytes(b"concurrent-fallback-file")
                st = os.lstat(dest_blob_dir)
                displaced_identity.append((int(st.st_dev), int(st.st_ino)))
                return False
            return _do_exchange(src_dir, dst_dir)

        def spy_remove(path: Path) -> None:
            removed_paths.append(path)
            real_remove(path)

        def maybe_occupy_before_restore(src_p: Path, dst_p: Path) -> bool | None:
            if (
                restore_slot_occupied
                and dst_p == dest_blob_dir
                and src_p.name.startswith("rollback-displaced-")
            ):
                # Simulate another concurrent writer occupying dest_blob_dir before
                # the isolated entry can be moved back.
                dest_blob_dir.mkdir(exist_ok=False)
                (dest_blob_dir / "third_writer.txt").write_bytes(b"third-concurrent-writer")
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(
            fabric_artifacts,
            "try_atomic_dir_exchange",
            fail_rollback_exchange_after_concurrent_replace,
        )
        monkeypatch.setattr(fabric_artifacts, "_remove_path_strict", spy_remove)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", maybe_occupy_before_restore)

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest publish failure")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        assert dest_blob_dir not in removed_paths
        assert len(captured_active_backup) == 1
        assert len(displaced_identity) == 1
        active_blob_backup = captured_active_backup[0]

        # Staging directory MUST remain preserved and active_blob_backup MUST survive intact.
        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert active_blob_backup.is_relative_to(staging_dirs[0])
        assert active_blob_backup.is_dir()
        assert (active_blob_backup / "payload").read_bytes() == b"prior-gen-blob"
        assert manifest_path.read_bytes() == prior_manifest_bytes

        err_text = str(exc_info.value)
        assert str(active_blob_backup) in err_text
        assert str(dest_blob_dir) in err_text
        assert str(active_blob_backup) in caplog.text

        if not restore_slot_occupied:
            # Unrelated replacement was safely restored back to dest_blob_dir (or preserved).
            if os.path.lexists(dest_blob_dir):
                surviving_path = dest_blob_dir
            else:
                displaced_entries = [
                    p for p in staging_dirs[0].iterdir() if p.name.startswith("rollback-displaced-")
                ]
                assert len(displaced_entries) == 1
                surviving_path = displaced_entries[0]
                assert str(surviving_path) in err_text
            if replacement_kind == "dir":
                assert surviving_path.is_dir()
                assert (surviving_path / "sentinel.txt").read_bytes() == b"concurrent-fallback-dir"
            else:
                assert surviving_path.is_file()
                assert surviving_path.read_bytes() == b"concurrent-fallback-file"
            cur_st = os.lstat(surviving_path)
            assert (int(cur_st.st_dev), int(cur_st.st_ino)) == displaced_identity[0]
        else:
            # Third writer at dest_blob_dir was NOT overwritten, AND displaced entry
            # survived intact in staging and is named in FabricError & error log.
            assert dest_blob_dir.is_dir()
            assert (dest_blob_dir / "third_writer.txt").read_bytes() == b"third-concurrent-writer"
            displaced_entries = [
                p for p in staging_dirs[0].iterdir() if p.name.startswith("rollback-displaced-")
            ]
            assert len(displaced_entries) == 1
            displaced_live = displaced_entries[0]
            if replacement_kind == "dir":
                assert displaced_live.is_dir()
                assert (displaced_live / "sentinel.txt").read_bytes() == b"concurrent-fallback-dir"
            else:
                assert displaced_live.is_file()
                assert displaced_live.read_bytes() == b"concurrent-fallback-file"
            cur_st = os.lstat(displaced_live)
            assert (int(cur_st.st_dev), int(cur_st.st_ino)) == displaced_identity[0]
            assert str(displaced_live) in err_text
            assert str(displaced_live) in caplog.text

    def test_rollback_fallback_preserves_backup_if_concurrent_entry_appears_before_restore(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "restore_race.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        dest_blob_dir = store.blobs_dir / aid

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest publish failure")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)

        real_noreplace = fabric_artifacts._try_rename_noreplace

        def spawn_concurrent_dir_before_backup_restore(src_p: Path, dst_p: Path) -> bool | None:
            if dst_p == dest_blob_dir and src_p.parent.name == "backup":
                dest_blob_dir.mkdir(exist_ok=False)
                (dest_blob_dir / "late_writer.txt").write_bytes(b"late-concurrent-writer")
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(
            fabric_artifacts, "_try_rename_noreplace", spawn_concurrent_dir_before_backup_restore
        )

        with pytest.raises(FabricError) as exc_info:
            store.put(src)

        assert dest_blob_dir.is_dir()
        assert (dest_blob_dir / "late_writer.txt").read_bytes() == b"late-concurrent-writer"
        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        preserved_backup = staging_dirs[0] / "backup" / "blob"
        assert preserved_backup.is_dir()
        assert (preserved_backup / "payload").read_bytes() == b"prior-gen-blob"
        assert manifest_path.read_bytes() == prior_manifest_bytes
        assert str(preserved_backup) in str(exc_info.value)

    @pytest.mark.parametrize("prior_kind", ["dir", "file"])
    @pytest.mark.parametrize(
        "concurrent_file", [False, True], ids=["slot_vacant", "concurrent_file"]
    )
    def test_rollback_fallback_noreplace_unavailable_preserves_backup_without_os_replace(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        prior_kind: str,
        concurrent_file: bool,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"noreplace_unavail_{prior_kind}.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)

        if prior_kind == "dir":
            original = store.put(src)
            aid = original.artifact_id
            payload = store.payload_path(aid)
            payload.write_bytes(b"prior-dir-blob")
            dest_blob_dir = store.blobs_dir / aid
            manifest_path = store.manifests_dir / f"{aid}.json"
            prior_manifest_bytes = manifest_path.read_bytes()
        else:
            expected = fingerprint_artifact(src)
            aid = expected.artifact_id
            store._ensure_layout()
            dest_blob_dir = store.blobs_dir / aid
            dest_blob_dir.write_bytes(b"prior-file-blob")
            manifest_path = store.manifests_dir / f"{aid}.json"
            prior_manifest_bytes = b'{"prior": true}'
            manifest_path.write_bytes(prior_manifest_bytes)

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest publish failure")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)

        real_replace = os.replace
        real_noreplace = fabric_artifacts._try_rename_noreplace
        restore_replace_calls: list[tuple[Path, Path]] = []

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if dst_path == dest_blob_dir and src_path.parent.name == "backup":
                restore_replace_calls.append((src_path, dst_path))
            real_replace(src_p, dst_p)

        def noreplace_unavailable(src_p: Path, dst_p: Path) -> bool | None:
            if dst_p == dest_blob_dir and src_p.parent.name == "backup":
                if concurrent_file:
                    dest_blob_dir.write_bytes(b"concurrent-writer-file")
                return None
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(os, "replace", spy_replace)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", noreplace_unavailable)

        with pytest.raises(FabricError) as exc_info:
            store.put(src)

        assert restore_replace_calls == []
        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        preserved_backup = staging_dirs[0] / "backup" / "blob"
        if prior_kind == "dir":
            assert preserved_backup.is_dir()
            assert (preserved_backup / "payload").read_bytes() == b"prior-dir-blob"
        else:
            assert preserved_backup.is_file()
            assert preserved_backup.read_bytes() == b"prior-file-blob"
        if concurrent_file:
            assert dest_blob_dir.is_file()
            assert dest_blob_dir.read_bytes() == b"concurrent-writer-file"
        else:
            assert not os.path.lexists(dest_blob_dir)
        assert manifest_path.read_bytes() == prior_manifest_bytes
        err_text = str(exc_info.value)
        assert "RENAME_NOREPLACE" in err_text
        assert str(preserved_backup) in err_text

    def test_rollback_unrelated_isolated_blob_noreplace_unavailable_preserves_both_paths(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "unrelated_noreplace_none.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        dest_blob_dir = store.blobs_dir / aid

        real_exchange = fabric_artifacts.try_atomic_dir_exchange
        displaced_identity: list[tuple[int, int]] = []
        swap_counter = 0

        def _do_exchange(path_a: Path, path_b: Path) -> bool:
            nonlocal swap_counter
            if real_exchange(path_a, path_b):
                return True
            swap_counter += 1
            tmp_swap = path_a.parent / f".test-swap-{swap_counter}"
            os.replace(path_a, tmp_swap)
            os.replace(path_b, path_a)
            os.replace(tmp_swap, path_b)
            return True

        def fail_rollback_exchange_after_unrelated_file(src_dir: Path, dst_dir: Path) -> bool:
            if src_dir.parent.name == "backup" and dst_dir == dest_blob_dir:
                os.replace(dest_blob_dir, tmp_path / "staged-moved-aside")
                dest_blob_dir.write_bytes(b"unrelated-concurrent-file")
                st = os.lstat(dest_blob_dir)
                displaced_identity.append((int(st.st_dev), int(st.st_ino)))
                return False
            return _do_exchange(src_dir, dst_dir)

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest publish failure")

        real_replace = os.replace
        restore_replace_calls: list[tuple[Path, Path]] = []

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if dst_path == dest_blob_dir and src_path.name.startswith("rollback-displaced-"):
                restore_replace_calls.append((src_path, dst_path))
            real_replace(src_p, dst_p)

        monkeypatch.setattr(
            fabric_artifacts,
            "try_atomic_dir_exchange",
            fail_rollback_exchange_after_unrelated_file,
        )
        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", lambda _a, _b: None)
        monkeypatch.setattr(os, "replace", spy_replace)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        assert restore_replace_calls == []
        assert len(displaced_identity) == 1
        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        preserved_backup = staging_dirs[0] / "backup" / "blob"
        displaced_entries = [
            p for p in staging_dirs[0].iterdir() if p.name.startswith("rollback-displaced-")
        ]
        assert len(displaced_entries) == 1
        displaced_live = displaced_entries[0]

        assert preserved_backup.is_dir()
        assert (preserved_backup / "payload").read_bytes() == b"prior-gen-blob"
        assert displaced_live.is_file()
        assert displaced_live.read_bytes() == b"unrelated-concurrent-file"
        cur_st = os.lstat(displaced_live)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == displaced_identity[0]

        err_text = str(exc_info.value)
        assert "RENAME_NOREPLACE" in err_text
        assert str(preserved_backup) in err_text
        assert str(displaced_live) in err_text
        assert str(displaced_live) in caplog.text

    def test_rollback_fresh_blob_keyboard_interrupt_after_rename_preserves_displaced_entry(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fresh_interrupt_displaced.bin"
        src.write_bytes(b"fresh-payload")
        expected = fingerprint_artifact(src)
        dest_blob_dir = store.blobs_dir / expected.artifact_id

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest publish failure")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)

        real_rename = os.rename
        captured_displaced: list[Path] = []
        unrelated_identity: list[tuple[int, int]] = []

        def interrupt_right_after_fresh_isolate(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]
        ) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if src_path == dest_blob_dir and dst_path.name.startswith("rollback-displaced-"):
                # Swap dest_blob_dir with an unrelated directory right before isolate rename,
                # then inject KeyboardInterrupt immediately after os.rename succeeds.
                os.replace(dest_blob_dir, tmp_path / "staged-blob-moved-aside")
                dest_blob_dir.mkdir(exist_ok=False)
                (dest_blob_dir / "precious.txt").write_bytes(b"unrelated-fresh-entry")
                st = os.lstat(dest_blob_dir)
                unrelated_identity.append((int(st.st_dev), int(st.st_ino)))
                captured_displaced.append(dst_path)
                real_rename(src_p, dst_p)
                raise KeyboardInterrupt
            real_rename(src_p, dst_p)

        monkeypatch.setattr(os, "rename", interrupt_right_after_fresh_isolate)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(KeyboardInterrupt),
        ):
            store.put(src)

        assert len(captured_displaced) == 1
        assert len(unrelated_identity) == 1
        displaced_live = captured_displaced[0]

        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert displaced_live.is_relative_to(staging_dirs[0])
        assert displaced_live.is_dir()
        assert (displaced_live / "precious.txt").read_bytes() == b"unrelated-fresh-entry"
        cur_st = os.lstat(displaced_live)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == unrelated_identity[0]
        assert str(displaced_live) in caplog.text

    @pytest.mark.parametrize("mode", ["fresh", "fallback"])
    @pytest.mark.parametrize("noreplace_mode", ["collision", "unsupported_none"])
    def test_forward_publication_rejects_concurrent_empty_dir_without_overwriting(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
        noreplace_mode: str,
    ) -> None:
        # Isolate publication and its capability probe from the host filesystem.
        def noreplace(src: Path, dst: Path) -> bool:
            if os.path.lexists(dst):
                return False
            os.rename(src, dst)
            return True

        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", noreplace)
        store = self._make_store(tmp_path)
        src = tmp_path / f"concurrent_empty_dir_{mode}_{noreplace_mode}.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)

        if mode == "fallback":
            original = store.put(src)
            aid = original.artifact_id
            payload = store.payload_path(aid)
            payload.write_bytes(b"prior-gen-blob")
            manifest_path = store.manifests_dir / f"{aid}.json"
            prior_manifest_bytes = manifest_path.read_bytes()
            monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)
        else:
            expected = fingerprint_artifact(src)
            aid = expected.artifact_id
            manifest_path = store.manifests_dir / f"{aid}.json"
            prior_manifest_bytes = None

        dest_blob_dir = store.blobs_dir / aid
        real_noreplace = fabric_artifacts._try_rename_noreplace
        real_replace = os.replace
        concurrent_dir_identity: list[tuple[int, int]] = []
        noreplace_results: list[bool | None] = []
        publish_replace_calls: list[tuple[Path, Path]] = []

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if (
                dst_path == dest_blob_dir
                and src_path.name == "blob"
                and src_path.parent.name.startswith(".staging-")
            ):
                publish_replace_calls.append((src_path, dst_path))
            real_replace(src_p, dst_p)

        def spawn_empty_dir_before_publish(src_p: Path, dst_p: Path) -> bool | None:
            if (
                dst_p == dest_blob_dir
                and src_p.name == "blob"
                and src_p.parent.name.startswith(".staging-")
            ):
                dest_blob_dir.mkdir(exist_ok=False)
                st = os.lstat(dest_blob_dir)
                concurrent_dir_identity.append((int(st.st_dev), int(st.st_ino)))
                if noreplace_mode == "unsupported_none":
                    noreplace_results.append(None)
                    return None
                res = real_noreplace(src_p, dst_p)
                noreplace_results.append(res)
                return res
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(os, "replace", spy_replace)
        monkeypatch.setattr(
            fabric_artifacts, "_try_rename_noreplace", spawn_empty_dir_before_publish
        )

        expected_match = (
            "RENAME_NOREPLACE"
            if noreplace_mode == "unsupported_none"
            else "Concurrent artifact blob creation conflict"
        )
        with pytest.raises(FabricError, match=expected_match) as exc_info:
            store.put(src)

        assert publish_replace_calls == []
        assert len(concurrent_dir_identity) == 1
        assert len(noreplace_results) == 1
        if noreplace_mode == "collision":
            assert noreplace_results[0] is False
        elif noreplace_mode == "unsupported_none":
            assert noreplace_results[0] is None

        # Concurrent empty directory MUST survive untouched with identical inode.
        assert dest_blob_dir.is_dir()
        assert list(dest_blob_dir.iterdir()) == []
        cur_st = os.lstat(dest_blob_dir)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == concurrent_dir_identity[0]

        if mode == "fresh":
            assert not manifest_path.exists()
            assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []
            if noreplace_mode == "unsupported_none":
                assert exc_info.value.hint is not None
                assert "RENAME_NOREPLACE" in exc_info.value.hint
        else:
            assert prior_manifest_bytes is not None
            assert manifest_path.read_bytes() == prior_manifest_bytes
            staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
            assert len(staging_dirs) == 1
            preserved_backup = staging_dirs[0] / "backup" / "blob"
            assert preserved_backup.is_dir()
            assert (preserved_backup / "payload").read_bytes() == b"prior-gen-blob"
            assert str(preserved_backup) in str(exc_info.value)

    @pytest.mark.parametrize("mode", ["fresh", "fallback"])
    def test_forward_publication_fails_closed_when_noreplace_unavailable_and_slot_vacant(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"noreplace_none_vacant_{mode}.bin"
        src.write_bytes(b"vacant-slot-payload")
        os.chmod(src, 0o644)

        if mode == "fallback":
            original = store.put(src)
            aid = original.artifact_id
            store.payload_path(aid).write_bytes(b"tampered-prior")
            manifest_path = store.manifests_dir / f"{aid}.json"
            prior_manifest_bytes = manifest_path.read_bytes()
            monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)
        else:
            expected = fingerprint_artifact(src)
            aid = expected.artifact_id
            manifest_path = store.manifests_dir / f"{aid}.json"
            prior_manifest_bytes = None

        dest_blob_dir = store.blobs_dir / aid
        real_replace = os.replace
        blob_dest_replace_calls: list[tuple[Path, Path]] = []

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if src_path == dest_blob_dir or dst_path == dest_blob_dir:
                blob_dest_replace_calls.append((src_path, dst_path))
            real_replace(src_p, dst_p)

        monkeypatch.setattr(os, "replace", spy_replace)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", lambda _a, _b: None)

        with pytest.raises(FabricError, match="RENAME_NOREPLACE") as exc_info:
            store.put(src)

        assert blob_dest_replace_calls == []
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []
        assert exc_info.value.hint is not None
        assert "RENAME_NOREPLACE" in exc_info.value.hint
        if mode == "fresh":
            assert not os.path.lexists(dest_blob_dir)
            assert not os.path.lexists(manifest_path)
        else:
            # Pre-check fails closed BEFORE moving the live blob directory, so the
            # existing live blob and manifest remain completely untouched on disk.
            assert prior_manifest_bytes is not None
            assert dest_blob_dir.is_dir()
            assert (dest_blob_dir / "payload").read_bytes() == b"tampered-prior"
            assert manifest_path.read_bytes() == prior_manifest_bytes

    def test_rollback_fresh_blob_cleanup_oserror_preserves_and_reports_displaced_live(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fresh_cleanup_oserror.bin"
        src.write_bytes(b"fresh-cleanup-fail-payload")
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src)
        aid = expected.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest publish failure")

        real_remove = fabric_artifacts._remove_path_strict
        failed_paths: list[Path] = []

        def fail_displaced_remove(path: Path) -> None:
            if path.name.startswith("rollback-displaced-") and path.parent.name.startswith(
                ".staging-"
            ):
                failed_paths.append(path)
                raise OSError("simulated fresh displaced cleanup failure")
            real_remove(path)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)
        monkeypatch.setattr(fabric_artifacts, "_remove_path_strict", fail_displaced_remove)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        assert len(failed_paths) == 1
        displaced_live = failed_paths[0]
        assert not os.path.lexists(dest_blob_dir)
        assert not os.path.lexists(manifest_path)

        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert displaced_live.is_relative_to(staging_dirs[0])
        assert displaced_live.is_dir()
        assert (displaced_live / "payload").read_bytes() == b"fresh-cleanup-fail-payload"

        err_text = str(exc_info.value)
        assert "simulated manifest publish failure" in err_text
        assert "simulated fresh displaced cleanup failure" in err_text
        assert str(displaced_live) in err_text
        assert str(displaced_live) in caplog.text

    def test_rollback_blob_fallback_cleanup_oserror_preserves_and_reports_displaced_live(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fallback_cleanup_oserror.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest publish failure")

        real_remove = fabric_artifacts._remove_path_strict
        failed_paths: list[Path] = []

        def fail_displaced_remove(path: Path) -> None:
            if path.name.startswith("rollback-displaced-") and path.parent.name.startswith(
                ".staging-"
            ):
                failed_paths.append(path)
                raise OSError("simulated fallback displaced cleanup failure")
            real_remove(path)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)
        monkeypatch.setattr(fabric_artifacts, "_remove_path_strict", fail_displaced_remove)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        assert len(failed_paths) == 1
        displaced_live = failed_paths[0]
        # Prior live blob and manifest MUST still be restored despite displaced cleanup failure.
        assert payload.read_bytes() == b"prior-gen-blob"
        assert manifest_path.read_bytes() == prior_manifest_bytes

        # Staging directory and displaced_live MUST remain preserved on disk and reported.
        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert displaced_live.is_relative_to(staging_dirs[0])
        assert displaced_live.is_dir()
        assert (displaced_live / "payload").read_bytes() == b"new-clean-payload"

        err_text = str(exc_info.value)
        assert "simulated manifest publish failure" in err_text
        assert "simulated fallback displaced cleanup failure" in err_text
        assert str(displaced_live) in err_text
        assert str(displaced_live) in caplog.text

    def test_post_publication_missing_manifest_raises_and_recovers(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Case 1: Fresh put where destination manifest disappears immediately after publication
        # MUST raise FabricError (not return manifest) and clean up the freshly published blob.
        store_fresh = self._make_store(tmp_path / "fresh_missing")
        src_fresh = tmp_path / "fresh_missing.bin"
        src_fresh.write_bytes(b"fresh-missing-manifest")
        expected_fresh = fingerprint_artifact(src_fresh)
        fresh_manifest_path = store_fresh.manifests_dir / f"{expected_fresh.artifact_id}.json"

        real_publish = ArtifactStore._publish_staged_manifest

        def publish_then_delete_manifest(
            store_self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            real_publish(store_self, staged, dest, had_existing_manifest=had_existing_manifest)
            dest.unlink()

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_delete_manifest)
        with pytest.raises(FabricError, match="Post-publication artifact verification failed"):
            store_fresh.put(src_fresh)

        assert not fresh_manifest_path.exists()
        assert not (store_fresh.blobs_dir / expected_fresh.artifact_id).exists()
        assert [p for p in store_fresh.root.iterdir() if p.name.startswith(".staging-")] == []

        # Case 2: Existing-generation replacement where manifest disappears after publication
        # MUST raise FabricError and restore prior blob + manifest cleanly.
        monkeypatch.undo()
        store_existing = self._make_store(tmp_path / "existing_missing")
        src_existing = tmp_path / "existing_missing.bin"
        src_existing.write_bytes(b"new-verified-payload")
        os.chmod(src_existing, 0o644)
        orig = store_existing.put(src_existing)
        aid = orig.artifact_id
        payload = store_existing.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store_existing.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_delete_manifest)
        with pytest.raises(FabricError, match="Post-publication artifact verification failed"):
            store_existing.put(src_existing)

        assert payload.read_bytes() == b"prior-gen-blob"
        assert manifest_path.read_bytes() == prior_manifest_bytes
        assert [p for p in store_existing.root.iterdir() if p.name.startswith(".staging-")] == []

        # Case 3: Existing-generation replacement where manifest disappears AND an unrelated
        # blob directory appears -> MUST raise FabricError naming preserved backup, leave
        # unrelated blob directory untouched, and preserve backup on disk.
        monkeypatch.undo()
        store_conflict = self._make_store(tmp_path / "existing_missing_conflict")
        src_conflict = tmp_path / "existing_missing_conflict.bin"
        src_conflict.write_bytes(b"new-conflict-payload")
        os.chmod(src_conflict, 0o644)
        orig_c = store_conflict.put(src_conflict)
        aid_c = orig_c.artifact_id
        payload_c = store_conflict.payload_path(aid_c)
        payload_c.write_bytes(b"prior-precious-blob")
        manifest_c = store_conflict.manifests_dir / f"{aid_c}.json"
        prior_manifest_c = manifest_c.read_bytes()
        dest_blob_c = store_conflict.blobs_dir / aid_c

        def publish_delete_manifest_and_replace_blob(
            store_self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            real_publish(store_self, staged, dest, had_existing_manifest=had_existing_manifest)
            dest.unlink()
            os.replace(dest_blob_c, tmp_path / "staged-aside-blob")
            dest_blob_c.mkdir(exist_ok=False)
            (dest_blob_c / "keep.txt").write_bytes(b"unrelated-dir-must-survive")

        monkeypatch.setattr(
            ArtifactStore,
            "_publish_staged_manifest",
            publish_delete_manifest_and_replace_blob,
        )
        with pytest.raises(FabricError) as exc_info:
            store_conflict.put(src_conflict)

        staging_dirs = [p for p in store_conflict.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        preserved_blob = staging_dirs[0] / "backup" / "blob"
        assert preserved_blob.is_dir()
        assert (preserved_blob / "payload").read_bytes() == b"prior-precious-blob"
        assert dest_blob_c.is_dir()
        assert (dest_blob_c / "keep.txt").read_bytes() == b"unrelated-dir-must-survive"
        assert manifest_c.read_bytes() == prior_manifest_c
        err_text = str(exc_info.value)
        assert "Post-publication artifact verification failed" in err_text
        assert str(preserved_blob) in err_text

    def test_rollback_fresh_put_both_manifest_unlink_and_blob_isolate_permission_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fresh_both_rollback_fail.bin"
        src.write_bytes(b"fresh-both-rollback-fail-payload")
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src)
        aid = expected.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"

        real_publish = ArtifactStore._publish_staged_manifest
        real_rename = os.rename

        def publish_then_fail(
            store_self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            real_publish(store_self, staged, dest, had_existing_manifest=had_existing_manifest)
            raise FabricError("simulated post-publication verification failure")

        def fail_isolate_renames(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]
        ) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if src_path == manifest_path and dst_path.name == "displaced-manifest.json":
                raise PermissionError(
                    errno.EACCES, "simulated manifest unlink denied", str(src_path)
                )
            if src_path == dest_blob_dir and dst_path.name.startswith("rollback-displaced-"):
                raise PermissionError(errno.EACCES, "simulated blob isolate denied", str(src_path))
            real_rename(src_p, dst_p)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_fail)
        monkeypatch.setattr(os, "rename", fail_isolate_renames)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert os.path.lexists(manifest_path)
        assert dest_blob_dir.is_dir()
        assert store.verify(aid) is True

        err_text = str(exc_info.value)
        assert "simulated post-publication verification failure" in err_text
        assert "manifest rollback cleanup failed" in err_text
        assert str(manifest_path) in err_text
        assert "simulated manifest unlink denied" in err_text
        assert "blob rollback cleanup failed" in err_text
        assert str(dest_blob_dir) in err_text
        assert "simulated blob isolate denied" in err_text
        assert str(staging_dirs[0]) in err_text

        assert str(manifest_path) in caplog.text
        assert "simulated manifest unlink denied" in caplog.text
        assert str(dest_blob_dir) in caplog.text
        assert "simulated blob isolate denied" in caplog.text
        assert str(staging_dirs[0]) in caplog.text

    def test_rollback_fresh_put_only_blob_isolate_permission_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fresh_blob_only_rollback_fail.bin"
        src.write_bytes(b"fresh-blob-only-rollback-fail-payload")
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src)
        aid = expected.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"

        real_publish = ArtifactStore._publish_staged_manifest
        real_rename = os.rename

        def publish_then_fail(
            store_self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            real_publish(store_self, staged, dest, had_existing_manifest=had_existing_manifest)
            raise FabricError("simulated post-publication verification failure")

        def fail_blob_isolate_rename(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]
        ) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if src_path == dest_blob_dir and dst_path.name.startswith("rollback-displaced-"):
                raise PermissionError(errno.EACCES, "simulated blob isolate denied", str(src_path))
            real_rename(src_p, dst_p)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_fail)
        monkeypatch.setattr(os, "rename", fail_blob_isolate_rename)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert not os.path.lexists(manifest_path)
        assert dest_blob_dir.is_dir()

        err_text = str(exc_info.value)
        assert "simulated post-publication verification failure" in err_text
        assert "blob rollback cleanup failed" in err_text
        assert str(dest_blob_dir) in err_text
        assert "simulated blob isolate denied" in err_text
        assert "manifest rollback cleanup failed" not in err_text
        assert str(staging_dirs[0]) in err_text

        assert str(dest_blob_dir) in caplog.text
        assert "simulated blob isolate denied" in caplog.text
        assert str(staging_dirs[0]) in caplog.text

    def test_rollback_fresh_put_only_manifest_unlink_permission_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fresh_manifest_only_rollback_fail.bin"
        src.write_bytes(b"fresh-manifest-only-rollback-fail-payload")
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src)
        aid = expected.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"

        real_publish = ArtifactStore._publish_staged_manifest
        real_rename = os.rename

        def publish_then_fail(
            store_self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            real_publish(store_self, staged, dest, had_existing_manifest=had_existing_manifest)
            raise FabricError("simulated post-publication verification failure")

        def fail_manifest_isolate_rename(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]
        ) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if src_path == manifest_path and dst_path.name == "displaced-manifest.json":
                raise PermissionError(
                    errno.EACCES, "simulated manifest unlink denied", str(src_path)
                )
            real_rename(src_p, dst_p)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_fail)
        monkeypatch.setattr(os, "rename", fail_manifest_isolate_rename)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        assert os.path.lexists(manifest_path)
        assert not os.path.lexists(dest_blob_dir)

        err_text = str(exc_info.value)
        assert "simulated post-publication verification failure" in err_text
        assert "manifest rollback cleanup failed" in err_text
        assert str(manifest_path) in err_text
        assert "simulated manifest unlink denied" in err_text
        assert "blob rollback cleanup failed" not in err_text
        assert str(staging_dirs[0]) in err_text

        assert str(manifest_path) in caplog.text
        assert "simulated manifest unlink denied" in caplog.text
        assert str(staging_dirs[0]) in caplog.text

    @pytest.mark.parametrize("fail_target", ["manifest", "blob", "both"])
    def test_rollback_fresh_put_lstat_permission_error_fails_closed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        fail_target: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"fresh_lstat_fail_{fail_target}.bin"
        src.write_bytes(f"fresh-lstat-fail-{fail_target}".encode())
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src)
        aid = expected.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"

        real_publish = ArtifactStore._publish_staged_manifest
        real_lstat = os.lstat
        inject_lstat_error = False

        def publish_then_fail(
            store_self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            nonlocal inject_lstat_error
            real_publish(store_self, staged, dest, had_existing_manifest=had_existing_manifest)
            inject_lstat_error = True
            raise FabricError("simulated post-publication verification failure")

        def fail_lstat(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            *,
            dir_fd: int | None = None,
        ) -> os.stat_result:
            if inject_lstat_error and dir_fd is None and not isinstance(path, bytes):
                target = Path(path)
                if fail_target in ("manifest", "both") and target == manifest_path:
                    raise PermissionError(
                        errno.EACCES, "simulated manifest lstat denied", str(path)
                    )
                if fail_target in ("blob", "both") and target == dest_blob_dir:
                    raise PermissionError(errno.EACCES, "simulated blob lstat denied", str(path))
            if dir_fd is None:
                return real_lstat(path)
            return real_lstat(path, dir_fd=dir_fd)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_fail)
        monkeypatch.setattr(os, "lstat", fail_lstat)

        try:
            with (
                caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
                pytest.raises(FabricError) as exc_info,
            ):
                store.put(src)
        finally:
            inject_lstat_error = False

        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        err_text = str(exc_info.value)
        assert "simulated post-publication verification failure" in err_text
        assert str(staging_dirs[0]) in err_text
        assert str(staging_dirs[0]) in caplog.text

        if fail_target in ("manifest", "both"):
            assert os.path.lexists(manifest_path)
            assert "manifest rollback identity check failed" in err_text
            assert str(manifest_path) in err_text
            assert "simulated manifest lstat denied" in err_text
            assert str(manifest_path) in caplog.text
            assert "simulated manifest lstat denied" in caplog.text
        else:
            assert not os.path.lexists(manifest_path)
            assert "manifest rollback identity check failed" not in err_text

        if fail_target in ("blob", "both"):
            assert dest_blob_dir.is_dir()
            assert "blob rollback identity check failed" in err_text
            assert str(dest_blob_dir) in err_text
            assert "simulated blob lstat denied" in err_text
            assert str(dest_blob_dir) in caplog.text
            assert "simulated blob lstat denied" in caplog.text
        else:
            assert not os.path.lexists(dest_blob_dir)
            assert "blob rollback identity check failed" not in err_text

    @pytest.mark.parametrize("fail_target", ["manifest", "blob", "both"])
    def test_rollback_existing_put_lstat_permission_error_fails_closed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        fail_target: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"existing_lstat_fail_{fail_target}.bin"
        src.write_bytes(f"existing-lstat-fail-{fail_target}".encode())
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()
        dest_blob_dir = store.blobs_dir / aid

        real_publish = ArtifactStore._publish_staged_manifest
        real_lstat = os.lstat
        real_replace = os.replace
        real_rename = os.rename
        inject_lstat_error = False
        mutated_uninspectable: list[Path] = []

        def publish_then_fail(
            store_self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            nonlocal inject_lstat_error
            real_publish(store_self, staged, dest, had_existing_manifest=had_existing_manifest)
            inject_lstat_error = True
            raise FabricError("simulated post-publication verification failure")

        def fail_lstat(
            path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
            *,
            dir_fd: int | None = None,
        ) -> os.stat_result:
            if inject_lstat_error and dir_fd is None and not isinstance(path, bytes):
                target = Path(path)
                if fail_target in ("manifest", "both") and target == manifest_path:
                    raise PermissionError(
                        errno.EACCES, "simulated manifest lstat denied", str(path)
                    )
                if fail_target in ("blob", "both") and target == dest_blob_dir:
                    raise PermissionError(errno.EACCES, "simulated blob lstat denied", str(path))
            if dir_fd is None:
                return real_lstat(path)
            return real_lstat(path, dir_fd=dir_fd)

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            dst_path = Path(dst_p)
            if inject_lstat_error:
                if fail_target in ("manifest", "both") and dst_path == manifest_path:
                    mutated_uninspectable.append(dst_path)
                if fail_target in ("blob", "both") and dst_path == dest_blob_dir:
                    mutated_uninspectable.append(dst_path)
            real_replace(src_p, dst_p)

        def spy_rename(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            src_path = Path(src_p)
            dst_path = Path(dst_p)
            if (
                inject_lstat_error
                and fail_target in ("blob", "both")
                and (src_path == dest_blob_dir or dst_path == dest_blob_dir)
            ):
                mutated_uninspectable.append(dest_blob_dir)
            real_rename(src_p, dst_p)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_fail)
        monkeypatch.setattr(os, "lstat", fail_lstat)
        monkeypatch.setattr(os, "replace", spy_replace)
        monkeypatch.setattr(os, "rename", spy_rename)

        try:
            with (
                caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
                pytest.raises(FabricError) as exc_info,
            ):
                store.put(src)
        finally:
            inject_lstat_error = False

        assert mutated_uninspectable == []
        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        err_text = str(exc_info.value)
        assert "simulated post-publication verification failure" in err_text

        if fail_target in ("manifest", "both"):
            preserved_manifest_backup = staging_dirs[0] / "backup" / "manifest.json"
            assert preserved_manifest_backup.is_file()
            assert preserved_manifest_backup.read_bytes() == prior_manifest_bytes
            assert "manifest rollback identity check failed" in err_text
            assert str(manifest_path) in err_text
            assert str(preserved_manifest_backup) in err_text
            assert "simulated manifest lstat denied" in err_text
            assert str(preserved_manifest_backup) in caplog.text
        else:
            assert manifest_path.read_bytes() == prior_manifest_bytes
            assert "manifest rollback identity check failed" not in err_text

        if fail_target in ("blob", "both"):
            preserved_blob_backup = staging_dirs[0] / "backup" / "blob"
            assert preserved_blob_backup.is_dir()
            assert (preserved_blob_backup / "payload").read_bytes() == b"prior-gen-blob"
            assert "blob rollback identity check failed" in err_text
            assert str(dest_blob_dir) in err_text
            assert str(preserved_blob_backup) in err_text
            assert "simulated blob lstat denied" in err_text
            assert str(preserved_blob_backup) in caplog.text
        else:
            assert payload.read_bytes() == b"prior-gen-blob"
            assert "blob rollback identity check failed" not in err_text

    @pytest.mark.parametrize(
        "bad_id",
        [
            "../etc/passwd",
            "../../secret",
            "a" * 63,
            "a" * 65,
            "A" * 64,
            "g" * 64,
            ("a" * 64) + "\n",
            "",
            "0" * 32 + "/" + "0" * 31,
        ],
    )
    def test_invalid_artifact_id_traversal_rejected(self, tmp_path: Path, bad_id: str) -> None:
        store = self._make_store(tmp_path)
        with pytest.raises(FabricError, match="Invalid artifact_id"):
            store.payload_path(bad_id)
        with pytest.raises(FabricError, match="Invalid artifact_id"):
            store.get_manifest(bad_id)
        with pytest.raises(FabricError, match="Invalid artifact_id"):
            store.verify(bad_id)
        with pytest.raises(FabricError, match="Invalid artifact_id"):
            store.delete(bad_id)

    def test_verify_detects_corrupt_manifest_and_symlink_payload(self, tmp_path: Path) -> None:
        store = self._make_store(tmp_path)
        f = tmp_path / "item.bin"
        f.write_bytes(b"original-bytes")
        manifest = store.put(f)
        aid = manifest.artifact_id

        # Replace payload with a symlink pointing outside store -> verify returns False.
        outside = tmp_path / "outside.bin"
        outside.write_bytes(b"original-bytes")
        payload = store.payload_path(aid)
        payload.unlink()
        os.symlink(outside, payload)
        assert store.verify(aid) is False

        # Corrupt manifest JSON -> get_manifest raises FabricError, verify returns False.
        mpath = store.manifests_dir / f"{aid}.json"
        mpath.write_text("{not-valid-json", encoding="utf-8")
        with pytest.raises(FabricError, match="Corrupted artifact manifest"):
            store.get_manifest(aid)
        assert store.verify(aid) is False

        # Manifest with literal NaN rejected by strict_json_loads as a JSON parse error.
        valid_dict = manifest.to_dict()
        valid_dict["total_bytes"] = float("nan")
        mpath.write_text(json.dumps(valid_dict, allow_nan=True), encoding="utf-8")
        with pytest.raises(FabricError, match="Corrupted artifact manifest JSON"):
            store.get_manifest(aid)

    def test_darwin_renamex_np_noreplace_outcomes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        src = tmp_path / "src_dir"
        dst = tmp_path / "dst_dir"
        monkeypatch.setattr(fabric_artifacts.sys, "platform", "darwin")

        calls: list[tuple[bytes, bytes, int]] = []
        cdll_args: list[tuple[object, bool]] = []
        fake_errno = 0
        fake_rc = 0

        class _FakeRenamex:
            def __init__(self) -> None:
                self.argtypes: list[object] = []
                self.restype: object = None

            def __call__(self, src_b: bytes, dst_b: bytes, flags: int) -> int:
                calls.append((src_b, dst_b, flags))
                return fake_rc

        fake_lib = SimpleNamespace(renamex_np=_FakeRenamex())

        def fake_cdll(name: object, *, use_errno: bool = False) -> SimpleNamespace:
            cdll_args.append((name, use_errno))
            return fake_lib

        def fake_set_errno(val: int) -> None:
            nonlocal fake_errno
            fake_errno = val

        monkeypatch.setattr(ctypes, "CDLL", fake_cdll)
        monkeypatch.setattr(ctypes, "set_errno", fake_set_errno)
        monkeypatch.setattr(ctypes, "get_errno", lambda: fake_errno)

        # Success (rc == 0) -> True
        fake_rc = 0
        assert fabric_artifacts._try_rename_noreplace(src, dst) is True
        assert cdll_args[-1] == ("libSystem.B.dylib", True)
        assert calls[-1] == (os.fsencode(src), os.fsencode(dst), 0x00000004)

        # Conflict (EEXIST / ENOTEMPTY) -> False
        for conflict_err in (errno.EEXIST, errno.ENOTEMPTY):
            fake_rc = -1
            monkeypatch.setattr(ctypes, "get_errno", lambda e=conflict_err: e)
            assert fabric_artifacts._try_rename_noreplace(src, dst) is False

        # Unsupported filesystem / syscall (ENOTSUP, EOPNOTSUPP, EINVAL, ENOSYS) -> None
        for unsup_err in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS):
            fake_rc = -1
            monkeypatch.setattr(ctypes, "get_errno", lambda e=unsup_err: e)
            assert fabric_artifacts._try_rename_noreplace(src, dst) is None

        # Unexpected OS error (EACCES) -> re-raised as OSError
        fake_rc = -1
        monkeypatch.setattr(ctypes, "get_errno", lambda: errno.EACCES)
        with pytest.raises(PermissionError) as exc_info:
            fabric_artifacts._try_rename_noreplace(src, dst)
        assert exc_info.value.errno == errno.EACCES

        # Missing library -> fail closed with None
        def missing_cdll(_name: object, *, use_errno: bool = False) -> SimpleNamespace:
            raise OSError("libSystem.B.dylib not found")

        monkeypatch.setattr(ctypes, "CDLL", missing_cdll)
        assert fabric_artifacts._try_rename_noreplace(src, dst) is None

    def test_oversized_staged_manifest_rejected_before_publication(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Case 1: Fresh put rejected before mutating live blobs or manifests.
        store_fresh = self._make_store(tmp_path / "fresh")
        src = tmp_path / "oversized.bin"
        src.write_bytes(b"oversized-manifest-payload")
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src)

        monkeypatch.setattr(fabric_artifacts, "_MAX_MANIFEST_JSON_BYTES", 32)
        with pytest.raises(FabricError, match="exceeds maximum size"):
            store_fresh.put(src)

        assert not os.path.lexists(store_fresh.blobs_dir / expected.artifact_id)
        assert not os.path.lexists(store_fresh.manifests_dir / f"{expected.artifact_id}.json")
        assert [p for p in store_fresh.root.iterdir() if p.name.startswith(".staging-")] == []

        # Case 2: Repair of existing artifact rejected BEFORE mutating live blob or manifest.
        monkeypatch.undo()
        store_existing = self._make_store(tmp_path / "existing")
        original = store_existing.put(src)
        aid = original.artifact_id
        payload = store_existing.payload_path(aid)
        payload.write_bytes(b"prior-tampered-blob")
        dest_blob_dir = store_existing.blobs_dir / aid
        manifest_path = store_existing.manifests_dir / f"{aid}.json"
        orig_blob_st = os.lstat(dest_blob_dir)
        orig_manifest_st = os.lstat(manifest_path)
        orig_manifest_bytes = manifest_path.read_bytes()

        monkeypatch.setattr(fabric_artifacts, "_MAX_MANIFEST_JSON_BYTES", 32)
        with pytest.raises(FabricError, match="exceeds maximum size"):
            store_existing.put(src)

        cur_blob_st = os.lstat(dest_blob_dir)
        cur_manifest_st = os.lstat(manifest_path)
        assert (cur_blob_st.st_dev, cur_blob_st.st_ino) == (
            orig_blob_st.st_dev,
            orig_blob_st.st_ino,
        )
        assert payload.read_bytes() == b"prior-tampered-blob"
        assert (cur_manifest_st.st_dev, cur_manifest_st.st_ino) == (
            orig_manifest_st.st_dev,
            orig_manifest_st.st_ino,
        )
        assert manifest_path.read_bytes() == orig_manifest_bytes
        assert [p for p in store_existing.root.iterdir() if p.name.startswith(".staging-")] == []

    def test_fallback_probes_noreplace_before_moving_existing_live_blob(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fallback_probe.bin"
        src.write_bytes(b"clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"existing-live-blob")
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"
        orig_blob_st = os.lstat(dest_blob_dir)
        orig_manifest_bytes = manifest_path.read_bytes()

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _a, _b: False)
        probe_calls: list[tuple[Path, Path]] = []
        live_replace_calls: list[tuple[Path, Path]] = []
        real_replace = os.replace

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            s_path = Path(src_p)
            d_path = Path(dst_p)
            if s_path == dest_blob_dir or d_path == dest_blob_dir:
                live_replace_calls.append((s_path, d_path))
            real_replace(src_p, dst_p)

        def fail_noreplace_probe(src_p: Path, dst_p: Path) -> bool | None:
            probe_calls.append((src_p, dst_p))
            return None

        monkeypatch.setattr(os, "replace", spy_replace)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", fail_noreplace_probe)

        with pytest.raises(FabricError, match="RENAME_NOREPLACE"):
            store.put(src)

        assert len(probe_calls) == 1
        assert probe_calls[0][0].name.startswith(".noreplace-probe-src-")
        assert live_replace_calls == []
        cur_blob_st = os.lstat(dest_blob_dir)
        assert (cur_blob_st.st_dev, cur_blob_st.st_ino) == (
            orig_blob_st.st_dev,
            orig_blob_st.st_ino,
        )
        assert payload.read_bytes() == b"existing-live-blob"
        assert manifest_path.read_bytes() == orig_manifest_bytes
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    @pytest.mark.parametrize("failure_mode", ["conflict_eexist", "unsupported_none"])
    def test_fresh_manifest_uses_noreplace_and_does_not_clobber_concurrent_manifest(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        failure_mode: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"fresh_manifest_{failure_mode}.bin"
        src.write_bytes(b"fresh-manifest-noclobber")
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src)
        aid = expected.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"

        real_noreplace = fabric_artifacts._try_rename_noreplace
        real_replace = os.replace
        manifest_replace_calls: list[tuple[Path, Path]] = []
        concurrent_identity: list[tuple[int, int]] = []

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            if Path(dst_p) == manifest_path:
                manifest_replace_calls.append((Path(src_p), Path(dst_p)))
            real_replace(src_p, dst_p)

        def intercept_manifest_noreplace(src_p: Path, dst_p: Path) -> bool | None:
            if dst_p == manifest_path and src_p.parent.name.startswith(".staging-"):
                if failure_mode == "conflict_eexist":
                    manifest_path.write_bytes(b"concurrent-manifest-owner")
                    st = os.lstat(manifest_path)
                    concurrent_identity.append((int(st.st_dev), int(st.st_ino)))
                    return real_noreplace(src_p, dst_p)
                return None
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(os, "replace", spy_replace)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", intercept_manifest_noreplace)

        expected_match = (
            "Concurrent artifact manifest creation conflict"
            if failure_mode == "conflict_eexist"
            else "RENAME_NOREPLACE"
        )
        with pytest.raises(FabricError, match=expected_match):
            store.put(src)

        assert manifest_replace_calls == []
        assert not os.path.lexists(dest_blob_dir)
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []
        if failure_mode == "conflict_eexist":
            assert len(concurrent_identity) == 1
            assert manifest_path.read_bytes() == b"concurrent-manifest-owner"
            cur_st = os.lstat(manifest_path)
            assert (int(cur_st.st_dev), int(cur_st.st_ino)) == concurrent_identity[0]
        else:
            assert not os.path.lexists(manifest_path)

    @pytest.mark.parametrize(
        "restore_outcome",
        ["restored", "slot_occupied", "noreplace_none"],
    )
    def test_fresh_manifest_isolated_rollback_preserves_unrelated_file(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        restore_outcome: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"fresh_manifest_toctou_{restore_outcome}.bin"
        src.write_bytes(b"fresh-manifest-toctou-payload")
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src)
        aid = expected.artifact_id
        manifest_path = store.manifests_dir / f"{aid}.json"

        real_publish = ArtifactStore._publish_staged_manifest
        real_rename = os.rename
        real_noreplace = fabric_artifacts._try_rename_noreplace
        unrelated_identity: list[tuple[int, int]] = []

        def publish_then_fail(
            store_self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            real_publish(store_self, staged, dest, had_existing_manifest=had_existing_manifest)
            raise FabricError("simulated post-publication verification failure")

        def swap_before_manifest_isolate(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]
        ) -> None:
            if Path(src_p) == manifest_path and Path(dst_p).name == "displaced-manifest.json":
                # Simulate TOCTOU race: concurrent writer replaces dest_manifest_path
                # between rollback pre-check lstat and isolation os.rename.
                os.replace(manifest_path, tmp_path / "own-staged-manifest-moved-aside")
                manifest_path.write_bytes(b"unrelated-fresh-toctou-manifest")
                st = os.lstat(manifest_path)
                unrelated_identity.append((int(st.st_dev), int(st.st_ino)))
            real_rename(src_p, dst_p)

        def control_unrelated_restore(src_p: Path, dst_p: Path) -> bool | None:
            if src_p.name == "displaced-manifest.json" and dst_p == manifest_path:
                if restore_outcome == "slot_occupied":
                    manifest_path.write_bytes(b"third-writer-manifest")
                elif restore_outcome == "noreplace_none":
                    return None
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_fail)
        monkeypatch.setattr(os, "rename", swap_before_manifest_isolate)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", control_unrelated_restore)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        assert len(unrelated_identity) == 1
        assert not os.path.lexists(store.blobs_dir / aid)
        err_text = str(exc_info.value)

        if restore_outcome == "restored":
            assert manifest_path.is_file()
            assert manifest_path.read_bytes() == b"unrelated-fresh-toctou-manifest"
            cur_st = os.lstat(manifest_path)
            assert (int(cur_st.st_dev), int(cur_st.st_ino)) == unrelated_identity[0]
            assert "isolated and restored" in err_text
        else:
            staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
            assert len(staging_dirs) == 1
            displaced_path = staging_dirs[0] / "displaced-manifest.json"
            assert displaced_path.is_file()
            assert displaced_path.read_bytes() == b"unrelated-fresh-toctou-manifest"
            cur_st = os.lstat(displaced_path)
            assert (int(cur_st.st_dev), int(cur_st.st_ino)) == unrelated_identity[0]
            assert str(displaced_path) in err_text
            assert str(displaced_path) in caplog.text
            if restore_outcome == "slot_occupied":
                assert manifest_path.read_bytes() == b"third-writer-manifest"
            else:
                assert "RENAME_NOREPLACE" in err_text

    @pytest.mark.parametrize("restore_outcome", ["restored", "slot_occupied"])
    def test_existing_manifest_isolated_rollback_preserves_unrelated_file(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        restore_outcome: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"existing_manifest_toctou_{restore_outcome}.bin"
        src.write_bytes(b"new-clean-payload")
        os.chmod(src, 0o644)
        original = store.put(src)
        aid = original.artifact_id

        payload = store.payload_path(aid)
        payload.write_bytes(b"prior-gen-blob")
        manifest_path = store.manifests_dir / f"{aid}.json"
        prior_manifest_bytes = manifest_path.read_bytes()

        real_publish = ArtifactStore._publish_staged_manifest
        real_rename = os.rename
        real_noreplace = fabric_artifacts._try_rename_noreplace
        unrelated_identity: list[tuple[int, int]] = []

        def publish_then_fail(
            store_self: ArtifactStore,
            staged: Path,
            dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            real_publish(store_self, staged, dest, had_existing_manifest=had_existing_manifest)
            raise FabricError("simulated post-publication verification failure")

        def swap_before_existing_manifest_isolate(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]
        ) -> None:
            if Path(src_p) == manifest_path and Path(dst_p).name == "displaced-manifest.json":
                os.replace(manifest_path, tmp_path / "staged-manifest-moved-aside")
                manifest_path.write_bytes(b"unrelated-existing-toctou-manifest")
                st = os.lstat(manifest_path)
                unrelated_identity.append((int(st.st_dev), int(st.st_ino)))
            real_rename(src_p, dst_p)

        def control_unrelated_restore(src_p: Path, dst_p: Path) -> bool | None:
            if (
                restore_outcome == "slot_occupied"
                and src_p.name == "displaced-manifest.json"
                and dst_p == manifest_path
            ):
                manifest_path.write_bytes(b"third-writer-existing-manifest")
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", publish_then_fail)
        monkeypatch.setattr(os, "rename", swap_before_existing_manifest_isolate)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", control_unrelated_restore)

        with (
            caplog.at_level(logging.ERROR, logger="simbox.fabric.artifacts"),
            pytest.raises(FabricError) as exc_info,
        ):
            store.put(src)

        assert len(unrelated_identity) == 1
        assert payload.read_bytes() == b"prior-gen-blob"
        staging_dirs = [p for p in store.root.iterdir() if p.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        manifest_backup = staging_dirs[0] / "backup" / "manifest.json"
        assert manifest_backup.is_file()
        assert manifest_backup.read_bytes() == prior_manifest_bytes
        err_text = str(exc_info.value)
        assert str(manifest_backup) in err_text

        if restore_outcome == "restored":
            assert manifest_path.read_bytes() == b"unrelated-existing-toctou-manifest"
            cur_st = os.lstat(manifest_path)
            assert (int(cur_st.st_dev), int(cur_st.st_ino)) == unrelated_identity[0]
        else:
            displaced_path = staging_dirs[0] / "displaced-manifest.json"
            assert displaced_path.is_file()
            assert displaced_path.read_bytes() == b"unrelated-existing-toctou-manifest"
            cur_st = os.lstat(displaced_path)
            assert (int(cur_st.st_dev), int(cur_st.st_ino)) == unrelated_identity[0]
            assert manifest_path.read_bytes() == b"third-writer-existing-manifest"
            assert str(displaced_path) in err_text
            assert str(displaced_path) in caplog.text

    def test_deeply_nested_binary_plist_recursion_error_does_not_crash(
        self,
        tmp_path: Path,
    ) -> None:
        # Build a valid bplist00 with nesting depth exceeding Python's recursion limit.
        depth = sys.getrecursionlimit() + 200
        objs = bytearray(b"bplist00")
        offsets: list[int] = []
        for idx in range(depth):
            offsets.append(len(objs))
            objs.extend(struct.pack(">BH", 0xA1, idx + 1))
        offsets.append(len(objs))
        objs.append(0x09)
        offset_table_offset = len(objs)
        offset_table = b"".join(struct.pack(">H", off) for off in offsets)
        trailer = struct.pack(">6xBBQQQ", 2, 2, depth + 1, 0, offset_table_offset)
        recursive_bplist = bytes(objs) + offset_table + trailer

        with pytest.raises(RecursionError):
            plistlib.loads(recursive_bplist)

        app_dir = tmp_path / "DeepNested.app"
        app_dir.mkdir()
        (app_dir / "Info.plist").write_bytes(recursive_bplist)
        (app_dir / "DeepNested").write_bytes(_make_macho64_le(0x0100000C))

        manifest = fingerprint_artifact(app_dir)
        assert manifest.kind == "app-bundle"
        assert manifest.bundle_id is None
        assert manifest.arch is None
        assert verify_artifact_path(app_dir, manifest) is True

    def test_verify_detects_tampered_arch_and_bundle_id(self, tmp_path: Path) -> None:
        store = self._make_store(tmp_path)
        app_dir = _create_app_bundle(
            tmp_path,
            name="VerifyMeta.app",
            bundle_id="com.example.verifymeta",
            exe_name="VerifyMeta",
            exe_bytes=_make_macho64_le(0x0100000C),
        )
        manifest = store.put(app_dir)
        assert manifest.bundle_id == "com.example.verifymeta"
        assert manifest.arch == "arm64"
        assert verify_artifact_path(app_dir, manifest) is True
        assert store.verify(manifest.artifact_id) is True

        tampered_arch = dataclasses.replace(manifest, arch="x86_64")
        tampered_bundle_id = dataclasses.replace(manifest, bundle_id="com.example.other")
        assert verify_artifact_path(app_dir, tampered_arch) is False
        assert verify_artifact_path(app_dir, tampered_bundle_id) is False

        # Tampering arch or bundle_id inside stored manifest JSON fails store.verify().
        mpath = store.manifests_dir / f"{manifest.artifact_id}.json"
        for field_name, fake_value in (
            ("arch", "x86_64"),
            ("bundle_id", "com.example.forged"),
        ):
            tampered_dict = manifest.to_dict()
            tampered_dict[field_name] = fake_value
            mpath.write_text(json.dumps(tampered_dict), encoding="utf-8")
            assert store.verify(manifest.artifact_id) is False

        # Regular binary file arch tamper is also caught by verify_artifact_path.
        elf = tmp_path / "bin_x64"
        elf.write_bytes(_make_elf64_le(62))
        elf_manifest = fingerprint_artifact(elf)
        assert elf_manifest.arch == "x86_64"
        assert verify_artifact_path(elf, dataclasses.replace(elf_manifest, arch="arm64")) is False

    @pytest.mark.parametrize("escaped_subdir", ["blobs", "manifests", "root"])
    def test_symlinked_store_directory_escape_rejected(
        self,
        tmp_path: Path,
        escaped_subdir: str,
    ) -> None:
        outside_dir = tmp_path / "outside_escape_target"
        outside_dir.mkdir()
        store = self._make_store(tmp_path)
        src = tmp_path / "contained.bin"
        src.write_bytes(b"store-containment-check")
        expected = fingerprint_artifact(src)

        if escaped_subdir == "root":
            store.paths.home.mkdir(parents=True, exist_ok=True)
            os.symlink(outside_dir, store.root)
            expected_match = "escapes SIMBOX_HOME"
        else:
            store.root.mkdir(parents=True, exist_ok=True)
            target_dir = store.blobs_dir if escaped_subdir == "blobs" else store.manifests_dir
            os.symlink(outside_dir, target_dir)
            expected_match = "escapes store root"

        with pytest.raises(FabricError, match=expected_match):
            store._ensure_layout()
        with pytest.raises(FabricError, match=expected_match):
            store.put(src)
        if escaped_subdir in ("blobs", "root"):
            with pytest.raises(FabricError, match=expected_match):
                store.payload_path(expected.artifact_id)
        if escaped_subdir in ("manifests", "root"):
            with pytest.raises(FabricError, match=expected_match):
                store.get_manifest(expected.artifact_id)
            with pytest.raises(FabricError, match=expected_match):
                store.list_manifests()
        assert list(outside_dir.iterdir()) == []

    def test_list_manifests_sorts_by_parsed_utc_timestamp_across_precision_and_offsets(
        self,
        tmp_path: Path,
    ) -> None:
        # Notice: lexicographically "2026-12-13T10:00:00Z" > "2026-12-13T10:00:00.5Z"
        # because 'Z' (90) > '.' (46). Parsed UTC sorting must place newer instants first.
        timestamps = iter(
            [
                "2026-12-13T10:00:00Z",  # oldest
                "2026-12-13T10:00:00.250000Z",  # 2nd oldest
                "2026-12-13T10:00:00.5Z",  # 2nd newest
                "2026-12-13T12:00:00.750000+02:00",  # newest (== 10:00:00.750000Z)
            ]
        )
        store = self._make_store(tmp_path, clock=lambda: next(timestamps))

        created = []
        for idx in range(4):
            f = tmp_path / f"ts_item_{idx}.bin"
            f.write_bytes(f"payload-{idx}".encode())
            created.append(store.put(f))

        listed = store.list_manifests()
        assert [m.artifact_id for m in listed] == [
            created[3].artifact_id,
            created[2].artifact_id,
            created[1].artifact_id,
            created[0].artifact_id,
        ]

        # Equivalent UTC instants with different offset representations tiebreak by artifact_id.
        eq_timestamps = iter(
            [
                "2026-12-13T10:00:00Z",
                "2026-12-13T12:00:00+02:00",
            ]
        )
        eq_store = self._make_store(tmp_path / "eq_ts", clock=lambda: next(eq_timestamps))
        eq_manifests = []
        for idx, data in enumerate((b"eq-one", b"eq-two")):
            f = tmp_path / f"eq_{idx}.bin"
            f.write_bytes(data)
            eq_manifests.append(eq_store.put(f))
        expected_eq_order = sorted((m.artifact_id for m in eq_manifests), reverse=True)
        assert [m.artifact_id for m in eq_store.list_manifests()] == expected_eq_order

    @pytest.mark.parametrize("artifact_kind", ["file", "app_bundle"])
    def test_valid_existing_blob_with_missing_manifest_repairs_only_manifest(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        artifact_kind: str,
    ) -> None:
        store = self._make_store(tmp_path)
        if artifact_kind == "app_bundle":
            src = _create_app_bundle(
                tmp_path,
                name="MissingManifest.app",
                bundle_id="com.example.missingmanifest",
                exe_bytes=_make_macho64_le(0x0100000C),
            )
        else:
            src = tmp_path / "missing_manifest.bin"
            src.write_bytes(b"immutable-blob-payload")
            os.chmod(src, 0o644)

        original = store.put(src)
        aid = original.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        payload_path = store.payload_path(aid)
        manifest_path = store.manifests_dir / f"{aid}.json"

        orig_blob_st = os.lstat(dest_blob_dir)
        orig_payload_st = os.lstat(payload_path)
        manifest_path.unlink()
        assert not os.path.lexists(manifest_path)

        blob_mutations: list[tuple[str, Path, Path | None]] = []
        real_exchange = fabric_artifacts.try_atomic_dir_exchange
        real_replace = os.replace
        real_rename = os.rename
        real_noreplace = fabric_artifacts._try_rename_noreplace
        real_stage = fabric_artifacts._stage_artifact_payload

        def spy_exchange(a: Path, b: Path) -> bool:
            if a == dest_blob_dir or b == dest_blob_dir:
                blob_mutations.append(("exchange", a, b))
            return real_exchange(a, b)

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            s_path, d_path = Path(src_p), Path(dst_p)
            if s_path == dest_blob_dir or d_path == dest_blob_dir:
                blob_mutations.append(("replace", s_path, d_path))
            real_replace(src_p, dst_p)

        def spy_rename(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            s_path, d_path = Path(src_p), Path(dst_p)
            if s_path == dest_blob_dir or d_path == dest_blob_dir:
                blob_mutations.append(("rename", s_path, d_path))
            real_rename(src_p, dst_p)

        def spy_noreplace(src_p: Path, dst_p: Path) -> bool | None:
            if src_p == dest_blob_dir or dst_p == dest_blob_dir:
                blob_mutations.append(("noreplace", src_p, dst_p))
            return real_noreplace(src_p, dst_p)

        def spy_stage(resolved_source: Path, staged_payload: Path, *, is_dir: bool) -> None:
            blob_mutations.append(("stage_payload", resolved_source, staged_payload))
            real_stage(resolved_source, staged_payload, is_dir=is_dir)

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", spy_exchange)
        monkeypatch.setattr(os, "replace", spy_replace)
        monkeypatch.setattr(os, "rename", spy_rename)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", spy_noreplace)
        monkeypatch.setattr(fabric_artifacts, "_stage_artifact_payload", spy_stage)

        repaired = store.put(src)

        assert repaired.artifact_id == aid
        assert blob_mutations == []
        assert store.verify(aid) is True
        cur_blob_st = os.lstat(dest_blob_dir)
        cur_payload_st = os.lstat(payload_path)
        assert (cur_blob_st.st_dev, cur_blob_st.st_ino) == (
            orig_blob_st.st_dev,
            orig_blob_st.st_ino,
        )
        assert (cur_payload_st.st_dev, cur_payload_st.st_ino) == (
            orig_payload_st.st_dev,
            orig_payload_st.st_ino,
        )
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    @pytest.mark.parametrize("corruption_kind", ["invalid_json", "tampered_arch"])
    def test_valid_existing_blob_with_corrupt_manifest_repairs_only_manifest(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        corruption_kind: str,
    ) -> None:
        store = self._make_store(tmp_path)
        app_dir = _create_app_bundle(
            tmp_path,
            name="CorruptManifest.app",
            bundle_id="com.example.corruptmanifest",
            exe_bytes=_make_macho64_le(0x0100000C),
        )
        original = store.put(app_dir)
        aid = original.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"
        orig_blob_st = os.lstat(dest_blob_dir)

        if corruption_kind == "invalid_json":
            manifest_path.write_text("{corrupt-manifest-json", encoding="utf-8")
        else:
            tampered = original.to_dict()
            tampered["arch"] = "x86_64"
            manifest_path.write_text(json.dumps(tampered), encoding="utf-8")
        assert store.verify(aid) is False

        blob_mutations: list[tuple[str, Path, Path | None]] = []
        real_exchange = fabric_artifacts.try_atomic_dir_exchange
        real_replace = os.replace
        real_rename = os.rename
        real_noreplace = fabric_artifacts._try_rename_noreplace
        real_stage = fabric_artifacts._stage_artifact_payload

        def spy_exchange(a: Path, b: Path) -> bool:
            if a == dest_blob_dir or b == dest_blob_dir:
                blob_mutations.append(("exchange", a, b))
            return real_exchange(a, b)

        def spy_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            s_path, d_path = Path(src_p), Path(dst_p)
            if s_path == dest_blob_dir or d_path == dest_blob_dir:
                blob_mutations.append(("replace", s_path, d_path))
            real_replace(src_p, dst_p)

        def spy_rename(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
            s_path, d_path = Path(src_p), Path(dst_p)
            if s_path == dest_blob_dir or d_path == dest_blob_dir:
                blob_mutations.append(("rename", s_path, d_path))
            real_rename(src_p, dst_p)

        def spy_noreplace(src_p: Path, dst_p: Path) -> bool | None:
            if src_p == dest_blob_dir or dst_p == dest_blob_dir:
                blob_mutations.append(("noreplace", src_p, dst_p))
            return real_noreplace(src_p, dst_p)

        def spy_stage(resolved_source: Path, staged_payload: Path, *, is_dir: bool) -> None:
            blob_mutations.append(("stage_payload", resolved_source, staged_payload))
            real_stage(resolved_source, staged_payload, is_dir=is_dir)

        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", spy_exchange)
        monkeypatch.setattr(os, "replace", spy_replace)
        monkeypatch.setattr(os, "rename", spy_rename)
        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", spy_noreplace)
        monkeypatch.setattr(fabric_artifacts, "_stage_artifact_payload", spy_stage)

        repaired = store.put(app_dir)

        assert repaired.artifact_id == aid
        assert repaired.arch == "arm64"
        assert repaired.bundle_id == "com.example.corruptmanifest"
        assert blob_mutations == []
        assert store.verify(aid) is True
        cur_blob_st = os.lstat(dest_blob_dir)
        assert (cur_blob_st.st_dev, cur_blob_st.st_ino) == (
            orig_blob_st.st_dev,
            orig_blob_st.st_ino,
        )
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

        # If manifest publication fails while repairing a corrupt manifest alongside a valid
        # existing blob, rollback restores the prior manifest and never touches dest_blob_dir.
        manifest_path.write_text("{corrupt-again", encoding="utf-8")
        prior_corrupt_bytes = manifest_path.read_bytes()

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest repair failure")

        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)
        with pytest.raises(FabricError, match="simulated manifest repair failure"):
            store.put(app_dir)

        assert blob_mutations == []
        assert manifest_path.read_bytes() == prior_corrupt_bytes
        cur_blob_st = os.lstat(dest_blob_dir)
        assert (cur_blob_st.st_dev, cur_blob_st.st_ino) == (
            orig_blob_st.st_dev,
            orig_blob_st.st_ino,
        )
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    def test_concurrent_fresh_blob_eexist_reuses_verified_winning_blob(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Case 1: Concurrent writer wins RENAME_NOREPLACE with a valid immutable blob ->
        # put() succeeds, reuses the winning blob without clobbering it, and publishes manifest.
        store_ok = self._make_store(tmp_path / "reuse_ok", clock=lambda: "2026-12-13T11:00:00Z")
        src = tmp_path / "concurrent_valid.bin"
        src.write_bytes(b"concurrent-immutable-payload")
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src, clock=lambda: "2026-12-13T10:00:00Z")
        aid = expected.artifact_id
        dest_blob_dir = store_ok.blobs_dir / aid
        manifest_path = store_ok.manifests_dir / f"{aid}.json"

        real_noreplace = fabric_artifacts._try_rename_noreplace
        winning_blob_id: list[tuple[int, int]] = []
        blob_noreplace_results: list[bool | None] = []

        def spawn_verified_blob_before_noreplace(src_p: Path, dst_p: Path) -> bool | None:
            if (
                dst_p == dest_blob_dir
                and src_p.name == "blob"
                and src_p.parent.name.startswith(".staging-")
            ):
                dest_blob_dir.mkdir(mode=0o755, exist_ok=False)
                winner_payload = dest_blob_dir / "payload"
                winner_payload.write_bytes(b"concurrent-immutable-payload")
                os.chmod(winner_payload, 0o644)
                st = os.lstat(dest_blob_dir)
                winning_blob_id.append((int(st.st_dev), int(st.st_ino)))
                res = real_noreplace(src_p, dst_p)
                blob_noreplace_results.append(res)
                return res
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(
            fabric_artifacts, "_try_rename_noreplace", spawn_verified_blob_before_noreplace
        )
        result = store_ok.put(src)

        assert result.artifact_id == aid
        assert len(winning_blob_id) == 1
        assert blob_noreplace_results == [False]
        cur_st = os.lstat(dest_blob_dir)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == winning_blob_id[0]
        assert manifest_path.is_file()
        assert store_ok.verify(aid) is True
        assert [p for p in store_ok.root.iterdir() if p.name.startswith(".staging-")] == []

        # Case 2: Concurrent writer wins BOTH blob and manifest with verified matching entries ->
        # put() succeeds, preserves BOTH winning inodes, and returns the winning manifest.
        monkeypatch.undo()
        store_both = self._make_store(tmp_path / "reuse_both", clock=lambda: "2026-12-13T11:00:00Z")
        dest_blob_both = store_both.blobs_dir / aid
        manifest_both = store_both.manifests_dir / f"{aid}.json"
        winning_both_blob: list[tuple[int, int]] = []
        winning_both_manifest: list[tuple[int, int]] = []

        def spawn_verified_blob_and_manifest(src_p: Path, dst_p: Path) -> bool | None:
            if (
                dst_p == dest_blob_both
                and src_p.name == "blob"
                and src_p.parent.name.startswith(".staging-")
            ):
                dest_blob_both.mkdir(mode=0o755, exist_ok=False)
                winner_payload = dest_blob_both / "payload"
                winner_payload.write_bytes(b"concurrent-immutable-payload")
                os.chmod(winner_payload, 0o644)
                st = os.lstat(dest_blob_both)
                winning_both_blob.append((int(st.st_dev), int(st.st_ino)))
            elif dst_p == manifest_both and src_p.parent.name.startswith(".staging-"):
                manifest_both.write_text(json.dumps(expected.to_dict()), encoding="utf-8")
                st = os.lstat(manifest_both)
                winning_both_manifest.append((int(st.st_dev), int(st.st_ino)))
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(
            fabric_artifacts, "_try_rename_noreplace", spawn_verified_blob_and_manifest
        )
        result_both = store_both.put(src)

        assert result_both == expected
        assert result_both.created_at == "2026-12-13T10:00:00Z"
        assert len(winning_both_blob) == 1
        assert len(winning_both_manifest) == 1
        cur_blob_both = os.lstat(dest_blob_both)
        cur_manifest_both = os.lstat(manifest_both)
        assert (int(cur_blob_both.st_dev), int(cur_blob_both.st_ino)) == winning_both_blob[0]
        assert (
            int(cur_manifest_both.st_dev),
            int(cur_manifest_both.st_ino),
        ) == winning_both_manifest[0]
        assert store_both.verify(aid) is True
        assert [p for p in store_both.root.iterdir() if p.name.startswith(".staging-")] == []

        # Case 3: Concurrent writer wins blob EEXIST with a verified blob, then manifest publish
        # fails -> rollback MUST NOT remove or touch the winning concurrent blob!
        monkeypatch.undo()
        store_fail = self._make_store(tmp_path / "reuse_fail")
        dest_blob_fail = store_fail.blobs_dir / aid
        manifest_fail = store_fail.manifests_dir / f"{aid}.json"
        winning_fail_blob: list[tuple[int, int]] = []

        def spawn_verified_blob_then_collide(src_p: Path, dst_p: Path) -> bool | None:
            if (
                dst_p == dest_blob_fail
                and src_p.name == "blob"
                and src_p.parent.name.startswith(".staging-")
            ):
                dest_blob_fail.mkdir(mode=0o755, exist_ok=False)
                winner_payload = dest_blob_fail / "payload"
                winner_payload.write_bytes(b"concurrent-immutable-payload")
                os.chmod(winner_payload, 0o644)
                st = os.lstat(dest_blob_fail)
                winning_fail_blob.append((int(st.st_dev), int(st.st_ino)))
            return real_noreplace(src_p, dst_p)

        def fail_manifest(
            _self: ArtifactStore,
            _staged: Path,
            _dest: Path,
            *,
            had_existing_manifest: bool = True,
        ) -> None:
            raise OSError("simulated manifest failure after verified blob collision")

        monkeypatch.setattr(
            fabric_artifacts, "_try_rename_noreplace", spawn_verified_blob_then_collide
        )
        monkeypatch.setattr(ArtifactStore, "_publish_staged_manifest", fail_manifest)
        with pytest.raises(
            FabricError, match="simulated manifest failure after verified blob collision"
        ):
            store_fail.put(src)

        assert len(winning_fail_blob) == 1
        assert dest_blob_fail.is_dir()
        cur_fail_st = os.lstat(dest_blob_fail)
        assert (int(cur_fail_st.st_dev), int(cur_fail_st.st_ino)) == winning_fail_blob[0]
        assert (dest_blob_fail / "payload").read_bytes() == b"concurrent-immutable-payload"
        assert not os.path.lexists(manifest_fail)
        assert [p for p in store_fail.root.iterdir() if p.name.startswith(".staging-")] == []

    @pytest.mark.parametrize(
        "collision_kind",
        ["corrupt_payload", "symlink_payload", "unrelated_dir"],
    )
    def test_concurrent_fresh_blob_eexist_rejects_corrupt_or_unrelated_blob(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        collision_kind: str,
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / f"concurrent_bad_{collision_kind}.bin"
        src.write_bytes(b"expected-clean-payload")
        os.chmod(src, 0o644)
        expected = fingerprint_artifact(src)
        aid = expected.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"

        outside_valid = tmp_path / "outside_valid.bin"
        outside_valid.write_bytes(b"expected-clean-payload")
        os.chmod(outside_valid, 0o644)

        real_noreplace = fabric_artifacts._try_rename_noreplace
        colliding_id: list[tuple[int, int]] = []

        def spawn_invalid_blob_before_noreplace(src_p: Path, dst_p: Path) -> bool | None:
            if (
                dst_p == dest_blob_dir
                and src_p.name == "blob"
                and src_p.parent.name.startswith(".staging-")
            ):
                dest_blob_dir.mkdir(mode=0o755, exist_ok=False)
                if collision_kind == "corrupt_payload":
                    (dest_blob_dir / "payload").write_bytes(b"corrupted-wrong-bytes")
                elif collision_kind == "symlink_payload":
                    os.symlink(outside_valid, dest_blob_dir / "payload")
                else:
                    (dest_blob_dir / "sentinel.txt").write_bytes(b"unrelated-owner")
                st = os.lstat(dest_blob_dir)
                colliding_id.append((int(st.st_dev), int(st.st_ino)))
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(
            fabric_artifacts, "_try_rename_noreplace", spawn_invalid_blob_before_noreplace
        )
        with pytest.raises(FabricError, match="Concurrent artifact blob creation conflict"):
            store.put(src)

        assert len(colliding_id) == 1
        assert dest_blob_dir.is_dir()
        cur_st = os.lstat(dest_blob_dir)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == colliding_id[0]
        if collision_kind == "corrupt_payload":
            assert (dest_blob_dir / "payload").read_bytes() == b"corrupted-wrong-bytes"
        elif collision_kind == "symlink_payload":
            assert (dest_blob_dir / "payload").is_symlink()
        else:
            assert (dest_blob_dir / "sentinel.txt").read_bytes() == b"unrelated-owner"
        assert not os.path.lexists(manifest_path)
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    def test_concurrent_fresh_manifest_eexist_rejects_tampered_metadata(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        store = self._make_store(tmp_path)
        app_dir = _create_app_bundle(
            tmp_path,
            name="TamperedRace.app",
            bundle_id="com.example.tamperedrace",
            exe_bytes=_make_macho64_le(0x0100000C),
        )
        expected = fingerprint_artifact(app_dir)
        aid = expected.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        manifest_path = store.manifests_dir / f"{aid}.json"

        tampered = expected.to_dict()
        tampered["arch"] = "x86_64"
        tampered_bytes = json.dumps(tampered).encode("utf-8")

        real_noreplace = fabric_artifacts._try_rename_noreplace
        colliding_manifest_id: list[tuple[int, int]] = []

        def spawn_tampered_manifest(src_p: Path, dst_p: Path) -> bool | None:
            if dst_p == manifest_path and src_p.parent.name.startswith(".staging-"):
                manifest_path.write_bytes(tampered_bytes)
                st = os.lstat(manifest_path)
                colliding_manifest_id.append((int(st.st_dev), int(st.st_ino)))
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", spawn_tampered_manifest)
        with pytest.raises(FabricError, match="Concurrent artifact manifest creation conflict"):
            store.put(app_dir)

        assert len(colliding_manifest_id) == 1
        assert manifest_path.read_bytes() == tampered_bytes
        cur_st = os.lstat(manifest_path)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == colliding_manifest_id[0]
        assert not os.path.lexists(dest_blob_dir)
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    def test_existing_blob_repair_fallback_accepts_verified_concurrent_eexist_winner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "fallback_eexist_winner.bin"
        src.write_bytes(b"verified-cas-content")
        os.chmod(src, 0o644)

        original = store.put(src)
        aid = original.artifact_id
        dest_blob_dir = store.blobs_dir / aid
        # Corrupt the existing blob so put() enters the existing-blob repair path.
        (dest_blob_dir / "payload").write_bytes(b"corrupt-prior-bytes")

        # Force fallback path (no RENAME_EXCHANGE) and inject a verified concurrent winner
        # right after backup moves the corrupt blob aside and before noreplace publishes.
        monkeypatch.setattr(fabric_artifacts, "try_atomic_dir_exchange", lambda _s, _d: False)
        real_noreplace = fabric_artifacts._try_rename_noreplace
        winner_id: list[tuple[int, int]] = []

        def spawn_verified_winner(src_p: Path, dst_p: Path) -> bool | None:
            if dst_p == dest_blob_dir and src_p.parent.name.startswith(".staging-"):
                dst_p.mkdir(parents=True, exist_ok=False)
                winner_payload = dst_p / "payload"
                winner_payload.write_bytes(b"verified-cas-content")
                os.chmod(winner_payload, 0o644)
                st = os.lstat(dst_p)
                winner_id.append((int(st.st_dev), int(st.st_ino)))
            return real_noreplace(src_p, dst_p)

        monkeypatch.setattr(fabric_artifacts, "_try_rename_noreplace", spawn_verified_winner)

        repaired = store.put(src)
        assert repaired.artifact_id == aid
        assert len(winner_id) == 1
        cur_st = os.lstat(dest_blob_dir)
        assert (int(cur_st.st_dev), int(cur_st.st_ino)) == winner_id[0]
        assert store.verify(aid) is True
        assert [p for p in store.root.iterdir() if p.name.startswith(".staging-")] == []

    def test_put_fast_path_returns_verified_snapshot_and_rejects_arch_drift(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = self._make_store(tmp_path)
        src = tmp_path / "cached.bin"
        src.write_bytes(b"stable-payload")
        os.chmod(src, 0o644)
        first = store.put(src)
        aid = first.artifact_id

        # If a manifest has drifted metadata (e.g. arch), put() must NOT return the stale
        # unverified snapshot via the fast path; it must repair it to match the incoming put.
        mpath = store.manifests_dir / f"{aid}.json"
        drifted = first.to_dict()
        drifted["arch"] = "arm64"
        mpath.write_text(json.dumps(drifted), encoding="utf-8")
        repaired = store.put(src)
        assert repaired.arch == first.arch

        # On a clean cache hit, put() must return the verified snapshot without a second
        # get_manifest() read that could observe a concurrent swap.
        real_verify = store._verify_loaded_manifest

        def verify_and_swap(target_aid: str, snap: fabric_artifacts.ArtifactManifest) -> bool:
            ok = real_verify(target_aid, snap)
            swapped = snap.to_dict()
            swapped["arch"] = "arm64"
            mpath.write_text(json.dumps(swapped), encoding="utf-8")
            return ok

        monkeypatch.setattr(store, "_verify_loaded_manifest", verify_and_swap)
        returned = store.put(src)
        assert returned.arch == first.arch

    def test_put_aborts_before_publication_when_staged_fsync_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = self._make_store(tmp_path)
        src_dir = tmp_path / "bundle_dir"
        (src_dir / "nested").mkdir(parents=True)
        (src_dir / "nested" / "app.bin").write_bytes(b"durable-bytes")
        expected = fingerprint_artifact(src_dir)

        real_fsync = os.fsync
        fsync_calls: list[int] = []

        def fail_first_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            raise OSError(errno.EIO, "simulated fsync I/O error")

        monkeypatch.setattr(os, "fsync", fail_first_fsync)
        with pytest.raises(FabricError, match="Failed syncing staged artifact"):
            store.put(src_dir)
        assert len(fsync_calls) >= 1
        assert not os.path.lexists(store.blobs_dir / expected.artifact_id)
        assert not os.path.lexists(store.manifests_dir / f"{expected.artifact_id}.json")
        monkeypatch.setattr(os, "fsync", real_fsync)


def test_verified_manifest_rejects_changed_bundle_identity(tmp_path: Path) -> None:
    store = ArtifactStore(SimboxPaths(home=tmp_path / "home"))
    app = tmp_path / "Demo.app"
    app.mkdir()
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.ex.demo"}))
    manifest = store.put(app)
    assert store.verified_manifest(manifest.artifact_id) == manifest
    payload = store.payload_path(manifest.artifact_id)
    (payload / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.ex.other"}))
    with pytest.raises(FabricError, match="integrity"):
        store.verified_manifest(manifest.artifact_id)


@pytest.mark.parametrize("utf8", [True, False])
def test_apk_authoritative_package(tmp_path: Path, utf8: bool) -> None:
    store = ArtifactStore(SimboxPaths(home=tmp_path / "home"))
    path = tmp_path / "app.apk"
    package = "com.Example_2." + "x" * 135
    path.write_bytes(
        apk_bytes(axml(package, utf8=utf8, padding="é" * (200 if utf8 else 33000)), compressed=utf8)
    )
    manifest = store.put(path)
    assert manifest.bundle_id == package
    assert store.verified_manifest(manifest.artifact_id) == manifest
    metadata = store.manifests_dir / f"{manifest.artifact_id}.json"
    metadata.write_text(metadata.read_text().replace(package, "com.ex.tampered"))
    with pytest.raises(FabricError, match="integrity"):
        store.verified_manifest(manifest.artifact_id)


@pytest.mark.parametrize(
    "data",
    [
        b"PK",
        apk_bytes(name="wrong"),
        apk_bytes(b"<manifest/>"),
        apk_bytes(axml()[:-1]),
        apk_bytes().replace(b"com.ex.demo", b"com.ex.fake"),  # CRC mismatch
        apk_bytes(axml(root="application")),
        apk_bytes(axml(key="other")),
        apk_bytes(axml(namespace=4)),
        apk_bytes(axml(typ=1)),
        apk_bytes(axml(raw=1)),
        apk_bytes(axml(raw=1000)),
        apk_bytes(b"0" * (4 * 1024 * 1024 + 1), compressed=True),
        apk_bytes(b"0" * 100000, compressed=True),
        *(
            apk_bytes(axml(pkg))
            for pkg in (
                "app",
                "a.9app",
                "com..app",
                "com.é",
                "com.ab-c",
                "a.b\n",
                "a.b/../c",
                "com.a\x00b",
            )
        ),
    ],
    ids=lambda data: f"archive-{len(data)}",
)
def test_bad_apk_fails_closed(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "bad.apk"
    path.write_bytes(data)
    with pytest.raises(FabricError, match="Android APK"):
        fingerprint_artifact(path)


def test_apk_rejects_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real.apk"
    real.write_bytes(apk_bytes())
    link = tmp_path / "link.apk"
    link.symlink_to(real)
    with pytest.raises(FabricError):
        fingerprint_artifact(link)


@pytest.mark.parametrize("utf8", [True, False])
def test_invalid_axml_bounds(tmp_path: Path, utf8: bool) -> None:
    path = tmp_path / "bad.apk"
    valid = axml(utf8=utf8)
    root = valid.index(struct.pack("<HH", 0x102, 16))
    for offset, fmt, value in (
        (12, "I", 0),  # pool chunk size
        (16, "I", 65537),  # pool count
        (28, "I", 0xFFFFFFFC),  # strings start
        (36, "I", 0xFFFFFFFF),  # string offset
        (64, "H", 0xFFFF),  # first string length
        (root + 24, "H", 0xFFFF),  # attribute start
        (root + 26, "H", 0),  # attribute stride
        (root + 28, "H", 0xFFFF),  # attribute count
        (root + 52, "I", 1000),  # typed package value
        (len(valid) - 4, "I", 1),  # mismatched closing namespace
    ):
        data = bytearray(valid)
        struct.pack_into("<" + fmt, data, offset, value)
        path.write_bytes(apk_bytes(bytes(data)))
        with pytest.raises(FabricError, match="Android APK"):
            fingerprint_artifact(path)


def test_apk_rejects_ambiguous_manifest(tmp_path: Path) -> None:
    path = tmp_path / "bad.apk"
    entry = zipfile.ZipInfo("AndroidManifest.xml")
    entry.external_attr = 0o120777 << 16
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(entry, axml())
    with pytest.raises(FabricError):
        fingerprint_artifact(path)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(entry.filename, axml())
        with pytest.warns(UserWarning, match="Duplicate name"):
            archive.writestr(entry.filename, axml("com.ex.other"))
    with pytest.raises(FabricError):
        fingerprint_artifact(path)

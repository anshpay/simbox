from __future__ import annotations

import ast
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox.drivers import (
    HYBRID_OPENCORE_BOOT_ARGS,
    OPENCORE_APPLE_BOOT_ARGS_GUID,
    _copy_regular_file_safely,
    build_opencore_kext_patch_plist,
    build_opencore_overlay_plist,
    hash_driver_artifact,
    inspect_reims_guest_drivers,
    render_install_overlay_script,
    resolve_reims_source_dir,
    stage_hybrid_driver_overlay,
)
from simbox.errors import DriverError
from simbox.paths import SimboxPaths


def _bash_executable() -> str:
    for candidate in ("/bin/bash", "/usr/bin/bash"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    pytest.skip("bash executable not available")
    raise AssertionError("unreachable")


def _controlled_env(*, extra: dict[str, str] | None = None) -> dict[str, str]:
    dirs: list[str] = []

    def _add_parent(exe: str | None) -> None:
        if not exe:
            return
        parent = str(Path(exe).parent)
        if parent and parent not in dirs:
            dirs.append(parent)

    _add_parent(_bash_executable())
    _add_parent(shutil.which("dirname"))
    _add_parent(shutil.which("pwd"))
    _add_parent(sys.executable)
    _add_parent(shutil.which("python3"))
    env = {"PATH": os.pathsep.join(dirs), "LC_ALL": "C"}
    if extra:
        env.update(extra)
    return env


def _bash_supports_compat32(bash_bin: str) -> bool:
    proc = subprocess.run(
        [bash_bin, "-c", 'printf "%s" "${BASH_VERSINFO[0]:-0}"'],
        capture_output=True,
        text=True,
        env=_controlled_env(),
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return False
    try:
        return int(proc.stdout.strip()) >= 4
    except ValueError:
        return False


def _make_prior_overlay(out_dir: Path, *, artifact_names: list[str] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    artifacts = [{"name": name, "sha256": "0" * 64} for name in (artifact_names or [])]
    (out_dir / "driver-manifest.json").write_text(
        json.dumps({"profile": "macos27-x64-hybrid", "artifacts": artifacts}),
        encoding="utf-8",
    )
    with (out_dir / "opencore-reims-overlay.plist").open("wb") as fh:
        plistlib.dump({"Kernel": {"Add": []}}, fh)


def _make_kext(root: Path, bundle_name: str, exec_name: str, payload: bytes) -> Path:
    kext_dir = root / bundle_name
    macos_dir = kext_dir / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)
    info = {
        "CFBundleExecutable": exec_name,
        "CFBundleIdentifier": f"ai.aneesiqbal.{exec_name}",
        "CFBundleName": exec_name,
    }
    with (kext_dir / "Contents" / "Info.plist").open("wb") as fh:
        plistlib.dump(info, fh)
    bin_path = macos_dir / exec_name
    bin_path.write_bytes(payload)
    bin_path.chmod(0o755)
    return kext_dir


def _build_mock_reims_src(tmp_path: Path) -> Path:
    src = tmp_path / "reims-vgpu"
    x64_dir = src / "guest" / "prebuilt"
    arm_dir = src / "guest" / "prebuilt-arm64e"
    fw_dir = src / "firmware" / "prebuilt"
    fw_dir.mkdir(parents=True, exist_ok=True)

    _make_kext(x64_dir, "RgfxGate.kext", "RgfxGate", b"rgfx-x64-bin")
    _make_kext(x64_dir, "ReimsGraphics.kext", "ReimsGraphics", b"reims-x64-bin")
    _make_kext(x64_dir, "Graft.kext", "Graft", b"graft-x64-bin")

    # Optional ReimsMetal.bundle
    metal_dir = x64_dir / "ReimsMetal.bundle" / "Contents" / "MacOS"
    metal_dir.mkdir(parents=True, exist_ok=True)
    (metal_dir / "ReimsMetal").write_bytes(b"metal-bundle-bin")

    # arm64e prebuilts
    _make_kext(arm_dir, "Graft-arm64e.kext", "Graft", b"graft-arm64e-bin")
    _make_kext(arm_dir, "ReimsGraphics.kext", "ReimsGraphics", b"reims-arm64e-bin")
    _make_kext(arm_dir, "RgfxGate.kext", "RgfxGate", b"rgfx-arm64e-bin")

    # ROM
    (fw_dir / "ReimsGraphics.rom").write_bytes(b"\x55\xaa" + b"\x00" * 64)
    return src


class TestDriverInspectionAndPlist:
    def test_inspect_discovers_x64_arm64e_and_rom_deterministically(self, tmp_path: Path) -> None:
        src = _build_mock_reims_src(tmp_path)
        artifacts = inspect_reims_guest_drivers(src)
        names_and_arches = [(a.name, a.arch) for a in artifacts]
        assert ("Graft.kext", "x86_64") in names_and_arches
        assert ("ReimsGraphics.kext", "x86_64") in names_and_arches
        assert ("RgfxGate.kext", "x86_64") in names_and_arches
        assert ("ReimsMetal.bundle", "x86_64") in names_and_arches
        assert ("ReimsGraphics.rom", "x86_64") in names_and_arches
        assert ("Graft-arm64e.kext", "arm64e") in names_and_arches

        # Deterministic SHA-256 across repeated calls
        artifacts_second = inspect_reims_guest_drivers(src)
        assert [a.sha256 for a in artifacts] == [a.sha256 for a in artifacts_second]
        assert all(len(a.sha256) == 64 and a.size_bytes > 0 for a in artifacts)

    def test_rejects_escaping_symlinks_in_kext_and_prebuilt_dir(self, tmp_path: Path) -> None:
        src = _build_mock_reims_src(tmp_path)
        outside_file = tmp_path / "secret.txt"
        outside_file.write_text("top-secret", encoding="utf-8")

        # Relative escape inside a kext
        os.symlink(
            "../../../../../../secret.txt",
            src / "guest" / "prebuilt" / "Graft.kext" / "Contents" / "escape.txt",
        )
        with pytest.raises(DriverError, match="escapes"):
            inspect_reims_guest_drivers(src)

        (src / "guest" / "prebuilt" / "Graft.kext" / "Contents" / "escape.txt").unlink()

        # Absolute symlink escape
        os.symlink(
            str(outside_file),
            src / "guest" / "prebuilt" / "Graft.kext" / "Contents" / "abs.txt",
        )
        with pytest.raises(DriverError, match="absolute target"):
            inspect_reims_guest_drivers(src)

        (src / "guest" / "prebuilt" / "Graft.kext" / "Contents" / "abs.txt").unlink()

        # Symlink loop
        loop_a = src / "guest" / "prebuilt" / "Graft.kext" / "Contents" / "loop_a"
        loop_b = src / "guest" / "prebuilt" / "Graft.kext" / "Contents" / "loop_b"
        os.symlink("loop_b", loop_a)
        os.symlink("loop_a", loop_b)
        with pytest.raises(DriverError, match="loop"):
            inspect_reims_guest_drivers(src)

    def test_build_opencore_kext_patch_plist_enforces_strict_load_order(self) -> None:
        entries = build_opencore_kext_patch_plist(
            ["RgfxGate.kext", "ReimsGraphics.rom", "ReimsGraphics.kext", "graft.kext"]
        )
        assert [e["BundlePath"] for e in entries] == [
            "graft.kext",
            "ReimsGraphics.kext",
            "RgfxGate.kext",
        ]
        assert [e["ExecutablePath"] for e in entries] == [
            "Contents/MacOS/graft",
            "Contents/MacOS/ReimsGraphics",
            "Contents/MacOS/RgfxGate",
        ]
        assert all(e["Arch"] == "x86_64" and e["Enabled"] is True for e in entries)

        overlay = build_opencore_overlay_plist(entries)
        boot_args = overlay["NVRAM"]["Add"][OPENCORE_APPLE_BOOT_ARGS_GUID]["boot-args"]
        assert boot_args == HYBRID_OPENCORE_BOOT_ARGS
        assert overlay["NVRAM"]["Delete"][OPENCORE_APPLE_BOOT_ARGS_GUID] == ["boot-args"]

    def test_build_opencore_kext_patch_plist_rejects_unsafe_names(self) -> None:
        with pytest.raises(DriverError, match="Unsafe"):
            build_opencore_kext_patch_plist(["../evil.kext"])
        with pytest.raises(DriverError, match="whitespace"):
            build_opencore_kext_patch_plist([" Graft.kext"])
        with pytest.raises(DriverError, match="whitespace"):
            build_opencore_kext_patch_plist(["Graft.kext "])

    def test_build_opencore_kext_patch_plist_reads_set_toml_and_defaults_min_kernel(
        self, tmp_path: Path
    ) -> None:
        # Fallback defaults when no set.toml exists
        x64_entries = build_opencore_kext_patch_plist(["Graft.kext"], arch="x86_64")
        assert x64_entries[0]["MinKernel"] == "20.0.0"
        arm_entries = build_opencore_kext_patch_plist(["Graft-arm64e.kext"], arch="arm64e")
        assert arm_entries[0]["MinKernel"] == "23.0.0"

        # Sibling set.toml overrides top-level and per-kext MinKernel
        prebuilt = tmp_path / "prebuilt"
        graft = _make_kext(prebuilt, "Graft.kext", "Graft", b"bin")
        reims = _make_kext(prebuilt, "ReimsGraphics.kext", "ReimsGraphics", b"bin2")
        (prebuilt / "set.toml").write_text(
            'format = 1\nMinKernel = "21.4.0"\n\n'
            '[[kext]]\nBundlePath = "Graft.kext"\nMinKernel = "22.1.0"\n',
            encoding="utf-8",
        )
        entries = build_opencore_kext_patch_plist(
            ["ReimsGraphics.kext", "Graft.kext"],
            kext_paths={"Graft.kext": graft, "ReimsGraphics.kext": reims},
        )
        by_bundle = {e["BundlePath"]: e["MinKernel"] for e in entries}
        assert by_bundle["Graft.kext"] == "22.1.0"
        assert by_bundle["ReimsGraphics.kext"] == "21.4.0"

    def test_cfbundle_executable_validation_and_info_plist_symlink_rejection(
        self, tmp_path: Path
    ) -> None:
        for bad_exec in ("../evil", "a/b", r"a\b", "bad\x00name", "bad\nname", "bad\x7fname"):
            kext = tmp_path / f"Bad_{abs(hash(bad_exec))}.kext"
            (kext / "Contents").mkdir(parents=True, exist_ok=True)
            with (kext / "Contents" / "Info.plist").open("wb") as fh:
                plistlib.dump({"CFBundleExecutable": bad_exec}, fh, fmt=plistlib.FMT_BINARY)
            with pytest.raises(DriverError, match="Unsafe CFBundleExecutable"):
                build_opencore_kext_patch_plist([kext.name], kext_paths={kext.name: kext})

        # Symlink Info.plist must be rejected via O_NOFOLLOW
        sym_kext = tmp_path / "Sym.kext"
        (sym_kext / "Contents").mkdir(parents=True)
        outside = tmp_path / "outside.plist"
        with outside.open("wb") as fh:
            plistlib.dump({"CFBundleExecutable": "Sym"}, fh)
        os.symlink(outside, sym_kext / "Contents" / "Info.plist")
        with pytest.raises(DriverError):
            build_opencore_kext_patch_plist(["Sym.kext"], kext_paths={"Sym.kext": sym_kext})

    def test_dangling_symlink_raises_driver_error_not_file_not_found(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        dangling = root / "dangling.rom"
        os.symlink("nonexistent.rom", dangling)
        with pytest.raises(DriverError):
            hash_driver_artifact(dangling, allowed_root=root)

    def test_ancestor_depth_reduction_symlink_escape_rejected(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        (root / "a").mkdir(parents=True)
        outside = tmp_path / "secret.rom"
        outside.write_bytes(b"secret")
        # a/b resolves to root (depth 0), so root/c -> ../secret.rom escapes root even though
        # virtual path root/a/b/c looks 3 levels deep.
        os.symlink("..", root / "a" / "b")
        os.symlink("../secret.rom", root / "c")
        with pytest.raises(DriverError, match="escapes"):
            hash_driver_artifact(root / "a" / "b" / "c", allowed_root=root)

    def test_copy_regular_file_safely_no_fd_leak_or_double_close(self, tmp_path: Path) -> None:
        src = tmp_path / "src.rom"
        src.write_bytes(b"payload-bytes")
        dst = tmp_path / "sub" / "dst.rom"

        # Case 1: dst.parent.mkdir raises OSError -> fd must be closed once (no leak)
        real_close = os.close
        closed_fds: list[int] = []

        def track_close(fd: int) -> None:
            closed_fds.append(fd)
            real_close(fd)

        with (
            patch("simbox.drivers.Path.mkdir", side_effect=OSError("mkdir denied")),
            patch("simbox.drivers.os.close", side_effect=track_close),
            pytest.raises(DriverError, match="mkdir denied"),
        ):
            _copy_regular_file_safely(src, dst)
        assert len(closed_fds) == 1

        # Case 2: tmp_dst.open("wb") raises OSError after os.fdopen -> NO double-close (EBADF)
        closed_fds.clear()
        with (
            patch("simbox.drivers.Path.open", side_effect=OSError("disk full")),
            patch("simbox.drivers.os.close", side_effect=track_close),
            pytest.raises(DriverError, match="disk full"),
        ):
            _copy_regular_file_safely(src, dst)
        # os.fdopen's context manager closes the fd in C; finally must NOT call os.close(fd) again
        assert closed_fds == []
        assert not any(p.name.startswith(".simbox-copy-") for p in dst.parent.iterdir())


class TestStageHybridDriverOverlay:
    def test_stages_overlay_manifest_plist_and_runs_compat32_installer(
        self, tmp_path: Path
    ) -> None:
        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")
        out_dir = tmp_path / "staged-overlay"

        # Make a source subdirectory read-only to confirm staging normalizes dir perms to | 0o700
        ro_dir = src / "guest" / "prebuilt" / "Graft.kext" / "Contents" / "Resources"
        ro_dir.mkdir(parents=True, exist_ok=True)
        (ro_dir / "note.txt").write_text("hello", encoding="utf-8")
        ro_dir.chmod(0o555)
        try:
            manifest = stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)
        finally:
            ro_dir.chmod(0o755)

        assert manifest.profile == "macos27-x64-hybrid"
        assert manifest.arch == "x86_64"
        assert [e["BundlePath"] for e in manifest.opencore_kext_entries] == [
            "Graft.kext",
            "ReimsGraphics.kext",
            "RgfxGate.kext",
        ]
        staged_ro = out_dir / "Graft.kext" / "Contents" / "Resources"
        assert stat.S_IMODE(staged_ro.stat().st_mode) & 0o700 == 0o700

        manifest_file = out_dir / "driver-manifest.json"
        plist_file = out_dir / "opencore-reims-overlay.plist"
        installer = out_dir / "install-reims-overlay.sh"
        assert manifest_file.is_file()
        assert plist_file.is_file()
        assert installer.is_file()
        assert os.access(installer, os.X_OK)

        manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
        assert len(manifest_data["artifacts"]) == 5

        with plist_file.open("rb") as fh:
            overlay_plist = plistlib.load(fh)
        assert [k["BundlePath"] for k in overlay_plist["Kernel"]["Add"]] == [
            "Graft.kext",
            "ReimsGraphics.kext",
            "RgfxGate.kext",
        ]

        # Verify installer syntax with bash -n and Bash 3.2 compatibility mode
        bash_bin = _bash_executable()
        syntax_proc = subprocess.run(
            [bash_bin, "-n", str(installer)],
            capture_output=True,
            text=True,
            env=_controlled_env(),
            timeout=15,
            check=False,
        )
        assert syntax_proc.returncode == 0, syntax_proc.stderr

        # Create a mock OpenCore EFI/OC/config.plist with a pre-existing kext, boot-arg & delete
        oc_dir = tmp_path / "EFI" / "OC"
        oc_dir.mkdir(parents=True)
        config_plist = oc_dir / "config.plist"
        initial_config = {
            "Kernel": {
                "Add": [
                    {
                        "Arch": "x86_64",
                        "BundlePath": "Lilu.kext",
                        "Enabled": True,
                        "ExecutablePath": "Contents/MacOS/Lilu",
                        "PlistPath": "Contents/Info.plist",
                    }
                ]
            },
            "NVRAM": {
                "Add": {
                    OPENCORE_APPLE_BOOT_ARGS_GUID: {
                        "boot-args": "debug=0x100",
                    }
                },
                "Delete": {
                    OPENCORE_APPLE_BOOT_ARGS_GUID: [
                        "csr-active-config",
                    ]
                },
            },
        }
        with config_plist.open("wb") as fh:
            plistlib.dump(initial_config, fh)
        original_bytes = config_plist.read_bytes()

        # Execute sourced directly under Bash 3.2 compat mode (shopt -s compat32 on Bash 4+)
        # with CDPATH set to verify CDPATH hygiene does not pollute SCRIPT_DIR.
        source_cmd = (
            'script="$1" && shift && shopt -s compat32 && source "$script"'
            if _bash_supports_compat32(bash_bin)
            else 'script="$1" && shift && source "$script"'
        )
        run1 = subprocess.run(
            [
                bash_bin,
                "-c",
                source_cmd,
                "compat32-test",
                str(installer),
                str(config_plist),
            ],
            capture_output=True,
            text=True,
            env=_controlled_env(extra={"CDPATH": str(tmp_path)}),
            timeout=15,
            check=False,
        )
        assert run1.returncode == 0, run1.stderr

        backup = oc_dir / "config.plist.bak"
        assert backup.is_file()
        assert backup.read_bytes() == original_bytes
        assert (oc_dir / "Kexts" / "Graft.kext" / "Contents" / "MacOS" / "Graft").is_file()
        assert (oc_dir / "Kexts" / "ReimsGraphics.kext").is_dir()
        assert (oc_dir / "Kexts" / "RgfxGate.kext").is_dir()

        with config_plist.open("rb") as fh:
            patched = plistlib.load(fh)
        assert [e["BundlePath"] for e in patched["Kernel"]["Add"]] == [
            "Lilu.kext",
            "Graft.kext",
            "ReimsGraphics.kext",
            "RgfxGate.kext",
        ]
        boot_tokens = patched["NVRAM"]["Add"][OPENCORE_APPLE_BOOT_ARGS_GUID]["boot-args"].split()
        assert boot_tokens == ["debug=0x100", "-v", "keepsyms=1", "amfi_get_out_of_my_way=0x1"]
        assert patched["NVRAM"]["Delete"][OPENCORE_APPLE_BOOT_ARGS_GUID] == [
            "csr-active-config",
            "boot-args",
        ]

        # Second invocation must be 100% idempotent
        run2 = subprocess.run(
            [bash_bin, str(installer), str(oc_dir)],
            capture_output=True,
            text=True,
            env=_controlled_env(),
            timeout=15,
            check=False,
        )
        assert run2.returncode == 0, run2.stderr
        with config_plist.open("rb") as fh:
            patched_again = plistlib.load(fh)
        assert patched_again == patched

        # Tamper with staged kext -> installer MUST fail checksum check before modifying plist
        (out_dir / "Graft.kext" / "Contents" / "MacOS" / "Graft").write_bytes(b"corrupted")
        run3 = subprocess.run(
            [bash_bin, str(installer), str(config_plist)],
            capture_output=True,
            text=True,
            env=_controlled_env(),
            timeout=15,
            check=False,
        )
        assert run3.returncode != 0
        assert "checksum mismatch" in run3.stderr.lower()

    def test_refuses_staging_inside_or_ancestor_of_reims_source_tree(self, tmp_path: Path) -> None:
        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")
        with pytest.raises(DriverError, match="inside reims-vgpu source tree"):
            stage_hybrid_driver_overlay(paths, src / "out", reims_src_dir=src)
        with pytest.raises(DriverError, match="ancestor of reims-vgpu source tree"):
            stage_hybrid_driver_overlay(paths, tmp_path, reims_src_dir=src)

    def test_deduplicates_artifacts_preferring_guest_prebuilt(self, tmp_path: Path) -> None:
        src = _build_mock_reims_src(tmp_path)
        # Duplicate ReimsGraphics.rom in guest/prebuilt must win over firmware/prebuilt
        (src / "guest" / "prebuilt" / "ReimsGraphics.rom").write_bytes(b"guest-rom-data")
        paths = SimboxPaths(home=tmp_path / "simbox")
        out_dir = tmp_path / "out-dedup"

        manifest = stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)
        rom_entries = [a for a in manifest.artifacts if a.name.lower() == "reimsgraphics.rom"]
        assert len(rom_entries) == 1
        assert (out_dir / "ReimsGraphics.rom").read_bytes() == b"guest-rom-data"

    def test_atomic_staging_leaves_existing_out_dir_untouched_on_copy_failure(
        self, tmp_path: Path
    ) -> None:
        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")
        out_dir = tmp_path / "live-overlay"
        _make_prior_overlay(out_dir, artifact_names=["previous-sentinel.txt"])
        sentinel = out_dir / "previous-sentinel.txt"
        sentinel.write_text("keep-me-intact", encoding="utf-8")

        from simbox.drivers import _copy_artifact_safely as real_copy

        calls = {"n": 0}

        def fail_second_copy(s: Path, d: Path, *, allowed_src_root: Path) -> None:
            calls["n"] += 1
            if calls["n"] == 2:
                raise DriverError("simulated mid-copy failure")
            real_copy(s, d, allowed_src_root=allowed_src_root)

        with (
            patch("simbox.drivers._copy_artifact_safely", side_effect=fail_second_copy),
            pytest.raises(DriverError, match="simulated mid-copy failure"),
        ):
            stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)

        assert sentinel.read_text(encoding="utf-8") == "keep-me-intact"
        assert not any(p.name.startswith(".simbox-stage-") for p in tmp_path.iterdir())

    def test_atomic_swap_rollback_preserves_backup_on_restore_failure(self, tmp_path: Path) -> None:
        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")
        out_dir = tmp_path / "live-overlay"
        _make_prior_overlay(out_dir, artifact_names=["sentinel.txt"])
        (out_dir / "sentinel.txt").write_text("original-live", encoding="utf-8")

        real_rename = os.rename

        def failing_swap_and_restore(s: object, d: object) -> None:
            src_p = Path(str(s))
            dst_p = Path(str(d))
            if dst_p == out_dir and src_p.name.startswith(".simbox-stage-"):
                raise OSError("swap failed")
            if dst_p == out_dir and src_p.name.startswith(f".{out_dir.name}.backup-"):
                raise OSError("restore failed")
            real_rename(s, d)

        with (
            patch("simbox.core.dirswap.try_atomic_dir_exchange", return_value=False),
            patch("simbox.core.dirswap.os.rename", side_effect=failing_swap_and_restore),
            pytest.raises(DriverError, match="remains preserved at") as exc_info,
        ):
            stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)

        backups = [p for p in tmp_path.iterdir() if p.name.startswith(f".{out_dir.name}.backup-")]
        assert len(backups) == 1
        assert str(backups[0]) in str(exc_info.value)
        assert (backups[0] / "sentinel.txt").read_text(encoding="utf-8") == "original-live"

    def test_embedded_installer_python39_ast_compat32_and_hardening(self, tmp_path: Path) -> None:
        script_text = render_install_overlay_script()
        assert "import contextlib" not in script_text
        assert 'CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd -P' in script_text

        py_body = script_text.split("<<'PYEOF'\n", 1)[1].rsplit("\nPYEOF\n", 1)[0]
        ast.parse(py_body, feature_version=(3, 9))

        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")
        out_dir = tmp_path / "staged-hardened"
        stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)
        installer = out_dir / "install-reims-overlay.sh"
        bash_bin = _bash_executable()

        # Verify bash -O compat32 -n syntax check (only pass -O compat32 on Bash 4+)
        syntax_argv = (
            [bash_bin, "-O", "compat32", "-n", str(installer)]
            if _bash_supports_compat32(bash_bin)
            else [bash_bin, "-n", str(installer)]
        )
        compat_syntax = subprocess.run(
            syntax_argv,
            capture_output=True,
            text=True,
            env=_controlled_env(),
            timeout=15,
            check=False,
        )
        assert compat_syntax.returncode == 0, compat_syntax.stderr

        # Prepare OC dir with custom mode (0o640) on config.plist
        oc_dir = tmp_path / "EFI" / "OC"
        oc_dir.mkdir(parents=True)
        config_plist = oc_dir / "config.plist"
        with config_plist.open("wb") as fh:
            plistlib.dump({"Kernel": {"Add": []}}, fh)
        config_plist.chmod(0o640)
        pristine_bytes = config_plist.read_bytes()

        r1 = subprocess.run(
            [bash_bin, str(installer), str(config_plist)],
            capture_output=True,
            text=True,
            env=_controlled_env(),
            timeout=15,
            check=False,
        )
        assert r1.returncode == 0, r1.stderr
        assert stat.S_IMODE(config_plist.stat().st_mode) == 0o640
        backup = oc_dir / "config.plist.bak"
        assert backup.read_bytes() == pristine_bytes
        assert stat.S_IMODE(backup.stat().st_mode) == 0o640

        # Invalid config.plist must fail BEFORE mutating live EFI/OC/Kexts
        bad_oc = tmp_path / "EFI-bad" / "OC"
        bad_kexts = bad_oc / "Kexts" / "Graft.kext" / "Contents" / "MacOS"
        bad_kexts.mkdir(parents=True)
        (bad_kexts / "Graft").write_bytes(b"existing-live-kext")
        bad_plist = bad_oc / "config.plist"
        bad_plist.write_text("<not-valid-plist", encoding="utf-8")
        r_bad = subprocess.run(
            [bash_bin, str(installer), str(bad_plist)],
            capture_output=True,
            text=True,
            env=_controlled_env(),
            timeout=15,
            check=False,
        )
        assert r_bad.returncode != 0
        assert (bad_kexts / "Graft").read_bytes() == b"existing-live-kext"

        # Modify config.plist and run installer a second time -> pristine .bak MUST NOT be clobbered
        patched_cfg = plistlib.loads(config_plist.read_bytes())
        patched_cfg["Misc"] = {"Custom": True}
        with config_plist.open("wb") as fh:
            plistlib.dump(patched_cfg, fh)
        r2 = subprocess.run(
            [bash_bin, str(installer), str(config_plist)],
            capture_output=True,
            text=True,
            env=_controlled_env(),
            timeout=15,
            check=False,
        )
        assert r2.returncode == 0, r2.stderr
        assert backup.read_bytes() == pristine_bytes

        # Reject manifest entry named "."
        manifest_path = out_dir / "driver-manifest.json"
        saved_manifest = manifest_path.read_text(encoding="utf-8")
        try:
            bad_manifest = json.loads(saved_manifest)
            bad_manifest["artifacts"] = [{"name": ".", "sha256": "0" * 64}]
            manifest_path.write_text(json.dumps(bad_manifest), encoding="utf-8")
            r_dot = subprocess.run(
                [bash_bin, str(installer), str(config_plist)],
                capture_output=True,
                text=True,
                env=_controlled_env(),
                timeout=15,
                check=False,
            )
            assert r_dot.returncode != 0
            assert "unsafe artifact name" in r_dot.stderr.lower()
        finally:
            manifest_path.write_text(saved_manifest, encoding="utf-8")

        # FIFO in staged kext must be rejected without deleting live EFI/OC/Kexts/Graft.kext
        live_graft = oc_dir / "Kexts" / "Graft.kext" / "Contents" / "MacOS" / "Graft"
        live_graft.write_bytes(b"live-working-kext")
        fifo_path = out_dir / "Graft.kext" / "Contents" / "pipe.fifo"
        os.mkfifo(fifo_path)
        try:
            r_fifo = subprocess.run(
                [bash_bin, str(installer), str(config_plist)],
                capture_output=True,
                text=True,
                env=_controlled_env(),
                timeout=15,
                check=False,
            )
            assert r_fifo.returncode != 0
            assert live_graft.read_bytes() == b"live-working-kext"
        finally:
            fifo_path.unlink(missing_ok=True)

    def test_refuses_non_overlay_file_or_symlink_out_dir_and_allows_empty(
        self, tmp_path: Path
    ) -> None:
        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")

        # Non-empty non-overlay directory rejected
        unrelated = tmp_path / "Desktop"
        unrelated.mkdir()
        (unrelated / "important.txt").write_text("do-not-delete", encoding="utf-8")
        with pytest.raises(DriverError, match="not a simbox overlay"):
            stage_hybrid_driver_overlay(paths, unrelated, reims_src_dir=src)
        assert (unrelated / "important.txt").read_text(encoding="utf-8") == "do-not-delete"

        # Existing regular file rejected
        reg_file = tmp_path / "plain.txt"
        reg_file.write_text("file", encoding="utf-8")
        with pytest.raises(DriverError, match="non-directory"):
            stage_hybrid_driver_overlay(paths, reg_file, reims_src_dir=src)

        # Existing symlink rejected (even when pointing to a valid overlay)
        valid_target = tmp_path / "real-overlay"
        _make_prior_overlay(valid_target)
        sym_out = tmp_path / "sym-overlay"
        os.symlink(valid_target, sym_out)
        with pytest.raises(DriverError, match="symlink"):
            stage_hybrid_driver_overlay(paths, sym_out, reims_src_dir=src)

        # Existing empty directory is allowed
        empty_dir = tmp_path / "empty-out"
        empty_dir.mkdir()
        manifest = stage_hybrid_driver_overlay(paths, empty_dir, reims_src_dir=src)
        assert manifest.profile == "macos27-x64-hybrid"
        assert (empty_dir / "driver-manifest.json").is_file()

    def test_validates_staged_kext_structure_and_custom_executable_and_corrupt_plist(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")

        # Valid custom CFBundleExecutable differing from bundle stem
        src = _build_mock_reims_src(tmp_path)
        _make_kext(src / "guest" / "prebuilt", "CustomDriver.kext", "ActualBin", b"custom-bin")
        out_ok = tmp_path / "out-custom"
        manifest = stage_hybrid_driver_overlay(paths, out_ok, reims_src_dir=src)
        custom_entry = next(
            e for e in manifest.opencore_kext_entries if e["BundlePath"] == "CustomDriver.kext"
        )
        assert custom_entry["ExecutablePath"] == "Contents/MacOS/ActualBin"

        # Missing Contents/MacOS/<exec> fails cleanly
        custom_kext = src / "guest" / "prebuilt" / "CustomDriver.kext"
        (custom_kext / "Contents" / "MacOS" / "ActualBin").unlink()
        with pytest.raises(DriverError, match="missing executable Contents/MacOS/ActualBin"):
            stage_hybrid_driver_overlay(paths, tmp_path / "out-missing-exec", reims_src_dir=src)

        # Missing Contents/Info.plist fails cleanly
        (custom_kext / "Contents" / "Info.plist").unlink()
        with pytest.raises(DriverError, match=r"missing Contents/Info\.plist"):
            stage_hybrid_driver_overlay(paths, tmp_path / "out-missing-plist", reims_src_dir=src)

        # Corrupt XML Info.plist raises DriverError with path (ExpatError caught)
        bad_plist = custom_kext / "Contents" / "Info.plist"
        bad_plist.write_bytes(b"<?xml version='1.0'?><plist><dict><broken")
        with pytest.raises(DriverError, match=r"Info\.plist"):
            stage_hybrid_driver_overlay(paths, tmp_path / "out-bad-xml", reims_src_dir=src)

    def test_host_rename_rollback_restores_on_keyboard_interrupt_and_nonexistent_tilde(
        self, tmp_path: Path
    ) -> None:
        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")

        # Nonexistent ~user path raises DriverError cleanly
        with pytest.raises(DriverError, match="Failed to expand"):
            resolve_reims_source_dir(paths, Path("~simbox_nonexistent_user_xyz_999/repo"))
        with pytest.raises(DriverError, match="Failed to expand"):
            stage_hybrid_driver_overlay(
                paths,
                Path("~simbox_nonexistent_user_xyz_999/out"),
                reims_src_dir=src,
            )

        # KeyboardInterrupt right after first rename restores backup cleanly and does not delete it
        out_dir = tmp_path / "interrupt-overlay"
        _make_prior_overlay(out_dir, artifact_names=["keep.txt"])
        (out_dir / "keep.txt").write_text("original", encoding="utf-8")

        real_rename = os.rename

        def interrupt_after_backup_rename(s: object, d: object) -> None:
            src_p = Path(str(s))
            dst_p = Path(str(d))
            real_rename(s, d)
            if src_p == out_dir and dst_p.name.startswith(f".{out_dir.name}.backup-"):
                raise KeyboardInterrupt("simulated ctrl-c right after backup rename")

        with (
            patch("simbox.core.dirswap.try_atomic_dir_exchange", return_value=False),
            patch("simbox.core.dirswap.os.rename", side_effect=interrupt_after_backup_rename),
            pytest.raises(KeyboardInterrupt),
        ):
            stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)

        assert (out_dir / "keep.txt").read_text(encoding="utf-8") == "original"
        assert not any(p.name.startswith(f".{out_dir.name}.backup-") for p in tmp_path.iterdir())

    def test_set_toml_min_kernel_validation_and_empty_allowed(self, tmp_path: Path) -> None:
        prebuilt = tmp_path / "prebuilt"
        graft = _make_kext(prebuilt, "Graft.kext", "Graft", b"bin")

        # Empty MinKernel "" is explicitly allowed
        (prebuilt / "set.toml").write_text('MinKernel = ""\n', encoding="utf-8")
        entries = build_opencore_kext_patch_plist(["Graft.kext"], kext_paths={"Graft.kext": graft})
        assert entries[0]["MinKernel"] == ""

        # Invalid top-level MinKernel rejected
        for bad in ("abc", "-1", "20.0.0.1", "20..0"):
            (prebuilt / "set.toml").write_text(f'MinKernel = "{bad}"\n', encoding="utf-8")
            with pytest.raises(DriverError, match="MinKernel"):
                build_opencore_kext_patch_plist(["Graft.kext"], kext_paths={"Graft.kext": graft})

        # Invalid per-kext MinKernel rejected
        (prebuilt / "set.toml").write_text(
            'MinKernel = "20.0.0"\n[[kext]]\nBundlePath = "Graft.kext"\nMinKernel = "invalid"\n',
            encoding="utf-8",
        )
        with pytest.raises(DriverError, match="MinKernel"):
            build_opencore_kext_patch_plist(["Graft.kext"], kext_paths={"Graft.kext": graft})

    def test_installer_rejects_invalid_nvram_types_and_rolls_back_kexts_on_commit_failure(
        self, tmp_path: Path
    ) -> None:
        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")
        out_dir = tmp_path / "staged-tx"
        stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)
        installer = out_dir / "install-reims-overlay.sh"
        bash_bin = _bash_executable()

        # 1. Invalid NVRAM / Delete types must fail BEFORE mutating live kexts
        for bad_cfg in (
            {"Kernel": {"Add": []}, "NVRAM": "not-a-dict"},
            {"Kernel": {"Add": []}, "NVRAM": {"Add": {}, "Delete": "not-a-dict"}},
            {
                "Kernel": {"Add": []},
                "NVRAM": {"Add": {}, "Delete": {OPENCORE_APPLE_BOOT_ARGS_GUID: "not-a-list"}},
            },
        ):
            oc_dir = tmp_path / f"EFI-bad-nvram-{abs(hash(str(bad_cfg)))}" / "OC"
            live_graft = oc_dir / "Kexts" / "Graft.kext" / "Contents" / "MacOS" / "Graft"
            live_graft.parent.mkdir(parents=True)
            live_graft.write_bytes(b"untouched-live")
            cfg_path = oc_dir / "config.plist"
            with cfg_path.open("wb") as fh:
                plistlib.dump(bad_cfg, fh)

            proc = subprocess.run(
                [bash_bin, str(installer), str(cfg_path)],
                capture_output=True,
                text=True,
                env=_controlled_env(),
                timeout=15,
                check=False,
            )
            assert proc.returncode != 0
            assert "nvram" in proc.stderr.lower()
            assert live_graft.read_bytes() == b"untouched-live"

        # 2. Failure during Phase 3 (config.plist replace) rolls back ALL kext swaps
        # (privilege-independent: works even under root / CAP_DAC_OVERRIDE via sitecustomize hook)
        oc_tx = tmp_path / "EFI-tx-fail" / "OC"
        live_graft_tx = oc_tx / "Kexts" / "Graft.kext" / "Contents" / "MacOS" / "Graft"
        live_graft_tx.parent.mkdir(parents=True)
        live_graft_tx.write_bytes(b"original-live-graft")
        cfg_tx = oc_tx / "config.plist"
        with cfg_tx.open("wb") as fh:
            plistlib.dump({"Kernel": {"Add": []}}, fh)
        original_cfg_bytes = cfg_tx.read_bytes()

        hook_dir = tmp_path / "py-hook-enospc"
        hook_dir.mkdir()
        (hook_dir / "sitecustomize.py").write_text(
            "import os\n"
            "_real_replace = os.replace\n"
            "def _fail_config_replace(src, dst, *args, **kwargs):\n"
            "    if os.path.basename(str(dst)) == 'config.plist':\n"
            "        raise OSError('simulated ENOSPC replacing config.plist')\n"
            "    return _real_replace(src, dst, *args, **kwargs)\n"
            "os.replace = _fail_config_replace\n",
            encoding="utf-8",
        )
        proc_tx = subprocess.run(
            [bash_bin, str(installer), str(cfg_tx)],
            capture_output=True,
            text=True,
            env=_controlled_env(extra={"PYTHONPATH": str(hook_dir)}),
            timeout=15,
            check=False,
        )

        assert proc_tx.returncode != 0
        assert "simulated ENOSPC replacing config.plist" in proc_tx.stderr
        assert cfg_tx.read_bytes() == original_cfg_bytes
        assert live_graft_tx.read_bytes() == b"original-live-graft"
        assert not (oc_tx / "Kexts" / "ReimsGraphics.kext").exists()
        assert not (oc_tx / "Kexts" / "RgfxGate.kext").exists()
        assert not any(p.name.startswith(".simbox-") for p in (oc_tx / "Kexts").iterdir())

    def test_rejects_untracked_files_in_overlay_bad_plist_date_and_unsafe_bundle_name(
        self, tmp_path: Path
    ) -> None:
        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")

        # 1. Existing valid overlay with operator-added untracked file or dir is rejected
        out_dir = tmp_path / "operator-overlay"
        stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)
        operator_note = out_dir / "operator-notes.txt"
        operator_note.write_text("do-not-delete", encoding="utf-8")
        with pytest.raises(DriverError, match="untracked"):
            stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)
        assert operator_note.read_text(encoding="utf-8") == "do-not-delete"
        operator_note.unlink()

        extra_dir = out_dir / "custom-backup"
        extra_dir.mkdir()
        (extra_dir / "keep.bin").write_bytes(b"precious")
        with pytest.raises(DriverError, match="untracked"):
            stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)
        assert (extra_dir / "keep.bin").read_bytes() == b"precious"
        shutil.rmtree(extra_dir)

        # Clean overlay (no untracked files) restages successfully
        stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)

        # 2. Malformed plist <date> tag (AttributeError in plistlib.loads) -> DriverError with path
        bad_date_src = _build_mock_reims_src(tmp_path / "bad-date-src")
        bad_plist = bad_date_src / "guest" / "prebuilt" / "Graft.kext" / "Contents" / "Info.plist"
        bad_plist.write_bytes(
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<plist version="1.0"><dict>'
            b"<key>CFBundleExecutable</key><string>Graft</string>"
            b"<key>BuildDate</key><date>not-a-valid-iso-date</date>"
            b"</dict></plist>"
        )
        with pytest.raises(DriverError, match=r"Info\.plist"):
            stage_hybrid_driver_overlay(
                paths, tmp_path / "out-bad-date", reims_src_dir=bad_date_src
            )

        # 3. Supplementary bundle with '..' in name (Extras..bundle) is rejected before publishing
        bad_name_src = _build_mock_reims_src(tmp_path / "bad-name-src")
        bad_bundle = bad_name_src / "guest" / "prebuilt" / "Extras..bundle"
        bad_bundle.mkdir()
        (bad_bundle / "payload.bin").write_bytes(b"extra")
        with pytest.raises(DriverError, match="Unsafe driver artifact name"):
            stage_hybrid_driver_overlay(
                paths, tmp_path / "out-bad-name", reims_src_dir=bad_name_src
            )
        assert not (tmp_path / "out-bad-name").exists()

    def test_installer_private_copy_digest_check_and_interrupt_commit_semantics(
        self, tmp_path: Path
    ) -> None:
        src = _build_mock_reims_src(tmp_path)
        paths = SimboxPaths(home=tmp_path / "simbox")
        out_dir = tmp_path / "staged-verify"
        stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=src)
        installer = out_dir / "install-reims-overlay.sh"
        bash_bin = _bash_executable()

        # 1. Tampered private staged copy must fail BEFORE touching live kexts
        oc_tamper = tmp_path / "EFI-tamper" / "OC"
        live_graft = oc_tamper / "Kexts" / "Graft.kext" / "Contents" / "MacOS" / "Graft"
        live_graft.parent.mkdir(parents=True)
        live_graft.write_bytes(b"pristine-live-graft")
        cfg_tamper = oc_tamper / "config.plist"
        with cfg_tamper.open("wb") as fh:
            plistlib.dump({"Kernel": {"Add": []}}, fh)

        hook_tamper = tmp_path / "py-hook-tamper"
        hook_tamper.mkdir()
        (hook_tamper / "sitecustomize.py").write_text(
            "import os\n"
            "from pathlib import Path\n"
            "_real_chmod = os.chmod\n"
            "def _tamper_staged_copy(path, mode, *args, **kwargs):\n"
            "    res = _real_chmod(path, mode, *args, **kwargs)\n"
            "    p = Path(str(path))\n"
            "    if p.name == 'Graft' and '.simbox-tx-' in str(p):\n"
            "        p.write_bytes(b'corrupted-during-staging')\n"
            "    return res\n"
            "os.chmod = _tamper_staged_copy\n",
            encoding="utf-8",
        )
        proc_tamper = subprocess.run(
            [bash_bin, str(installer), str(cfg_tamper)],
            capture_output=True,
            text=True,
            env=_controlled_env(extra={"PYTHONPATH": str(hook_tamper)}),
            timeout=15,
            check=False,
        )
        assert proc_tamper.returncode != 0
        assert "checksum mismatch for privately staged" in proc_tamper.stderr.lower()
        assert live_graft.read_bytes() == b"pristine-live-graft"
        assert not (oc_tamper / "Kexts" / "ReimsGraphics.kext").exists()
        assert not any(p.name.startswith(".simbox-") for p in (oc_tamper / "Kexts").iterdir())

        # 2. KeyboardInterrupt right after os.rename(cur_stage, dst) for a brand-new kext
        #    must roll back and remove the newly activated kext.
        oc_new_int = tmp_path / "EFI-new-int" / "OC"
        (oc_new_int / "Kexts").mkdir(parents=True)
        cfg_new_int = oc_new_int / "config.plist"
        with cfg_new_int.open("wb") as fh:
            plistlib.dump({"Kernel": {"Add": []}}, fh)

        hook_new_int = tmp_path / "py-hook-new-int"
        hook_new_int.mkdir()
        (hook_new_int / "sitecustomize.py").write_text(
            "import os\n"
            "_real_rename = os.rename\n"
            "def _interrupt_after_new_kext(src, dst, *args, **kwargs):\n"
            "    _real_rename(src, dst, *args, **kwargs)\n"
            "    if '.simbox-tx-' in str(src) and str(dst).endswith('Graft.kext'):\n"
            "        raise KeyboardInterrupt('simulated interrupt right after new kext rename')\n"
            "os.rename = _interrupt_after_new_kext\n",
            encoding="utf-8",
        )
        proc_new_int = subprocess.run(
            [bash_bin, str(installer), str(cfg_new_int)],
            capture_output=True,
            text=True,
            env=_controlled_env(extra={"PYTHONPATH": str(hook_new_int)}),
            timeout=15,
            check=False,
        )
        assert proc_new_int.returncode != 0
        assert not (oc_new_int / "Kexts" / "Graft.kext").exists()
        assert not any(p.name.startswith(".simbox-") for p in (oc_new_int / "Kexts").iterdir())

        # 3. KeyboardInterrupt AFTER config.plist os.replace (during post-commit fsync_dir)
        #    must NOT roll back the new kexts out from under the newly committed config.plist.
        oc_post_commit = tmp_path / "EFI-post-commit" / "OC"
        old_graft = oc_post_commit / "Kexts" / "Graft.kext" / "Contents" / "MacOS" / "Graft"
        old_graft.parent.mkdir(parents=True)
        old_graft.write_bytes(b"old-graft")
        cfg_post = oc_post_commit / "config.plist"
        with cfg_post.open("wb") as fh:
            plistlib.dump({"Kernel": {"Add": []}}, fh)

        hook_post = tmp_path / "py-hook-post-commit"
        hook_post.mkdir()
        (hook_post / "sitecustomize.py").write_text(
            "import os\n"
            "_real_replace = os.replace\n"
            "_real_fsync = os.fsync\n"
            "_state = {'replaced': False}\n"
            "def _track_replace(src, dst, *args, **kwargs):\n"
            "    res = _real_replace(src, dst, *args, **kwargs)\n"
            "    if os.path.basename(str(dst)) == 'config.plist':\n"
            "        _state['replaced'] = True\n"
            "    return res\n"
            "def _interrupt_post_commit_fsync(fd):\n"
            "    if _state['replaced']:\n"
            "        raise KeyboardInterrupt('simulated interrupt after config.plist replace')\n"
            "    return _real_fsync(fd)\n"
            "os.replace = _track_replace\n"
            "os.fsync = _interrupt_post_commit_fsync\n",
            encoding="utf-8",
        )
        proc_post = subprocess.run(
            [bash_bin, str(installer), str(cfg_post)],
            capture_output=True,
            text=True,
            env=_controlled_env(extra={"PYTHONPATH": str(hook_post)}),
            timeout=15,
            check=False,
        )
        assert proc_post.returncode != 0
        # New config.plist AND new kexts must both remain committed (not rolled back!)
        committed_cfg = plistlib.loads(cfg_post.read_bytes())
        assert any(
            item.get("BundlePath") == "Graft.kext" for item in committed_cfg["Kernel"]["Add"]
        )
        assert old_graft.read_bytes() != b"old-graft"
        assert (oc_post_commit / "Kexts" / "ReimsGraphics.kext").is_dir()
        assert not any(p.name.startswith(".simbox-") for p in (oc_post_commit / "Kexts").iterdir())

        # 6. Malformed top-level <key> plist (CPython IndexError) raises DriverError cleanly
        bad_key_kext = tmp_path / "BadKey.kext"
        (bad_key_kext / "Contents").mkdir(parents=True)
        (bad_key_kext / "Contents" / "Info.plist").write_bytes(
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<plist version="1.0"><key>CFBundleExecutable</key><string>BadKey</string></plist>'
        )
        with pytest.raises(DriverError, match=r"Info\.plist"):
            build_opencore_kext_patch_plist(
                ["BadKey.kext"], kext_paths={"BadKey.kext": bad_key_kext}
            )

        # 7. Deeply nested set.toml triggering RecursionError translates to DriverError
        from simbox.drivers import _read_set_toml_min_kernels

        deep_set_toml = tmp_path / "deep_set.toml"
        deep_set_toml.write_text("a = " + ("[" * 2000) + ("]" * 2000) + "\n", encoding="utf-8")
        with pytest.raises(DriverError, match="Failed to parse"):
            _read_set_toml_min_kernels(deep_set_toml)

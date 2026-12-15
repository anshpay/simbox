from __future__ import annotations

import contextlib
import json
import os
import shlex
import stat
import subprocess
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from unittest.mock import patch

import pytest
from _engine_helpers import (
    _REAL_SHUTIL_WHICH,
    _make_exec,
)

from simbox.engine import (
    get_engine_status,
    install_engine_from_source,
)
from simbox.engine.patches import (
    _append_native_encoded_rustflags,
    _append_native_rustflags,
    _configure_has_march,
    _configure_tri_state_flag,
    _detect_host_ram_bytes,
    _detect_install_ctl_host_key,
    _extract_target_cpu_from_tokens,
    _find_qemu_configure_block,
    _patch_install_ctl_disable_spice,
    _patch_install_ctl_perf_flags,
    _patch_reims_ctl_tcg_tb_size,
    _pkg_config_exists,
    _rust_env_targets_native_cpu,
    _tokenize_configure_block,
)
from simbox.engine.source_build import _source_install_lock
from simbox.engine.status import _hash_regular_file_sha256
from simbox.errors import (
    EngineInstallError,
    SubprocessError,
)
from simbox.paths import (
    SimboxPaths,
    atomic_write_json,
    atomic_write_text,
    xdg_data_home,
)


class TestWave3SourceBuildOptimizations:
    def test_detect_host_ram_bytes_and_pkg_config_exists(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        meminfo = tmp_path / "meminfo"
        meminfo.write_text("MemTotal:       16777216 kB\nMemFree: 1000 kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)
        assert _detect_host_ram_bytes() == 16 * 1024**3

        meminfo.write_text("MemFree: 1000 kB\n", encoding="utf-8")
        assert _detect_host_ram_bytes() is None

        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", tmp_path / "missing")
        assert _detect_host_ram_bytes() is None

        # _pkg_config_exists validates package name and runs pkg-config with -- and timeout=10
        assert _pkg_config_exists("--version") is False
        assert _pkg_config_exists("bad pkg") is False

        monkeypatch.setattr(
            "shutil.which",
            lambda name: "/usr/bin/pkg-config" if name == "pkg-config" else None,
        )

        def fake_pkg_ok(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            assert cmd == ["/usr/bin/pkg-config", "--exists", "--", "liburing"]
            assert kwargs.get("timeout") == 10
            env = kwargs.get("env")
            assert isinstance(env, dict) and env.get("LC_ALL") == "C"
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=fake_pkg_ok):
            assert _pkg_config_exists("liburing") is True

        with patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["pkg-config"], timeout=10),
        ):
            assert _pkg_config_exists("liburing") is False

    def test_patch_install_ctl_perf_flags_idempotent_and_never_adds_o3_lto(self) -> None:
        script = """\
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(
      --enable-kvm
      --enable-spice
    )
    ;;
  Darwin/arm64)
    QEMU_CONFIGURE=(--enable-hvf)
    ;;
esac
"""
        patched, changed = _patch_install_ctl_perf_flags(
            script,
            disable_qom_cast_debug=True,
            enable_io_uring=True,
            native_march=True,
        )
        assert changed is True
        assert "--disable-qom-cast-debug" in patched
        assert "--enable-linux-io-uring" in patched
        assert "'--extra-cflags=-march=native'" in patched
        assert "-O3" not in patched
        assert "--enable-lto" not in patched
        # Darwin block must stay untouched
        assert "QEMU_CONFIGURE=(--enable-hvf)" in patched

        # Idempotent on second call
        patched2, changed2 = _patch_install_ctl_perf_flags(
            patched,
            disable_qom_cast_debug=True,
            enable_io_uring=True,
            native_march=True,
        )
        assert changed2 is False
        assert patched2 == patched

        # Single-line array also works cleanly
        single = (
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm)\n"
            "    ;;\n"
            "esac\n"
        )
        p_single, c_single = _patch_install_ctl_perf_flags(single, disable_qom_cast_debug=True)
        assert c_single is True
        assert "QEMU_CONFIGURE=(--enable-kvm --disable-qom-cast-debug)" in p_single

        # Missing block returns (text, False) without crashing
        assert _patch_install_ctl_perf_flags("#!/bin/bash\nexit 0\n") == (
            "#!/bin/bash\nexit 0\n",
            False,
        )

        # Rejects non-bool args
        with pytest.raises(EngineInstallError, match="disable_qom_cast_debug"):
            _patch_install_ctl_perf_flags(script, disable_qom_cast_debug=1)  # type: ignore[arg-type]

    def test_patch_reims_ctl_tcg_tb_size_and_rustflags(self) -> None:
        host_rs = (
            "fn accel(p: Profile, a: &str) -> &'static str {\n"
            "    match (p, a) {\n"
            '        (Profile::VmappleArm64, "tcg") => "tcg,thread=multi",\n'
            '        _ => "kvm",\n'
            "    }\n"
            "}\n"
        )
        patched, changed = _patch_reims_ctl_tcg_tb_size(host_rs)
        assert changed is True
        assert '(Profile::VmappleArm64, "tcg") => "tcg,thread=multi,tb-size=2048",' in patched

        # Idempotent
        patched2, changed2 = _patch_reims_ctl_tcg_tb_size(patched)
        assert changed2 is False
        assert patched2 == patched

        # Upstream drift returns cleanly without raising
        assert _patch_reims_ctl_tcg_tb_size("fn other() {}\n") == ("fn other() {}\n", False)

        # Invalid tb_size_mb rejected
        with pytest.raises(EngineInstallError, match="tb_size_mb"):
            _patch_reims_ctl_tcg_tb_size(host_rs, tb_size_mb=True)  # type: ignore[arg-type]
        with pytest.raises(EngineInstallError, match="tb_size_mb"):
            _patch_reims_ctl_tcg_tb_size(host_rs, tb_size_mb=16)

        # RUSTFLAGS helper appends cleanly and avoids duplicating target-cpu
        assert _append_native_rustflags(None) == "-C target-cpu=native"
        assert _append_native_rustflags("-C opt-level=2") == "-C opt-level=2 -C target-cpu=native"
        assert _append_native_rustflags("-C target-cpu=znver3") == "-C target-cpu=znver3"
        assert _append_native_rustflags("-Ctarget-cpu=native") == "-Ctarget-cpu=native"

    def test_install_from_source_optimizations_ram_threshold_restore_and_backcompat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "home"
        monkeypatch.setenv("HOME", str(fake_home))
        paths = SimboxPaths(home=tmp_path / "simbox")

        with pytest.raises(EngineInstallError, match="optimize_tcg"):
            install_engine_from_source(paths, optimize_tcg=1)  # type: ignore[arg-type]
        with pytest.raises(EngineInstallError, match="native_cpu"):
            install_engine_from_source(paths, native_cpu="yes")  # type: ignore[arg-type]

        install_script_text = (
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm --enable-spice)\n"
            "    ;;\n"
            "esac\n"
        )
        host_rs_text = '    (Profile::VmappleArm64, "tcg") => "tcg,thread=multi",\n'

        # 1. 16 GiB RAM + liburing + native_cpu=True patches both files and restores both
        meminfo = tmp_path / "meminfo"
        meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)

        observed_script: list[str] = []
        observed_host_rs: list[str] = []
        observed_env: list[dict[str, str]] = []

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
                host_rs = paths.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs"
                host_rs.parent.mkdir(parents=True, exist_ok=True)
                host_rs.write_text(host_rs_text, encoding="utf-8")
                (paths.engine_source_dir / ".git").mkdir(exist_ok=True)
            elif cmd[0].endswith("bash"):
                observed_script.append(Path(cmd[1]).read_text(encoding="utf-8"))
                host_rs = paths.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs"
                observed_host_rs.append(host_rs.read_text(encoding="utf-8"))
                assert env is not None
                observed_env.append(dict(env))
                _make_exec(fake_home / ".cargo" / "bin" / "reims-ctl")
                _make_exec(
                    xdg_data_home()
                    / "reims-ctl"
                    / "qemu"
                    / "current"
                    / "bin"
                    / "qemu-system-aarch64"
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
            patch("simbox.engine.source_build._pkg_config_exists", return_value=True),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run),
        ):
            status = install_engine_from_source(
                paths, ref="master", optimize_tcg=True, native_cpu=True
            )

        assert "--disable-qom-cast-debug" in observed_script[0]
        assert "--enable-linux-io-uring" in observed_script[0]
        assert "'--extra-cflags=-march=native'" in observed_script[0]
        assert "-O3" not in observed_script[0]
        assert "--enable-lto" not in observed_script[0]
        assert "tb-size=2048" in observed_host_rs[0]
        assert observed_env[0]["RUSTFLAGS"] == "-C target-cpu=native"

        # Both files restored cleanly after build
        script_path = paths.engine_source_dir / "scripts" / "install-ctl.sh"
        host_rs_path = paths.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs"
        assert script_path.read_text(encoding="utf-8") == install_script_text
        assert host_rs_path.read_text(encoding="utf-8") == host_rs_text

        # Source manifest & EngineStatus carry Wave 3 metadata
        assert status.tcg_tb_size_mb == 2048
        assert status.native_cpu is True
        assert status.qemu_native_march is True
        assert status.rust_native_cpu is True
        assert status.qom_cast_debug_disabled is True
        assert status.io_uring_enabled is True
        assert status.io_uring_state == "enabled"
        assert status.warnings == ()
        status_dict = status.to_dict()
        assert status_dict["tcg_tb_size_mb"] == 2048
        assert status_dict["native_cpu"] is True
        assert status_dict["qemu_native_march"] is True
        assert status_dict["rust_native_cpu"] is True
        assert status_dict["io_uring_state"] == "enabled"
        assert status_dict["warnings"] == []

        # 2. 8 GiB RAM host skips tb-size=2048 patch (keeps QEMU 1 GiB default);
        #    absent --enable/--disable-linux-io-uring records io_uring_enabled as None (auto).
        meminfo.write_text("MemTotal:        8388608 kB\n", encoding="utf-8")
        observed_host_rs.clear()
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run),
        ):
            status_8g = install_engine_from_source(paths, ref="master", optimize_tcg=True)
        assert "tb-size=2048" not in observed_host_rs[0]
        assert status_8g.tcg_tb_size_mb is None
        assert status_8g.io_uring_enabled is None
        assert status_8g.io_uring_state == "auto"
        assert status_8g.qom_cast_debug_disabled is True

        # 3. Failure restoring scripts/install-ctl.sh STILL restores host.rs independently
        meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
        real_atomic_write = atomic_write_text
        script_write_count = 0

        def flaky_atomic_write(path: Path, content: str, *, mode: int | None = None) -> None:
            nonlocal script_write_count
            if path == script_path:
                script_write_count += 1
                if script_write_count == 2:
                    raise OSError("simulated restore failure on install-ctl.sh")
            real_atomic_write(path, content, mode=mode)

        def failing_build(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                assert "tb-size=2048" in host_rs_path.read_text(encoding="utf-8")
                raise SubprocessError("compile failed", cmd=cmd, returncode=1)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build.atomic_write_text", side_effect=flaky_atomic_write),
            patch("simbox.engine.source_build._run_checked", side_effect=failing_build),
            pytest.raises(SubprocessError, match="compile failed"),
        ):
            install_engine_from_source(paths, ref="master", optimize_tcg=True)

        # host.rs MUST be restored even though install-ctl.sh restore threw OSError
        assert host_rs_path.read_text(encoding="utf-8") == host_rs_text

        # 4. Backwards compatibility: old source-manifest.json without Wave 3 keys loads cleanly
        atomic_write_json(
            paths.engine_dir / "source-manifest.json",
            {"source": "source", "tag": "master", "version": None, "spice_disabled": False},
        )
        legacy_status = get_engine_status(paths)
        assert legacy_status.source == "source"
        assert legacy_status.tcg_tb_size_mb is None
        assert legacy_status.native_cpu is None
        assert legacy_status.qom_cast_debug_disabled is None
        assert legacy_status.io_uring_enabled is None

    def test_rustflags_codegen_and_cargo_encoded_rustflags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. _append_native_rustflags recognizes --codegen target-cpu= and --codegen=target-cpu=
        assert (
            _append_native_rustflags("--codegen target-cpu=znver3") == "--codegen target-cpu=znver3"
        )
        assert (
            _append_native_rustflags("--codegen=target-cpu=native") == "--codegen=target-cpu=native"
        )
        assert (
            _append_native_rustflags("-C opt-level=2 --codegen target-cpu=x86-64-v3")
            == "-C opt-level=2 --codegen target-cpu=x86-64-v3"
        )
        assert (
            _append_native_rustflags("--codegen=opt-level=2")
            == "--codegen=opt-level=2 -C target-cpu=native"
        )

        # 2. _append_native_encoded_rustflags parses \x1f-delimited tokens cleanly
        assert _append_native_encoded_rustflags("") == "-C\x1ftarget-cpu=native"
        assert (
            _append_native_encoded_rustflags("-C\x1fopt-level=2")
            == "-C\x1fopt-level=2\x1f-C\x1ftarget-cpu=native"
        )
        for existing in (
            "-C\x1ftarget-cpu=znver3",
            "-Ctarget-cpu=znver3",
            "--codegen\x1ftarget-cpu=znver3",
            "--codegen=target-cpu=znver3",
        ):
            assert _append_native_encoded_rustflags(existing) == existing

        # 3. install_engine_from_source updates CARGO_ENCODED_RUSTFLAGS when present in env
        fake_home = tmp_path / "home_enc"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("CARGO_ENCODED_RUSTFLAGS", "-C\x1fopt-level=2")
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        paths = SimboxPaths(home=tmp_path / "simbox_enc")

        observed_env: list[dict[str, str]] = []
        script_text = (
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm)\n"
            "    ;;\n"
            "esac\n"
        )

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
                script.write_text(script_text, encoding="utf-8")
                (paths.engine_source_dir / ".git").mkdir(exist_ok=True)
            elif cmd[0].endswith("bash"):
                assert env is not None
                observed_env.append(dict(env))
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
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._detect_host_ram_bytes", return_value=None),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run),
        ):
            install_engine_from_source(paths, ref="master", optimize_tcg=False, native_cpu=True)

        assert observed_env[0]["CARGO_ENCODED_RUSTFLAGS"] == (
            "-C\x1fopt-level=2\x1f-C\x1ftarget-cpu=native"
        )
        assert "RUSTFLAGS" not in observed_env[0]

    def test_patch_install_ctl_perf_flags_quoted_spaced_comments_and_missing_block_manifest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        # 1. Quoted flags and spaced --extra-cflags with -march=native / -march=znver3 do not dup
        quoted_script = (
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(\n"
            "      '--disable-qom-cast-debug'\n"
            '      "--enable-linux-io-uring"\n'
            "      '--extra-cflags=-O2 -march=native'\n"
            "    )\n"
            "    ;;\n"
            "esac\n"
        )
        patched_q, changed_q = _patch_install_ctl_perf_flags(
            quoted_script,
            disable_qom_cast_debug=True,
            enable_io_uring=True,
            native_march=True,
        )
        assert changed_q is False
        assert patched_q == quoted_script

        znver3_script = (
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(\n"
            '      "--extra-cflags=-O2 -march=znver3"\n'
            "    )\n"
            "    ;;\n"
            "esac\n"
        )
        patched_z, changed_z = _patch_install_ctl_perf_flags(
            znver3_script,
            disable_qom_cast_debug=False,
            enable_io_uring=False,
            native_march=True,
        )
        assert changed_z is False
        assert patched_z == znver3_script

        # 2. #-commented flags are ignored (not treated as already present)
        commented_script = (
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(\n"
            "      --enable-kvm\n"
            "      # --disable-qom-cast-debug\n"
            "      # --enable-linux-io-uring\n"
            "      # '--extra-cflags=-march=native'\n"
            "    )\n"
            "    ;;\n"
            "esac\n"
        )
        patched_c, changed_c = _patch_install_ctl_perf_flags(
            commented_script,
            disable_qom_cast_debug=True,
            enable_io_uring=True,
            native_march=True,
        )
        assert changed_c is True
        active_lines = [
            line.strip() for line in patched_c.splitlines() if not line.strip().startswith("#")
        ]
        assert "--disable-qom-cast-debug" in active_lines
        assert "--enable-linux-io-uring" in active_lines
        assert "'--extra-cflags=-march=native'" in active_lines

        # 3. Missing QEMU_CONFIGURE block with native_cpu=True logs warning and records truthful
        #    manifest metadata (qemu_native_march=None, native_cpu=None)
        fake_home = tmp_path / "home_noblock"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)
        paths = SimboxPaths(home=tmp_path / "simbox_noblock")

        def fake_run_noblock(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if len(cmd) > 1 and cmd[1] == "clone":
                script = paths.engine_source_dir / "scripts" / "install-ctl.sh"
                script.parent.mkdir(parents=True, exist_ok=True)
                script.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
                (paths.engine_source_dir / ".git").mkdir(exist_ok=True)
            elif cmd[0].endswith("bash"):
                _make_exec(fake_home / ".cargo" / "bin" / "reims-ctl")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            caplog.at_level("WARNING", logger="simbox.engine"),
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._detect_host_ram_bytes", return_value=None),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run_noblock),
        ):
            st = install_engine_from_source(
                paths, ref="master", optimize_tcg=False, native_cpu=True
            )

        assert any("QEMU_CONFIGURE" in rec.message for rec in caplog.records)
        assert st.native_cpu is None
        assert st.qemu_native_march is None
        assert st.rust_native_cpu is True
        assert st.qom_cast_debug_disabled is None
        assert st.io_uring_enabled is None
        assert st.io_uring_state is None
        manifest = json.loads((paths.engine_dir / "source-manifest.json").read_text("utf-8"))
        assert manifest["qemu_native_march"] is None
        assert manifest["rust_native_cpu"] is True
        assert manifest["native_cpu"] is None
        assert manifest["qom_cast_debug_disabled"] is None
        assert manifest["io_uring_enabled"] is None
        assert manifest["io_uring_state"] is None
        from simbox.cli import _format_engine_status

        formatted_noblock = _format_engine_status(st)
        assert "partial (QEMU: unknown, Rust: native)" in formatted_noblock
        assert "QOM Cast Debug:" not in formatted_noblock
        assert "Linux io_uring:" not in formatted_noblock

    def test_install_from_source_keyboard_interrupt_preserves_modes_and_rejects_symlinks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "home_kb"
        monkeypatch.setenv("HOME", str(fake_home))
        paths = SimboxPaths(home=tmp_path / "simbox_kb")
        src_dir = paths.engine_source_dir
        (src_dir / ".git").mkdir(parents=True)

        install_script_text = (
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm)\n"
            "    ;;\n"
            "esac\n"
        )
        host_rs_text = '    (Profile::VmappleArm64, "tcg") => "tcg,thread=multi",\n'

        script_path = src_dir / "scripts" / "install-ctl.sh"
        script_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.write_text(install_script_text, encoding="utf-8")
        script_path.chmod(0o750)

        host_rs_path = src_dir / "crates" / "reims-ctl" / "src" / "host.rs"
        host_rs_path.parent.mkdir(parents=True, exist_ok=True)
        host_rs_path.write_text(host_rs_text, encoding="utf-8")
        host_rs_path.chmod(0o640)

        meminfo = tmp_path / "meminfo_16g"
        meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)

        # 1. KeyboardInterrupt inside atomic_write_text after patching host.rs restores BOTH
        #    files with their exact original modes (0o750 and 0o640)
        real_atomic_write = atomic_write_text
        interrupt_once = True

        def interrupt_after_host_write(
            path: Path, content: str, *, mode: int | None = None
        ) -> None:
            nonlocal interrupt_once
            real_atomic_write(path, content, mode=mode)
            if path == host_rs_path and interrupt_once:
                interrupt_once = False
                raise KeyboardInterrupt("simulated Ctrl-C right after os.replace")

        def noop_git(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch(
                "simbox.engine.source_build.atomic_write_text",
                side_effect=interrupt_after_host_write,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=noop_git),
            pytest.raises(KeyboardInterrupt),
        ):
            install_engine_from_source(paths, ref="master", optimize_tcg=True)

        assert script_path.read_text(encoding="utf-8") == install_script_text
        assert stat.S_IMODE(script_path.stat().st_mode) == 0o750
        assert host_rs_path.read_text(encoding="utf-8") == host_rs_text
        assert stat.S_IMODE(host_rs_path.stat().st_mode) == 0o640

        # 2. Symlinked scripts/install-ctl.sh rejected
        outside_script = tmp_path / "outside.sh"
        outside_script.write_text(install_script_text, encoding="utf-8")
        script_path.unlink()
        script_path.symlink_to(outside_script)
        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=noop_git),
            pytest.raises(EngineInstallError, match="symlinked source file"),
        ):
            install_engine_from_source(paths, ref="master", optimize_tcg=True)
        script_path.unlink()

        # 3. Symlinked parent directory (scripts/) rejected
        outside_scripts_dir = tmp_path / "outside_scripts"
        outside_scripts_dir.mkdir()
        (outside_scripts_dir / "install-ctl.sh").write_text(install_script_text, encoding="utf-8")
        (src_dir / "scripts").rmdir()
        (src_dir / "scripts").symlink_to(outside_scripts_dir)
        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=noop_git),
            pytest.raises(EngineInstallError, match="symlinked directory"),
        ):
            install_engine_from_source(paths, ref="master", optimize_tcg=True)

        # Restore regular scripts/ dir, then test symlinked crates/reims-ctl/src/ dir
        (src_dir / "scripts").unlink()
        (src_dir / "scripts").mkdir()
        script_path.write_text(install_script_text, encoding="utf-8")

        outside_src = tmp_path / "outside_rust_src"
        outside_src.mkdir()
        (outside_src / "host.rs").write_text(host_rs_text, encoding="utf-8")
        host_rs_path.unlink()
        (src_dir / "crates" / "reims-ctl" / "src").rmdir()
        (src_dir / "crates" / "reims-ctl" / "src").symlink_to(outside_src)
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._run_checked", side_effect=noop_git),
            pytest.raises(EngineInstallError, match="symlinked directory"),
        ):
            install_engine_from_source(paths, ref="master", optimize_tcg=True)

    def test_minor9_huge_tb_size_nonpositive_manifest_tb_and_huge_meminfo(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Huge tb_size_mb raises EngineInstallError without triggering int-to-str ValueError
        with pytest.raises(EngineInstallError, match="bits"):
            _patch_reims_ctl_tcg_tb_size("fn a() {}", tb_size_mb=10**5000)

        # 2. Non-positive tcg_tb_size_mb in source-manifest.json is normalized to None
        fake_home = tmp_path / "home_tb"
        monkeypatch.setenv("HOME", str(fake_home))
        _make_exec(fake_home / ".cargo" / "bin" / "reims-ctl")
        paths = SimboxPaths(home=tmp_path / "simbox_tb")
        for bad_tb in (0, -2048):
            atomic_write_json(
                paths.engine_dir / "source-manifest.json",
                {"source": "source", "tag": "master", "tcg_tb_size_mb": bad_tb},
            )
            assert get_engine_status(paths).tcg_tb_size_mb is None

        # 3. Huge >4300-digit MemTotal in /proc/meminfo returns None even under
        #    PYTHONINTMAXSTRDIGITS=0 (enforced by explicit _MAX_MEMINFO_KB_DIGITS bound).
        meminfo = tmp_path / "huge_meminfo"
        meminfo.write_text(f"MemTotal: {'9' * 5000} kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)
        assert _detect_host_ram_bytes() is None

        meminfo.write_text(f"MemTotal: {'9' * 21} kB\n", encoding="utf-8")
        assert _detect_host_ram_bytes() is None

        meminfo.write_text("MemTotal: 0 kB\n", encoding="utf-8")
        assert _detect_host_ram_bytes() is None

    def test_source_install_io_uring_tri_state_and_separate_rust_qemu_native(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.cli import _format_engine_status

        fake_home = tmp_path / "home_tristate"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)
        paths = SimboxPaths(home=tmp_path / "simbox_tristate")
        src_dir = paths.engine_source_dir
        (src_dir / ".git").mkdir(parents=True)

        script_path = src_dir / "scripts" / "install-ctl.sh"
        script_path.parent.mkdir(parents=True, exist_ok=True)

        def noop_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                _make_exec(fake_home / ".cargo" / "bin" / "reims-ctl")
                _make_exec(
                    xdg_data_home()
                    / "reims-ctl"
                    / "qemu"
                    / "current"
                    / "bin"
                    / "qemu-system-aarch64"
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        # 1. --no-optimize-tcg with untouched QEMU_CONFIGURE -> io_uring_enabled is None ("auto")
        script_path.write_text(
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm)\n"
            "    ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=noop_run),
        ):
            st_auto = install_engine_from_source(paths, ref="master", optimize_tcg=False)
        assert st_auto.io_uring_enabled is None
        assert st_auto.io_uring_state == "auto"
        assert "Linux io_uring:" in _format_engine_status(st_auto)
        assert "auto" in _format_engine_status(st_auto)
        assert "Linux io_uring:  disabled" not in _format_engine_status(st_auto)

        # 2. Explicit --disable-linux-io-uring -> io_uring_enabled is False ("disabled")
        script_path.write_text(
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm --disable-linux-io-uring)\n"
            "    ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=noop_run),
        ):
            st_disabled = install_engine_from_source(paths, ref="master", optimize_tcg=False)
        assert st_disabled.io_uring_enabled is False
        assert st_disabled.io_uring_state == "disabled"
        assert "disabled" in _format_engine_status(st_disabled)

        # 3. native_cpu=True with custom RUSTFLAGS="-C target-cpu=znver3":
        #    qemu_native_march=True, rust_native_cpu=False, native_cpu=False,
        #    and CLI never falsely claims "Native CPU: yes".
        monkeypatch.setenv("RUSTFLAGS", "-C target-cpu=znver3")
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=noop_run),
        ):
            st_custom_rust = install_engine_from_source(
                paths, ref="master", optimize_tcg=False, native_cpu=True
            )
        assert st_custom_rust.qemu_native_march is True
        assert st_custom_rust.rust_native_cpu is False
        assert st_custom_rust.native_cpu is False
        formatted = _format_engine_status(st_custom_rust)
        assert "partial (QEMU: native, Rust: non-native)" in formatted
        assert "Native CPU:      yes" not in formatted
        assert "Native CPU: yes" not in formatted

        # 4. Same with CARGO_ENCODED_RUSTFLAGS="-C\x1ftarget-cpu=znver3"
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        monkeypatch.setenv("CARGO_ENCODED_RUSTFLAGS", "-C\x1ftarget-cpu=znver3")
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=noop_run),
        ):
            st_custom_enc = install_engine_from_source(
                paths, ref="master", optimize_tcg=False, native_cpu=True
            )
        assert st_custom_enc.qemu_native_march is True
        assert st_custom_enc.rust_native_cpu is False
        assert st_custom_enc.native_cpu is False

    def test_source_install_exclusive_lock_blocks_concurrent_install(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "home_lock"
        monkeypatch.setenv("HOME", str(fake_home))
        paths = SimboxPaths(home=tmp_path / "simbox_lock")
        paths.ensure_dirs()

        # Holding the lock makes a concurrent source install fail fast without touching git
        with (
            _source_install_lock(paths),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked") as mock_run,
            pytest.raises(EngineInstallError, match="already in progress"),
        ):
            install_engine_from_source(paths, ref="master")
        mock_run.assert_not_called()

        # Lock file created with 0600 permissions
        lock_file = paths.engine_dir / ".source-install.lock"
        assert (lock_file.stat().st_mode & 0o777) == 0o600

        # Symlinked lock file rejected cleanly
        outside_lock = tmp_path / "outside.lock"
        outside_lock.write_text("", encoding="utf-8")
        lock_file.unlink()
        lock_file.symlink_to(outside_lock)
        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            pytest.raises(EngineInstallError, match="Failed to acquire engine source install lock"),
        ):
            install_engine_from_source(paths, ref="master")
        lock_file.unlink()

        # Symlinked engine_dir rejected cleanly
        sym_paths = SimboxPaths(home=tmp_path / "simbox_sym_root")
        sym_paths.home.mkdir(parents=True, exist_ok=True)
        outside_dir = tmp_path / "outside_engine"
        outside_dir.mkdir()
        sym_paths.engine_dir.symlink_to(outside_dir)
        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            pytest.raises(EngineInstallError, match="symlinked engine directory"),
        ):
            install_engine_from_source(sym_paths, ref="master")

    def test_source_install_surfaces_restore_warnings_without_masking_build_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "home_restore"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)
        paths = SimboxPaths(home=tmp_path / "simbox_restore")
        src_dir = paths.engine_source_dir
        (src_dir / ".git").mkdir(parents=True)

        install_script_text = (
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm)\n"
            "    ;;\n"
            "esac\n"
        )
        host_rs_text = '    (Profile::VmappleArm64, "tcg") => "tcg,thread=multi",\n'

        script_path = src_dir / "scripts" / "install-ctl.sh"
        script_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.write_text(install_script_text, encoding="utf-8")

        host_rs_path = src_dir / "crates" / "reims-ctl" / "src" / "host.rs"
        host_rs_path.parent.mkdir(parents=True, exist_ok=True)
        host_rs_path.write_text(host_rs_text, encoding="utf-8")

        meminfo = tmp_path / "meminfo_16g_restore"
        meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)

        # 1. Successful build where restoring host.rs raises OSError:
        #    install-ctl.sh is still restored AND returned EngineStatus surfaces a warning naming
        #    host.rs and git checkout recovery command.
        real_atomic_write = atomic_write_text
        host_write_count = 0

        def fail_host_restore(path: Path, content: str, *, mode: int | None = None) -> None:
            nonlocal host_write_count
            if path == host_rs_path:
                host_write_count += 1
                if host_write_count == 2:
                    raise OSError("EACCES restoring host.rs")
            real_atomic_write(path, content, mode=mode)

        def ok_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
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
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build.atomic_write_text", side_effect=fail_host_restore),
            patch("simbox.engine.source_build._run_checked", side_effect=ok_run),
        ):
            st = install_engine_from_source(paths, ref="master", optimize_tcg=True)

        assert script_path.read_text(encoding="utf-8") == install_script_text
        assert len(st.warnings) == 1
        assert "host.rs" in st.warnings[0]
        assert "git -C" in st.warnings[0]
        assert "crates/reims-ctl/src/host.rs" in st.warnings[0]
        assert st.to_dict()["warnings"] == list(st.warnings)

        # 2. Failed build + failed host.rs restore preserves original build error
        #    and still restores install-ctl.sh.
        host_rs_path.write_text(host_rs_text, encoding="utf-8")
        host_write_count = 0

        def fail_build(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                raise EngineInstallError("primary build failure")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build.atomic_write_text", side_effect=fail_host_restore),
            patch("simbox.engine.source_build._run_checked", side_effect=fail_build),
            pytest.raises(EngineInstallError, match="primary build failure"),
        ):
            install_engine_from_source(paths, ref="master", optimize_tcg=True)

        assert script_path.read_text(encoding="utf-8") == install_script_text

        # 3. install-ctl.sh restore failure alone surfaces 1 warning while host.rs is still restored
        host_rs_path.write_text(host_rs_text, encoding="utf-8")
        script_write_count = 0

        def fail_script_restore(path: Path, content: str, *, mode: int | None = None) -> None:
            nonlocal script_write_count
            if path == script_path:
                script_write_count += 1
                if script_write_count == 2:
                    raise OSError("EACCES restoring install-ctl.sh")
            real_atomic_write(path, content, mode=mode)

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build.atomic_write_text", side_effect=fail_script_restore),
            patch("simbox.engine.source_build._run_checked", side_effect=ok_run),
        ):
            st_script_warn = install_engine_from_source(paths, ref="master", optimize_tcg=True)

        assert host_rs_path.read_text(encoding="utf-8") == host_rs_text
        assert len(st_script_warn.warnings) == 1
        assert "install-ctl.sh" in st_script_warn.warnings[0]
        assert "scripts/install-ctl.sh" in st_script_warn.warnings[0]

        # 4. Simultaneous dual-file restore failure produces 2 warnings (one for each file)
        script_path.write_text(install_script_text, encoding="utf-8")
        host_rs_path.write_text(host_rs_text, encoding="utf-8")
        write_counts: dict[Path, int] = {}

        def fail_both_restores(path: Path, content: str, *, mode: int | None = None) -> None:
            if path in (script_path, host_rs_path):
                write_counts[path] = write_counts.get(path, 0) + 1
                if write_counts[path] == 2:
                    raise OSError(f"EACCES restoring {path.name}")
            real_atomic_write(path, content, mode=mode)

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build.atomic_write_text", side_effect=fail_both_restores),
            patch("simbox.engine.source_build._run_checked", side_effect=ok_run),
        ):
            st_dual = install_engine_from_source(paths, ref="master", optimize_tcg=True)

        assert len(st_dual.warnings) == 2
        assert any("scripts/install-ctl.sh" in w for w in st_dual.warnings)
        assert any("crates/reims-ctl/src/host.rs" in w for w in st_dual.warnings)

    def test_wave3_review_round1_manifest_hardening_flag_precedence_rust_tokens_and_locks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.cli import _format_engine_status

        fake_home = tmp_path / "home_r1"
        monkeypatch.setenv("HOME", str(fake_home))
        _make_exec(fake_home / ".cargo" / "bin" / "reims-ctl")
        paths = SimboxPaths(home=tmp_path / "simbox_r1")
        paths.engine_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = paths.engine_dir / "source-manifest.json"

        # 1. Blocking #1: 5000-digit int, symlinked manifest, FIFO manifest
        manifest_path.write_text(
            '{"source": "source", "tcg_tb_size_mb": ' + ("9" * 5000) + "}",
            encoding="utf-8",
        )
        st_huge = get_engine_status(paths)
        assert st_huge.installed is True
        assert st_huge.tcg_tb_size_mb is None

        outside_manifest = tmp_path / "outside-manifest.json"
        outside_manifest.write_text(
            json.dumps({"source": "source", "tcg_tb_size_mb": 2048}),
            encoding="utf-8",
        )
        manifest_path.unlink()
        manifest_path.symlink_to(outside_manifest)
        st_sym = get_engine_status(paths)
        assert st_sym.installed is True
        assert st_sym.manifest_path is None
        assert st_sym.tcg_tb_size_mb is None
        manifest_path.unlink()

        os.mkfifo(manifest_path)
        st_fifo = get_engine_status(paths)
        assert st_fifo.installed is True
        assert st_fifo.manifest_path is None
        manifest_path.unlink()

        # 2. Important #3 & Minor #7: native_cpu derivation + legacy/corrupt io_uring suppression
        atomic_write_json(
            manifest_path,
            {"source": "source", "native_cpu": True, "qemu_native_march": False},
        )
        st_q_false = get_engine_status(paths)
        assert st_q_false.native_cpu is False
        assert st_q_false.io_uring_state is None
        assert "no (QEMU: non-native, Rust: unknown)" in _format_engine_status(st_q_false)
        assert "Linux io_uring:" not in _format_engine_status(st_q_false)

        atomic_write_json(
            manifest_path,
            {"source": "source", "native_cpu": True, "rust_native_cpu": False},
        )
        st_r_false = get_engine_status(paths)
        assert st_r_false.native_cpu is False
        assert "no (QEMU: unknown, Rust: non-native)" in _format_engine_status(st_r_false)

        atomic_write_json(
            manifest_path,
            {"source": "source", "io_uring_enabled": "corrupt-not-bool"},
        )
        st_corrupt_uring = get_engine_status(paths)
        assert st_corrupt_uring.io_uring_enabled is None
        assert st_corrupt_uring.io_uring_state is None
        assert "Linux io_uring:" not in _format_engine_status(st_corrupt_uring)

        # 3. Important #4: Last-flag-wins -march= detection
        assert (
            _configure_has_march(["--extra-cflags=-march=native -march=znver3"], native_only=True)
            is False
        )
        assert (
            _configure_has_march(["--extra-cflags=-march=native -march=znver3"], native_only=False)
            is True
        )
        assert (
            _configure_has_march(
                ["--extra-cflags=-march=znver3", "--extra-cflags=-march=native"],
                native_only=True,
            )
            is True
        )

        # 4. Important #5 & Minor #9: conflicting --enable/--disable-linux-io-uring & qom-cast-debug
        assert (
            _configure_tri_state_flag(
                ["--enable-linux-io-uring", "--disable-linux-io-uring"],
                "--enable-linux-io-uring",
                "--disable-linux-io-uring",
            )
            is False
        )
        assert (
            _configure_tri_state_flag(
                ["--disable-linux-io-uring", "--enable-linux-io-uring"],
                "--enable-linux-io-uring",
                "--disable-linux-io-uring",
            )
            is True
        )

        conflict_script = (
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(\n"
            "      --enable-linux-io-uring\n"
            "      --disable-linux-io-uring\n"
            "      --disable-qom-cast-debug\n"
            "      --enable-qom-cast-debug\n"
            "    )\n"
            "    ;;\n"
            "esac\n"
        )
        patched_conflict, changed_conflict = _patch_install_ctl_perf_flags(
            conflict_script,
            disable_qom_cast_debug=True,
            enable_io_uring=True,
        )
        assert changed_conflict is True
        assert patched_conflict.rindex("--enable-linux-io-uring") > patched_conflict.rindex(
            "--disable-linux-io-uring"
        )
        assert patched_conflict.rindex("--disable-qom-cast-debug") > patched_conflict.rindex(
            "--enable-qom-cast-debug"
        )
        patched_conflict2, changed_conflict2 = _patch_install_ctl_perf_flags(
            patched_conflict,
            disable_qom_cast_debug=True,
            enable_io_uring=True,
        )
        assert changed_conflict2 is False
        assert patched_conflict2 == patched_conflict

        # 5. Minor #8 & #9: _extract_target_cpu_from_tokens & _rust_env_targets_native_cpu
        assert (
            _extract_target_cpu_from_tokens(["-C", "target-cpu=native", "-C", "target-cpu=znver3"])
            == "znver3"
        )
        assert (
            _extract_target_cpu_from_tokens(["-C", "target-cpu=znver3", "-C", "target-cpu=native"])
            == "native"
        )
        assert _extract_target_cpu_from_tokens(["-Ctarget-cpu=native"]) == "native"
        assert _extract_target_cpu_from_tokens(["--codegen", "target-cpu=native"]) == "native"
        assert _extract_target_cpu_from_tokens(["--codegen=target-cpu=native"]) == "native"
        assert _extract_target_cpu_from_tokens(["-C", "target_cpu=native"]) == "native"
        assert _extract_target_cpu_from_tokens(["-Ctarget_cpu=native"]) == "native"
        assert _extract_target_cpu_from_tokens(["--codegen=target_cpu=native"]) == "native"
        assert _append_native_rustflags("-C target_cpu=znver3") == "-C target_cpu=znver3"
        assert (
            _append_native_encoded_rustflags("-C\x1ftarget_cpu=znver3") == "-C\x1ftarget_cpu=znver3"
        )
        assert _rust_env_targets_native_cpu({"RUSTFLAGS": "-C target_cpu=native"}) is True
        assert (
            _rust_env_targets_native_cpu({"RUSTFLAGS": "-C target-cpu=native -C target-cpu=znver3"})
            is False
        )
        assert (
            _rust_env_targets_native_cpu({"RUSTFLAGS": "-C target-cpu=znver3 -C target-cpu=native"})
            is True
        )
        # Empty CARGO_ENCODED_RUSTFLAGS="" overrides RUSTFLAGS in Cargo
        assert (
            _rust_env_targets_native_cpu(
                {"CARGO_ENCODED_RUSTFLAGS": "", "RUSTFLAGS": "-C target-cpu=native"}
            )
            is False
        )

        # 6. Minor #6 & #9: FIFO lock rejected, direct symlinked engine_dir rejected,
        #    and symlinked engine_source_dir / engine_source_dir.parent rejected before git -C
        fifo_paths = SimboxPaths(home=tmp_path / "simbox_fifo_lock")
        fifo_paths.ensure_dirs()
        os.mkfifo(fifo_paths.engine_dir / ".source-install.lock")
        with (
            pytest.raises(EngineInstallError, match="non-regular engine source install lock"),
            _source_install_lock(fifo_paths),
        ):
            pass

        sym_engine_paths = SimboxPaths(home=tmp_path / "simbox_sym_dir_lock")
        sym_engine_paths.home.mkdir(parents=True, exist_ok=True)
        outside_eng = tmp_path / "outside_eng_dir"
        outside_eng.mkdir()
        sym_engine_paths.engine_dir.symlink_to(outside_eng)
        with (
            pytest.raises(EngineInstallError, match="symlinked engine directory"),
            _source_install_lock(sym_engine_paths),
        ):
            pass

        src_sym_paths = SimboxPaths(home=tmp_path / "simbox_src_sym")
        src_sym_paths.ensure_dirs()
        outside_src = tmp_path / "outside_src_repo"
        outside_src.mkdir()
        src_sym_paths.engine_source_dir.parent.symlink_to(outside_src)
        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked") as mock_git_parent,
            pytest.raises(EngineInstallError, match="symlinked source parent directory"),
        ):
            install_engine_from_source(src_sym_paths, ref="master")
        mock_git_parent.assert_not_called()

        src_sym_paths.engine_source_dir.parent.unlink()
        src_sym_paths.engine_source_dir.parent.mkdir(parents=True, exist_ok=True)
        src_sym_paths.engine_source_dir.symlink_to(outside_src)
        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked") as mock_git_leaf,
            pytest.raises(EngineInstallError, match="symlinked source checkout directory"),
        ):
            install_engine_from_source(src_sym_paths, ref="master")
        mock_git_leaf.assert_not_called()

    def test_wave3_review_round2_native_matrix_rust_config_recursion_binary_hash_and_host_arch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from simbox.cli import _format_engine_status
        from simbox.doctor import _check_arm64_tcg

        fake_home = tmp_path / "home_r2"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)
        reims_ctl = fake_home / ".cargo" / "bin" / "reims-ctl"
        _make_exec(reims_ctl)
        paths = SimboxPaths(home=tmp_path / "simbox_r2")
        paths.engine_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = paths.engine_dir / "source-manifest.json"

        # 1. Finding 1: All 9 (qemu_native_march, rust_native_cpu) combinations agree between
        #    get_engine_status().to_dict() and CLI text rendering (even with legacy native_cpu=True)
        matrix: dict[tuple[bool | None, bool | None], tuple[bool | None, str]] = {
            (True, True): (True, "yes"),
            (False, False): (False, "no"),
            (True, False): (False, "partial (QEMU: native, Rust: non-native)"),
            (False, True): (False, "partial (QEMU: non-native, Rust: native)"),
            (True, None): (None, "partial (QEMU: native, Rust: unknown)"),
            (None, True): (None, "partial (QEMU: unknown, Rust: native)"),
            (False, None): (False, "no (QEMU: non-native, Rust: unknown)"),
            (None, False): (False, "no (QEMU: unknown, Rust: non-native)"),
            (None, None): (True, "yes"),
        }
        for (q_flag, r_flag), (exp_json, exp_text) in matrix.items():
            atomic_write_json(
                manifest_path,
                {
                    "source": "source",
                    "native_cpu": True,
                    "qemu_native_march": q_flag,
                    "rust_native_cpu": r_flag,
                },
            )
            st = get_engine_status(paths)
            assert st.native_cpu is exp_json
            assert st.to_dict()["native_cpu"] is exp_json
            native_line = next(
                line for line in _format_engine_status(st).splitlines() if "Native CPU:" in line
            )
            assert native_line.strip().endswith(exp_text)

        # 2. Finding 4: _rust_env_targets_native_cpu returns None when Cargo can read config
        assert _rust_env_targets_native_cpu({}) is None
        assert _rust_env_targets_native_cpu({"RUSTFLAGS": ""}) is None
        assert _rust_env_targets_native_cpu({"RUSTFLAGS": "   "}) is None
        assert _rust_env_targets_native_cpu({"RUSTFLAGS": "-C opt-level=2"}) is False
        assert _rust_env_targets_native_cpu({"RUSTFLAGS": "-C target-cpu=native"}) is True
        assert _rust_env_targets_native_cpu({"CARGO_ENCODED_RUSTFLAGS": ""}) is False
        assert (
            _rust_env_targets_native_cpu({"CARGO_ENCODED_RUSTFLAGS": "-C\x1fopt-level=2"}) is False
        )
        assert (
            _rust_env_targets_native_cpu({"CARGO_ENCODED_RUSTFLAGS": "-C\x1ftarget-cpu=native"})
            is True
        )

        # 3. Finding 5: Deeply nested JSON array does not crash with RecursionError
        #    (both real payload under the 256 KiB cap and deterministic json.loads mock)
        manifest_path.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
        st_rec = get_engine_status(paths)
        assert st_rec.installed is True
        assert st_rec.manifest_path is None
        assert st_rec.source is None
        assert st_rec.tcg_tb_size_mb is None

        manifest_path.write_text('{"source": "source", "tcg_tb_size_mb": 2048}', encoding="utf-8")
        with patch("json.loads", side_effect=RecursionError("max recursion depth")):
            st_rec_mock = get_engine_status(paths)
        assert st_rec_mock.installed is True
        assert st_rec_mock.manifest_path is None
        assert st_rec_mock.source is None
        assert st_rec_mock.tcg_tb_size_mb is None

        # 4. Finding 6: FIFO hash returns None without hanging; malformed binary_sha256 rejected
        fifo_bin = tmp_path / "fifo-bin"
        os.mkfifo(fifo_bin)
        assert _hash_regular_file_sha256(fifo_bin) is None

        # Oversized file returns None from _hash_regular_file_sha256
        oversized_bin = tmp_path / "oversized-bin"
        oversized_bin.write_bytes(b"0123456789")
        assert _hash_regular_file_sha256(oversized_bin, max_bytes=4) is None
        assert _hash_regular_file_sha256(oversized_bin, max_bytes=10) is not None

        reims_ctl_hash = _hash_regular_file_sha256(reims_ctl)
        assert reims_ctl_hash is not None
        for bad_hashes in (
            "not-a-dict",
            {},
            {"reims_ctl": 123},
            {"reims_ctl": "not-hex"},
            {"reims_ctl": f"{reims_ctl_hash}\n"},
            {"reims_ctl": reims_ctl_hash, "unknown_bin": reims_ctl_hash},
            {"qemu_aarch64": reims_ctl_hash},
        ):
            atomic_write_json(
                manifest_path,
                {"source": "source", "tcg_tb_size_mb": 2048, "binary_sha256": bad_hashes},
            )
            st_bad = get_engine_status(paths)
            assert st_bad.manifest_path is None
            assert st_bad.source is None
            assert st_bad.tcg_tb_size_mb is None

        # Matching reims_ctl digest with missing/mismatched QEMU digest withholds all
        # QEMU-coupled metadata (including tcg_tb_size_mb) while still attaching source status.
        atomic_write_json(
            manifest_path,
            {
                "source": "source",
                "tcg_tb_size_mb": 2048,
                "qemu_native_march": True,
                "qom_cast_debug_disabled": True,
                "io_uring_enabled": True,
                "io_uring_state": "enabled",
                "binary_sha256": {
                    "reims_ctl": reims_ctl_hash,
                    "qemu_x86_64": reims_ctl_hash,
                },
            },
        )
        st_split = get_engine_status(paths)
        assert st_split.source == "source"
        assert st_split.tcg_tb_size_mb is None
        assert st_split.qemu_native_march is None
        assert st_split.qom_cast_debug_disabled is None
        assert st_split.io_uring_enabled is None
        assert st_split.io_uring_state is None
        assert st_split.native_cpu is None

        # Corrupt or empty source-manifest.json does not attach manifest_path or engine_source_dir
        paths.engine_source_dir.mkdir(parents=True, exist_ok=True)
        for corrupt_body in ("{not valid json", "{}", "[]"):
            manifest_path.write_text(corrupt_body, encoding="utf-8")
            st_corrupt = get_engine_status(paths)
            assert st_corrupt.installed is True
            assert st_corrupt.manifest_path is None
            assert st_corrupt.source is None
            assert st_corrupt.engine_root != paths.engine_source_dir

        # Multi-SIMBOX_HOME scenario: tuned build under SIMBOX_HOME_1, untuned overwrite under
        # SIMBOX_HOME_2 sharing ~/.cargo/bin/reims-ctl and symlinked qemu/current/bin/qemu-*
        paths_1 = SimboxPaths(home=tmp_path / "simbox_home_1")
        paths_2 = SimboxPaths(home=tmp_path / "simbox_home_2")
        xdg_multi = tmp_path / "xdg_data_multi"
        monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg_multi))
        vm_dir = xdg_multi / "reims-ctl" / "vms" / "macos27"
        vm_dir.mkdir(parents=True)
        (vm_dir / "vm.toml").write_text(
            'name = "macos27"\nprofile = "vmapple-arm64"\ncpus = 4\n[network]\nenabled = true\n',
            encoding="utf-8",
        )

        multi_script = (
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm --enable-gnutls)\n"
            "    ;;\n"
            "  Linux/aarch64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm --disable-gtk --enable-gnutls)\n"
            "    ;;\n"
            "esac\n"
        )
        host_rs_text = '    (Profile::VmappleArm64, "tcg") => "tcg,thread=multi",\n'
        meminfo = tmp_path / "meminfo_16g_r2"
        meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)

        def _setup_src(p: SimboxPaths) -> None:
            (p.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
            s_path = p.engine_source_dir / "scripts" / "install-ctl.sh"
            s_path.parent.mkdir(parents=True, exist_ok=True)
            s_path.write_text(multi_script, encoding="utf-8")
            h_path = p.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs"
            h_path.parent.mkdir(parents=True, exist_ok=True)
            h_path.write_text(host_rs_text, encoding="utf-8")

        _setup_src(paths_1)
        _setup_src(paths_2)
        build_tag = ["tuned-build-v1"]
        qemu_real_dir = tmp_path / "xdg_data_multi" / "reims-ctl" / "qemu" / "build-1" / "bin"
        qemu_real_dir.mkdir(parents=True, exist_ok=True)
        qemu_link = tmp_path / "xdg_data_multi" / "reims-ctl" / "qemu" / "current"
        os.symlink("build-1", qemu_link)

        def fake_multi_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                reims_ctl.write_text(f"#!/bin/sh\n# {build_tag[0]}\nexit 0\n", encoding="utf-8")
                reims_ctl.chmod(0o755)
                q_arm = qemu_real_dir / "qemu-system-aarch64"
                q_arm.write_text(f"#!/bin/sh\n# {build_tag[0]}\nexit 0\n", encoding="utf-8")
                q_arm.chmod(0o755)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_multi_run),
        ):
            st_1 = install_engine_from_source(
                paths_1, ref="master", optimize_tcg=True, native_cpu=False
            )
            assert st_1.tcg_tb_size_mb == 2048
            assert st_1.qemu_native_march is False
            assert st_1.rust_native_cpu is None
            assert st_1.native_cpu is False
            assert "no (QEMU: non-native, Rust: unknown)" in _format_engine_status(st_1)

            # Overwrite shared ~/.cargo/bin/reims-ctl via SIMBOX_HOME_2 with untuned build
            build_tag[0] = "untuned-build-v2"
            st_2 = install_engine_from_source(
                paths_2, ref="master", optimize_tcg=False, native_cpu=False
            )
            assert st_2.tcg_tb_size_mb is None

        # SIMBOX_HOME_1 must NOT report stale tb-size=2048 after binary changed!
        st_1_after = get_engine_status(paths_1)
        assert st_1_after.installed is True
        assert st_1_after.manifest_path is None
        assert st_1_after.source is None
        assert st_1_after.tcg_tb_size_mb is None
        with patch("simbox.doctor.platform.machine", return_value="x86_64"):
            doc_1 = _check_arm64_tcg(paths_1)
        assert "tb-size=2048" not in doc_1.summary

        # SIMBOX_HOME_2 still matches the active binaries
        st_2_after = get_engine_status(paths_2)
        assert st_2_after.source == "source"
        assert st_2_after.tcg_tb_size_mb is None

        # 5. Finding 7: Linux/aarch64 patches & reads Linux/aarch64) only (not Linux/x86_64)
        paths_arm = SimboxPaths(home=tmp_path / "simbox_arm_host")
        _setup_src(paths_arm)
        observed_arm_script: list[str] = []

        def fake_arm_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                observed_arm_script.append(Path(cmd[1]).read_text(encoding="utf-8"))
                reims_ctl.write_text("#!/bin/sh\n# arm64-build\nexit 0\n", encoding="utf-8")
                reims_ctl.chmod(0o755)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="aarch64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=True),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_arm_run),
        ):
            assert _detect_install_ctl_host_key() == "Linux/aarch64"
            st_arm = install_engine_from_source(
                paths_arm, ref="master", optimize_tcg=True, native_cpu=True
            )

        assert len(observed_arm_script) == 1
        x64_match = _find_qemu_configure_block(observed_arm_script[0], host_key="Linux/x86_64")
        arm_match = _find_qemu_configure_block(observed_arm_script[0], host_key="Linux/aarch64")
        assert x64_match is not None and arm_match is not None
        assert "--disable-qom-cast-debug" not in x64_match.group(2)
        assert "-march=native" not in x64_match.group(2)
        assert "--disable-qom-cast-debug" in arm_match.group(2)
        assert "--enable-linux-io-uring" in arm_match.group(2)
        assert "'--extra-cflags=-march=native'" in arm_match.group(2)
        assert st_arm.qemu_native_march is True
        assert st_arm.rust_native_cpu is True
        assert st_arm.native_cpu is True
        assert st_arm.qom_cast_debug_disabled is True
        assert st_arm.io_uring_enabled is True

        # 6. Finding 7: Unsupported host (Linux/riscv64) leaves Linux/x86_64 untouched, warns,
        #    and records None for all QEMU flags (never reading the unused Linux/x86_64 block)
        paths_rv = SimboxPaths(home=tmp_path / "simbox_rv_host")
        (paths_rv.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        rv_script = (
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm --disable-qom-cast-debug "
            "--enable-linux-io-uring '--extra-cflags=-march=native')\n"
            "    ;;\n"
            "esac\n"
        )
        rv_script_path = paths_rv.engine_source_dir / "scripts" / "install-ctl.sh"
        rv_script_path.parent.mkdir(parents=True, exist_ok=True)
        rv_script_path.write_text(rv_script, encoding="utf-8")
        observed_rv_script: list[str] = []

        def fake_rv_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                observed_rv_script.append(Path(cmd[1]).read_text(encoding="utf-8"))
                reims_ctl.write_text("#!/bin/sh\n# rv64-build\nexit 0\n", encoding="utf-8")
                reims_ctl.chmod(0o755)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        caplog.clear()
        with (
            caplog.at_level("WARNING", logger="simbox.engine"),
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="riscv64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=True),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_rv_run),
        ):
            assert _detect_install_ctl_host_key() is None
            st_rv = install_engine_from_source(
                paths_rv, ref="master", optimize_tcg=True, native_cpu=False
            )

        assert observed_rv_script == [rv_script]
        assert any("Linux/riscv64" in rec.message for rec in caplog.records)
        assert st_rv.qemu_native_march is None
        assert st_rv.rust_native_cpu is None
        assert st_rv.native_cpu is None
        assert st_rv.qom_cast_debug_disabled is None
        assert st_rv.io_uring_enabled is None
        assert st_rv.io_uring_state is None

    def test_case_arm_regex_boundaries_and_disable_spice_host_key_and_darwin_io_uring(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Preceding case arm omitting optional POSIX ';;' before 'esac' (and ';&' fallthrough)
        #    must never bleed into a later case statement's QEMU_CONFIGURE=(...) block.
        script_esac_bleed = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    PLATFORM=linux-x86_64
    ;;
  Linux/aarch64)
    PLATFORM=linux-aarch64
esac

case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(--enable-kvm --enable-spice)
    ;;
esac
"""
        assert _find_qemu_configure_block(script_esac_bleed, host_key="Linux/aarch64") is None
        x64_only = _find_qemu_configure_block(script_esac_bleed, host_key="Linux/x86_64")
        assert x64_only is not None
        assert "--enable-spice" in x64_only.group(2)

        script_fallthrough = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    EXTRA_FLAG=1
    ;&
  Linux/aarch64)
    QEMU_CONFIGURE=(--enable-kvm --enable-spice)
    ;;
esac
"""
        assert _find_qemu_configure_block(script_fallthrough, host_key="Linux/x86_64") is None
        arm_ft = _find_qemu_configure_block(script_fallthrough, host_key="Linux/aarch64")
        assert arm_ft is not None

        # 2. _patch_install_ctl_disable_spice honors host_key (patches Linux/aarch64 without
        #    touching Linux/x86_64, and includes host_key in drift errors).
        multi_arch_spice = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(--enable-kvm --enable-spice --enable-gnutls)
    ;;
  Linux/aarch64)
    QEMU_CONFIGURE=(--enable-kvm --enable-spice --disable-gtk)
    ;;
esac
"""
        patched_arm, changed_arm = _patch_install_ctl_disable_spice(
            multi_arch_spice, host_key="Linux/aarch64"
        )
        assert changed_arm is True
        x64_after = _find_qemu_configure_block(patched_arm, host_key="Linux/x86_64")
        arm_after = _find_qemu_configure_block(patched_arm, host_key="Linux/aarch64")
        assert x64_after is not None and arm_after is not None
        assert "--enable-spice" in x64_after.group(2)
        assert "--disable-spice" not in x64_after.group(2)
        assert "--disable-spice --enable-spice-protocol" in arm_after.group(2)

        with pytest.raises(EngineInstallError, match=r"Could not locate Linux/aarch64"):
            _patch_install_ctl_disable_spice(script_esac_bleed, host_key="Linux/aarch64")

        no_spice_arm = """\
case "$OS/$ARCH" in
  Linux/aarch64)
    QEMU_CONFIGURE=(--enable-kvm --disable-sdl --disable-gtk --enable-slirp
      --enable-libusb --enable-gnutls)
    ;;
esac
"""
        patched_no_spice_arm, changed_no_spice_arm = _patch_install_ctl_disable_spice(
            no_spice_arm, host_key="Linux/aarch64"
        )
        assert changed_no_spice_arm is True
        arm_no_spice_blk = _find_qemu_configure_block(
            patched_no_spice_arm, host_key="Linux/aarch64"
        )
        assert arm_no_spice_blk is not None
        assert "--disable-spice" in arm_no_spice_blk.group(2)
        assert "--enable-spice-protocol" not in arm_no_spice_blk.group(2)
        assert _patch_install_ctl_disable_spice(patched_no_spice_arm, host_key="Linux/aarch64") == (
            patched_no_spice_arm,
            False,
        )

        # End-to-end install_engine_from_source(disable_spice=True) on Linux/aarch64 patches
        # Linux/aarch64) only.
        fake_home = tmp_path / "home_arm_spice"
        monkeypatch.setenv("HOME", str(fake_home))
        reims_ctl = fake_home / ".cargo" / "bin" / "reims-ctl"
        paths_arm = SimboxPaths(home=tmp_path / "simbox_arm_spice")
        (paths_arm.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        script_path = paths_arm.engine_source_dir / "scripts" / "install-ctl.sh"
        script_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.write_text(multi_arch_spice, encoding="utf-8")
        observed_scripts: list[str] = []

        def fake_arm_spice_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                observed_scripts.append(Path(cmd[1]).read_text(encoding="utf-8"))
                _make_exec(reims_ctl)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="aarch64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._detect_host_ram_bytes", return_value=None),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_arm_spice_run),
        ):
            install_engine_from_source(
                paths_arm, ref="master", disable_spice=True, optimize_tcg=False
            )

        assert len(observed_scripts) == 1
        x64_obs = _find_qemu_configure_block(observed_scripts[0], host_key="Linux/x86_64")
        arm_obs = _find_qemu_configure_block(observed_scripts[0], host_key="Linux/aarch64")
        assert x64_obs is not None and arm_obs is not None
        assert "--enable-spice" in x64_obs.group(2)
        assert "--disable-spice" in arm_obs.group(2)

        # 3. Non-Linux host (Darwin/arm64) gates want_io_uring on platform.system() == "Linux"
        darwin_script = """\
#!/bin/bash
case "$OS/$ARCH" in
  Darwin/arm64)
    QEMU_CONFIGURE=(--enable-hvf --enable-gnutls)
    ;;
esac
"""
        fake_xdg_darwin = tmp_path / "xdg_darwin_uring"
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg_darwin))
        darwin_qemu_arm = (
            fake_xdg_darwin / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64"
        )
        paths_darwin = SimboxPaths(home=tmp_path / "simbox_darwin_uring")
        (paths_darwin.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        d_script_path = paths_darwin.engine_source_dir / "scripts" / "install-ctl.sh"
        d_script_path.parent.mkdir(parents=True, exist_ok=True)
        d_script_path.write_text(darwin_script, encoding="utf-8")
        observed_darwin: list[str] = []

        def fake_darwin_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                observed_darwin.append(Path(cmd[1]).read_text(encoding="utf-8"))
                _make_exec(reims_ctl)
                _make_exec(darwin_qemu_arm)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Darwin"),
            patch("platform.machine", return_value="arm64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch(
                "simbox.engine.source_build._pkg_config_exists", return_value=True
            ) as mock_pkg_cfg,
            patch("simbox.engine.source_build._detect_host_ram_bytes", return_value=None),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_darwin_run),
        ):
            st_darwin = install_engine_from_source(
                paths_darwin, ref="master", disable_spice=False, optimize_tcg=True
            )

        mock_pkg_cfg.assert_not_called()
        assert len(observed_darwin) == 1
        assert "--enable-linux-io-uring" not in observed_darwin[0]
        assert "--disable-qom-cast-debug" in observed_darwin[0]
        assert st_darwin.qom_cast_debug_disabled is True
        assert st_darwin.io_uring_enabled is None

    def test_wave3_round3_arm64_spice_cargo_install_root_and_qemu_digest_verification(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Upstream install-ctl.sh layout: Linux/x86_64 replaces --enable-spice while
        #    Linux/aarch64 (which omits SPICE flags upstream) appends --disable-spice cleanly.
        upstream_layout = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_TARGETS=(x86_64-softmmu aarch64-softmmu)
    QEMU_CONFIGURE=(--enable-kvm --disable-sdl --enable-gtk
      --enable-slirp --enable-libusb --enable-spice --enable-gnutls)
    ;;
  Linux/aarch64)
    QEMU_TARGETS=(aarch64-softmmu)
    QEMU_CONFIGURE=(--enable-kvm --disable-sdl --disable-gtk --enable-slirp
      --enable-libusb --enable-gnutls)
    ;;
esac
"""
        patched_x64, changed_x64 = _patch_install_ctl_disable_spice(
            upstream_layout, host_key="Linux/x86_64"
        )
        assert changed_x64 is True
        x64_blk = _find_qemu_configure_block(patched_x64, host_key="Linux/x86_64")
        arm_untouched = _find_qemu_configure_block(patched_x64, host_key="Linux/aarch64")
        assert x64_blk is not None and arm_untouched is not None
        assert "--disable-spice --enable-spice-protocol" in x64_blk.group(2)
        assert "--enable-spice " not in x64_blk.group(2)
        assert "--disable-spice" not in arm_untouched.group(2)

        patched_arm, changed_arm = _patch_install_ctl_disable_spice(
            upstream_layout, host_key="Linux/aarch64"
        )
        assert changed_arm is True
        arm_blk = _find_qemu_configure_block(patched_arm, host_key="Linux/aarch64")
        x64_untouched = _find_qemu_configure_block(patched_arm, host_key="Linux/x86_64")
        assert arm_blk is not None and x64_untouched is not None
        assert "--disable-spice" in arm_blk.group(2)
        assert "--enable-spice" in x64_untouched.group(2)

        # 2. CARGO_INSTALL_ROOT hashes the freshly installed reims-ctl (NOT stale ~/.cargo/bin)
        #    and get_engine_status does NOT attach the tuned manifest to older ~/.cargo/bin!
        fake_home = tmp_path / "home_r3"
        fake_xdg = tmp_path / "xdg_r3"
        custom_root = tmp_path / "cargo_custom_root"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg))
        monkeypatch.setenv("CARGO_INSTALL_ROOT", str(custom_root))
        monkeypatch.delenv("CARGO_HOME", raising=False)
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)

        stale_cargo_ctl = _make_exec(
            fake_home / ".cargo" / "bin" / "reims-ctl",
            content="#!/bin/sh\n# stale-untuned-binary\nexit 0\n",
        )
        custom_ctl = custom_root / "bin" / "reims-ctl"
        qemu_arm = fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64"
        meminfo = tmp_path / "meminfo_16g_r3"
        meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)

        host_rs_text = '    (Profile::VmappleArm64, "tcg") => "tcg,thread=multi",\n'
        paths_root = SimboxPaths(home=tmp_path / "simbox_cargo_root")
        (paths_root.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        (paths_root.engine_source_dir / "scripts").mkdir(parents=True, exist_ok=True)
        (paths_root.engine_source_dir / "scripts" / "install-ctl.sh").write_text(
            upstream_layout, encoding="utf-8"
        )
        (paths_root.engine_source_dir / "crates" / "reims-ctl" / "src").mkdir(
            parents=True, exist_ok=True
        )
        (paths_root.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs").write_text(
            host_rs_text, encoding="utf-8"
        )

        def fake_custom_root_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                _make_exec(custom_ctl, content="#!/bin/sh\n# fresh-custom-root-binary\nexit 0\n")
                _make_exec(qemu_arm, content="#!/bin/sh\n# fresh-qemu-arm64\nexit 0\n")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=True),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_custom_root_run),
        ):
            st_custom_root = install_engine_from_source(
                paths_root, ref="master", disable_spice=True, optimize_tcg=True, native_cpu=True
            )

        manifest_root = json.loads(
            (paths_root.engine_dir / "source-manifest.json").read_text(encoding="utf-8")
        )
        expected_custom_hash = _hash_regular_file_sha256(custom_ctl)
        stale_hash = _hash_regular_file_sha256(stale_cargo_ctl)
        assert expected_custom_hash is not None and stale_hash is not None
        assert expected_custom_hash != stale_hash
        assert manifest_root["binary_sha256"]["reims_ctl"] == expected_custom_hash
        # get_engine_status discovers ~/.cargo/bin/reims-ctl (stale) -> MUST NOT attach manifest!
        assert st_custom_root.reims_ctl == stale_cargo_ctl
        assert st_custom_root.manifest_path is None
        assert st_custom_root.source is None
        assert st_custom_root.tcg_tb_size_mb is None
        assert st_custom_root.qemu_native_march is None

        # When CARGO_INSTALL_ROOT is set but its binary is missing, NEVER fall back
        # to hashing a stale ~/.cargo/bin/reims-ctl binary.
        custom_ctl.unlink()

        def fake_missing_custom_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_missing_custom_run),
        ):
            st_missing_root = install_engine_from_source(
                paths_root, ref="master", disable_spice=False, optimize_tcg=True
            )
        manifest_missing = json.loads(
            (paths_root.engine_dir / "source-manifest.json").read_text(encoding="utf-8")
        )
        assert "reims_ctl" not in manifest_missing["binary_sha256"]
        assert st_missing_root.manifest_path is None
        assert st_missing_root.tcg_tb_size_mb is None

        # 3. Finding 5a & Round 4 #3: Hashing qemu-system-aarch64 fails at install time ->
        #    QEMU settings AND tcg_tb_size_mb withheld in manifest & status while
        #    rust_native_cpu (pure reims-ctl build flag) is preserved.
        monkeypatch.delenv("CARGO_INSTALL_ROOT", raising=False)
        paths_qfail = SimboxPaths(home=tmp_path / "simbox_qemu_hash_fail")
        (paths_qfail.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        (paths_qfail.engine_source_dir / "scripts").mkdir(parents=True, exist_ok=True)
        (paths_qfail.engine_source_dir / "scripts" / "install-ctl.sh").write_text(
            upstream_layout, encoding="utf-8"
        )
        (paths_qfail.engine_source_dir / "crates" / "reims-ctl" / "src").mkdir(
            parents=True, exist_ok=True
        )
        (paths_qfail.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs").write_text(
            host_rs_text, encoding="utf-8"
        )
        real_hash = _hash_regular_file_sha256

        def fail_qemu_hash(path: Path, **kwargs: object) -> str | None:
            if "qemu-system-" in path.name:
                return None
            return real_hash(path)

        def fake_std_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                _make_exec(
                    fake_home / ".cargo" / "bin" / "reims-ctl",
                    content="#!/bin/sh\n# tuned-ctl-v3\nexit 0\n",
                )
                _make_exec(qemu_arm, content="#!/bin/sh\n# tuned-qemu-v3\nexit 0\n")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=True),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_std_run),
            patch(
                "simbox.engine.source_build._hash_regular_file_sha256", side_effect=fail_qemu_hash
            ),
        ):
            st_qfail = install_engine_from_source(
                paths_qfail, ref="master", disable_spice=True, optimize_tcg=True, native_cpu=True
            )

        manifest_qfail = json.loads(
            (paths_qfail.engine_dir / "source-manifest.json").read_text(encoding="utf-8")
        )
        assert manifest_qfail["spice_disabled"] is None
        assert manifest_qfail["qemu_native_march"] is None
        assert manifest_qfail["qom_cast_debug_disabled"] is None
        assert manifest_qfail["io_uring_enabled"] is None
        assert manifest_qfail["io_uring_state"] is None
        assert manifest_qfail["tcg_tb_size_mb"] is None
        assert manifest_qfail["rust_native_cpu"] is True
        assert manifest_qfail["native_cpu"] is None
        assert st_qfail.tcg_tb_size_mb is None
        assert st_qfail.rust_native_cpu is True
        assert st_qfail.qemu_native_march is None
        assert st_qfail.qom_cast_debug_disabled is None
        assert st_qfail.io_uring_enabled is None
        assert st_qfail.io_uring_state is None
        assert st_qfail.native_cpu is None

        # 4. Finding 5b & 5c & Round 4 #3: Linux/aarch64-only host with only qemu_aarch64
        #    present succeeds AND verifies QEMU settings; later replacing qemu_aarch64
        #    while keeping reims-ctl unchanged withholds QEMU settings AND tcg_tb_size_mb!
        paths_arm_only = SimboxPaths(home=tmp_path / "simbox_arm_only_r3")
        (paths_arm_only.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        (paths_arm_only.engine_source_dir / "scripts").mkdir(parents=True, exist_ok=True)
        (paths_arm_only.engine_source_dir / "scripts" / "install-ctl.sh").write_text(
            upstream_layout, encoding="utf-8"
        )
        (paths_arm_only.engine_source_dir / "crates" / "reims-ctl" / "src").mkdir(
            parents=True, exist_ok=True
        )
        (paths_arm_only.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs").write_text(
            host_rs_text, encoding="utf-8"
        )

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="aarch64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=True),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_std_run),
        ):
            st_arm_ok = install_engine_from_source(
                paths_arm_only,
                ref="master",
                disable_spice=True,
                optimize_tcg=True,
                native_cpu=True,
            )

        assert st_arm_ok.qemu_x86_64 is None
        assert st_arm_ok.qemu_aarch64 == qemu_arm
        assert st_arm_ok.tcg_tb_size_mb == 2048
        assert st_arm_ok.qemu_native_march is True
        assert st_arm_ok.rust_native_cpu is True
        assert st_arm_ok.native_cpu is True
        assert st_arm_ok.qom_cast_debug_disabled is True
        assert st_arm_ok.io_uring_enabled is True
        assert st_arm_ok.io_uring_state == "enabled"

        # Now replace qemu-system-aarch64 while reims-ctl stays identical
        _make_exec(qemu_arm, content="#!/bin/sh\n# replaced-stock-qemu\nexit 0\n")
        st_arm_replaced = get_engine_status(paths_arm_only)
        assert st_arm_replaced.source == "source"
        assert st_arm_replaced.tcg_tb_size_mb is None
        assert st_arm_replaced.rust_native_cpu is True
        assert st_arm_replaced.qemu_native_march is None
        assert st_arm_replaced.qom_cast_debug_disabled is None
        assert st_arm_replaced.io_uring_enabled is None
        assert st_arm_replaced.io_uring_state is None
        assert st_arm_replaced.native_cpu is None

    def test_wave3_round3_partial_qemu_hash_env_tilde_precedence_and_spice_edges(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.engine.status import (
            _resolve_source_installed_qemu_binary,
            _resolve_source_installed_reims_ctl,
        )
        from simbox.paths import find_qemu_binary

        # 1. Partial QEMU hash failure on Linux/x86_64: both qemu-system-x86_64 and
        #    qemu-system-aarch64 exist; one hashes cleanly and the other returns None ->
        #    MUST withhold ALL QEMU metadata AND omit partial qemu_* digests while keeping
        #    reims_ctl metadata intact!
        fake_home = tmp_path / "home_partial"
        fake_xdg = tmp_path / "xdg_partial"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg))
        monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)
        monkeypatch.delenv("CARGO_INSTALL_ROOT", raising=False)
        monkeypatch.delenv("CARGO_HOME", raising=False)
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)

        upstream_layout = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(--enable-kvm --enable-spice --enable-gnutls)
    ;;
esac
"""
        host_rs_text = '    (Profile::VmappleArm64, "tcg") => "tcg,thread=multi",\n'
        meminfo = tmp_path / "meminfo_16g_partial"
        meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)

        paths_partial = SimboxPaths(home=tmp_path / "simbox_partial_qemu")
        (paths_partial.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        (paths_partial.engine_source_dir / "scripts").mkdir(parents=True, exist_ok=True)
        (paths_partial.engine_source_dir / "scripts" / "install-ctl.sh").write_text(
            upstream_layout, encoding="utf-8"
        )
        (paths_partial.engine_source_dir / "crates" / "reims-ctl" / "src").mkdir(
            parents=True, exist_ok=True
        )
        (paths_partial.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs").write_text(
            host_rs_text, encoding="utf-8"
        )

        ctl_bin = fake_home / ".cargo" / "bin" / "reims-ctl"
        qemu_x64 = fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-x86_64"
        qemu_arm = fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64"
        real_hash = _hash_regular_file_sha256

        def fail_only_aarch64_hash(path: Path, **kwargs: object) -> str | None:
            if path.name == "qemu-system-aarch64":
                return None
            return real_hash(path)

        def fake_partial_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                _make_exec(ctl_bin, content="#!/bin/sh\n# ctl-partial\nexit 0\n")
                _make_exec(qemu_x64, content="#!/bin/sh\n# x64-partial\nexit 0\n")
                _make_exec(qemu_arm, content="#!/bin/sh\n# arm-partial\nexit 0\n")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=True),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_partial_run),
            patch(
                "simbox.engine.source_build._hash_regular_file_sha256",
                side_effect=fail_only_aarch64_hash,
            ),
        ):
            st_partial = install_engine_from_source(
                paths_partial, ref="master", disable_spice=True, optimize_tcg=True, native_cpu=True
            )

        manifest_partial = json.loads(
            (paths_partial.engine_dir / "source-manifest.json").read_text(encoding="utf-8")
        )
        assert "reims_ctl" in manifest_partial["binary_sha256"]
        assert "qemu_x86_64" not in manifest_partial["binary_sha256"]
        assert "qemu_aarch64" not in manifest_partial["binary_sha256"]
        assert manifest_partial["spice_disabled"] is None
        assert manifest_partial["qemu_native_march"] is None
        assert manifest_partial["qom_cast_debug_disabled"] is None
        assert manifest_partial["io_uring_enabled"] is None
        assert manifest_partial["io_uring_state"] is None
        assert manifest_partial["native_cpu"] is None
        assert manifest_partial["tcg_tb_size_mb"] is None
        assert manifest_partial["rust_native_cpu"] is True
        assert st_partial.source == "source"
        assert st_partial.tcg_tb_size_mb is None
        assert st_partial.rust_native_cpu is True
        assert st_partial.qemu_native_march is None
        assert st_partial.qom_cast_debug_disabled is None
        assert st_partial.io_uring_enabled is None
        assert st_partial.io_uring_state is None
        assert st_partial.native_cpu is None

        # 2. Bad ~nonexistent_user in CARGO_INSTALL_ROOT & REIMS_CTL_DATA_DIR must NOT raise
        #    RuntimeError, relative HOME/CARGO_INSTALL_ROOT anchor to src_dir, and
        #    _resolve_source_installed_qemu_binary uses passed env (not global os.environ)
        #    with the same REIMS_CTL_DATA_DIR -> XDG_DATA_HOME precedence as find_qemu_binary.
        src_dir = tmp_path / "src_anchor"
        src_dir.mkdir()
        assert _resolve_source_installed_reims_ctl(
            {"CARGO_INSTALL_ROOT": "~simbox_nonexistent_user_999999/root"}, src_dir
        ) == (src_dir / "~simbox_nonexistent_user_999999/root" / "bin" / "reims-ctl")
        assert _resolve_source_installed_reims_ctl({"HOME": "rel_home"}, src_dir) == (
            src_dir / "rel_home" / ".cargo" / "bin" / "reims-ctl"
        )
        with patch("pathlib.Path.home", side_effect=RuntimeError("no home")):
            assert _resolve_source_installed_reims_ctl({}, src_dir) is None

        reims_env_dir = tmp_path / "reims_env_data"
        xdg_env_dir = tmp_path / "xdg_env_data"
        global_reims_dir = tmp_path / "global_reims_data"
        reims_qemu = _make_exec(
            reims_env_dir / "qemu" / "current" / "bin" / "qemu-system-aarch64",
            content="#!/bin/sh\n# from-reims-data\nexit 0\n",
        )
        xdg_qemu = _make_exec(
            xdg_env_dir / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64",
            content="#!/bin/sh\n# from-xdg-data\nexit 0\n",
        )
        _make_exec(
            global_reims_dir / "qemu" / "current" / "bin" / "qemu-system-aarch64",
            content="#!/bin/sh\n# from-global-env\nexit 0\n",
        )
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(global_reims_dir))
        # Passed env has exact XDG_DATA_HOME and NO REIMS_CTL_DATA_DIR ->
        # MUST ignore global os.environ REIMS_CTL_DATA_DIR and find xdg_qemu!
        assert (
            _resolve_source_installed_qemu_binary(
                "aarch64",
                {"XDG_DATA_HOME": str(xdg_env_dir), "HOME": str(fake_home)},
            )
            == xdg_qemu
        )
        # Leading whitespace in XDG_DATA_HOME does NOT match Bash [[ "$XDG_DATA_HOME" == /* ]],
        # so it must fall back to $HOME/.local/share rather than stripping whitespace.
        assert (
            _resolve_source_installed_qemu_binary(
                "aarch64",
                {"XDG_DATA_HOME": f"  {xdg_env_dir}  ", "HOME": str(fake_home)},
            )
            is None
        )
        home_fallback_qemu = _make_exec(
            fake_home
            / ".local"
            / "share"
            / "reims-ctl"
            / "qemu"
            / "current"
            / "bin"
            / "qemu-system-aarch64",
            content="#!/bin/sh\n# from-home-fallback\nexit 0\n",
        )
        assert (
            _resolve_source_installed_qemu_binary(
                "aarch64",
                {"XDG_DATA_HOME": f"  {xdg_env_dir}", "HOME": str(fake_home)},
            )
            == home_fallback_qemu
        )
        home_fallback_qemu.unlink()
        # When both REIMS_CTL_DATA_DIR and XDG_DATA_HOME are set, install-ctl.sh installs
        # ONLY into XDG_DATA_HOME/reims-ctl (ignoring REIMS_CTL_DATA_DIR), while runtime
        # find_qemu_binary() still honors REIMS_CTL_DATA_DIR first.
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(reims_env_dir))
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg_env_dir))
        assert (
            _resolve_source_installed_qemu_binary(
                "aarch64",
                {
                    "REIMS_CTL_DATA_DIR": str(reims_env_dir),
                    "XDG_DATA_HOME": str(xdg_env_dir),
                    "HOME": str(fake_home),
                },
            )
            == xdg_qemu
        )
        assert find_qemu_binary("aarch64", SimboxPaths(home=tmp_path / "simbox_prec")) == reims_qemu

        # End-to-end install_engine_from_source + get_engine_status with ~nonexistent_user in
        # CARGO_INSTALL_ROOT and REIMS_CTL_DATA_DIR raises zero RuntimeError!
        monkeypatch.setenv("CARGO_INSTALL_ROOT", "~simbox_nonexistent_user_999999/root")
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", "~simbox_nonexistent_user_999999/data")
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg_env_dir))
        paths_tilde = SimboxPaths(home=tmp_path / "simbox_tilde_safe")
        (paths_tilde.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        (paths_tilde.engine_source_dir / "scripts").mkdir(parents=True, exist_ok=True)
        (paths_tilde.engine_source_dir / "scripts" / "install-ctl.sh").write_text(
            upstream_layout, encoding="utf-8"
        )
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch(
                "simbox.engine.source_build._run_checked",
                return_value=subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="", stderr=""
                ),
            ),
        ):
            st_tilde = install_engine_from_source(
                paths_tilde, ref="master", disable_spice=False, optimize_tcg=False
            )
        # Invalid explicit REIMS_CTL_DATA_DIR must NOT silently fall back to XDG_DATA_HOME
        assert st_tilde.qemu_aarch64 is None

        # 3. _patch_install_ctl_disable_spice edge cases:
        #    (a) (--enable-spice --disable-spice) already disables SPICE -> clean no-op!
        already_disabled_script = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(--enable-kvm --enable-spice --disable-spice --enable-gnutls)
    ;;
esac
"""
        patched_noop, changed_noop = _patch_install_ctl_disable_spice(
            already_disabled_script, host_key="Linux/x86_64"
        )
        assert changed_noop is False
        assert patched_noop == already_disabled_script

        #    (b) Commented `# --enable-spice-protocol` must NOT suppress injecting
        #        --enable-spice-protocol alongside --disable-spice!
        commented_proto_script = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(
      --enable-kvm
      # --enable-spice-protocol
      --enable-spice
      --enable-gnutls
    )
    ;;
esac
"""
        patched_proto, changed_proto = _patch_install_ctl_disable_spice(
            commented_proto_script, host_key="Linux/x86_64"
        )
        assert changed_proto is True
        proto_blk = _find_qemu_configure_block(patched_proto, host_key="Linux/x86_64")
        assert proto_blk is not None
        assert "--disable-spice --enable-spice-protocol" in proto_blk.group(2)

        #    (c) REIMS_CTL_DATA_DIR with ~//foo resolves under HOME via paths._safe_expanduser
        #        at runtime (NEVER /foo), while _resolve_source_installed_qemu_binary ignores
        #        REIMS_CTL_DATA_DIR and falls back to $HOME/.local/share/reims-ctl on relative
        #        XDG_DATA_HOME (matching install-ctl.sh's `[[ $v == /* ]]`).
        tilde_dbl_home = tmp_path / "home_tilde_dbl"
        tilde_dbl_qemu = _make_exec(
            tilde_dbl_home / "custom_reims" / "qemu" / "current" / "bin" / "qemu-system-aarch64",
            content="#!/bin/sh\n# from-tilde-dbl\nexit 0\n",
        )
        home_default_qemu = _make_exec(
            tilde_dbl_home
            / ".local"
            / "share"
            / "reims-ctl"
            / "qemu"
            / "current"
            / "bin"
            / "qemu-system-aarch64",
            content="#!/bin/sh\n# from-home-default\nexit 0\n",
        )
        assert (
            _resolve_source_installed_qemu_binary(
                "aarch64",
                {
                    "REIMS_CTL_DATA_DIR": "~//custom_reims",
                    "XDG_DATA_HOME": "rel/data",
                    "HOME": str(tilde_dbl_home),
                },
            )
            == home_default_qemu
        )
        monkeypatch.setenv("HOME", str(tilde_dbl_home))
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", "~//custom_reims")
        assert (
            find_qemu_binary("aarch64", SimboxPaths(home=tmp_path / "simbox_tilde_dbl"))
            == tilde_dbl_qemu
        )

        #    (d) Commented `# --enable-spice` + active quoted `"--enable-spice"` must fall back
        #        to appending --disable-spice (and --enable-spice-protocol when absent) rather
        #        than only rewriting the comment!
        quoted_and_commented_script = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(
      --enable-kvm
      # --enable-spice
      "--enable-spice"
      --enable-gnutls
    )
    ;;
esac
"""
        patched_qc, changed_qc = _patch_install_ctl_disable_spice(
            quoted_and_commented_script, host_key="Linux/x86_64"
        )
        assert changed_qc is True
        qc_blk = _find_qemu_configure_block(patched_qc, host_key="Linux/x86_64")
        assert qc_blk is not None
        qc_tokens = _tokenize_configure_block(qc_blk.group(2))
        assert _configure_tri_state_flag(qc_tokens, "--disable-spice", "--enable-spice") is True
        assert "--enable-spice-protocol" in qc_tokens
        assert "# --enable-spice" in qc_blk.group(2)
        assert _patch_install_ctl_disable_spice(patched_qc, host_key="Linux/x86_64") == (
            patched_qc,
            False,
        )

        #        Same when --enable-spice-protocol is already active (only appends --disable-spice)
        quoted_with_proto_script = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(
      --enable-kvm
      # --enable-spice
      "--enable-spice"
      --enable-spice-protocol
    )
    ;;
esac
"""
        patched_qcp, changed_qcp = _patch_install_ctl_disable_spice(
            quoted_with_proto_script, host_key="Linux/x86_64"
        )
        assert changed_qcp is True
        qcp_blk = _find_qemu_configure_block(patched_qcp, host_key="Linux/x86_64")
        assert qcp_blk is not None
        qcp_tokens = _tokenize_configure_block(qcp_blk.group(2))
        assert _configure_tri_state_flag(qcp_tokens, "--disable-spice", "--enable-spice") is True
        assert qcp_tokens.count("--enable-spice-protocol") == 1
        assert _patch_install_ctl_disable_spice(patched_qcp, host_key="Linux/x86_64") == (
            patched_qcp,
            False,
        )

    def test_wave3_round4_spice_spans_cargo_root_pin_qemu_output_dir_and_tilde_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.paths import find_qemu_binary

        # 1. Finding 4: _patch_install_ctl_disable_spice replaces ONLY standalone
        #    --enable-spice array elements and preserves --with-pkgversion='... --enable-spice ...'
        pkgver_script = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(
      --enable-kvm
      --enable-spice
      --with-pkgversion='custom --enable-spice build'
      --enable-gnutls
    )
    ;;
esac
"""
        patched_pkg, changed_pkg = _patch_install_ctl_disable_spice(
            pkgver_script, host_key="Linux/x86_64"
        )
        assert changed_pkg is True
        pkg_blk = _find_qemu_configure_block(patched_pkg, host_key="Linux/x86_64")
        assert pkg_blk is not None
        assert "--with-pkgversion='custom --enable-spice build'" in pkg_blk.group(2)
        pkg_tokens = _tokenize_configure_block(pkg_blk.group(2))
        assert _configure_tri_state_flag(pkg_tokens, "--disable-spice", "--enable-spice") is True
        assert "--enable-spice-protocol" in pkg_tokens
        assert "--with-pkgversion=custom --enable-spice build" in pkg_tokens
        assert _patch_install_ctl_disable_spice(patched_pkg, host_key="Linux/x86_64") == (
            patched_pkg,
            False,
        )

        # Multiple standalone --enable-spice elements (including single-quoted) do not duplicate
        # --enable-spice-protocol and preserve comments verbatim.
        multi_spice_script = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(
      --enable-kvm
      # --enable-spice
      '--enable-spice'
      "--enable-spice"
      --with-pkgversion="keep --enable-spice here"
    )
    ;;
esac
"""
        patched_multi, changed_multi = _patch_install_ctl_disable_spice(
            multi_spice_script, host_key="Linux/x86_64"
        )
        assert changed_multi is True
        multi_blk = _find_qemu_configure_block(patched_multi, host_key="Linux/x86_64")
        assert multi_blk is not None
        assert "# --enable-spice" in multi_blk.group(2)
        assert '--with-pkgversion="keep --enable-spice here"' in multi_blk.group(2)
        multi_tokens = _tokenize_configure_block(multi_blk.group(2))
        assert _configure_tri_state_flag(multi_tokens, "--disable-spice", "--enable-spice") is True
        assert multi_tokens.count("--enable-spice-protocol") == 1
        assert _patch_install_ctl_disable_spice(patched_multi, host_key="Linux/x86_64") == (
            patched_multi,
            False,
        )

        # 2. Finding 5: install_engine_from_source explicitly pins CARGO_INSTALL_ROOT in
        #    build_env when unset (defaulting to CARGO_HOME, else HOME/.cargo) so .cargo/config.toml
        #    [install] root cannot redirect Cargo away from the hashed binary.
        fake_home = tmp_path / "home_r4"
        fake_xdg = tmp_path / "xdg_r4"
        custom_cargo_home = tmp_path / "cargo_home_r4"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg))
        monkeypatch.delenv("CARGO_INSTALL_ROOT", raising=False)
        monkeypatch.setenv("CARGO_HOME", str(custom_cargo_home))
        monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)

        upstream_layout = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(--enable-kvm --enable-spice --enable-gnutls)
    ;;
esac
"""
        host_rs_text = '    (Profile::VmappleArm64, "tcg") => "tcg,thread=multi",\n'
        meminfo = tmp_path / "meminfo_16g_r4"
        meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)

        def _prep_source(p: SimboxPaths) -> None:
            (p.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
            (p.engine_source_dir / "scripts").mkdir(parents=True, exist_ok=True)
            (p.engine_source_dir / "scripts" / "install-ctl.sh").write_text(
                upstream_layout, encoding="utf-8"
            )
            (p.engine_source_dir / "crates" / "reims-ctl" / "src").mkdir(
                parents=True, exist_ok=True
            )
            (p.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs").write_text(
                host_rs_text, encoding="utf-8"
            )

        observed_envs: list[dict[str, str]] = []

        def fake_cargo_env_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                assert env is not None
                observed_envs.append(dict(env))
                root_str = env.get("CARGO_INSTALL_ROOT")
                if root_str:
                    _make_exec(
                        Path(root_str) / "bin" / "reims-ctl",
                        content="#!/bin/sh\n# cargo-pinned-ctl\nexit 0\n",
                    )
                _make_exec(
                    fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64",
                    content="#!/bin/sh\n# xdg-built-qemu\nexit 0\n",
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        paths_cargo_home = SimboxPaths(home=tmp_path / "simbox_cargo_home_pin")
        _prep_source(paths_cargo_home)
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_cargo_env_run),
        ):
            install_engine_from_source(paths_cargo_home, ref="master", optimize_tcg=True)
        assert observed_envs[-1]["CARGO_INSTALL_ROOT"] == str(custom_cargo_home)

        # When CARGO_HOME is also unset, CARGO_INSTALL_ROOT pins to HOME/.cargo
        monkeypatch.delenv("CARGO_HOME", raising=False)
        paths_home_pin = SimboxPaths(home=tmp_path / "simbox_home_pin")
        _prep_source(paths_home_pin)
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_cargo_env_run),
        ):
            install_engine_from_source(paths_home_pin, ref="master", optimize_tcg=True)
        assert observed_envs[-1]["CARGO_INSTALL_ROOT"] == str(fake_home / ".cargo")

        # When CARGO_INSTALL_ROOT, CARGO_HOME, HOME are all missing AND Path.home() fails:
        # no install root can be resolved -> do not set CARGO_INSTALL_ROOT and withhold
        # reims_ctl digest and control-binary tuning metadata (rust_native_cpu, tcg_tb_size_mb).
        monkeypatch.delenv("HOME", raising=False)
        paths_no_root = SimboxPaths(home=tmp_path / "simbox_no_cargo_root")
        _prep_source(paths_no_root)
        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("pathlib.Path.home", side_effect=RuntimeError("no home")),
            patch("simbox.paths.Path.home", side_effect=RuntimeError("no home")),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_cargo_env_run),
        ):
            st_no_root = install_engine_from_source(
                paths_no_root, ref="master", optimize_tcg=True, native_cpu=True
            )
        assert st_no_root.installed is False
        assert st_no_root.tcg_tb_size_mb is None
        assert "CARGO_INSTALL_ROOT" not in observed_envs[-1]
        manifest_no_root = json.loads(
            (paths_no_root.engine_dir / "source-manifest.json").read_text(encoding="utf-8")
        )
        assert "reims_ctl" not in manifest_no_root["binary_sha256"]
        assert manifest_no_root["rust_native_cpu"] is None
        assert manifest_no_root["tcg_tb_size_mb"] is None

        # 3. Finding 6: install_engine_from_source with REIMS_CTL_DATA_DIR pointing at an
        #    older QEMU binary and XDG_DATA_HOME receiving the newly built QEMU binary hashes
        #    the XDG_DATA_HOME binary (NOT REIMS_CTL_DATA_DIR); subsequent get_engine_status()
        #    with REIMS_CTL_DATA_DIR set withholds all new QEMU settings + tcg_tb_size_mb!
        monkeypatch.setenv("HOME", str(fake_home))
        old_reims_data = tmp_path / "old_reims_data_r4"
        old_qemu_arm = _make_exec(
            old_reims_data / "qemu" / "current" / "bin" / "qemu-system-aarch64",
            content="#!/bin/sh\n# older-reims-data-qemu\nexit 0\n",
        )
        new_xdg_data = tmp_path / "new_xdg_data_r4"
        new_qemu_arm = (
            new_xdg_data / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64"
        )
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(old_reims_data))
        monkeypatch.setenv("XDG_DATA_HOME", str(new_xdg_data))

        paths_xdg_vs_reims = SimboxPaths(home=tmp_path / "simbox_xdg_vs_reims")
        _prep_source(paths_xdg_vs_reims)

        def fake_xdg_build_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                _make_exec(
                    fake_home / ".cargo" / "bin" / "reims-ctl",
                    content="#!/bin/sh\n# fresh-ctl-r4\nexit 0\n",
                )
                _make_exec(
                    new_qemu_arm,
                    content="#!/bin/sh\n# fresh-xdg-qemu-r4\nexit 0\n",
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
            patch("simbox.engine.source_build._pkg_config_exists", return_value=True),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_xdg_build_run),
        ):
            st_with_override = install_engine_from_source(
                paths_xdg_vs_reims,
                ref="master",
                disable_spice=True,
                optimize_tcg=True,
                native_cpu=True,
            )

        manifest_xvr = json.loads(
            (paths_xdg_vs_reims.engine_dir / "source-manifest.json").read_text(encoding="utf-8")
        )
        new_qemu_hash = _hash_regular_file_sha256(new_qemu_arm)
        old_qemu_hash = _hash_regular_file_sha256(old_qemu_arm)
        assert new_qemu_hash is not None and old_qemu_hash is not None
        assert new_qemu_hash != old_qemu_hash
        assert manifest_xvr["binary_sha256"]["qemu_aarch64"] == new_qemu_hash
        # Runtime discovery still picks old_qemu_arm via REIMS_CTL_DATA_DIR -> mismatch ->
        # all QEMU-coupled settings (including tcg_tb_size_mb) are cleanly withheld!
        assert st_with_override.qemu_aarch64 == old_qemu_arm
        assert st_with_override.source == "source"
        assert st_with_override.tcg_tb_size_mb is None
        assert st_with_override.qemu_native_march is None
        assert st_with_override.qom_cast_debug_disabled is None
        assert st_with_override.io_uring_enabled is None
        assert st_with_override.io_uring_state is None
        assert st_with_override.native_cpu is None
        assert st_with_override.rust_native_cpu is True

        # Unsetting REIMS_CTL_DATA_DIR discovers new_qemu_arm and verifies all QEMU metadata
        monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)
        st_without_override = get_engine_status(paths_xdg_vs_reims)
        assert st_without_override.qemu_aarch64 == new_qemu_arm
        assert st_without_override.tcg_tb_size_mb == 2048
        assert st_without_override.qemu_native_march is True
        assert st_without_override.qom_cast_debug_disabled is True
        assert st_without_override.io_uring_enabled is True
        assert st_without_override.io_uring_state == "enabled"
        assert st_without_override.native_cpu is True

        # 4. Finding 8: REIMS_CTL_DATA_DIR=~nonexistent_user/data MUST NOT resolve CWD-relative
        #    ./~nonexistent_user/data/qemu/current/bin/qemu-system-aarch64
        cwd_trap = tmp_path / "cwd_trap_engine"
        cwd_trap.mkdir()
        _make_exec(
            cwd_trap
            / "~simbox_nonexistent_user_999999"
            / "data"
            / "qemu"
            / "current"
            / "bin"
            / "qemu-system-aarch64",
            content="#!/bin/sh\n# cwd-trap-qemu\nexit 0\n",
        )
        monkeypatch.chdir(cwd_trap)
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", "~simbox_nonexistent_user_999999/data")
        monkeypatch.setenv("XDG_DATA_HOME", str(new_xdg_data))
        from simbox.paths import reims_data_dir

        with pytest.raises(ValueError, match="REIMS_CTL_DATA_DIR"):
            reims_data_dir()
        assert find_qemu_binary("aarch64", SimboxPaths(home=tmp_path / "simbox_tilde_cwd")) is None

    def test_wave3_round4_extra_configure_scanner_tb_gate_and_relative_cargo_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.engine.patches import _scan_configure_block_spans
        from simbox.engine.status import _resolve_cargo_install_root

        # 1. Finding 1: standalone \<newline> before # comment, line-continued tokens, and
        #    mid-word # are handled identically by _scan_configure_block_spans and
        #    _tokenize_configure_block.
        cont_comment_script = (
            "#!/bin/bash\n"
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(\n"
            "      --enable-kvm \\\n"
            "# --enable-spice\n"
            "      --enable-spice\n"
            "    )\n"
            "    ;;\n"
            "esac\n"
        )
        blk_cc = _find_qemu_configure_block(cont_comment_script, host_key="Linux/x86_64")
        assert blk_cc is not None
        spans_cc = _scan_configure_block_spans(blk_cc.group(2))
        assert spans_cc is not None
        assert [val for _, _, val in spans_cc] == ["--enable-kvm", "--enable-spice"]
        assert _tokenize_configure_block(blk_cc.group(2)) == ["--enable-kvm", "--enable-spice"]

        patched_cc, changed_cc = _patch_install_ctl_disable_spice(
            cont_comment_script, host_key="Linux/x86_64"
        )
        assert changed_cc is True
        assert "# --enable-spice\n" in patched_cc
        blk_cc_after = _find_qemu_configure_block(patched_cc, host_key="Linux/x86_64")
        assert blk_cc_after is not None
        assert _tokenize_configure_block(blk_cc_after.group(2)) == [
            "--enable-kvm",
            "--disable-spice",
            "--enable-spice-protocol",
        ]
        assert _patch_install_ctl_disable_spice(patched_cc, host_key="Linux/x86_64") == (
            patched_cc,
            False,
        )

        # Line-continued unquoted and double-quoted tokens:
        # --enable-\<nl>spice and "--enable-\<nl>spice"
        line_cont_script = (
            "#!/bin/bash\n"
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(\n"
            "      --enable-kvm\n"
            "      --enable-\\\n"
            "spice\n"
            '      "--enable-\\\n'
            'spice"\n'
            "    )\n"
            "    ;;\n"
            "esac\n"
        )
        blk_lc = _find_qemu_configure_block(line_cont_script, host_key="Linux/x86_64")
        assert blk_lc is not None
        assert _tokenize_configure_block(blk_lc.group(2)) == [
            "--enable-kvm",
            "--enable-spice",
            "--enable-spice",
        ]
        patched_lc, changed_lc = _patch_install_ctl_disable_spice(
            line_cont_script, host_key="Linux/x86_64"
        )
        assert changed_lc is True
        blk_lc_after = _find_qemu_configure_block(patched_lc, host_key="Linux/x86_64")
        assert blk_lc_after is not None
        lc_tokens = _tokenize_configure_block(blk_lc_after.group(2))
        assert _configure_tri_state_flag(lc_tokens, "--disable-spice", "--enable-spice") is True
        assert lc_tokens.count("--enable-spice-protocol") == 1
        assert _patch_install_ctl_disable_spice(patched_lc, host_key="Linux/x86_64") == (
            patched_lc,
            False,
        )

        # Mid-word # is NOT a comment in Bash: --with-pkgversion=foo#bar --enable-spice
        mid_hash_script = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(--with-pkgversion=foo#bar --enable-spice)
    ;;
esac
"""
        blk_mh = _find_qemu_configure_block(mid_hash_script, host_key="Linux/x86_64")
        assert blk_mh is not None
        assert _tokenize_configure_block(blk_mh.group(2)) == [
            "--with-pkgversion=foo#bar",
            "--enable-spice",
        ]
        patched_mh, changed_mh = _patch_install_ctl_disable_spice(
            mid_hash_script, host_key="Linux/x86_64"
        )
        assert changed_mh is True
        blk_mh_after = _find_qemu_configure_block(patched_mh, host_key="Linux/x86_64")
        assert blk_mh_after is not None
        assert _tokenize_configure_block(blk_mh_after.group(2)) == [
            "--with-pkgversion=foo#bar",
            "--disable-spice",
            "--enable-spice-protocol",
        ]
        assert _patch_install_ctl_disable_spice(patched_mh, host_key="Linux/x86_64") == (
            patched_mh,
            False,
        )

        # 2. Finding 3: On Linux/x86_64, if qemu-system-x86_64 is present and qemu-system-aarch64
        #    is absent, tcg_tb_size_mb MUST be None (gated on qemu_aarch64 verification).
        fake_home = tmp_path / "home_r4e"
        fake_xdg = tmp_path / "xdg_r4e"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg))
        monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)
        monkeypatch.delenv("CARGO_INSTALL_ROOT", raising=False)
        monkeypatch.delenv("CARGO_HOME", raising=False)

        upstream_layout = """\
#!/bin/bash
case "$OS/$ARCH" in
  Linux/x86_64)
    QEMU_CONFIGURE=(--enable-kvm --enable-spice --enable-gnutls)
    ;;
esac
"""
        host_rs_text = '    (Profile::VmappleArm64, "tcg") => "tcg,thread=multi",\n'
        meminfo = tmp_path / "meminfo_16g_r4e"
        meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
        monkeypatch.setattr("simbox.engine.patches._PROC_MEMINFO", meminfo)

        paths_x64_only = SimboxPaths(home=tmp_path / "simbox_x64_only")
        (paths_x64_only.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        (paths_x64_only.engine_source_dir / "scripts").mkdir(parents=True, exist_ok=True)
        (paths_x64_only.engine_source_dir / "scripts" / "install-ctl.sh").write_text(
            upstream_layout, encoding="utf-8"
        )
        (paths_x64_only.engine_source_dir / "crates" / "reims-ctl" / "src").mkdir(
            parents=True, exist_ok=True
        )
        (paths_x64_only.engine_source_dir / "crates" / "reims-ctl" / "src" / "host.rs").write_text(
            host_rs_text, encoding="utf-8"
        )

        def fake_x64_only_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                _make_exec(
                    fake_home / ".cargo" / "bin" / "reims-ctl",
                    content="#!/bin/sh\n# x64-only-ctl\nexit 0\n",
                )
                _make_exec(
                    fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-x86_64",
                    content="#!/bin/sh\n# x64-only-qemu\nexit 0\n",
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
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_x64_only_run),
        ):
            st_x64_only = install_engine_from_source(
                paths_x64_only, ref="master", optimize_tcg=True
            )
        manifest_x64 = json.loads(
            (paths_x64_only.engine_dir / "source-manifest.json").read_text(encoding="utf-8")
        )
        assert "qemu_x86_64" in manifest_x64["binary_sha256"]
        assert "qemu_aarch64" not in manifest_x64["binary_sha256"]
        assert manifest_x64["tcg_tb_size_mb"] is None
        assert st_x64_only.tcg_tb_size_mb is None
        assert st_x64_only.qom_cast_debug_disabled is True

        # Even if a manifest claims tcg_tb_size_mb=2048 with only qemu_x86_64 hashed,
        # get_engine_status() withholds tcg_tb_size_mb while still trusting x86_64 flags.
        manifest_x64["tcg_tb_size_mb"] = 2048
        (paths_x64_only.engine_dir / "source-manifest.json").write_text(
            json.dumps(manifest_x64), encoding="utf-8"
        )
        st_x64_forged = get_engine_status(paths_x64_only)
        assert st_x64_forged.tcg_tb_size_mb is None
        assert st_x64_forged.qom_cast_debug_disabled is True

        # 3. Finding 4: Relative src_dir + relative CARGO_HOME produces an absolute, idempotent
        #    install root and never double-prepends src_dir.
        rel_work = tmp_path / "rel_cargo_work"
        rel_work.mkdir()
        monkeypatch.chdir(rel_work)
        rel_src_dir = Path("simbox_rel/engine/src/reims-vgpu")
        resolved_root = _resolve_cargo_install_root({"CARGO_HOME": "cargo_rel"}, rel_src_dir)
        assert resolved_root is not None
        assert resolved_root.is_absolute()
        assert resolved_root == (
            rel_work / "simbox_rel" / "engine" / "src" / "reims-vgpu" / "cargo_rel"
        )
        # Calling again with CARGO_INSTALL_ROOT set to the first result must be idempotent
        assert (
            _resolve_cargo_install_root({"CARGO_INSTALL_ROOT": str(resolved_root)}, rel_src_dir)
            == resolved_root
        )
        # Same for relative HOME
        resolved_home_root = _resolve_cargo_install_root({"HOME": "home_rel"}, rel_src_dir)
        assert resolved_home_root is not None
        assert resolved_home_root.is_absolute()
        assert (
            resolved_home_root
            == rel_work / "simbox_rel" / "engine" / "src" / "reims-vgpu" / "home_rel" / ".cargo"
        )

    def test_wave3_round5_bash_separators_shared_locks_liburing_version_and_reims_data_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import contextlib
        import fcntl

        from simbox.engine.patches import _scan_configure_block_spans
        from simbox.engine.source_build import _source_install_locks
        from simbox.engine.status import _hash_regular_file_sha256
        from simbox.paths import find_qemu_binary, reims_data_dir

        # 1. Finding 6: _scan_configure_block_spans splits ONLY on exact Bash unquoted separators
        #    (" ", "\t", "\n"), NOT Unicode whitespace like U+00A0 (non-breaking space).
        nbsp_arg = "--with-pkgversion=custom\u00a0--disable-spice"
        nbsp_script = (
            "#!/bin/bash\n"
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            f"    QEMU_CONFIGURE=(--enable-spice {nbsp_arg})\n"
            "    ;;\n"
            "esac\n"
        )
        spans = _scan_configure_block_spans(f"(--enable-spice {nbsp_arg})")
        assert spans is not None
        assert [val for _, _, val in spans] == ["--enable-spice", nbsp_arg]

        patched_nbsp, changed_nbsp = _patch_install_ctl_disable_spice(
            nbsp_script, host_key="Linux/x86_64"
        )
        assert changed_nbsp is True
        assert f"--disable-spice --enable-spice-protocol {nbsp_arg}" in patched_nbsp
        assert _patch_install_ctl_disable_spice(patched_nbsp, host_key="Linux/x86_64") == (
            patched_nbsp,
            False,
        )

        # 2. Finding 7: _source_install_locks locks engine_dir + shared Cargo root + shared XDG
        #    QEMU data root in deterministic sorted order and holds all locks across both
        #    scripts/install-ctl.sh AND SHA-256 hashing + source-manifest.json publication.
        lock_root = tmp_path / "shared_locks_r5"
        dir_z = lock_root / "z_cargo"
        dir_a = lock_root / "a_xdg" / "reims-ctl"
        paths_m = SimboxPaths(home=lock_root / "m_simbox")
        paths_m.ensure_dirs()

        acquired_order: list[Path] = []
        real_acquire = __import__(
            "simbox.engine.source_build", fromlist=["_acquire_dir_lock"]
        )._acquire_dir_lock

        @contextlib.contextmanager
        def spy_acquire(lock_dir: Path, lock_name: str, **kwargs: object):  # type: ignore[no-untyped-def]
            acquired_order.append(lock_dir.resolve())
            with real_acquire(lock_dir, lock_name, **kwargs):
                yield

        with (
            patch("simbox.engine.source_build._acquire_dir_lock", side_effect=spy_acquire),
            _source_install_locks(paths_m, [dir_z, dir_a, dir_z]),
        ):
            pass

        expected_sorted = sorted([paths_m.engine_dir.resolve(), dir_a.resolve(), dir_z.resolve()])
        assert acquired_order == expected_sorted

        # End-to-end install_engine_from_source holds shared Cargo + XDG locks across build,
        # hashing, and manifest write so another SIMBOX_HOME cannot race on shared outputs.
        paths_a = SimboxPaths(home=tmp_path / "simbox_lock_a")
        paths_b = SimboxPaths(home=tmp_path / "simbox_lock_b")
        fake_home = tmp_path / "home_r5"
        shared_cargo = fake_home / ".cargo"
        shared_xdg = tmp_path / "shared_xdg_r5"
        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("CARGO_INSTALL_ROOT", str(shared_cargo))
        monkeypatch.setenv("XDG_DATA_HOME", str(shared_xdg))
        monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)

        simple_script = (
            "#!/bin/bash\n"
            'case "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm --enable-gnutls)\n"
            "    ;;\n"
            "esac\n"
        )
        for p in (paths_a, paths_b):
            (p.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
            s_file = p.engine_source_dir / "scripts" / "install-ctl.sh"
            s_file.parent.mkdir(parents=True, exist_ok=True)
            s_file.write_text(simple_script, encoding="utf-8")

        def _is_locked(lock_file: Path) -> bool:
            assert lock_file.is_file()
            fd = os.open(lock_file, os.O_RDWR)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return True
                fcntl.flock(fd, fcntl.LOCK_UN)
                return False
            finally:
                os.close(fd)

        cargo_lock = shared_cargo / ".simbox-source-install.lock"
        xdg_lock = shared_xdg / "reims-ctl" / ".simbox-source-install.lock"
        phase_lock_states: dict[str, tuple[bool, bool]] = {}

        def _make_exec(path: Path, content: str = "#!/bin/sh\nexit 0\n") -> Path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            path.chmod(0o755)
            return path

        def fake_locked_build(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                phase_lock_states["build"] = (_is_locked(cargo_lock), _is_locked(xdg_lock))
                # Concurrent install under DIFFERENT SIMBOX_HOME must fail fast!
                with pytest.raises(EngineInstallError, match="already in progress"):
                    install_engine_from_source(paths_b, ref="master", optimize_tcg=False)
                _make_exec(shared_cargo / "bin" / "reims-ctl")
                _make_exec(
                    shared_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64"
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        def spy_hash(path: Path, max_bytes: int = 512 * 1024 * 1024) -> str | None:
            phase_lock_states["hash"] = (_is_locked(cargo_lock), _is_locked(xdg_lock))
            return _hash_regular_file_sha256(path, max_bytes=max_bytes)

        real_atomic_write_json = __import__(
            "simbox.core.fs", fromlist=["atomic_write_json"]
        ).atomic_write_json

        def spy_write_json(path: Path, payload: object, **kwargs: object) -> None:
            phase_lock_states["manifest"] = (_is_locked(cargo_lock), _is_locked(xdg_lock))
            real_atomic_write_json(path, payload, **kwargs)

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_locked_build),
            patch("simbox.engine.source_build._hash_regular_file_sha256", side_effect=spy_hash),
            patch("simbox.engine.source_build.atomic_write_json", side_effect=spy_write_json),
        ):
            install_engine_from_source(paths_a, ref="master", optimize_tcg=False)

        assert phase_lock_states["build"] == (True, True)
        assert phase_lock_states["hash"] == (True, True)
        assert phase_lock_states["manifest"] == (True, True)
        assert _is_locked(cargo_lock) is False
        assert _is_locked(xdg_lock) is False

        # 3. Finding 8: liburing probe passes --atleast-version=0.3; failure (< 0.3) leaves
        #    --enable-linux-io-uring omitted and records io_uring_state == "auto".
        assert _pkg_config_exists("liburing", min_version="--version") is False
        assert _pkg_config_exists("liburing", min_version="0.3;bad") is False

        seen_pkg_cmds: list[list[str]] = []

        def fake_pkg_old_liburing(
            cmd: list[str], **kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            seen_pkg_cmds.append(list(cmd))
            # Simulate liburing 0.2 failing --atleast-version=0.3
            return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="")

        with (
            patch(
                "shutil.which",
                side_effect=lambda name: (
                    f"/usr/bin/{name}" if name in ("git", "bash", "pkg-config") else None
                ),
            ),
            patch("subprocess.run", side_effect=fake_pkg_old_liburing),
        ):
            assert _pkg_config_exists("liburing", min_version="0.3") is False
        assert seen_pkg_cmds == [["/usr/bin/pkg-config", "--atleast-version=0.3", "--", "liburing"]]

        seen_pkg_cmds.clear()
        patched_scripts_seen: list[str] = []
        paths_uring = SimboxPaths(home=tmp_path / "simbox_uring_r5")
        (paths_uring.engine_source_dir / ".git").mkdir(parents=True, exist_ok=True)
        uring_script = paths_uring.engine_source_dir / "scripts" / "install-ctl.sh"
        uring_script.parent.mkdir(parents=True, exist_ok=True)
        uring_script.write_text(simple_script, encoding="utf-8")

        def capture_uring_build(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                patched_scripts_seen.append(uring_script.read_text(encoding="utf-8"))
                _make_exec(shared_cargo / "bin" / "reims-ctl")
                _make_exec(
                    shared_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64"
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: (
                    f"/usr/bin/{name}" if name in ("git", "bash", "pkg-config") else None
                ),
            ),
            patch("subprocess.run", side_effect=fake_pkg_old_liburing),
            patch("simbox.engine.source_build._run_checked", side_effect=capture_uring_build),
        ):
            st_old_uring = install_engine_from_source(
                paths_uring, ref="master", disable_spice=False, optimize_tcg=True
            )
        assert seen_pkg_cmds == [["/usr/bin/pkg-config", "--atleast-version=0.3", "--", "liburing"]]
        assert "--enable-linux-io-uring" not in patched_scripts_seen[0]
        assert "--disable-qom-cast-debug" in patched_scripts_seen[0]
        assert st_old_uring.io_uring_enabled is None
        assert st_old_uring.io_uring_state == "auto"

        # 4. Finding 9 & Finding 10: explicit REIMS_CTL_DATA_DIR (empty or invalid) MUST NOT
        #    fall back to XDG_DATA_HOME/reims-ctl/qemu/current/bin/qemu-system-aarch64.
        empty_reims_data = tmp_path / "empty_reims_data_r5"
        empty_reims_data.mkdir()
        xdg_with_qemu = tmp_path / "xdg_with_qemu_r5"
        xdg_qemu_bin = _make_exec(
            xdg_with_qemu / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64"
        )
        isolated_paths = SimboxPaths(home=tmp_path / "simbox_isolated_r5")
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg_with_qemu))
        monkeypatch.setenv("REIMS_CTL_DATA_DIR", str(empty_reims_data))
        monkeypatch.delenv("REIMS_CTL_QEMU", raising=False)
        with patch("simbox.paths.shutil.which", return_value=None):
            assert find_qemu_binary("aarch64", isolated_paths) is None

            # Invalid explicit override raises from reims_data_dir() and still returns None
            monkeypatch.setenv("REIMS_CTL_DATA_DIR", "~simbox_nonexistent_user_999999/data")
            with pytest.raises(ValueError, match="REIMS_CTL_DATA_DIR"):
                reims_data_dir()
            assert find_qemu_binary("aarch64", isolated_paths) is None

            # Unsetting REIMS_CTL_DATA_DIR allows XDG_DATA_HOME discovery again
            monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)
            assert find_qemu_binary("aarch64", isolated_paths) == xdg_qemu_bin

    def test_wave3_round5_review_locking_symlinks_flags_and_runtime_error_parity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import contextlib
        import fcntl

        from simbox.engine.patches import _append_configure_flags
        from simbox.engine.source_build import (
            _SHARED_SOURCE_INSTALL_LOCK_NAME,
            _SOURCE_INSTALL_LOCK_NAME,
            _source_install_locks,
        )

        # 1. Finding #3: CARGO_INSTALL_ROOT == engine_dir acquires BOTH locks in sorted order
        paths_same = SimboxPaths(home=tmp_path / "simbox_same_lock")
        paths_same.ensure_dirs()
        acquired_order: list[tuple[Path, str]] = []
        real_acquire = __import__(
            "simbox.engine.source_build", fromlist=["_acquire_dir_lock"]
        )._acquire_dir_lock

        @contextlib.contextmanager
        def spy_acquire(
            lock_dir: Path,
            lock_name: str,
            *,
            reject_dir_symlink: bool = False,
            optional_dir: bool = False,
        ):
            acquired_order.append((lock_dir.resolve(), lock_name))
            with real_acquire(
                lock_dir,
                lock_name,
                reject_dir_symlink=reject_dir_symlink,
                optional_dir=optional_dir,
            ):
                yield

        with (
            patch("simbox.engine.source_build._acquire_dir_lock", side_effect=spy_acquire),
            _source_install_locks(paths_same, [paths_same.engine_dir]),
        ):
            pass

        resolved_eng = paths_same.engine_dir.resolve()
        assert acquired_order == [
            (resolved_eng, _SHARED_SOURCE_INSTALL_LOCK_NAME),
            (resolved_eng, _SOURCE_INSTALL_LOCK_NAME),
        ]

        # Contending on .simbox-source-install.lock when CARGO_INSTALL_ROOT == engine_dir blocks
        shared_lock_file = paths_same.engine_dir / _SHARED_SOURCE_INSTALL_LOCK_NAME
        shared_lock_file.touch()
        monkeypatch.setenv("CARGO_INSTALL_ROOT", str(paths_same.engine_dir))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_same_lock"))
        with shared_lock_file.open("r+b") as held_fh:
            fcntl.flock(held_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                with (
                    patch("simbox.engine.source_build.ensure_free_disk_space"),
                    patch(
                        "shutil.which",
                        side_effect=lambda name: (
                            f"/usr/bin/{name}" if name in ("git", "bash") else None
                        ),
                    ),
                    pytest.raises(
                        EngineInstallError, match="Another engine source install is already"
                    ),
                ):
                    install_engine_from_source(paths_same, ref="master", optimize_tcg=False)
            finally:
                fcntl.flock(held_fh.fileno(), fcntl.LOCK_UN)

        # 2. Finding #4a: CARGO_INSTALL_ROOT="../shared_cargo" on an uncloned checkout is NOT
        #    misclassified as inside src_dir (it IS locked, and src_dir is NOT created by mkdir).
        paths_rel = SimboxPaths(home=tmp_path / "simbox_rel_cargo")
        paths_rel.ensure_dirs()
        rel_shared_cargo = paths_rel.engine_dir / "src" / "shared_cargo"
        rel_shared_cargo.mkdir(parents=True)
        rel_lock_file = rel_shared_cargo / _SHARED_SOURCE_INSTALL_LOCK_NAME
        rel_lock_file.touch()
        monkeypatch.setenv("CARGO_INSTALL_ROOT", "../shared_cargo")
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_rel_cargo"))
        with rel_lock_file.open("r+b") as held_rel_fh:
            fcntl.flock(held_rel_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                with (
                    patch("simbox.engine.source_build.ensure_free_disk_space"),
                    patch(
                        "shutil.which",
                        side_effect=lambda name: (
                            f"/usr/bin/{name}" if name in ("git", "bash") else None
                        ),
                    ),
                    pytest.raises(
                        EngineInstallError, match="Another engine source install is already"
                    ),
                ):
                    install_engine_from_source(paths_rel, ref="master", optimize_tcg=False)
            finally:
                fcntl.flock(held_rel_fh.fileno(), fcntl.LOCK_UN)
        assert not paths_rel.engine_source_dir.exists()

        # 3. Finding #4b: symlinked src_dir is rejected BEFORE any extra_dir.mkdir runs
        paths_sym_src = SimboxPaths(home=tmp_path / "simbox_sym_src")
        paths_sym_src.ensure_dirs()
        outside_target = tmp_path / "outside_src_target"
        outside_target.mkdir()
        paths_sym_src.engine_source_dir.parent.mkdir(parents=True, exist_ok=True)
        paths_sym_src.engine_source_dir.symlink_to(outside_target)
        never_created_cargo = tmp_path / "never_created_cargo_dir"
        never_created_xdg = tmp_path / "never_created_xdg_dir"
        monkeypatch.setenv("CARGO_INSTALL_ROOT", str(never_created_cargo))
        monkeypatch.setenv("XDG_DATA_HOME", str(never_created_xdg))
        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            pytest.raises(EngineInstallError, match="Refusing symlinked source checkout directory"),
        ):
            install_engine_from_source(paths_sym_src, ref="master", optimize_tcg=False)
        assert not never_created_cargo.exists()
        assert not never_created_xdg.exists()

        # 4. Finding #4c: symlinked paths.home with uncloned src_dir recognizes resolved real path
        #    inside uncloned src_dir so no lockfile is held under src_dir before _remove_path_force
        real_home = tmp_path / "real_simbox_home_r5"
        real_home.mkdir()
        link_home = tmp_path / "link_simbox_home_r5"
        link_home.symlink_to(real_home)
        paths_link = SimboxPaths(home=link_home)
        paths_link.ensure_dirs()
        real_uncloned_src = real_home / "engine" / "src" / "reims-vgpu"
        real_uncloned_src.mkdir(parents=True)
        (real_uncloned_src / "stale.txt").write_text("stale", encoding="utf-8")
        inside_real_cargo = real_uncloned_src / "cargo_sub"
        xdg_link_test = tmp_path / "xdg_link_test"
        monkeypatch.setenv("CARGO_INSTALL_ROOT", str(inside_real_cargo))
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg_link_test))

        seen_lock_dirs: list[Path] = []
        real_locks = _source_install_locks

        @contextlib.contextmanager
        def spy_locks(p: SimboxPaths, lock_dirs: tuple[Path, ...] | list[Path] = ()):
            seen_lock_dirs.extend(lock_dirs)
            with real_locks(p, lock_dirs):
                yield

        def abort_on_clone(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            raise EngineInstallError("stop-after-cleanup")

        with (
            patch("simbox.engine.source_build._source_install_locks", side_effect=spy_locks),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._run_checked", side_effect=abort_on_clone),
            pytest.raises(EngineInstallError, match="stop-after-cleanup"),
        ):
            install_engine_from_source(paths_link, ref="master", optimize_tcg=False)

        assert inside_real_cargo not in seen_lock_dirs
        assert (xdg_link_test / "reims-ctl") in seen_lock_dirs

        # 5. Finding #5: directory at optional .simbox-source-install.lock fails closed (EISDIR)
        eisdir_shared = tmp_path / "eisdir_shared_root"
        (eisdir_shared / _SHARED_SOURCE_INSTALL_LOCK_NAME).mkdir(parents=True)
        paths_eisdir = SimboxPaths(home=tmp_path / "simbox_eisdir")
        paths_eisdir.ensure_dirs()
        with (
            pytest.raises(EngineInstallError, match="Failed to acquire engine source install lock"),
            _source_install_locks(paths_eisdir, [eisdir_shared]),
        ):
            pass

        # 6. Finding #7: _append_configure_flags uses .strip(" \t") so \u00a0 and \r are not
        #    mistaken for blank indentation on the closing line
        assert (
            _append_configure_flags("(\n  --enable-kvm\n\u00a0)", ["--disable-qom-cast-debug"])
            == "(\n  --enable-kvm\n\u00a0 --disable-qom-cast-debug)"
        )
        assert (
            _append_configure_flags("(\n  --enable-kvm\n\r)", ["--disable-qom-cast-debug"])
            == "(\n  --enable-kvm\n\r --disable-qom-cast-debug)"
        )

        # 7. Finding #9: get_engine_status handles RuntimeError from Path.resolve() cleanly
        paths_rt = SimboxPaths(home=tmp_path / "simbox_rt_status")
        ctl_rt = _make_exec(paths_rt.engine_current_link / "bin" / "reims-ctl")
        with (
            patch("simbox.engine.status.find_reims_ctl", return_value=ctl_rt),
            patch("simbox.engine.status.find_qemu_binary", return_value=None),
            patch("simbox.engine.status.find_engine_tool", return_value=None),
            patch.object(Path, "resolve", side_effect=RuntimeError("Symlink loop")),
        ):
            st_rt = get_engine_status(paths_rt)
        assert st_rt.installed is True
        assert st_rt.reims_ctl == ctl_rt

    def test_wave3_round6_escaped_separator_cache_lock_and_pkg_config_normalization(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import fcntl

        from simbox.engine.patches import (
            _append_configure_flags,
            _ends_with_unescaped_separator,
            _normalize_pkg_config_env,
            _tokenize_configure_block,
        )
        from simbox.engine.source_build import _SHARED_SOURCE_INSTALL_LOCK_NAME
        from simbox.engine.status import _resolve_source_installed_qemu_cache_root

        # 1. Finding 3: Escaped trailing space/tab in QEMU_CONFIGURE=(...) MUST get a real
        #    separator before appended flags, while even-backslash trailing space keeps one space.
        assert _ends_with_unescaped_separator("(--with-pkgversion=custom\\ ") is False
        assert _ends_with_unescaped_separator("(--with-pkgversion=custom\\\\ ") is True
        assert _ends_with_unescaped_separator("(--with-pkgversion=custom\\\\\\ ") is False
        assert _ends_with_unescaped_separator("(--with-pkgversion=custom\\\t") is False
        assert _ends_with_unescaped_separator("(--with-pkgversion=custom\\\n") is False
        assert _ends_with_unescaped_separator("(--with-pkgversion=custom\\\\\n") is True

        single_escaped = _append_configure_flags(
            "(--with-pkgversion=custom\\ )",
            ["--disable-qom-cast-debug"],
        )
        assert single_escaped == "(--with-pkgversion=custom\\  --disable-qom-cast-debug)"
        assert _tokenize_configure_block(single_escaped) == [
            "--with-pkgversion=custom ",
            "--disable-qom-cast-debug",
        ]

        multi_escaped = _append_configure_flags(
            "(\n  --enable-kvm\n  --with-pkgversion=custom\\ )",
            ["--disable-qom-cast-debug"],
        )
        assert multi_escaped == (
            "(\n  --enable-kvm\n  --with-pkgversion=custom\\  --disable-qom-cast-debug)"
        )
        assert _tokenize_configure_block(multi_escaped) == [
            "--enable-kvm",
            "--with-pkgversion=custom ",
            "--disable-qom-cast-debug",
        ]

        even_bs = _append_configure_flags(
            "(--with-pkgversion=custom\\\\ )",
            ["--disable-qom-cast-debug"],
        )
        assert even_bs == "(--with-pkgversion=custom\\\\ --disable-qom-cast-debug)"
        assert _tokenize_configure_block(even_bs) == [
            "--with-pkgversion=custom\\",
            "--disable-qom-cast-debug",
        ]

        # 2. Finding 4: Upstream QEMU cache root ($XDG_CACHE_HOME/reims-ctl or
        #    $HOME/.cache/reims-ctl) is locked across install_engine_from_source.
        src_dummy = tmp_path / "dummy_src"
        custom_xdg_cache = tmp_path / "custom_xdg_cache"
        custom_home_cache = tmp_path / "custom_home_cache"
        assert (
            _resolve_source_installed_qemu_cache_root(
                {"XDG_CACHE_HOME": str(custom_xdg_cache), "HOME": str(custom_home_cache)},
                src_dummy,
            )
            == custom_xdg_cache / "reims-ctl"
        )
        # Relative XDG_CACHE_HOME falls back to $HOME/.cache/reims-ctl (matching install-ctl.sh)
        assert (
            _resolve_source_installed_qemu_cache_root(
                {"XDG_CACHE_HOME": "relative/cache", "HOME": str(custom_home_cache)},
                src_dummy,
            )
            == custom_home_cache / ".cache" / "reims-ctl"
        )
        assert (
            _resolve_source_installed_qemu_cache_root({"HOME": "rel_home"}, src_dummy)
            == src_dummy.absolute() / "rel_home" / ".cache" / "reims-ctl"
        )

        # Contending on XDG_CACHE_HOME/reims-ctl/.simbox-source-install.lock blocks concurrent build
        paths_cache = SimboxPaths(home=tmp_path / "simbox_cache_lock")
        paths_cache.ensure_dirs()
        xdg_cache_root = custom_xdg_cache / "reims-ctl"
        xdg_cache_root.mkdir(parents=True)
        cache_lock_file = xdg_cache_root / _SHARED_SOURCE_INSTALL_LOCK_NAME
        cache_lock_file.touch()
        monkeypatch.setenv("XDG_CACHE_HOME", str(custom_xdg_cache))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data_cache_test"))
        monkeypatch.setenv("CARGO_INSTALL_ROOT", str(tmp_path / "cargo_cache_test"))
        with cache_lock_file.open("r+b") as held_cache_fh:
            fcntl.flock(held_cache_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                with (
                    patch("simbox.engine.source_build.ensure_free_disk_space"),
                    patch(
                        "shutil.which",
                        side_effect=lambda name: (
                            f"/usr/bin/{name}" if name in ("git", "bash") else None
                        ),
                    ),
                    patch(
                        "simbox.engine.source_build._run_checked",
                        side_effect=AssertionError(
                            "must not invoke git/bash when cache lock is held"
                        ),
                    ) as mock_run_xdg,
                    pytest.raises(
                        EngineInstallError, match="Another engine source install is already"
                    ),
                ):
                    install_engine_from_source(paths_cache, ref="master", optimize_tcg=False)
                mock_run_xdg.assert_not_called()
            finally:
                fcntl.flock(held_cache_fh.fileno(), fcntl.LOCK_UN)

        # Fallback $HOME/.cache/reims-ctl/.simbox-source-install.lock when XDG_CACHE_HOME unset
        monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
        monkeypatch.setenv("HOME", str(custom_home_cache))
        home_cache_root = custom_home_cache / ".cache" / "reims-ctl"
        home_cache_root.mkdir(parents=True)
        home_cache_lock_file = home_cache_root / _SHARED_SOURCE_INSTALL_LOCK_NAME
        home_cache_lock_file.touch()
        with home_cache_lock_file.open("r+b") as held_home_cache_fh:
            fcntl.flock(held_home_cache_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                with (
                    patch("simbox.engine.source_build.ensure_free_disk_space"),
                    patch(
                        "shutil.which",
                        side_effect=lambda name: (
                            f"/usr/bin/{name}" if name in ("git", "bash") else None
                        ),
                    ),
                    patch(
                        "simbox.engine.source_build._run_checked",
                        side_effect=AssertionError(
                            "must not invoke git/bash when cache lock is held"
                        ),
                    ) as mock_run_home,
                    pytest.raises(
                        EngineInstallError, match="Another engine source install is already"
                    ),
                ):
                    install_engine_from_source(paths_cache, ref="master", optimize_tcg=False)
                mock_run_home.assert_not_called()
            finally:
                fcntl.flock(held_home_cache_fh.fileno(), fcntl.LOCK_UN)

        # 3. Finding 5: Relative PKG_CONFIG_PATH and PKG_CONFIG_LIBDIR entries are normalized to
        #    absolute paths once and shared identically by _pkg_config_exists and install-ctl.sh.
        work_base = tmp_path / "pkg_work"
        work_base.mkdir()
        raw_env = {
            "PKG_CONFIG_PATH": os.pathsep.join(["", "rel/pc", "/abs/pc", ""]),
            "PKG_CONFIG_LIBDIR": os.pathsep.join(["lib/pkgconfig", "/usr/lib/pkgconfig"]),
        }
        _normalize_pkg_config_env(raw_env, base_dir=work_base)
        assert raw_env["PKG_CONFIG_PATH"] == os.pathsep.join(
            ["", str(work_base.absolute() / "rel/pc"), "/abs/pc", ""]
        )
        assert raw_env["PKG_CONFIG_LIBDIR"] == os.pathsep.join(
            [str(work_base.absolute() / "lib/pkgconfig"), "/usr/lib/pkgconfig"]
        )

        # End-to-end check inside install_engine_from_source with relative PKG_CONFIG_PATH
        paths_pc = SimboxPaths(home=tmp_path / "simbox_pkg_norm")
        (paths_pc.engine_source_dir / ".git").mkdir(parents=True)
        pc_script = paths_pc.engine_source_dir / "scripts" / "install-ctl.sh"
        pc_script.parent.mkdir(parents=True)
        pc_script.write_text(
            '#!/bin/bash\ncase "$OS/$ARCH" in\n'
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(--enable-kvm --enable-gnutls)\n"
            "    ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        monkeypatch.chdir(work_base)
        monkeypatch.setenv("PKG_CONFIG_PATH", os.pathsep.join(["custom/pc", "/already/abs"]))
        monkeypatch.setenv("PKG_CONFIG_LIBDIR", "custom/libdir")
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache_pc"))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data_pc"))
        monkeypatch.setenv("CARGO_INSTALL_ROOT", str(tmp_path / "cargo_pc"))

        seen_probe_envs: list[dict[str, str]] = []
        seen_script_envs: list[dict[str, str]] = []

        def spy_pkg_config(
            pkg: str,
            *,
            min_version: str | None = None,
            env: Mapping[str, str] | None = None,
        ) -> bool:
            assert env is not None
            seen_probe_envs.append(dict(env))
            return True

        def spy_run_checked(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                assert env is not None
                seen_script_envs.append(dict(env))
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with (
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch(
                "shutil.which",
                side_effect=lambda name: f"/usr/bin/{name}" if name in ("git", "bash") else None,
            ),
            patch("simbox.engine.source_build._pkg_config_exists", side_effect=spy_pkg_config),
            patch("simbox.engine.source_build._run_checked", side_effect=spy_run_checked),
        ):
            install_engine_from_source(
                paths_pc, ref="master", disable_spice=False, optimize_tcg=True
            )

        expected_pc_path = os.pathsep.join(
            [str(work_base.absolute() / "custom/pc"), "/already/abs"]
        )
        expected_pc_libdir = str(work_base.absolute() / "custom/libdir")
        assert len(seen_probe_envs) == 1
        assert len(seen_script_envs) == 1
        assert seen_probe_envs[0]["PKG_CONFIG_PATH"] == expected_pc_path
        assert seen_script_envs[0]["PKG_CONFIG_PATH"] == expected_pc_path
        assert seen_probe_envs[0]["PKG_CONFIG_LIBDIR"] == expected_pc_libdir
        assert seen_script_envs[0]["PKG_CONFIG_LIBDIR"] == expected_pc_libdir

    def test_qemu_configure_append_bash_tokenization_parity(self) -> None:
        from simbox.engine.patches import _append_configure_flags, _tokenize_configure_block

        # Locate real system bash directly via fixed controlled paths (never reading caller PATH
        # or shutil.which, which conftest autouse-patches to return None).
        bash_bin: str | None = None
        for candidate in ("/usr/bin/bash", "/bin/bash", "/usr/local/bin/bash"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                bash_bin = candidate
                break
        if bash_bin is None:
            pytest.skip("system bash not installed")

        cases = [
            (
                "(--with-pkgversion=custom\\ )",
                "(--with-pkgversion=custom\\  --disable-qom-cast-debug)",
                ["--with-pkgversion=custom ", "--disable-qom-cast-debug"],
            ),
            (
                "(\n  --enable-kvm\n  --with-pkgversion=custom\\ )",
                "(\n  --enable-kvm\n  --with-pkgversion=custom\\  --disable-qom-cast-debug)",
                ["--enable-kvm", "--with-pkgversion=custom ", "--disable-qom-cast-debug"],
            ),
            (
                "(--with-pkgversion=custom\\\\ )",
                "(--with-pkgversion=custom\\\\ --disable-qom-cast-debug)",
                ["--with-pkgversion=custom\\", "--disable-qom-cast-debug"],
            ),
            (
                "(--with-pkgversion=custom\\()",
                "(--with-pkgversion=custom\\( --disable-qom-cast-debug)",
                ["--with-pkgversion=custom(", "--disable-qom-cast-debug"],
            ),
            (
                "()",
                "(--disable-qom-cast-debug)",
                ["--disable-qom-cast-debug"],
            ),
        ]
        for original_block, expected_block, expected_tokens in cases:
            patched = _append_configure_flags(original_block, ["--disable-qom-cast-debug"])
            assert patched == expected_block
            assert _tokenize_configure_block(patched) == expected_tokens
            proc = subprocess.run(
                [
                    bash_bin,
                    "-c",
                    f'QEMU_CONFIGURE={patched}; printf "%s\\0" "${{QEMU_CONFIGURE[@]}}"',
                ],
                capture_output=True,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                timeout=15,
                check=True,
            )
            bash_tokens = proc.stdout.decode("utf-8").split("\x00")[:-1]
            assert bash_tokens == expected_tokens

    @pytest.mark.parametrize(
        ("block", "expected"),
        [
            ("(# ignored )\n--enable-spice # --disable-spice )\n)", []),
            (r"(--enable-spice $'it\'s' $'a\\' 'literal\')", ["it's", "a\\", "literal\\"]),
            (r"(--enable-spice --with-pkgversion=custom\ #tag)", ["--with-pkgversion=custom #tag"]),
            ("(--enable-spice a\\\n#tag \\\n# comment )\nb)", ["a#tag", "b"]),
            (r'(--enable-spice "a\" ) \\ b" custom\(build\))', ['a" ) \\ b', "custom(build)"]),
            ('(--enable-spice "a\\\nb)")', ["ab)"]),
            (r"""(--enable-spice "$(printf "%s" "$(printf ')')")")""", [")"]),
            (r"""(--enable-spice "`printf "%s" ')'`")""", [")"]),
            ("(--enable-spice $(printf x)#tag)", ["x#tag"]),
            ("(--enable-spice $((1 + (2 * 3))))", ["7"]),
            ("(--enable-spice $(printf x # comment )\n))", ["x"]),
            (r"""(--enable-spice "$(case x in (x) printf x;; esac)")""", ["x"]),
            (r"""(--enable-spice "$(case x in x) printf '"';; esac)")""", ['"']),
            (r"""(--enable-spice "$(case x in a|b) printf ab;; *) printf z; esac)")""", ["z"]),
            (
                r"""(--enable-spice "$(if case x in x) printf x;; esac; then :; fi)")""",
                ["x"],
            ),
            ("(--enable-spice $((case + in)))", ["0"]),
            (r"""(--enable-spice "$((case + in))")""", ["0"]),
            (
                r"(--enable-spice $'--extra-cflags=\x2dmarch=znver3')",
                ["--extra-cflags=-march=znver3"],
            ),
            (r"(--enable-spice $'a\055b\t\n\x3d\u0031')", ["a-b\t\n=1"]),
        ],
    )
    def test_qemu_configure_bash_parity(self, block: str, expected: list[str]) -> None:
        # Locate system bash through fixed paths, not the caller's PATH.
        bash: str | None = None
        for candidate in ("/usr/bin/bash", "/bin/bash", "/usr/local/bin/bash"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                bash = candidate
                break
        if bash is None:
            pytest.skip("system bash not installed")

        def bash_words(source: str) -> list[str]:
            result = subprocess.run(
                [bash, "-c", source + '\nprintf "%s\\0" "${QEMU_CONFIGURE[@]}"'],
                capture_output=True,
                check=True,
                timeout=10,
                env={"LC_ALL": "C"},
            )
            return result.stdout.decode().split("\0")[:-1]

        prefix = "case Linux/x86_64 in\n  Linux/x86_64)\n    QEMU_CONFIGURE="
        suffix = "\n    ;;\nesac\n# unrelated )\n"
        script = prefix + block + suffix
        match = _find_qemu_configure_block(script)
        assert match is not None
        assert match.group(2) == block
        assert script[match.end() :] == suffix
        assert (
            bash_words(script)
            == bash_words("QEMU_CONFIGURE=" + match.group(2))
            == ["--enable-spice", *expected]
        )
        if "$(" not in block and "`" not in block:
            assert _tokenize_configure_block(block) == ["--enable-spice", *expected]
        patched, changed = _patch_install_ctl_disable_spice(script)
        assert changed
        patched, changed = _patch_install_ctl_perf_flags(patched)
        assert changed
        assert bash_words(patched) == [
            "--disable-spice",
            "--enable-spice-protocol",
            *expected,
            "--disable-qom-cast-debug",
        ]

    def test_qemu_configure_nested_flags_are_opaque(self) -> None:
        block = """( --with-pkgversion=$(printf %s --enable-spice --disable-qom-cast-debug )
  # --enable-spice-protocol --enable-linux-io-uring )
  --enable-spice
)"""
        prefix = "Linux/aarch64)\n  QEMU_CONFIGURE="
        script = prefix + block + "\n  ;;\n"
        patched, changed = _patch_install_ctl_disable_spice(script, host_key="Linux/aarch64")
        assert changed
        assert patched == script.replace(
            "\n  --enable-spice\n", "\n  --disable-spice --enable-spice-protocol\n"
        )
        tuned, changed = _patch_install_ctl_perf_flags(
            patched, enable_io_uring=True, host_key="Linux/aarch64"
        )
        assert changed
        assert tuned == patched.replace(
            "\n)", "\n  --disable-qom-cast-debug\n  --enable-linux-io-uring\n)"
        )
        assert _patch_install_ctl_perf_flags(
            tuned, enable_io_uring=True, host_key="Linux/aarch64"
        ) == (tuned, False)

    def test_qemu_configure_ansi_c_escapes_classify_perf_and_spice_flags(self) -> None:
        script = (
            "Linux/x86_64)\n"
            r"  QEMU_CONFIGURE=($'\x2d\x2denable-spice' $'--extra-cflags=\x2dmarch=znver3')"
            "\n  ;;\n"
        )
        patched_spice, spice_changed = _patch_install_ctl_disable_spice(script)
        assert spice_changed is True
        assert "--disable-spice --enable-spice-protocol" in patched_spice
        assert r"$'\x2d\x2denable-spice'" not in patched_spice

        patched_perf, perf_changed = _patch_install_ctl_perf_flags(patched_spice, native_march=True)
        assert perf_changed is True
        assert "--disable-qom-cast-debug" in patched_perf
        assert "-march=native" not in patched_perf

    def test_qemu_configure_ansi_c_control_escapes_non_ascii_safe(self) -> None:
        block = r"(--enable-spice $'\cA' $'\c?' $'\cß' $'\c\ß')"
        tokens = _tokenize_configure_block(block)
        assert tokens == ["--enable-spice", "\x01", "\x7f", r"\cß", r"\c\ß"]

    @pytest.mark.parametrize(
        "body",
        [
            "--flag",
            "'open)",
            '"open)',
            "$'open)",
            "`printf x)",
            "`printf x))",
            "$(printf x",
            "$(printf x)",
            '"$(printf x',
            "(nested)",
            "a\\)",
        ],
    )
    def test_qemu_configure_unterminated(self, body: str) -> None:
        script = (
            f"Linux/x86_64)\n  QEMU_CONFIGURE=({body}\n  ;;\n"
            "Linux/aarch64)\n  QEMU_CONFIGURE=()\n  ;;\nesac\n"
        )
        for patcher in (_patch_install_ctl_disable_spice, _patch_install_ctl_perf_flags):
            with pytest.raises(EngineInstallError, match="Unterminated QEMU_CONFIGURE") as exc:
                patcher(script)
            assert exc.value.hint

    def test_wave3_round7_pkg_config_override_and_no_optimize_tcg_scoping(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.engine.patches import _normalize_pkg_config_env

        # Use a space-free temp dir for positive executable wrapper cases so tests stay
        # deterministic even when pytest runs with --basetemp="/tmp/pytest space;test".
        with tempfile.TemporaryDirectory(prefix="simbox_pkgcfg_", dir="/tmp") as clean_dir:
            work_base = Path(clean_dir) / "pkg_r7_work"
            tools_dir = work_base / "tools"
            tools_dir.mkdir(parents=True)

            # Wrapper scripts: one fails (exit 1) and logs, one succeeds (exit 0) and logs.
            fail_log = work_base / "fail_wrapper.log"
            fail_wrapper = tools_dir / "pkg-config-fail"
            fail_wrapper.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(fail_log))}\nexit 1\n',
                encoding="utf-8",
            )
            fail_wrapper.chmod(0o755)

            ok_log = work_base / "ok_wrapper.log"
            ok_wrapper = tools_dir / "pkg-config-ok"
            ok_wrapper.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(ok_log))}\nexit 0\n',
                encoding="utf-8",
            )
            ok_wrapper.chmod(0o755)

            # 1. Unsafe PKG_CONFIG values (bare whitespace, command+args, control chars, or
            #    non-space whitespace) fail closed cleanly and are not mutated.
            for unsafe_cmd in (
                "pkg-config --static",
                "env pkg-config",
                "   ",
                "env ./tools/pkg-config-ok",
                "./tools/pkg-config-ok --static",
                f"env {ok_wrapper}",
                "./tools/pkg\tconfig",
                "./tools/pkg\nconfig",
            ):
                env_unsafe = {"PKG_CONFIG": unsafe_cmd}
                _normalize_pkg_config_env(env_unsafe, base_dir=work_base)
                assert env_unsafe["PKG_CONFIG"] == unsafe_cmd
                assert _pkg_config_exists("liburing", min_version="0.3", env=env_unsafe) is False

            # Bare command name not found on PATH is left untouched by _normalize_pkg_config_env().
            env_bare_missing = {"PKG_CONFIG": "custom-pkg-config", "PATH": ""}
            _normalize_pkg_config_env(env_bare_missing, base_dir=work_base)
            assert env_bare_missing["PKG_CONFIG"] == "custom-pkg-config"

            custom_log = work_base / "custom_pkg_config.log"
            custom_wrapper = tools_dir / "custom-pkg-config"
            custom_wrapper.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(custom_log))}\nexit 0\n',
                encoding="utf-8",
            )
            custom_wrapper.chmod(0o755)
            looked_up_bare: list[str] = []

            def fake_which_bare(name: str) -> str | None:
                looked_up_bare.append(name)
                return str(custom_wrapper) if name == "custom-pkg-config" else None

            with patch("shutil.which", side_effect=fake_which_bare):
                assert (
                    _pkg_config_exists(
                        "liburing", min_version="0.3", env={"PKG_CONFIG": "custom-pkg-config"}
                    )
                    is True
                )
            assert looked_up_bare == ["custom-pkg-config"]
            assert "--atleast-version=0.3 -- liburing" in custom_log.read_text(encoding="utf-8")

            # PKG_CONFIG="" and unset PKG_CONFIG both fall back to "pkg-config".
            fallback_log = work_base / "fallback_pkg_config.log"
            fallback_wrapper = tools_dir / "fallback-pkg-config"
            fallback_wrapper.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(fallback_log))}\nexit 0\n',
                encoding="utf-8",
            )
            fallback_wrapper.chmod(0o755)
            env_empty_missing = {"PKG_CONFIG": "", "PATH": ""}
            with patch("shutil.which", side_effect=_REAL_SHUTIL_WHICH):
                _normalize_pkg_config_env(env_empty_missing, base_dir=work_base)
            assert env_empty_missing["PKG_CONFIG"] == ""

            looked_up_fallback: list[str] = []

            def fake_which_fallback(name: str) -> str | None:
                looked_up_fallback.append(name)
                return str(fallback_wrapper) if name == "pkg-config" else None

            env_empty_resolved = {"PKG_CONFIG": "", "PATH": str(tools_dir.absolute())}
            with patch("shutil.which", side_effect=fake_which_fallback):
                _normalize_pkg_config_env(env_empty_resolved, base_dir=work_base)
                assert env_empty_resolved["PKG_CONFIG"] == str(fallback_wrapper)
                assert _pkg_config_exists("liburing", min_version="0.3", env={}) is True
                assert (
                    _pkg_config_exists("liburing", min_version="0.3", env={"PKG_CONFIG": ""})
                    is True
                )
            assert looked_up_fallback == ["pkg-config", "pkg-config", "pkg-config"]
            assert fallback_log.read_text(encoding="utf-8").splitlines() == [
                "--atleast-version=0.3 -- liburing",
                "--atleast-version=0.3 -- liburing",
            ]

            # 2. Custom PKG_CONFIG failing wrapper overrides a succeeding system pkg-config so
            #    io_uring stays in safe "auto" mode and --enable-linux-io-uring is NOT injected.
            paths_r7 = SimboxPaths(home=tmp_path / "simbox_r7")
            (paths_r7.engine_source_dir / ".git").mkdir(parents=True)
            script_path = paths_r7.engine_source_dir / "scripts" / "install-ctl.sh"
            script_path.parent.mkdir(parents=True)
            base_script = (
                '#!/bin/bash\ncase "$OS/$ARCH" in\n'
                "  Linux/x86_64)\n"
                "    QEMU_CONFIGURE=(--enable-kvm --enable-gnutls)\n"
                "    ;;\n"
                "esac\n"
            )
            script_path.write_text(base_script, encoding="utf-8")

            xdg_data_r7 = tmp_path / "xdg_data_r7"
            cargo_r7 = Path(os.environ["HOME"]) / ".cargo"
            monkeypatch.chdir(work_base)
            monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache_r7"))
            monkeypatch.setenv("XDG_DATA_HOME", str(xdg_data_r7))
            monkeypatch.setenv("CARGO_INSTALL_ROOT", str(cargo_r7))
            monkeypatch.setenv("PKG_CONFIG", str(fail_wrapper))
            monkeypatch.setenv("PKG_CONFIG_PATH", "custom/pc")
            monkeypatch.setenv("PKG_CONFIG_LIBDIR", "custom/libdir")

            seen_script_texts: list[str] = []
            seen_script_envs: list[dict[str, str]] = []

            def spy_run_checked(
                cmd: list[str],
                *,
                cwd: Path | None = None,
                env: dict[str, str] | None = None,
                timeout: float = 300.0,
            ) -> subprocess.CompletedProcess[str]:
                if cmd[0].endswith("bash"):
                    assert env is not None
                    seen_script_envs.append(dict(env))
                    seen_script_texts.append(script_path.read_text(encoding="utf-8"))
                    _make_exec(cargo_r7 / "bin" / "reims-ctl")
                    _make_exec(
                        xdg_data_r7
                        / "reims-ctl"
                        / "qemu"
                        / "current"
                        / "bin"
                        / "qemu-system-aarch64"
                    )
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

            with (
                patch("platform.system", return_value="Linux"),
                patch("platform.machine", return_value="x86_64"),
                patch("simbox.engine.source_build.ensure_free_disk_space"),
                patch(
                    "shutil.which",
                    side_effect=lambda name: (
                        str(ok_wrapper)
                        if name == "pkg-config"
                        else (f"/usr/bin/{name}" if name in ("git", "bash") else None)
                    ),
                ),
                patch("simbox.engine.source_build._run_checked", side_effect=spy_run_checked),
            ):
                status_fail = install_engine_from_source(
                    paths_r7, ref="master", disable_spice=False, optimize_tcg=True
                )

            assert len(seen_script_texts) == 1
            assert "--enable-linux-io-uring" not in seen_script_texts[0]
            assert "--disable-qom-cast-debug" in seen_script_texts[0]
            assert status_fail.io_uring_state == "auto"
            assert fail_log.exists()
            assert "--atleast-version=0.3 -- liburing" in fail_log.read_text(encoding="utf-8")
            assert not ok_log.exists()

            # 2b. Command+arg values ("env pkg-config", "env ./tools/pkg-config-ok") fail closed
            #     end-to-end (io_uring stays "auto") and are never mangled by normalization.
            for bad_cmd in ("env pkg-config", "env ./tools/pkg-config-ok"):
                seen_script_texts.clear()
                seen_script_envs.clear()
                monkeypatch.setenv("PKG_CONFIG", bad_cmd)
                with (
                    patch("platform.system", return_value="Linux"),
                    patch("platform.machine", return_value="x86_64"),
                    patch("simbox.engine.source_build.ensure_free_disk_space"),
                    patch(
                        "shutil.which",
                        side_effect=lambda name: (
                            str(ok_wrapper)
                            if name == "pkg-config"
                            else (f"/usr/bin/{name}" if name in ("git", "bash") else None)
                        ),
                    ),
                    patch("simbox.engine.source_build._run_checked", side_effect=spy_run_checked),
                ):
                    status_bad = install_engine_from_source(
                        paths_r7, ref="master", disable_spice=False, optimize_tcg=True
                    )

                assert len(seen_script_texts) == 1
                assert "--enable-linux-io-uring" not in seen_script_texts[0]
                assert "--disable-qom-cast-debug" in seen_script_texts[0]
                assert status_bad.io_uring_state == "auto"
                assert seen_script_envs[0]["PKG_CONFIG"] == bad_cmd
                assert not ok_log.exists()

            # 3. Space-free relative PKG_CONFIG wrapper script path is absolutized once and shared
            #    identically by both _pkg_config_exists (real execution!) and install-ctl.sh.
            seen_script_texts.clear()
            seen_script_envs.clear()
            monkeypatch.setenv("PKG_CONFIG", "tools/pkg-config-ok")
            monkeypatch.setenv("PKG_CONFIG_PATH", "custom/pc")
            monkeypatch.setenv("PKG_CONFIG_LIBDIR", "custom/libdir")

            with (
                patch("platform.system", return_value="Linux"),
                patch("platform.machine", return_value="x86_64"),
                patch("simbox.engine.source_build.ensure_free_disk_space"),
                patch(
                    "shutil.which",
                    side_effect=lambda name: (
                        f"/usr/bin/{name}" if name in ("git", "bash") else None
                    ),
                ),
                patch("simbox.engine.source_build._run_checked", side_effect=spy_run_checked),
            ):
                status_ok = install_engine_from_source(
                    paths_r7, ref="master", disable_spice=False, optimize_tcg=True
                )

            expected_abs_wrapper = str(work_base.absolute() / "tools/pkg-config-ok")
            assert ok_log.exists()
            assert "--atleast-version=0.3 -- liburing" in ok_log.read_text(encoding="utf-8")
            assert len(seen_script_texts) == 1
            assert "--enable-linux-io-uring" in seen_script_texts[0]
            assert status_ok.io_uring_state == "enabled"
            assert seen_script_envs[0]["PKG_CONFIG"] == expected_abs_wrapper
            assert seen_script_envs[0]["PKG_CONFIG_PATH"] == str(work_base.absolute() / "custom/pc")
            assert seen_script_envs[0]["PKG_CONFIG_LIBDIR"] == str(
                work_base.absolute() / "custom/libdir"
            )

            # 3b. Bare PKG_CONFIG="custom-pkg-config" with a relative PATH="tools:..." resolves
            #     to the exact space-free absolute executable and exports it to install-ctl.sh so
            #     both the probe and QEMU/Meson configure invoke the identical binary.
            def fake_which_with_real_path(
                name: str, mode: int = os.F_OK | os.X_OK, path: str | None = None
            ) -> str | None:
                if name in ("git", "bash"):
                    return f"/usr/bin/{name}"
                return _REAL_SHUTIL_WHICH(name, mode=mode, path=path)

            custom_log.unlink()
            seen_script_texts.clear()
            seen_script_envs.clear()
            monkeypatch.setenv("PATH", os.pathsep.join(["tools", "/nonexistent-simbox-bin"]))
            monkeypatch.setenv("PKG_CONFIG", "custom-pkg-config")
            monkeypatch.setenv("PKG_CONFIG_PATH", "custom/pc")
            monkeypatch.setenv("PKG_CONFIG_LIBDIR", "custom/libdir")

            with (
                patch("platform.system", return_value="Linux"),
                patch("platform.machine", return_value="x86_64"),
                patch("simbox.engine.source_build.ensure_free_disk_space"),
                patch("shutil.which", side_effect=fake_which_with_real_path),
                patch("simbox.engine.source_build._run_checked", side_effect=spy_run_checked),
            ):
                status_bare_path = install_engine_from_source(
                    paths_r7, ref="master", disable_spice=False, optimize_tcg=True
                )

            assert custom_log.exists()
            assert "--atleast-version=0.3 -- liburing" in custom_log.read_text(encoding="utf-8")
            assert len(seen_script_texts) == 1
            assert "--enable-linux-io-uring" in seen_script_texts[0]
            assert status_bare_path.io_uring_state == "enabled"
            assert seen_script_envs[0]["PKG_CONFIG"] == str(custom_wrapper.absolute())

            # Unset PKG_CONFIG with relative PATH="tools:..." containing pkg-config pins
            # env["PKG_CONFIG"] to that exact space-free absolute executable too.
            rel_default_log = work_base / "rel_default_pkg_config.log"
            rel_default_wrapper = tools_dir / "pkg-config"
            rel_default_wrapper.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(rel_default_log))}\nexit 0\n',
                encoding="utf-8",
            )
            rel_default_wrapper.chmod(0o755)
            seen_script_texts.clear()
            seen_script_envs.clear()
            monkeypatch.delenv("PKG_CONFIG", raising=False)
            with (
                patch("platform.system", return_value="Linux"),
                patch("platform.machine", return_value="x86_64"),
                patch("simbox.engine.source_build.ensure_free_disk_space"),
                patch("shutil.which", side_effect=fake_which_with_real_path),
                patch("simbox.engine.source_build._run_checked", side_effect=spy_run_checked),
            ):
                status_rel_default = install_engine_from_source(
                    paths_r7, ref="master", disable_spice=False, optimize_tcg=True
                )

            assert rel_default_log.exists()
            assert "--enable-linux-io-uring" in seen_script_texts[0]
            assert status_rel_default.io_uring_state == "enabled"
            assert seen_script_envs[0]["PKG_CONFIG"] == str(rel_default_wrapper.absolute())

            # 3c. Relative "./tools/pkg-config-ok" inside a SPACED CWD ("dir with space;test")
            #     and spaced relative path ("my tools/pkg-config-ok") MUST NOT export a spaced
            #     path into env["PKG_CONFIG"] (QEMU/Meson splits whitespace) and MUST fail closed
            #     to io_uring_state == "auto".
            spaced_base = tmp_path / "dir with space;test"
            spaced_tools = spaced_base / "tools"
            spaced_tools.mkdir(parents=True)
            spaced_ok_log = spaced_base / "spaced_ok.log"
            spaced_ok_wrapper = spaced_tools / "pkg-config-ok"
            spaced_ok_wrapper.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(spaced_ok_log))}\nexit 0\n',
                encoding="utf-8",
            )
            spaced_ok_wrapper.chmod(0o755)

            seen_script_texts.clear()
            seen_script_envs.clear()
            monkeypatch.chdir(spaced_base)
            monkeypatch.setenv("PKG_CONFIG", "./tools/pkg-config-ok")
            monkeypatch.setenv("PKG_CONFIG_PATH", "custom/pc")
            monkeypatch.setenv("PKG_CONFIG_LIBDIR", "custom/libdir")

            with (
                patch("platform.system", return_value="Linux"),
                patch("platform.machine", return_value="x86_64"),
                patch("simbox.engine.source_build.ensure_free_disk_space"),
                patch(
                    "shutil.which",
                    side_effect=lambda name: (
                        f"/usr/bin/{name}" if name in ("git", "bash") else None
                    ),
                ),
                patch("simbox.engine.source_build._run_checked", side_effect=spy_run_checked),
            ):
                status_spaced = install_engine_from_source(
                    paths_r7, ref="master", disable_spice=False, optimize_tcg=True
                )

            assert not spaced_ok_log.exists()
            assert len(seen_script_texts) == 1
            assert "--enable-linux-io-uring" not in seen_script_texts[0]
            assert status_spaced.io_uring_state == "auto"
            assert seen_script_envs[0]["PKG_CONFIG"] == "./tools/pkg-config-ok"

            # Relative path containing spaces itself also fails closed and is not mutated.
            my_tools_dir = spaced_base / "my tools"
            my_tools_dir.mkdir(parents=True)
            my_tools_log = spaced_base / "my_tools.log"
            my_tools_wrapper = my_tools_dir / "pkg-config-ok"
            my_tools_wrapper.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(my_tools_log))}\nexit 0\n',
                encoding="utf-8",
            )
            my_tools_wrapper.chmod(0o755)
            env_rel_spaced = {"PKG_CONFIG": "my tools/pkg-config-ok"}
            _normalize_pkg_config_env(env_rel_spaced, base_dir=spaced_base)
            assert env_rel_spaced["PKG_CONFIG"] == "my tools/pkg-config-ok"
            assert _pkg_config_exists("liburing", min_version="0.3", env=env_rel_spaced) is False
            assert not my_tools_log.exists()

            # Bare command resolved from a spaced relative PATH entry also fails closed.
            spaced_custom = spaced_tools / "custom-pkg-config"
            spaced_custom.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            spaced_custom.chmod(0o755)
            env_bare_spaced = {
                "PKG_CONFIG": "custom-pkg-config",
                "PATH": os.pathsep.join(["tools", "/nonexistent-simbox-bin"]),
            }
            with patch("shutil.which", side_effect=fake_which_with_real_path):
                _normalize_pkg_config_env(env_bare_spaced, base_dir=spaced_base)
                assert env_bare_spaced["PKG_CONFIG"] == "custom-pkg-config"
                assert (
                    _pkg_config_exists("liburing", min_version="0.3", env=env_bare_spaced) is False
                )

            monkeypatch.chdir(work_base)

            # 4. Finding 6: optimize_tcg=False leaves relative/bare PKG_CONFIG, PKG_CONFIG_PATH,
            #    and PKG_CONFIG_LIBDIR completely untouched and skips _pkg_config_exists.
            for raw_pkg_cfg in ("tools/pkg-config-ok", "custom-pkg-config"):
                seen_script_texts.clear()
                seen_script_envs.clear()
                monkeypatch.setenv("PATH", os.pathsep.join(["tools", "/nonexistent-simbox-bin"]))
                monkeypatch.setenv("PKG_CONFIG", raw_pkg_cfg)
                monkeypatch.setenv("PKG_CONFIG_PATH", "custom/pc")
                monkeypatch.setenv("PKG_CONFIG_LIBDIR", "custom/libdir")

                with (
                    patch("platform.system", return_value="Linux"),
                    patch("platform.machine", return_value="x86_64"),
                    patch("simbox.engine.source_build.ensure_free_disk_space"),
                    patch("shutil.which", side_effect=fake_which_with_real_path),
                    patch(
                        "simbox.engine.source_build._pkg_config_exists",
                        side_effect=AssertionError(
                            "must not probe pkg-config when optimize_tcg=False"
                        ),
                    ) as mock_pkg_probe,
                    patch("simbox.engine.source_build._run_checked", side_effect=spy_run_checked),
                ):
                    install_engine_from_source(
                        paths_r7, ref="master", disable_spice=False, optimize_tcg=False
                    )

                mock_pkg_probe.assert_not_called()
                assert len(seen_script_envs) == 1
                assert seen_script_envs[0]["PKG_CONFIG"] == raw_pkg_cfg
                assert seen_script_envs[0]["PKG_CONFIG_PATH"] == "custom/pc"
                assert seen_script_envs[0]["PKG_CONFIG_LIBDIR"] == "custom/libdir"
            monkeypatch.chdir(tmp_path)

    def test_wave3_round8_pkg_config_path_edge_cases(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.engine.patches import (
            _normalize_pkg_config_env,
            _pkg_config_exists,
            _resolve_effective_pkg_config,
        )
        from simbox.engine.source_build import _SHARED_SOURCE_INSTALL_LOCK_NAME

        # Use an explicit space-free temp root so positive pkg-config lookup tests stay
        # deterministic even when caller TMPDIR or pytest --basetemp contains whitespace.
        with tempfile.TemporaryDirectory(prefix="simbox_pkg_edge_", dir="/tmp") as raw_edge_dir:
            edge_base = Path(raw_edge_dir)
            shadow_dir = edge_base / "shadow_bin"
            real_dir = edge_base / "real_bin"
            shadow_dir.mkdir()
            real_dir.mkdir()

            # Non-executable shadowed entry in earlier relative PATH dir must fall through
            # to the real executable in a later relative PATH dir.
            shadow_file = shadow_dir / "pkg-config"
            shadow_file.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            shadow_file.chmod(0o644)

            real_log = edge_base / "real_pc.log"
            real_exec = real_dir / "pkg-config"
            real_exec.write_text(
                f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(real_log))}\nexit 0\n',
                encoding="utf-8",
            )
            real_exec.chmod(0o755)

            # 1. Explicit PKG_CONFIG="" with relative PATH falls through
            # non-exec shadow to real_exec.
            env_empty_override = {
                "PKG_CONFIG": "",
                "PATH": os.pathsep.join(["shadow_bin", "real_bin"]),
            }
            with patch("shutil.which", side_effect=_REAL_SHUTIL_WHICH):
                _normalize_pkg_config_env(env_empty_override, base_dir=edge_base)
                assert env_empty_override["PKG_CONFIG"] == str(real_exec.absolute())
                assert _pkg_config_exists("liburing", min_version="0.3", env=env_empty_override)
            assert real_log.exists()

            # 2. PATH="" returns (None, False) with BOTH real shutil.which AND a 1-arg test stub!
            env_empty_path = {"PATH": ""}
            with patch("shutil.which", side_effect=_REAL_SHUTIL_WHICH):
                assert _resolve_effective_pkg_config(env_empty_path, base_dir=edge_base) == (
                    None,
                    False,
                )
            with patch(
                "shutil.which",
                side_effect=lambda name: str(real_exec.absolute()),
            ):
                assert _resolve_effective_pkg_config(env_empty_path, base_dir=edge_base) == (
                    None,
                    False,
                )

            # 3. Missing "PATH" key falls back to os.defpath.
            seen_defpaths: list[str | None] = []

            def spy_which_defpath(cmd: str, path: str | None = None) -> str | None:
                seen_defpaths.append(path)
                return str(real_exec.absolute()) if cmd == "pkg-config" else None

            with patch("shutil.which", side_effect=spy_which_defpath):
                resolved_def, should_export_def = _resolve_effective_pkg_config(
                    {}, base_dir=edge_base
                )
            assert seen_defpaths == [os.defpath]
            assert resolved_def == str(real_exec.absolute())
            assert should_export_def is True

            # 3b. Unset PKG_CONFIG with all-absolute PATH still exports the probed absolute
            #     pkg-config into env["PKG_CONFIG"] so upstream install-ctl.sh prepending
            #     Cargo's bin directory cannot shadow it during QEMU configure.
            env_abs_path = {"PATH": str(real_dir.absolute())}
            with patch("shutil.which", side_effect=_REAL_SHUTIL_WHICH):
                _normalize_pkg_config_env(env_abs_path, base_dir=edge_base)
            assert env_abs_path["PKG_CONFIG"] == str(real_exec.absolute())

            # 4. Path.cwd() raising OSError fails closed cleanly without mutating env.
            def fail_cwd() -> Path:
                raise OSError("deleted cwd")

            for raw_env in (
                {"PKG_CONFIG": "./real_bin/pkg-config"},
                {"PATH": "real_bin"},
                {"PATH": "", "PKG_CONFIG_PATH": "rel/pc", "PKG_CONFIG_LIBDIR": "rel/lib"},
            ):
                env_copy = dict(raw_env)
                with (
                    patch("pathlib.Path.cwd", side_effect=fail_cwd),
                    patch("shutil.which", side_effect=_REAL_SHUTIL_WHICH),
                ):
                    _normalize_pkg_config_env(env_copy)
                    assert _resolve_effective_pkg_config(env_copy) == (None, False)
                assert env_copy == raw_env

        # 5. Shared absolute CARGO_TARGET_DIR is included in source-install locks so concurrent
        #    installs with separate Simbox/XDG/Cargo roots cannot clobber dist-vulkan mid-link.
        paths_target = SimboxPaths(home=tmp_path / "simbox_target_lock")
        (paths_target.engine_source_dir / ".git").mkdir(parents=True)
        shared_target_dir = tmp_path / "shared_cargo_target"
        shared_target_dir.mkdir()
        monkeypatch.setenv("CARGO_TARGET_DIR", str(shared_target_dir))
        lock_file = shared_target_dir / _SHARED_SOURCE_INSTALL_LOCK_NAME
        fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with (
                patch("simbox.engine.source_build.ensure_free_disk_space"),
                patch("simbox.engine.source_build._run_checked"),
                patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
                pytest.raises(EngineInstallError, match="already in progress"),
            ):
                install_engine_from_source(paths_target, optimize_tcg=False)
        finally:
            os.close(fd)

        # In-source-tree CARGO_TARGET_DIR on an uncloned checkout is exempted so cloning
        # can still replace an empty/non-git src_dir without deleting an active lock dir,
        # whereas a relative out-of-tree CARGO_TARGET_DIR IS locked without creating src_dir.
        paths_uncloned = SimboxPaths(home=tmp_path / "simbox_uncloned_target")
        uncloned_in_src_target = paths_uncloned.engine_source_dir / "target"
        monkeypatch.setenv("CARGO_TARGET_DIR", str(uncloned_in_src_target))
        seen_lock_dirs: list[Path] = []

        @contextlib.contextmanager
        def spy_locks(_paths: SimboxPaths, lock_dirs: Sequence[Path] = ()) -> Iterator[None]:
            seen_lock_dirs.extend(lock_dirs)
            raise EngineInstallError("stop-after-lock-check")
            yield  # pragma: no cover

        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch("simbox.engine.source_build._run_checked"),
            patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            patch("simbox.engine.source_build._source_install_locks", side_effect=spy_locks),
            pytest.raises(EngineInstallError, match="stop-after-lock-check"),
        ):
            install_engine_from_source(paths_uncloned, optimize_tcg=False)
        assert uncloned_in_src_target not in seen_lock_dirs

        seen_lock_dirs.clear()
        monkeypatch.setenv("CARGO_TARGET_DIR", "../shared_cargo_target_rel")
        expected_rel_target = (
            paths_uncloned.engine_source_dir.absolute() / "../shared_cargo_target_rel"
        )
        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch("simbox.engine.source_build._run_checked"),
            patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            patch("simbox.engine.source_build._source_install_locks", side_effect=spy_locks),
            pytest.raises(EngineInstallError, match="stop-after-lock-check"),
        ):
            install_engine_from_source(paths_uncloned, optimize_tcg=False)
        assert expected_rel_target in seen_lock_dirs
        assert not paths_uncloned.engine_source_dir.exists()


class TestWave4QemuRsPatchingAndLazyEngineImports:
    SAMPLE_QEMU_RS = """\
fn q35(vm: &Vm, ctx: &Ctx, a: &mut Vec<String>) -> Result<()> {
    match q.controller() {
        DiskController::Virtio => push(&[
            "-object",
            "iothread,id=io0",
            "-drive",
            &format!("{disk},discard=unmap"),
            "-device",
            "virtio-blk-pci,drive=disk,iothread=io0,addr=0x6",
        ]),
    }
    if c.audio.enabled {
        let sound = virtio_sound(vm, ctx, Some(("0x7", "0x8")));
        push(&sound.iter().map(String::as_str).collect::<Vec<_>>());
        // At ICH9's own slot for it.
        push(&["-device", "ich9-intel-hda,id=hda,addr=0x1b"]);
        push(&["-device", "hda-output,bus=hda.0,audiodev=snd0"]);
    }
    Ok(())
}

fn vmapple(vm: &Vm, ctx: &Ctx, a: &mut Vec<String>) -> Result<()> {
    push(&[
        "-drive",
        &format!("file={aux},if=pflash,format=raw"),
        "-drive",
        &format!("file={disk},if=pflash,format={format}"),
        "-drive",
        &format!("file={aux},if=none,id=aux,format=raw"),
        "-drive",
        &format!("file={disk},if=none,id=root,format={format}"),
        "-device",
        "vmapple-virtio-blk-pci,variant=aux,drive=aux",
        "-device",
        "vmapple-virtio-blk-pci,variant=root,drive=root",
    ]);
    Ok(())
}
"""

    def test_patch_qemu_rs_with_and_without_io_uring_and_strict_anchors(self) -> None:
        from simbox.engine.patches import _patch_reims_ctl_qemu_rs

        res_uring = _patch_reims_ctl_qemu_rs(self.SAMPLE_QEMU_RS, io_uring_enabled=True)
        assert res_uring.changed is True
        assert res_uring.qemu_storage_tuned is True
        assert res_uring.virtio_io_uring_patched is True
        assert res_uring.vmapple_iothread_patched is True
        assert res_uring.legacy_hda_gated is True
        assert res_uring.patched_text.count("simbox_io_uring_usable(&c.extra_env)") == 2
        assert "libc::SYS_io_uring_setup" in res_uring.patched_text
        assert "REIMS_DISABLE_IO_URING" in res_uring.patched_text
        assert '&format!("{disk},discard=unmap{aio_opt}"),' in res_uring.patched_text
        assert '"virtio-blk-pci,drive=disk,iothread=io0,num-queues=4,addr=0x6",' in (
            res_uring.patched_text
        )
        assert (
            '"file={disk},if=none,id=root,format={format}{vmapple_aio_opt},discard=unmap"'
            in res_uring.patched_text
        )
        assert '"vmapple-virtio-blk-pci,variant=root,drive=root,iothread=io0",' in (
            res_uring.patched_text
        )
        assert (
            'if c.extra_env.get("REIMS_NO_LEGACY_HDA").map(String::as_str) != Some("1") {'
            in res_uring.patched_text
        )
        assert 'let sound = virtio_sound(vm, ctx, Some(("0x7", "0x8")));' in res_uring.patched_text

        # Idempotent on already-patched text.
        res_again = _patch_reims_ctl_qemu_rs(res_uring.patched_text, io_uring_enabled=True)
        assert res_again.changed is False
        assert res_again.patched_text == res_uring.patched_text

        # Without io_uring: never injects aio=io_uring, still upgrades num-queues=4 & vmapple.
        res_no_uring = _patch_reims_ctl_qemu_rs(self.SAMPLE_QEMU_RS, io_uring_enabled=False)
        assert res_no_uring.changed is True
        assert res_no_uring.virtio_io_uring_patched is False
        assert res_no_uring.qemu_storage_tuned is True
        assert "aio=io_uring" not in res_no_uring.patched_text
        assert "num-queues=4" in res_no_uring.patched_text
        assert "file={disk},if=none,id=root,format={format},discard=unmap" in (
            res_no_uring.patched_text
        )
        assert "vmapple-virtio-blk-pci,variant=root,drive=root,iothread=io0" in (
            res_no_uring.patched_text
        )

        # Missing anchor raises strictly instead of silently no-oping.
        with pytest.raises(EngineInstallError, match="DiskController::Virtio"):
            _patch_reims_ctl_qemu_rs("fn main() {}\n", io_uring_enabled=True)

        # Duplicate anchor raises strictly.
        with pytest.raises(EngineInstallError, match="found 2 match"):
            _patch_reims_ctl_qemu_rs(self.SAMPLE_QEMU_RS + self.SAMPLE_QEMU_RS)

        # Non-bool io_uring_enabled rejected.
        with pytest.raises(EngineInstallError, match="io_uring_enabled must be a bool"):
            _patch_reims_ctl_qemu_rs(self.SAMPLE_QEMU_RS, io_uring_enabled=1)  # type: ignore[arg-type]

    def test_source_install_patches_and_restores_qemu_rs_and_exports_abs_cargo_target_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.cli import _format_engine_status

        paths = SimboxPaths(home=tmp_path / "simbox_w4")
        src_dir = paths.engine_source_dir
        (src_dir / ".git").mkdir(parents=True)
        scripts_dir = src_dir / "scripts"
        scripts_dir.mkdir(parents=True)
        install_script = scripts_dir / "install-ctl.sh"
        install_script.write_text(
            "#!/usr/bin/env bash\n"
            "case $(uname -s)/$(uname -m) in\n"
            "  Linux/x86_64)\n"
            "    QEMU_CONFIGURE=(\n"
            "      --enable-kvm\n"
            "    )\n"
            "    ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        install_script.chmod(0o755)

        crate_src = src_dir / "crates" / "reims-ctl" / "src"
        crate_src.mkdir(parents=True)
        qemu_rs = crate_src / "qemu.rs"
        qemu_rs.write_text(self.SAMPLE_QEMU_RS, encoding="utf-8")

        fake_cargo = tmp_path / "cargo_root"
        fake_xdg = tmp_path / "xdg_data"
        monkeypatch.setenv("CARGO_INSTALL_ROOT", str(fake_cargo))
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg))
        monkeypatch.setenv("CARGO_TARGET_DIR", "../rel_cargo_target")

        observed_qemu_rs: list[str] = []
        observed_target_dirs: list[str] = []

        def fake_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                observed_qemu_rs.append(qemu_rs.read_text(encoding="utf-8"))
                assert env is not None
                observed_target_dirs.append(env["CARGO_TARGET_DIR"])
                ctl_bin = fake_cargo / "bin" / "reims-ctl"
                ctl_bin.parent.mkdir(parents=True, exist_ok=True)
                ctl_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
                ctl_bin.chmod(0o755)
                qbin_dir = fake_xdg / "reims-ctl" / "qemu" / "current" / "bin"
                qbin_dir.mkdir(parents=True, exist_ok=True)
                for qname in ("qemu-system-x86_64", "qemu-system-aarch64"):
                    qb = qbin_dir / qname
                    qb.write_bytes(b"#!/bin/sh\nexit 0\n")
                    qb.chmod(0o755)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=True),
            patch("simbox.engine.source_build._detect_host_ram_bytes", return_value=16 * 1024**3),
            patch("simbox.engine.source_build._run_checked", side_effect=fake_run),
            patch(
                "simbox.engine.status.find_reims_ctl", return_value=fake_cargo / "bin" / "reims-ctl"
            ),
            patch(
                "simbox.engine.status.find_qemu_binary",
                side_effect=lambda arch, _p: (
                    fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / f"qemu-system-{arch}"
                ),
            ),
        ):
            status = install_engine_from_source(paths, optimize_tcg=True)

        # Build saw patched qemu.rs AND absolute resolved CARGO_TARGET_DIR.
        assert len(observed_qemu_rs) == 1
        assert "num-queues=4" in observed_qemu_rs[0]
        assert "aio=io_uring" in observed_qemu_rs[0]
        assert "REIMS_NO_LEGACY_HDA" in observed_qemu_rs[0]
        assert observed_target_dirs == [str(src_dir.absolute() / "../rel_cargo_target")]
        assert Path(observed_target_dirs[0]).is_absolute()

        # Working tree restored verbatim after build!
        assert qemu_rs.read_text(encoding="utf-8") == self.SAMPLE_QEMU_RS

        # Status & manifest record storage/HDA flags and format cleanly.
        assert status.qemu_storage_tuned is True
        assert status.virtio_io_uring_patched is True
        assert status.vmapple_iothread_patched is True
        assert status.legacy_hda_gated is True
        formatted = _format_engine_status(status)
        assert "QEMU Storage:" in formatted
        assert "virtio num-queues=4, vmapple iothread, io_uring" in formatted
        assert "Legacy HDA Gate:" in formatted
        assert "enabled (REIMS_NO_LEGACY_HDA)" in formatted

        # Manifest tampering: modifying qemu-system-* invalidates virtio_io_uring_patched,
        # while modifying reims-ctl invalidates all four storage/HDA flags.
        ctl_bin_path = fake_cargo / "bin" / "reims-ctl"
        qemu_x64_path = fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-x86_64"
        qemu_arm64_path = (
            fake_xdg / "reims-ctl" / "qemu" / "current" / "bin" / "qemu-system-aarch64"
        )
        orig_ctl_bytes = ctl_bin_path.read_bytes()
        orig_qemu_x64_bytes = qemu_x64_path.read_bytes()

        with (
            patch("simbox.engine.status.find_reims_ctl", return_value=ctl_bin_path),
            patch(
                "simbox.engine.status.find_qemu_binary",
                side_effect=lambda arch, _p: qemu_x64_path if arch == "x86_64" else qemu_arm64_path,
            ),
        ):
            qemu_x64_path.write_bytes(orig_qemu_x64_bytes + b"# tampered\n")
            tampered_qemu_status = get_engine_status(paths)
            assert tampered_qemu_status.virtio_io_uring_patched is None
            assert tampered_qemu_status.qemu_storage_tuned is True
            assert tampered_qemu_status.vmapple_iothread_patched is True
            assert tampered_qemu_status.legacy_hda_gated is True

            qemu_x64_path.write_bytes(orig_qemu_x64_bytes)
            ctl_bin_path.write_bytes(orig_ctl_bytes + b"# tampered\n")
            tampered_ctl_status = get_engine_status(paths)
            assert tampered_ctl_status.qemu_storage_tuned is None
            assert tampered_ctl_status.virtio_io_uring_patched is None
            assert tampered_ctl_status.vmapple_iothread_patched is None
            assert tampered_ctl_status.legacy_hda_gated is None
            ctl_bin_path.write_bytes(orig_ctl_bytes)

        # On build failure, qemu.rs MUST still be restored in finally.
        def failing_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                assert "num-queues=4" in qemu_rs.read_text(encoding="utf-8")
                raise SubprocessError("build boom", cmd=cmd, returncode=1)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("simbox.engine.source_build._pkg_config_exists", return_value=False),
            patch("simbox.engine.source_build._detect_host_ram_bytes", return_value=None),
            patch("simbox.engine.source_build._run_checked", side_effect=failing_run),
            pytest.raises(SubprocessError, match="build boom"),
        ):
            install_engine_from_source(paths, optimize_tcg=True)
        assert qemu_rs.read_text(encoding="utf-8") == self.SAMPLE_QEMU_RS

        # With optimize_tcg=False, qemu.rs is NOT patched at all.
        observed_no_opt: list[str] = []

        def no_opt_run(
            cmd: list[str],
            *,
            cwd: Path | None = None,
            env: dict[str, str] | None = None,
            timeout: float = 300.0,
        ) -> subprocess.CompletedProcess[str]:
            if cmd[0].endswith("bash"):
                observed_no_opt.append(qemu_rs.read_text(encoding="utf-8"))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            patch("simbox.engine.source_build.ensure_free_disk_space"),
            patch("shutil.which", side_effect=lambda name: f"/usr/bin/{name}"),
            patch("simbox.engine.source_build._run_checked", side_effect=no_opt_run),
        ):
            install_engine_from_source(paths, optimize_tcg=False)
        assert observed_no_opt == [self.SAMPLE_QEMU_RS]

    def test_engine_module_lazy_imports_network_and_tarfile(self) -> None:
        import sys

        code = (
            "import sys, simbox.engine\n"
            "for mod in ('http.client', 'urllib.request', 'ssl', 'tarfile'):\n"
            "    assert mod not in sys.modules, f'eagerly imported {mod}'\n"
            "assert '_AllowlistedRedirectHandler' in dir(simbox.engine)\n"
            "from simbox.engine import _AllowlistedRedirectHandler\n"
            "assert _AllowlistedRedirectHandler is not None\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

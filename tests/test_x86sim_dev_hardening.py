"""Hardening tests for x86sim dev loop: Swift PATH (#37), output/JSON (#35), XCTest (#36)."""

from __future__ import annotations

import json
import os
import pwd
import subprocess
from pathlib import Path
from typing import Any

import pytest

from simbox.errors import HostCheckError, SubprocessError
from simbox.native import (
    probe_x86sim_gpus,
    resolve_swift_binary,
)
from simbox.native.models import (
    MAX_JSON_OUTPUT_CHARS,
    MAX_OUTPUT_CHARS,
    build_x86sim_env,
    run_x86sim,
)
from simbox.paths import SimboxPaths
from simbox.turbo import (
    NativeTurboClient,
    annotate_dev_status,
    parse_x86sim_json_output,
    probe_xctest_platform,
)


def _make_fake_exe(tmp_path: Path, name: str = "x86sim") -> Path:
    exe = tmp_path / name
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    return exe


def _install_fake_swift(root_data_dir: Path, *, executable: bool = True) -> Path:
    swift_bin = root_data_dir / "x86sim-dev" / "swift" / "usr" / "bin"
    swift_bin.mkdir(parents=True, exist_ok=True)
    swift = swift_bin / "swift"
    swift.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    swift.chmod(0o755 if executable else 0o644)
    return swift_bin


def _install_xctest_platform(root: Path, *, framework: bool = True) -> Path:
    platform = root / "iPhoneSimulator.platform"
    target = platform / "Developer" / "Library" / "Frameworks"
    if framework:
        target = target / "XCTest.framework"
    target.mkdir(parents=True, exist_ok=True)
    return platform


def _status_doc(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": 2,
        "mode": "full",
        "pieces": [
            {"id": "sdk", "title": "iOS SDK", "state": "ok", "detail": "iPhoneSimulator", "fix": ""}
        ],
        "platforms": ["iPhoneSimulator"],
        "ready_sim": True,
        "ready_device": True,
    }
    doc.update(overrides)
    return doc


def _piece(doc: dict[str, Any], piece_id: str) -> dict[str, Any]:
    matches = [p for p in doc["pieces"] if isinstance(p, dict) and p.get("id") == piece_id]
    assert len(matches) == 1, f"expected exactly one {piece_id!r} piece, got {matches}"
    return matches[0]


def _missing_uid(_uid: int) -> pwd.struct_passwd:
    raise KeyError("no such uid")


def test_cocoapods_locale_is_scoped_to_dev_builds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LC_ALL", "C")
    exe = _make_fake_exe(tmp_path)
    exe.write_text('#!/bin/sh\nprintf \'%s\\n\' "$LC_ALL" "$@"\n', encoding="utf-8")
    project = tmp_path / "Café app"
    project.mkdir()
    client = NativeTurboClient(binary_path=exe)

    assert client.dev_flutter_build(project, simulator=True).splitlines() == [
        "C.UTF-8",
        "dev",
        "flutter",
        "build",
        "--simulator",
        "--",
        str(project),
    ]
    assert client.dev_pod(["install"], project_dir=project).splitlines()[0] == "C.UTF-8"
    assert client.dev_build(project).splitlines()[0] == "C.UTF-8"
    assert client.dev_run(project).splitlines()[0] == "C.UTF-8"
    assert client.dev_test(project)[1].splitlines()[0] == "C.UTF-8"
    assert client.dev_ship(project).splitlines()[0] == "C.UTF-8"
    assert run_x86sim(exe, ["dev", "status", "--json"]).stdout.splitlines()[0] == "C"
    assert os.environ["LC_ALL"] == "C"

    custom = NativeTurboClient(binary_path=exe, env_overrides={"LC_ALL": "C"})
    assert custom.dev_flutter_build(project).splitlines()[0] == "C"


class TestManagedSwiftToolchainPath:
    @pytest.mark.parametrize("suffix", ["", " "], ids=["plain", "trailing-space"])
    def test_build_env_prepends_xdg_managed_swift_for_all_x86sim_commands(
        self, suffix: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exe = _make_fake_exe(tmp_path)
        xdg_data = tmp_path / f"xdg-data{suffix}"
        swift_bin = _install_fake_swift(xdg_data)

        monkeypatch.setenv("XDG_DATA_HOME", str(xdg_data))
        monkeypatch.setenv("PATH", "/usr/bin:/bin")

        seen_path = ""

        def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal seen_path
            env = kwargs.get("env")
            assert isinstance(env, dict)
            seen_path = env.get("PATH", "")
            return subprocess.CompletedProcess(
                argv,
                0,
                "GPU 0: NVIDIA RTX 4090 (discrete)\n",
                "",
            )

        monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)
        probe_x86sim_gpus(binary_path=exe)
        assert seen_path.split(os.pathsep)[0] == str(swift_bin)
        assert seen_path.endswith("/usr/bin:/bin")

    @pytest.mark.parametrize("suffix", ["", " "], ids=["plain", "trailing-space"])
    def test_build_env_honors_child_home_override_and_survives_unresolvable_home(
        self, suffix: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exe = _make_fake_exe(tmp_path)
        child_home = tmp_path / f"child-home{suffix}"
        swift_bin = _install_fake_swift(child_home / ".local" / "share")

        monkeypatch.delenv("XDG_DATA_HOME", raising=False)
        monkeypatch.setenv("PATH", "/usr/bin:/bin")

        env = build_x86sim_env(exe, env_overrides={"HOME": str(child_home)})
        assert env["PATH"].split(os.pathsep)[0] == str(swift_bin)

        # Missing HOME + missing XDG_DATA_HOME + missing passwd entry must never crash commands.
        monkeypatch.delenv("HOME", raising=False)
        monkeypatch.setattr(pwd, "getpwuid", _missing_uid)
        env_no_home = build_x86sim_env(exe)
        assert env_no_home["PATH"] == "/usr/bin:/bin"
        assert resolve_swift_binary() is None

    def test_unset_path_preserves_default_search_for_helpers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        default_bin = tmp_path / "system"
        default_bin.mkdir()
        monkeypatch.setattr(os, "defpath", str(default_bin))
        monkeypatch.delenv("PATH", raising=False)
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
        swift_bin = _install_fake_swift(tmp_path)
        env = build_x86sim_env(_make_fake_exe(tmp_path))
        assert env["PATH"].split(os.pathsep) == [str(swift_bin), str(default_bin)]
        assert resolve_swift_binary() == swift_bin / "swift"

    def test_non_executable_swift_not_prepended_and_empty_path_handled(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exe = _make_fake_exe(tmp_path)
        xdg_data = tmp_path / "xdg-data"
        _install_fake_swift(xdg_data, executable=False)
        monkeypatch.setenv("XDG_DATA_HOME", str(xdg_data))
        monkeypatch.setenv("PATH", "")

        env = build_x86sim_env(exe)
        assert env["PATH"] == ""

        # Making swift executable populates PATH cleanly without trailing colon.
        swift_bin = _install_fake_swift(xdg_data, executable=True)
        env2 = build_x86sim_env(exe)
        assert env2["PATH"] == str(swift_bin)

    def test_run_xctest_preflights_swift_and_avoids_false_positive_regex(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exe = _make_fake_exe(tmp_path)
        client = NativeTurboClient(paths=SimboxPaths(home=tmp_path / "simbox"), binary_path=exe)
        spm = tmp_path / "Pkg"
        spm.mkdir()

        # 1. No swift anywhere -> structured preflight error with install hint.
        with pytest.raises(HostCheckError, match="Swift toolchain not found") as missing:
            client.run_xctest("iphone18", spm_dir=spm)
        assert missing.value.hint is not None
        assert "simbox dev setup swift" in missing.value.hint

        # 2. Managed swift installed -> preflight passes and PATH includes managed bin dir.
        swift_bin = _install_fake_swift(Path(os.environ["XDG_DATA_HOME"]))
        seen_envs: list[dict[str, str]] = []

        def fake_ok(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            seen_envs.append(dict(kwargs["env"]))
            return subprocess.CompletedProcess(cmd, 0, "97 tests passed\n", "")

        monkeypatch.setattr("simbox.native.models.run_bounded", fake_ok)
        passed, out = client.run_xctest("iphone18", spm_dir=spm)
        assert passed is True
        assert out == "97 tests passed"
        assert seen_envs[-1]["PATH"].split(os.pathsep)[0] == str(swift_bin)

        # 3. Real anchored missing-swift error translates to HostCheckError.
        monkeypatch.setattr(
            "simbox.native.models.run_bounded",
            lambda cmd, **_kw: subprocess.CompletedProcess(
                cmd,
                1,
                "",
                "nice: 'swift': No such file or directory\nx86sim test: swift build failed\n",
            ),
        )
        with pytest.raises(HostCheckError, match="Swift toolchain") as translated:
            client.run_xctest("iphone18", spm_dir=spm)
        assert translated.value.hint is not None
        assert "simbox dev setup swift" in translated.value.hint

        # 4. Unrelated missing `.swift` source file must NOT be misclassified as missing toolchain.
        monkeypatch.setattr(
            "simbox.native.models.run_bounded",
            lambda cmd, **_kw: subprocess.CompletedProcess(
                cmd,
                1,
                "",
                "cat: fixtures.swift: No such file or directory\n",
            ),
        )
        passed2, out2 = client.run_xctest("iphone18", spm_dir=spm)
        assert passed2 is False
        assert "fixtures.swift" in out2


class TestBoundedOutputAndJsonParsing:
    def test_run_x86sim_checks_exit_code_first_and_quotes_tail(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exe = _make_fake_exe(tmp_path)
        progress_line = "progress: compiling swift module\n"
        progress = progress_line * ((MAX_OUTPUT_CHARS // len(progress_line)) + 10)
        tail_marker = "error: swift build failed in /home/u/.cache/xtool\n"
        current = subprocess.CompletedProcess([], 0, "", "")

        def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                cmd, current.returncode, current.stdout, current.stderr
            )

        monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)

        # 1. Oversized successful output succeeds instead of bogus failure.
        current = subprocess.CompletedProcess([], 0, progress + tail_marker, "")
        proc = run_x86sim(exe, ["dev", "setup", "sdk"])
        assert proc.returncode == 0
        assert tail_marker in proc.stdout

        # 2. Oversized failure keeps exit code, quotes tail, bounds stored stdout/stderr, hints.
        current = subprocess.CompletedProcess([], 1, progress, progress + tail_marker)
        with pytest.raises(SubprocessError) as excinfo:
            run_x86sim(exe, ["dev", "setup", "sdk"])
        err = excinfo.value
        assert err.returncode == 1
        assert tail_marker.strip() in err.message
        assert len(err.message) < 5000
        assert err.hint is not None
        assert "tail" in err.hint.lower()
        assert len(err.stdout) < MAX_OUTPUT_CHARS
        assert len(err.stderr) < MAX_OUTPUT_CHARS

        # 3. Ordinary failure quotes the tail, not the first 500 characters.
        early = "== swift (none on PATH)\n" * 200
        real_error = "error: cannot find 'idevice_events_subscribe' in scope\n"
        current = subprocess.CompletedProcess([], 1, "", early + real_error)
        with pytest.raises(SubprocessError) as excinfo2:
            run_x86sim(exe, ["dev", "setup", "sdk"])
        assert "exit code 1: ..." in excinfo2.value.message
        assert excinfo2.value.message.endswith(real_error.strip())

    def test_run_json_handles_empty_garbage_truncated_oversized_and_deep_nesting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exe = _make_fake_exe(tmp_path)
        client = NativeTurboClient(paths=SimboxPaths(home=tmp_path / "simbox"), binary_path=exe)
        payloads: list[tuple[int, str, str]] = []

        def fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            rc, out, err = payloads[-1]
            return subprocess.CompletedProcess(cmd, rc, out, err)

        monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)

        # 1. Valid JSON object succeeds via limits_status (decoupled from dev_status).
        payloads.append((0, '{"max_ram_gb": 16}\n', ""))
        assert client.limits_status() == {"max_ram_gb": 16}

        # 2. Empty stdout.
        payloads.append((0, "   \n", ""))
        with pytest.raises(HostCheckError, match="no output") as empty_exc:
            client.limits_status()
        assert empty_exc.value.hint is not None

        # 3. Non-JSON garbage.
        payloads.append((0, "== swift (none on PATH)\n", ""))
        with pytest.raises(HostCheckError, match="swift") as garbage_exc:
            client.limits_status()
        assert garbage_exc.value.hint is not None

        # 4. Truncated JSON.
        payloads.append((0, '{"max_ram_gb": 16, "ok": tr', ""))
        with pytest.raises(HostCheckError, match=r"truncated JSON") as trunc_exc:
            client.limits_status()
        assert trunc_exc.value.hint is not None

        # 5. Deeply nested JSON triggering RecursionError -> HostCheckError, not raw traceback.
        # (CPython 3.12 raises RecursionError at ~1000 nested arrays; patch deterministically
        # so the handler is verified across Python 3.12, 3.13, and 3.14.)
        def _raise_recursion(_raw: str) -> Any:
            raise RecursionError("maximum recursion depth exceeded")

        with monkeypatch.context() as mp:
            mp.setattr("simbox.turbo.runtime._strict_json_loads", _raise_recursion)
            payloads.append((0, '{"a":[[[]]]}', ""))
            with pytest.raises(HostCheckError, match="excessively nested JSON") as rec_exc:
                client.limits_status()
            assert rec_exc.value.hint is not None

        # 6. Oversized payload rejected before json.loads.
        huge = "x" * (MAX_JSON_OUTPUT_CHARS + 16)
        with pytest.raises(HostCheckError, match="exceeded") as huge_exc:
            parse_x86sim_json_output(huge, label="limits", command="x86sim limits --json")
        assert len(huge_exc.value.message) < 2000

        # 7. Non-object JSON root.
        payloads.append((0, "[1, 2, 3]", ""))
        with pytest.raises(HostCheckError, match="root must be an object"):
            client.limits_status()


class TestXctestPlatformDiscovery:
    @pytest.mark.parametrize("suffix", ["", " "], ids=["plain", "trailing-space"])
    def test_dev_status_preserves_ready_sim_and_reports_ready_xctest_with_xtool_hint(
        self, suffix: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exe = _make_fake_exe(tmp_path)
        client = NativeTurboClient(paths=SimboxPaths(home=tmp_path / "simbox"), binary_path=exe)

        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / f"cache{suffix}"))
        # Simulate extracted xtool SDK in XDG_CACHE_HOME/xtool.
        xtool_platforms = (
            Path(os.environ["XDG_CACHE_HOME"])
            / "xtool"
            / "darwin-iPhoneOS27.2.xtoolsdk"
            / "Developer"
            / "Platforms"
        )
        _install_xctest_platform(xtool_platforms)

        monkeypatch.setattr(
            "simbox.native.models.run_bounded",
            lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, json.dumps(_status_doc()), ""),
        )
        doc = client.dev_status()

        # App build/run readiness stays truthful; XCTest readiness is surfaced explicitly.
        assert doc["ready_sim"] is True
        assert doc["ready_xctest"] is False
        assert str(xtool_platforms) in doc["xctest_hint"]
        assert "fetch-platform ios --platform" in doc["xctest_hint"]
        piece = _piece(doc, "xctest-platform")
        assert piece["state"] == "missing"
        assert str(xtool_platforms) in piece["fix"]
        assert _piece(doc, "sdk")["state"] == "ok"

    def test_probe_preserves_whitespace_in_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        spaced_dir = tmp_path / "Platforms "
        platform = _install_xctest_platform(spaced_dir)
        monkeypatch.setenv("X86SIM_XCTEST_PLATFORMS", str(spaced_dir))

        probe = probe_xctest_platform()
        assert probe.available is True
        assert probe.platform_dir == platform.resolve()

    def test_probe_matches_standalone_x86sim_root_vs_appimage_mode(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        checkout_root = tmp_path / "checkout"
        root_platform = _install_xctest_platform(checkout_root / "sdks")
        monkeypatch.setenv("X86SIM_ROOT", str(checkout_root))

        # Standalone binary checks $X86SIM_ROOT/sdks.
        standalone_probe = probe_xctest_platform(binary_path=tmp_path / "x86sim")
        assert standalone_probe.available is True
        assert standalone_probe.platform_dir == root_platform.resolve()

        # AppImage ignores $X86SIM_ROOT (AppRun overwrites it with data dir).
        appimage_probe = probe_xctest_platform(binary_path=tmp_path / "x86sim.AppImage")
        assert appimage_probe.available is False

    @pytest.mark.parametrize("suffix", ["", " "], ids=["plain", "trailing-space"])
    def test_probe_finds_upstream_swiftpm_artifactbundle_fallback_using_child_home(
        self, suffix: str, tmp_path: Path
    ) -> None:
        child_home = tmp_path / f"child-home{suffix}"
        swiftpm_platforms = (
            child_home
            / ".config"
            / "swiftpm"
            / "swift-sdks"
            / "darwin.artifactbundle"
            / "Developer"
            / "Platforms"
        )
        platform = _install_xctest_platform(swiftpm_platforms)

        probe = probe_xctest_platform({"HOME": str(child_home)})
        assert probe.available is True
        assert probe.platform_dir == platform.resolve()

    def test_annotate_replaces_existing_piece_and_sets_ready_xctest_true(
        self, tmp_path: Path
    ) -> None:
        sdks = Path(os.environ["XDG_DATA_HOME"]) / "x86sim" / "sdks"
        platform = _install_xctest_platform(sdks)
        doc = _status_doc(
            pieces=[{"id": "xctest-platform", "state": "missing", "detail": "stale"}],
            xctest_hint="stale",
        )

        annotated = annotate_dev_status(doc)
        assert annotated["ready_sim"] is True
        assert annotated["ready_xctest"] is True
        assert "xctest_hint" not in annotated
        piece = _piece(annotated, "xctest-platform")
        assert piece["state"] == "ok"
        assert str(platform.resolve()) in piece["detail"]

    def test_run_xctest_translates_missing_xctest_frameworks_with_xtool_hint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exe = _make_fake_exe(tmp_path)
        client = NativeTurboClient(paths=SimboxPaths(home=tmp_path / "simbox"), binary_path=exe)
        _install_fake_swift(Path(os.environ["XDG_DATA_HOME"]))
        xtool_platforms = (
            Path(os.environ["XDG_CACHE_HOME"])
            / "xtool"
            / "darwin-iPhoneOS27.2.xtoolsdk"
            / "Developer"
            / "Platforms"
        )
        _install_xctest_platform(xtool_platforms)
        spm = tmp_path / "Pkg"
        spm.mkdir()

        monkeypatch.setattr(
            "simbox.native.models.run_bounded",
            lambda cmd, **_kw: subprocess.CompletedProcess(
                cmd,
                1,
                "",
                "x86sim test: no XCTest frameworks for iPhoneSimulator: set up the Darwin SDK\n",
            ),
        )
        with pytest.raises(HostCheckError, match="iPhoneSimulator XCTest frameworks") as excinfo:
            client.run_xctest("iphone18", spm_dir=spm)
        assert excinfo.value.hint is not None
        assert str(xtool_platforms) in excinfo.value.hint
        assert "fetch-platform ios --platform" in excinfo.value.hint

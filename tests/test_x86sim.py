from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import struct
import subprocess
from pathlib import Path

import pytest

from simbox.compat import UPSTREAM_COMPAT_BASELINES
from simbox.errors import (
    ChecksumMismatchError,
    DiskSpaceError,
    EngineInstallError,
    HostCheckError,
    IphoneBridgeError,
    SubprocessError,
)
from simbox.paths import SimboxPaths, find_x86sim_binary
from simbox.x86sim import (
    NativeBenchmarkResult,
    NativeBootResult,
    NativeSimulatorClient,
    X86SimDevice,
    X86SimDeviceModel,
    X86SimGpu,
    X86SimInstallStatus,
    X86SimRuntime,
    build_x86sim_argv,
    check_x86sim_host_supported,
    classify_gpu_vendor,
    describe_gpu_transport,
    get_x86sim_status,
    install_x86sim,
    parse_x86sim_check_json,
    parse_x86sim_device_models,
    parse_x86sim_devices_json,
    parse_x86sim_gpu_json,
    parse_x86sim_gpus,
    parse_x86sim_runtimes,
    parse_x86sim_runtimes_json,
    probe_x86sim_device_models,
    probe_x86sim_gpus,
    probe_x86sim_readiness,
    probe_x86sim_runtimes,
    resolve_x86sim_binary,
    select_x86sim_release,
    setup_x86sim_xcode_parts,
    setup_x86sim_xcode_parts_from_vm,
)

SAMPLE_CHECK_JSON = json.dumps(
    {
        "schema": 1,
        "ready": False,
        "checks": [
            {
                "name": "Processor",
                "level": "ok",
                "detail": "AMD Ryzen 7 PRO 5850U with Radeon Graphics, 16 threads",
            },
            {"name": "Linux kernel", "level": "ok", "detail": "7.2.15-4-omarchy"},
            {"name": "Memory", "level": "warn", "detail": "15 GB"},
            {"name": "Graphics (Vulkan)", "level": "ok", "detail": "drivers: radeon"},
            {"name": "GPU buffers (AMD)", "level": "ok", "detail": "shared through /dev/udmabuf"},
            {"name": "Darling", "level": "ok", "detail": "runs without root (user namespace)"},
            {
                "name": "GPU for phones",
                "level": "ok",
                "detail": "AMD Radeon Graphics (RADV RENOIR) · integrated (2 usable)",
            },
            {"name": "Translator", "level": "ok", "detail": "installed, uses the AOT images"},
            {
                "name": "Apple's simulator parts",
                "level": "fail",
                "detail": (
                    "Apple's simulator parts (SimulatorHID, CoreSimulatorBridge) are not set up"
                ),
                "fix": "x86sim dev setup sdk --xip <Xcode.xip>",
            },
            {
                "name": "Runtimes",
                "level": "fail",
                "detail": "none installed",
                "fix": "x86sim runtime fetch 24B8117",
            },
        ],
        "limits": {
            "can_boot": False,
            "usage": {"mem_available_mb": 1391},
            "reasons": [
                "1.4 GB of memory available, a boot needs 3.0 GB free (X86SIM_MIN_FREE_MEM)"
            ],
        },
    }
)

SAMPLE_GPU_OUTPUT = """
   #  type        name
   0  integrated  AMD Radeon Graphics (RADV RENOIR)  [auto]
      00000000-0400-0000-0000-000000000000,1002:1638  (radv Mesa 26.2.5-arch1.1)
   1  cpu         llvmpipe
      cpu  (llvmpipe Mesa 26.2.5 (LLVM 20.1.2))
"""

SAMPLE_MODELS_OUTPUT = """
iPhone 18 Pro                      iPhone19,2   1206x2622 @3x
iPhone 18 Pro Max                  iPhone19,3   1320x2868 @3x
iPad Pro 13-inch (M5) (16GB)       iPad17,4     2064x2752 @2x
iPhone Duo                         iPhone19,4   1398x2034 @3x
Apple Vision Pro                   RealityDevice14,1 3840x2160 @2x  visionOS
"""

SAMPLE_RUNTIMES_OUTPUT = """
24B91016s    iOS 27.2 Simulator Runtime                  8.3 GB
24B8117      iOS 27.2 Simulator Runtime                  8.3 GB
24S118       watchOS 27.2 Simulator Runtime              3.9 GB
24K150       tvOS 27.2 Simulator Runtime                 512 MB
"""


def test_parse_x86sim_check_json_host_capable_missing_assets() -> None:
    report = parse_x86sim_check_json(SAMPLE_CHECK_JSON, binary_path=Path("/opt/x86sim.AppImage"))
    assert report.ready is False
    assert report.host_capable is True
    assert report.udmabuf_shared is True
    assert report.rootless_darling is True
    assert report.aot_available is True
    assert report.can_boot_now is False
    assert report.mem_available_mb == 1391
    assert report.missing_assets == ("Apple's simulator parts", "Runtimes")
    assert len(report.boot_blockers) == 1
    payload = report.to_dict()
    assert payload["host_capable"] is True
    assert payload["udmabuf_shared"] is True


def test_parse_x86sim_check_json_host_failure_marks_incapable() -> None:
    doc = json.loads(SAMPLE_CHECK_JSON)
    doc["checks"].append({"name": "Darling", "level": "fail", "detail": "userns blocked"})
    report = parse_x86sim_check_json(json.dumps(doc))
    assert report.host_capable is False


@pytest.mark.parametrize(
    "bad_json",
    [
        "not json",
        "[]",
        json.dumps({"schema": 2, "ready": True, "checks": []}),
        json.dumps({"schema": True, "ready": True, "checks": []}),
        json.dumps({"schema": 1, "ready": "yes", "checks": []}),
        json.dumps({"schema": 1, "ready": True, "checks": "oops"}),
        json.dumps(
            {"schema": 1, "ready": True, "checks": [{"name": "x", "level": "bad", "detail": ""}]}
        ),
    ],
)
def test_parse_x86sim_check_json_rejects_malformed(bad_json: str) -> None:
    with pytest.raises(HostCheckError):
        parse_x86sim_check_json(bad_json)


def test_parse_x86sim_gpus() -> None:
    gpus = parse_x86sim_gpus(SAMPLE_GPU_OUTPUT)
    assert len(gpus) == 2
    assert gpus[0].index == 0
    assert gpus[0].gpu_type == "integrated"
    assert gpus[0].name == "AMD Radeon Graphics (RADV RENOIR)"
    assert gpus[0].is_auto is True
    assert gpus[0].device_id == "00000000-0400-0000-0000-000000000000,1002:1638"
    assert gpus[0].driver == "radv Mesa 26.2.5-arch1.1"
    assert gpus[1].gpu_type == "cpu"
    assert gpus[1].is_auto is False


def test_parse_x86sim_device_models() -> None:
    models = parse_x86sim_device_models(SAMPLE_MODELS_OUTPUT)
    assert len(models) == 5
    duo = next(m for m in models if m.name == "iPhone Duo")
    assert duo.identifier == "iPhone19,4"
    assert duo.resolution == "1398x2034"
    assert duo.scale == 3
    assert duo.platform == "iOS"
    vp = next(m for m in models if m.name == "Apple Vision Pro")
    assert vp.platform == "visionOS"
    assert vp.scale == 2


def test_parse_x86sim_runtimes() -> None:
    runtimes = parse_x86sim_runtimes(SAMPLE_RUNTIMES_OUTPUT)
    assert [r.build for r in runtimes] == ["24B91016s", "24B8117", "24S118", "24K150"]
    assert runtimes[0].size_gb == 8.3
    assert runtimes[3].size_gb == 0.5


def test_parsers_are_linear_on_pathological_whitespace() -> None:
    huge = "x" + (" " * 262_144) + "@3x\n"
    assert parse_x86sim_gpus(huge) == []
    assert parse_x86sim_device_models(huge) == []
    assert parse_x86sim_runtimes(huge) == []


def test_build_x86sim_argv_appimage_vs_binary() -> None:
    assert build_x86sim_argv(Path("/tmp/x86sim-0.12.6-x86_64.AppImage"), ["check", "--json"]) == [
        "/tmp/x86sim-0.12.6-x86_64.AppImage",
        "x86sim",
        "check",
        "--json",
    ]
    assert build_x86sim_argv(Path("/usr/local/bin/x86sim"), ["gpu", "list"]) == [
        "/usr/local/bin/x86sim",
        "gpu",
        "list",
    ]


def test_resolve_x86sim_binary_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("simbox.paths.shutil.which", lambda _name: None)
    with pytest.raises(HostCheckError, match="x86sim binary not found"):
        resolve_x86sim_binary()

    with pytest.raises(HostCheckError, match="Invalid x86sim binary path"):
        resolve_x86sim_binary("/tmp/bad\x00bin")

    non_exec = tmp_path / "x86sim"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    non_exec.chmod(0o644)
    with pytest.raises(HostCheckError, match="not an executable regular file"):
        resolve_x86sim_binary(non_exec)

    non_exec.chmod(0o755)
    assert resolve_x86sim_binary(non_exec) == non_exec.resolve()


@pytest.mark.parametrize(
    "bad_timeout",
    [
        True,
        False,
        0,
        -1.0,
        math.nan,
        math.inf,
        pytest.param(10**5000, id="huge-int"),
    ],
)
def test_probe_rejects_invalid_timeout(tmp_path: Path, bad_timeout: object) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    with pytest.raises(HostCheckError):
        probe_x86sim_readiness(binary_path=exe, timeout=bad_timeout)  # type: ignore[arg-type]


def test_probe_wrappers_with_fake_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim-0.12.6-x86_64.AppImage"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)

    captured: list[tuple[list[str], str]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        env = kwargs.get("env")
        assert isinstance(env, dict)
        captured.append((list(argv), env.get("LC_ALL", "")))
        if argv[-2:] == ["check", "--json"]:
            return subprocess.CompletedProcess(argv, 1, SAMPLE_CHECK_JSON, "")
        if argv[-2:] == ["gpu", "list"]:
            return subprocess.CompletedProcess(argv, 0, SAMPLE_GPU_OUTPUT, "")
        if argv[-2:] == ["device", "models"]:
            return subprocess.CompletedProcess(argv, 0, SAMPLE_MODELS_OUTPUT, "")
        if argv[-3:] == ["runtime", "list", "ios"]:
            return subprocess.CompletedProcess(argv, 0, SAMPLE_RUNTIMES_OUTPUT, "")
        return subprocess.CompletedProcess(argv, 2, "", "unexpected command")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)

    readiness = probe_x86sim_readiness(binary_path=exe)
    assert readiness.host_capable is True
    assert readiness.ready is False

    gpus = probe_x86sim_gpus(binary_path=exe)
    assert gpus[0].is_auto is True

    models = probe_x86sim_device_models(binary_path=exe)
    assert any(m.identifier == "iPhone19,4" for m in models)

    runtimes = probe_x86sim_runtimes("ios", binary_path=exe)
    assert any(r.build == "24B91016s" for r in runtimes)

    assert all(lc == "C" for _argv, lc in captured)

    with pytest.raises(HostCheckError, match="Invalid x86sim runtime platform filter"):
        probe_x86sim_runtimes("--inject", binary_path=exe)


def test_probe_readiness_raises_on_nonzero_nonone_or_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)

    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda argv, **_kw: subprocess.CompletedProcess(argv, 2, "", "boom"),
    )
    with pytest.raises(SubprocessError, match="exit code 2"):
        probe_x86sim_readiness(binary_path=exe)

    def raise_timeout(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, 5.0)

    monkeypatch.setattr("simbox.native.models.run_bounded", raise_timeout)
    with pytest.raises(SubprocessError, match="timed out"):
        probe_x86sim_readiness(binary_path=exe, timeout=5.0)


def _minimal_valid_png() -> bytes:
    import struct
    import zlib

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x80\x40")
    return (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    )


def _fake_elf64_x86_64_bytes(extra: bytes = b"fake-appimage-payload") -> bytes:
    """Build a complete, structurally valid 64-bit x86-64 ELF header + 1 program header."""
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1  # EV_CURRENT
    # e_type=2 (ET_EXEC), e_machine=62 (EM_X86_64), e_version=1, e_entry=0,
    # e_phoff=64, e_shoff=0, e_flags=0, e_ehsize=64, e_phentsize=56, e_phnum=1,
    # e_shentsize=0, e_shnum=0, e_shstrndx=0
    struct.pack_into("<HHIQQQIHHHHHH", hdr, 16, 2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = b"\x00" * 56
    return bytes(hdr) + phdr + extra


@pytest.mark.parametrize(
    ("pci", "name", "driver", "gpu_type", "expected"),
    [
        ("10de:2b85", "NVIDIA GeForce RTX 5090", "NVIDIA 570.0", "discrete", "nvidia"),
        ("1002:1638", "AMD Radeon Graphics (RADV RENOIR)", "radv Mesa", "integrated", "amd"),
        ("8086:56a0", "Intel(R) Arc(tm) A770 Graphics", "anv Mesa", "discrete", "intel"),
        ("10005:0000", "llvmpipe (LLVM 20.1.2)", "llvmpipe", "cpu", "cpu"),
        ("1af4:1050", "Virtio GPU Venus", "venus", "virtual", "virtual"),
        ("", "Intel Iris Xe Graphics", "", "integrated", "intel"),
        ("", "NVIDIA RTX 4070", "", "discrete", "nvidia"),
        ("", "Unknown Accelerator", "", "other", "other"),
    ],
)
def test_classify_gpu_vendor_and_transport(
    pci: str, name: str, driver: str, gpu_type: str, expected: str
) -> None:
    assert classify_gpu_vendor(pci=pci, name=name, driver=driver, gpu_type=gpu_type) == expected
    assert "VK_EXT_external_memory_host" in describe_gpu_transport("nvidia")
    assert "/dev/udmabuf" in describe_gpu_transport("amd", udmabuf_shared=True)
    assert "mirrored" in describe_gpu_transport("amd", udmabuf_shared=False)
    assert "Intel ANV" in describe_gpu_transport("intel")
    assert "lavapipe" in describe_gpu_transport("cpu")


def test_check_x86sim_host_supported_across_arches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    ok, note, _hint = check_x86sim_host_supported()
    assert ok is True
    assert "x86_64" in note

    monkeypatch.setattr("platform.machine", lambda: "aarch64")
    ok_arm, note_arm, hint_arm = check_x86sim_host_supported()
    assert ok_arm is False
    assert "ARM64" in note_arm
    assert "macos27-arm64" in hint_arm

    monkeypatch.setattr("platform.system", lambda: "Darwin")
    monkeypatch.setattr("platform.machine", lambda: "arm64")
    ok_mac, note_mac, _ = check_x86sim_host_supported()
    assert ok_mac is False
    assert "Darwin" in note_mac


def test_fuseless_appimage_sets_extract_and_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim-0.12.6-x86_64.AppImage"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    monkeypatch.delenv("APPIMAGE_EXTRACT_AND_RUN", raising=False)
    monkeypatch.setattr("simbox.native.models.has_usable_fuse", lambda **_kw: False)

    seen_env: dict[str, str] = {}

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        env = kwargs.get("env")
        assert isinstance(env, dict)
        seen_env.update(env)
        return subprocess.CompletedProcess(argv, 0, SAMPLE_GPU_OUTPUT, "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)
    probe_x86sim_gpus(binary_path=exe)
    assert seen_env.get("APPIMAGE_EXTRACT_AND_RUN") == "1"


def test_select_x86sim_release_and_install_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib

    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")

    payload = _fake_elf64_x86_64_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    releases = [
        {
            "tag_name": "v0.13.0-rc1",
            "draft": False,
            "prerelease": True,
            "published_at": "2026-12-11T00:00:00Z",
            "assets": [
                {
                    "name": "x86sim-0.13.0-rc1-x86_64.AppImage",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.13.0-rc1/x86sim-0.13.0-rc1-x86_64.AppImage",
                    "size": len(payload),
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.13.0-rc1/SHA256SUMS",
                    "size": 100,
                },
            ],
        },
        {
            "tag_name": "v0.12.6",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-12-10T09:40:40Z",
            "assets": [
                {
                    "name": "x86sim-0.12.6-x86_64.AppImage",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.12.6/x86sim-0.12.6-x86_64.AppImage",
                    "size": len(payload),
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.12.6/SHA256SUMS",
                    "size": 100,
                },
            ],
        },
    ]
    sel = select_x86sim_release(releases)
    assert sel.tag == "v0.12.6"
    sel_pre = select_x86sim_release(releases, include_prerelease=True)
    assert sel_pre.tag == "v0.13.0-rc1"

    paths = SimboxPaths(tmp_path / "simbox-home")
    monkeypatch.setattr(
        "shutil.disk_usage",
        lambda _p: type(
            "U", (), {"total": 100 * 1024**3, "used": 10 * 1024**3, "free": 90 * 1024**3}
        )(),
    )

    def fake_download(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{digest}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(payload)
        return dest

    monkeypatch.setattr("simbox.native.installer._fetch_x86sim_releases", lambda **_kw: releases)
    monkeypatch.setattr("simbox.native.installer._download_x86sim_file", fake_download)

    status = install_x86sim(paths, tag="v0.12.6")
    assert status.installed is True
    assert status.tag == "v0.12.6"
    assert status.sha256 == digest
    assert status.binary_path is not None and status.binary_path.is_file()

    # Subsequent non-forced call is idempotent without re-downloading.
    monkeypatch.setattr(
        "simbox.native.installer._download_x86sim_file",
        lambda *_a, **_kw: pytest.fail("should not re-download"),
    )
    again = install_x86sim(paths, tag="v0.12.6")
    assert again.tag == "v0.12.6"

    # Bad checksum raises ChecksumMismatchError and cleans up staging.
    def bad_download(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{'0' * 64}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(payload)
        return dest

    monkeypatch.setattr("simbox.native.installer._download_x86sim_file", bad_download)
    with pytest.raises(ChecksumMismatchError):
        install_x86sim(paths, tag="v0.12.6", force=True)

    # Non-ELF payload raises EngineInstallError.
    html = b"<html>not an elf</html>"
    html_sha = hashlib.sha256(html).hexdigest()

    def html_download(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{html_sha}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(html)
        return dest

    monkeypatch.setattr("simbox.native.installer._download_x86sim_file", html_download)
    with pytest.raises(EngineInstallError, match="not a valid ELF"):
        install_x86sim(paths, tag="v0.12.6", force=True)

    # Low disk space raises DiskSpaceError before fetching.
    monkeypatch.setattr(
        "shutil.disk_usage",
        lambda _p: type("U", (), {"total": 100, "used": 99, "free": 1})(),
    )
    with pytest.raises(DiskSpaceError):
        install_x86sim(paths, tag="v0.12.6", force=True)

    # ARM64 host fails closed before network/disk operations.
    monkeypatch.setattr("platform.machine", lambda: "aarch64")
    with pytest.raises(EngineInstallError, match="ARM64"):
        install_x86sim(paths, tag="v0.12.6", force=True)


def test_install_x86sim_takes_the_supported_release_not_the_newest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    supported = UPSTREAM_COMPAT_BASELINES["x86sim"].verified_tag
    payload = _fake_elf64_x86_64_bytes(b"supported")
    digest = hashlib.sha256(payload).hexdigest()

    def _release(tag: str, published: str) -> dict[str, object]:
        base = f"https://github.com/x86sim/x86sim/releases/download/{tag}"
        names = (f"x86sim-{tag[1:]}-x86_64.AppImage", "SHA256SUMS")
        return {
            "tag_name": tag,
            "draft": False,
            "prerelease": False,
            "published_at": published,
            "assets": [
                {"name": name, "browser_download_url": f"{base}/{name}", "size": len(payload)}
                for name in names
            ],
        }

    def _download(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            version = url.split("/")[-2][1:]
            dest.write_text(f"{digest}  x86sim-{version}-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(payload)
        return dest

    releases = [
        _release("v99.0.0", "2027-12-10T00:00:00Z"),
        _release(supported, "2026-12-19T00:00:00Z"),
    ]
    monkeypatch.setattr("simbox.native.installer._fetch_x86sim_releases", lambda **_kw: releases)
    monkeypatch.setattr("simbox.native.installer._download_x86sim_file", _download)
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    paths = SimboxPaths(tmp_path / "simbox-home")
    assert install_x86sim(paths).tag == supported

    # The last check before the switch can still stop it.
    def _stop() -> None:
        raise HostCheckError("a simulator started")

    with pytest.raises(HostCheckError, match="a simulator started"):
        install_x86sim(paths, tag="v99.0.0", before_activate=_stop)
    assert paths.x86sim_current_link.resolve().name == supported[1:]
    assert not (paths.x86sim_releases_dir / "99.0.0").exists()

    assert install_x86sim(paths, include_prerelease=True, force=True).tag == "v99.0.0"

    # A release that holds another version's file is not installed under its own name.
    releases[1]["assets"] = releases[0]["assets"]
    with pytest.raises(EngineInstallError, match=f"missing x86sim-{supported[1:]}-x86_64"):
        install_x86sim(paths, force=True)


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        ("echo 'x86Sim 0.18.0 (Darling 1a2b, userns mode)'", "0.18.0"),
        ("echo 'x86sim: note' >&2; echo 'x86Sim 0.19.0-pre1 (Darling 1a2b)'", "0.19.0-pre1"),
        ("echo 'unknown command: --version' >&2; exit 2", None),
        ('echo \'{"version": "0.20.0"}\'', ""),
    ],
)
def test_engine_version_asks_the_binary(tmp_path: Path, script: str, expected: str | None) -> None:
    binary = tmp_path / "x86sim"
    binary.write_text(f"#!/bin/sh\n{script}\n", encoding="utf-8")
    binary.chmod(0o755)
    client = NativeSimulatorClient(binary_path=binary, paths=SimboxPaths(tmp_path / "home"))
    assert client.engine_version() == expected


def test_parse_json_schemas_gpu_runtimes_devices() -> None:
    gpu_doc = json.dumps(
        {
            "schema": 1,
            "phone": "iphone18",
            "gpu": "auto",
            "gpu_label": "Auto",
            "renders_on": "NVIDIA GeForce RTX 4090",
            "running": True,
            "changed": False,
            "needs_restart": False,
            "gpus": [
                {
                    "index": 0,
                    "id": "uuid-0,10de:2684",
                    "uuid": "uuid-0",
                    "pci": "10de:2684",
                    "name": "NVIDIA GeForce RTX 4090",
                    "type": "discrete",
                    "driver": "NVIDIA 570.86",
                    "usable": True,
                    "auto": True,
                }
            ],
        }
    )
    rep = parse_x86sim_gpu_json(gpu_doc)
    assert rep.auto_gpu is not None
    assert rep.auto_gpu.vendor == "nvidia"
    assert rep.phone == "iphone18"

    rt_doc = json.dumps(
        {
            "schema": 1,
            "runtimes": [
                {
                    "version": "27.2",
                    "build": "24B8117",
                    "name": "iOS 27.2 Simulator Runtime",
                    "gb": 8.3,
                    "platform": "ios",
                    "beta": False,
                    "alt_of": "",
                    "downloaded": True,
                }
            ],
        }
    )
    rts = parse_x86sim_runtimes_json(rt_doc)
    assert len(rts) == 1
    assert rts[0].downloaded is True

    dev_doc = json.dumps(
        {
            "schema": 1,
            "phones": [
                {
                    "id": "device-a64-iphone18",
                    "name": "iphone18",
                    "model": "iPhone 18 Pro",
                    "os": "27.2",
                    "installed": True,
                    "state": "running",
                    "home": True,
                    "responsive": True,
                    "hung": False,
                    "memory_mb": 980.4,
                    "gpu_memory_mb": 140.2,
                    "cpu_pct": 12.5,
                    "processes": 92,
                    "uptime_ms": 14200,
                    "path": "/tmp/dev",
                    "gpu_name": "AMD Radeon Graphics (RADV RENOIR)",
                    "gpu_buffers": "shared",
                }
            ],
            "limits": None,
        }
    )
    devs = parse_x86sim_devices_json(dev_doc)
    assert len(devs) == 1
    assert devs[0].name == "iphone18"
    assert devs[0].memory_mb == pytest.approx(980.4)


def test_native_simulator_client_end_to_end_and_screenshot_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    valid_png = _minimal_valid_png()

    devices_json = json.dumps(
        {
            "schema": 1,
            "phones": [
                {
                    "id": "device-a64-iphone18",
                    "name": "iphone18",
                    "model": "iPhone 18 Pro",
                    "os": "27.2",
                    "installed": True,
                    "state": "running",
                    "home": True,
                    "responsive": True,
                    "hung": False,
                    "memory_mb": 950.0,
                    "gpu_memory_mb": 120.0,
                    "cpu_pct": 8.0,
                    "processes": 88,
                    "uptime_ms": 14500,
                    "path": str(tmp_path / "dev"),
                    "gpu_name": "Intel(R) Arc(tm) Graphics",
                    "gpu_buffers": "direct",
                }
            ],
            "limits": None,
        }
    )

    calls: list[list[str]] = []

    def fake_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        args = argv[1:]
        if args == ["device", "list", "--json"]:
            return subprocess.CompletedProcess(argv, 0, devices_json, "")
        if args[:2] == ["start", "iphone18"]:
            return subprocess.CompletedProcess(argv, 0, "booting (pid 1234)\n", "")
        if args[:4] == ["--phone", "iphone18", "wait", "home"]:
            return subprocess.CompletedProcess(argv, 0, "home\n", "")
        if args[:3] == ["--phone", "iphone18", "screenshot"]:
            Path(args[3]).write_bytes(valid_png)
            return subprocess.CompletedProcess(argv, 0, "", "")
        if args[:3] == ["--phone", "iphone18", "fps"]:
            return subprocess.CompletedProcess(argv, 0, "59.8 fps\n", "")
        if args[:3] == ["--phone", "iphone18", "raw"]:
            return subprocess.CompletedProcess(argv, 0, "ok\n", "")
        if args[:3] == ["runtime", "list", "xros"]:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps({"schema": 1, "runtimes": []}), ""
            )
        return subprocess.CompletedProcess(argv, 0, "ok\n", "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)
    client = NativeSimulatorClient(binary_path=exe)

    # visionos maps to xros in x86sim CLI
    assert client.list_runtimes("visionos") == []

    boot = client.start_device("iphone18")
    assert boot.reached_home is True
    assert boot.memory_mb == 950.0

    # Valid screenshot atomically written
    out_png = tmp_path / "shots" / "screen.png"
    saved = client.screenshot("iphone18", out_png)
    assert saved == out_png.resolve()
    assert out_png.read_bytes() == valid_png

    # Symlink screenshot destination rejected
    symlink_dst = tmp_path / "shots" / "link.png"
    symlink_dst.symlink_to(out_png)
    with pytest.raises(IphoneBridgeError, match="symlink"):
        client.screenshot("iphone18", symlink_dst)

    # Fold control + validation
    fold_res = client.fold("iphone18", posture="unfolded")
    assert fold_res["angle"] == 180.0
    assert any("hinge 180 600" in c for c in calls)
    with pytest.raises(IphoneBridgeError):
        client.fold("iphone18", posture="folded", angle=90.0)
    with pytest.raises(IphoneBridgeError):
        client.fold("iphone18", angle=200.0)

    # Benchmark
    bench = client.benchmark("iphone18", samples=2, fps_seconds=2)
    assert bench.gpu_vendor == "intel"
    assert bench.fps == pytest.approx(59.8)
    assert len(bench.screenshot_samples_ms) == 2

    # Corrupt PNG is rejected and does not overwrite destination
    def bad_shot_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if argv[1:4] == ["--phone", "iphone18", "screenshot"]:
            Path(argv[4]).write_bytes(b"not a png")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr("simbox.native.models.run_bounded", bad_shot_run)
    with pytest.raises(IphoneBridgeError, match="RFC 2083"):
        client.screenshot("iphone18", out_png)
    assert out_png.read_bytes() == valid_png


def test_setup_xcode_parts_local_and_from_vm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    pkg = tmp_path / "XcodeSystemResources.pkg"
    pkg.write_bytes(b"xar!fake")

    seen: list[list[str]] = []

    def fake_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        seen.append(list(argv))
        return subprocess.CompletedProcess(
            argv, 0, "Apple's simulator parts: CoreSimulator 1174\n", ""
        )

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)
    res = setup_x86sim_xcode_parts(pkg, binary_path=exe)
    assert "CoreSimulator" in res["applesim_output"]
    assert seen[-1][1:4] == ["ctl", "xip", "applesim"]

    class FakeSsh:
        def run(self, _cmd: str, **_kw: object) -> subprocess.CompletedProcess[str]:
            out = (
                "PKG=/Applications/Xcode.app/Contents/Resources/Packages/XcodeSystemResources.pkg\n"
                "V68=/Applications/Xcode.app/Contents/V68.usdz\n"
            )
            return subprocess.CompletedProcess(["ssh"], 0, out, "")

        def run_stdout_to_file(
            self, cmd: str, dest: Path, *, max_bytes: int, timeout: float = 60.0
        ) -> int:
            assert max_bytes > 0 and timeout > 0
            data = b"usdz-bytes" if "V68.usdz" in cmd else b"xar!pkg"
            dest.write_bytes(data)
            return len(data)

    dm_dir = tmp_path / "devicemodels"
    vm_res = setup_x86sim_xcode_parts_from_vm(
        FakeSsh(),  # type: ignore[arg-type]
        binary_path=exe,
        env_overrides={"X86SIM_DEVICEMODELS": str(dm_dir)},
    )
    assert vm_res["source"].startswith("vm:")
    assert (dm_dir / "V68.usdz").read_bytes() == b"usdz-bytes"


def test_doctor_native_ios_check_and_cli_native_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from simbox.cli import main
    from simbox.doctor import Severity, _check_native_ios

    paths = SimboxPaths(tmp_path / "home")
    # ARM64 host gets clean OK note recommending KVM macos27-arm64
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("platform.machine", lambda: "aarch64")
    chk_arm = _check_native_ios(paths, (), udmabuf_ok=False)
    assert chk_arm.severity is Severity.OK
    assert "macos27-arm64" in chk_arm.detail

    # x86_64 NVIDIA host without x86sim installed mentions direct zero-copy transport
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    chk_nv = _check_native_ios(
        paths,
        ({"device_name": "NVIDIA RTX 4080", "vendor_id": "0x10de", "driver_name": "NVIDIA"},),
        udmabuf_ok=False,
    )
    assert chk_nv.severity is Severity.OK
    assert "VK_EXT_external_memory_host" in chk_nv.detail

    # CLI: engine status --backend x86sim --json
    fake_x = X86SimInstallStatus(
        installed=False,
        binary_path=None,
        host_supported=True,
        host_note="Linux x86_64",
    )
    monkeypatch.setattr("simbox.cli.get_x86sim_status", lambda _p: fake_x)
    assert main(["engine", "status", "--backend", "x86sim", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["backend"] == "x86sim"
    assert payload["installed"] is False

    # CLI: engine install --backend x86sim rejects --from-source
    assert main(["engine", "install", "--backend", "x86sim", "--from-source", "--json"]) == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert "--from-source" in err_payload["error"]

    # CLI: native setup-xcode requires exactly one source
    assert main(["native", "setup-xcode", "--json"]) == 1
    err_setup = json.loads(capsys.readouterr().out)
    assert err_setup["ok"] is False
    assert "Specify exactly one Xcode source" in err_setup["error"]

    # CLI: get_x86sim_status works with default paths
    assert get_x86sim_status(paths).installed is False


def test_review_fixes_security_numerics_fuse_and_parsers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from simbox.native.installer import (
        _download_x86sim_file,
        _fetch_x86sim_releases,
        _verify_elf64_x86_64,
    )
    from simbox.native.models import run_x86sim
    from simbox.x86sim import X86SimReadiness, has_usable_fuse

    # 1. Darling failure with "user namespace" substring must classify as "unavailable".
    fail_darling = json.dumps(
        {
            "schema": 1,
            "ready": False,
            "checks": [
                {
                    "name": "Darling",
                    "level": "fail",
                    "detail": "user namespace disabled (kernel.unprivileged_userns_clone=0)",
                }
            ],
        }
    )
    parsed_darling = parse_x86sim_check_json(fail_darling)
    assert parsed_darling.darling_mode == "unavailable"

    # 2. Extreme numeric inputs never raise raw OverflowError or CPython 4300-digit ValueError.
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    client = NativeSimulatorClient(binary_path=exe)
    with pytest.raises(HostCheckError, match="<="):
        client.fetch_runtime("24B8117", min_free_gb=1e308)
    with pytest.raises(HostCheckError, match="<="):
        client.fetch_runtime("24B8117", timeout=1e20)
    with pytest.raises(HostCheckError, match="non-negative integer"):
        client.benchmark("iphone18", samples=-(10**5000))
    with pytest.raises(HostCheckError, match="<="):
        client.benchmark("iphone18", samples=10**5000)
    with pytest.raises(HostCheckError, match="finite number"):
        client.benchmark("iphone18", timeout=float("inf"))

    # Over-9-digit GPU index ignored safely without ValueError.
    huge_gpu_text = f"{'9' * 5000} discrete BadGPU\n"
    assert parse_x86sim_gpus(huge_gpu_text) == []

    # 3. Negative zero normalized to 0.0 in fold().
    seen_cmds: list[list[str]] = []

    def fake_run_fold(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run_fold)
    res_fold = client.fold("duo", angle=-0.0, ms=250)
    assert res_fold["angle"] == 0.0
    assert not str(res_fold["angle"]).startswith("-")
    assert "hinge 0 250" in seen_cmds[-1]

    # 4. create_device validates --gpu BEFORE creating the device (zero orphan device on disk).
    seen_cmds.clear()
    with pytest.raises(HostCheckError, match="Invalid GPU selector"):
        client.create_device("iphone18", "iPhone 18 Pro", gpu="--bad-flag")
    assert seen_cmds == []

    # 5. list_models trims whitespace before checking "all".
    monkeypatch.setattr(
        "simbox.native.client.probe_x86sim_device_models",
        lambda **_kw: [
            X86SimDeviceModel("iPhone 18 Pro", "iPhone19,2", "1206x2622", 3, "iOS"),
        ],
    )
    assert len(client.list_models(platform_filter="  ALL  ")) == 1

    # 6. _run_x86sim rejects '=' in env_overrides keys and auto-retries AppImage on libfuse.so.2.
    with pytest.raises(HostCheckError, match="Invalid environment override"):
        run_x86sim(exe, ["check"], env_overrides={"BAD=KEY": "1"})

    appimage = tmp_path / "x86sim-0.12.6-x86_64.AppImage"
    appimage.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    appimage.chmod(0o755)
    fuse_attempts: list[dict[str, str]] = []

    def fake_run_fuse(
        cmd: list[str], *, env: dict[str, str], **_kw: object
    ) -> subprocess.CompletedProcess[str]:
        fuse_attempts.append(dict(env))
        if env.get("APPIMAGE_EXTRACT_AND_RUN") != "1":
            return subprocess.CompletedProcess(
                cmd,
                127,
                "",
                "dlopen(): error loading libfuse.so.2\nAppImages require FUSE to run.",
            )
        return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

    with monkeypatch.context() as mp:
        mp.setattr("simbox.native.models.has_usable_fuse", lambda **_kw: True)
        mp.setattr("simbox.native.models.run_bounded", fake_run_fuse)
        retried = run_x86sim(appimage, ["check"])
    assert retried.returncode == 0
    assert len(fuse_attempts) == 2
    assert "APPIMAGE_EXTRACT_AND_RUN" not in fuse_attempts[0]
    assert fuse_attempts[1]["APPIMAGE_EXTRACT_AND_RUN"] == "1"

    # Real has_usable_fuse() returns False when /dev/fuse is R/W char dev but libfuse2 is absent.
    with monkeypatch.context() as mp:
        mp.setattr(
            "os.stat",
            lambda _p: type("S", (), {"st_mode": stat.S_IFCHR | 0o666})(),
        )
        mp.setattr("os.access", lambda _p, _m: True)
        mp.setattr("simbox.native.models._has_libfuse2", lambda **_kw: False)
        assert has_usable_fuse() is False

    # 7. ELF ET_REL and truncated 20-byte ELF rejected by _verify_elf64_x86_64.
    trunc_elf = tmp_path / "trunc.AppImage"
    trunc_elf.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 62))
    with pytest.raises(EngineInstallError, match="complete 64-byte header"):
        _verify_elf64_x86_64(trunc_elf)

    bad_elf = tmp_path / "rel.AppImage"
    bad_hdr = bytearray(_fake_elf64_x86_64_bytes())
    struct.pack_into("<H", bad_hdr, 16, 1)  # ET_REL
    bad_elf.write_bytes(bytes(bad_hdr))
    with pytest.raises(EngineInstallError, match="unexpected ELF type"):
        _verify_elf64_x86_64(bad_elf)

    # 8. "assets": null does not raise TypeError in select_x86sim_release.
    with pytest.raises(EngineInstallError, match="missing x86sim-"):
        select_x86sim_release([{"tag_name": "v0.12.6", "assets": None}], tag="v0.12.6")

    # 9. HTTP helpers translate ValueError / UnicodeDecodeError into EngineInstallError.
    class BadOpener:
        def open(self, *_a: object, **_kw: object) -> object:
            raise ValueError("malformed redirect header")

    monkeypatch.setattr("simbox.native.installer._build_url_opener", lambda _hosts: BadOpener())
    with pytest.raises(EngineInstallError, match="malformed redirect header"):
        _fetch_x86sim_releases(timeout=5.0)
    with pytest.raises(EngineInstallError, match="malformed redirect header"):
        _download_x86sim_file(
            "https://github.com/x86sim/x86sim/releases/download/v0.12.6/SHA256SUMS",
            tmp_path / "out.txt",
            max_bytes=1024,
            timeout=5.0,
        )

    # 9b. Truncated and invalid Content-Length headers fail closed in x86sim installer helpers.
    class _X86SimResp:
        def __init__(self, payload: bytes, headers: dict[str, str]) -> None:
            self._chunks = [payload]
            self.headers = headers

        def read(self, _size: int = -1) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

        def __enter__(self) -> _X86SimResp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class _X86SimOpener:
        def __init__(self, payload: bytes, headers: dict[str, str]) -> None:
            self._payload = payload
            self._headers = headers

        def open(self, *_a: object, **_kw: object) -> _X86SimResp:
            return _X86SimResp(self._payload, self._headers)

    x86_dest = tmp_path / "x86sim-trunc.txt"
    monkeypatch.setattr(
        "simbox.native.installer._build_url_opener",
        lambda _hosts: _X86SimOpener(b"short", {"Content-Length": "64"}),
    )
    with pytest.raises(EngineInstallError, match="truncated"):
        _download_x86sim_file(
            "https://github.com/x86sim/x86sim/releases/download/v0.12.6/SHA256SUMS",
            x86_dest,
            max_bytes=1024,
            timeout=5.0,
        )
    assert not x86_dest.exists()

    monkeypatch.setattr(
        "simbox.native.installer._build_url_opener",
        lambda _hosts: _X86SimOpener(b'[{"tag_name": "v0.12.6"}]', {"Content-Length": "bogus"}),
    )
    with pytest.raises(EngineInstallError, match="Invalid Content-Length"):
        _fetch_x86sim_releases(timeout=5.0)

    # 10. SIMBOX_X86SIM_BIN invalid override does NOT fall through to managed binary.
    paths = SimboxPaths(tmp_path / "simbox-home")
    managed_bin = paths.x86sim_current_link / "x86sim.AppImage"
    managed_bin.parent.mkdir(parents=True, exist_ok=True)
    managed_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    managed_bin.chmod(0o755)
    monkeypatch.setenv("SIMBOX_X86SIM_BIN", str(tmp_path / "nonexistent-x86sim"))
    assert find_x86sim_binary(paths) is None
    with pytest.raises(HostCheckError, match="SIMBOX_X86SIM_BIN"):
        resolve_x86sim_binary(paths=paths)

    # 11. Invalid X86SIM_DATA (~nonexistent_user) raises HostCheckError, not raw RuntimeError.
    bad_client = NativeSimulatorClient(
        binary_path=exe,
        env_overrides={"X86SIM_DATA": "~simbox_definitely_nonexistent_user_xyz/data"},
    )
    with pytest.raises(HostCheckError, match="Failed to expand"):
        bad_client.fetch_runtime("24B8117")

    # 12. _format_native_readiness only says "missing assets" when missing_assets is non-empty.
    from simbox.cli import _format_native_benchmark, _format_native_readiness

    readiness_no_missing = X86SimReadiness(
        binary_path=None,
        ready=False,
        host_capable=True,
        udmabuf_shared=False,
        rootless_darling=True,
        aot_available=True,
        can_boot_now=False,
        mem_available_mb=512,
        checks=(),
        missing_assets=(),
    )
    assert "NOT READY" in _format_native_readiness(readiness_no_missing)
    assert "missing assets" not in _format_native_readiness(readiness_no_missing)

    bench_empty_os = NativeBenchmarkResult(
        device="d1",
        model="iPhone 18 Pro",
        os_version="",
        gpu_name="GPU",
        gpu_vendor="amd",
        gpu_buffers="Shared",
        memory_mb=100.0,
        gpu_memory_mb=10.0,
        processes=10,
        screenshot_samples_ms=(100.0,),
        screenshot_median_ms=100.0,
        fps=60.0,
    )
    assert "unknown OS" in _format_native_benchmark(bench_empty_os)


def test_runtime_disk_guard_stays_finite_when_catalog_size_overflows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A huge finite catalog size must not turn the guard into inf and crash int()."""
    from simbox.x86sim import estimate_runtime_min_free_gb

    guard = estimate_runtime_min_free_gb("24B91016s", size_gb=1e308)
    assert math.isfinite(guard)
    assert guard > 0.0

    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    client = NativeSimulatorClient(binary_path=exe, env_overrides={"X86SIM_DATA": str(tmp_path)})
    huge_runtime = X86SimRuntime(
        build="24B91016s", name="iOS 27.2 Simulator Runtime", size_gb=1e308, platform="ios"
    )
    monkeypatch.setattr(client, "list_runtimes", lambda *_a, **_kw: [huge_runtime])
    monkeypatch.setattr(
        "simbox.native.client.shutil.disk_usage",
        lambda _path: type(
            "Usage", (), {"total": 100 * 1024**3, "used": 80 * 1024**3, "free": 20 * 1024**3}
        )(),
    )
    with pytest.raises(DiskSpaceError, match="24B91016s"):
        client.fetch_runtime("24B91016s")


def test_screenshot_private_staging_reason_and_fifo_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    client = NativeSimulatorClient(binary_path=exe)

    # FIFO destination must be rejected.
    fifo_path = tmp_path / "target.fifo"
    os.mkfifo(fifo_path)
    with pytest.raises(IphoneBridgeError, match="regular file"):
        client.screenshot("iphone18", fifo_path)

    # Corrupt PNG propagates real RFC 2083 validation reason (not generic "invalid PNG")
    # and stages inside a private 0o700 directory.
    observed_stage_parents: list[Path] = []

    def fake_corrupt_shot(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        out_file = Path(cmd[-1])
        observed_stage_parents.append(out_file.parent)
        mode = stat.S_IMODE(out_file.parent.stat().st_mode)
        assert mode == 0o700
        out_file.write_bytes(b"not-a-png-header" * 8)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_corrupt_shot)
    out_png = tmp_path / "shot.png"
    with pytest.raises(IphoneBridgeError, match="invalid_png_signature"):
        client.screenshot("iphone18", out_png)
    assert not out_png.exists()
    assert observed_stage_parents and not observed_stage_parents[0].exists()


def test_install_x86sim_upgrade_rollback_and_backup_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    monkeypatch.setattr(
        "shutil.disk_usage",
        lambda _p: type(
            "U", (), {"total": 100 * 1024**3, "used": 10 * 1024**3, "free": 90 * 1024**3}
        )(),
    )

    payload_v1 = _fake_elf64_x86_64_bytes(b"v1-body")
    sha_v1 = hashlib.sha256(payload_v1).hexdigest()
    payload_v2 = _fake_elf64_x86_64_bytes(b"v2-body")
    sha_v2 = hashlib.sha256(payload_v2).hexdigest()

    def _rel(tag: str, ver: str) -> list[dict[str, object]]:
        return [
            {
                "tag_name": tag,
                "name": f"x86sim {tag}",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-12-10T00:00:00Z",
                "assets": [
                    {
                        "name": f"x86sim-{ver}-x86_64.AppImage",
                        "browser_download_url": (
                            f"https://github.com/x86sim/x86sim/releases/download/{tag}/"
                            f"x86sim-{ver}-x86_64.AppImage"
                        ),
                        "size": 1024,
                    },
                    {
                        "name": "SHA256SUMS",
                        "browser_download_url": (
                            f"https://github.com/x86sim/x86sim/releases/download/{tag}/SHA256SUMS"
                        ),
                        "size": 128,
                    },
                ],
            }
        ]

    paths = SimboxPaths(tmp_path / "simbox-home")
    monkeypatch.setattr(
        "simbox.native.installer._fetch_x86sim_releases", lambda **_kw: _rel("v0.12.6", "0.12.6")
    )

    def dl_v1(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{sha_v1}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(payload_v1)
        return dest

    monkeypatch.setattr("simbox.native.installer._download_x86sim_file", dl_v1)
    st1 = install_x86sim(paths, tag="v0.12.6")
    assert st1.tag == "v0.12.6"

    # Upgrade to v0.12.7 fails during manifest write -> current link rolls back to v0.12.6.
    monkeypatch.setattr(
        "simbox.native.installer._fetch_x86sim_releases", lambda **_kw: _rel("v0.12.7", "0.12.7")
    )

    def dl_v2(url: str, dest: Path, **_kw: object) -> Path:
        if url.endswith("SHA256SUMS"):
            dest.write_text(f"{sha_v2}  x86sim-0.12.7-x86_64.AppImage\n", encoding="utf-8")
        else:
            dest.write_bytes(payload_v2)
        return dest

    monkeypatch.setattr("simbox.native.installer._download_x86sim_file", dl_v2)
    real_atomic_write = __import__(
        "simbox.native.installer", fromlist=["atomic_write_json"]
    ).atomic_write_json

    # Interrupt after the kernel has replaced current, before the helper returns.
    original_replace = os.replace
    interrupted = False

    def interrupt_activation(src: Path, dst: Path) -> None:
        nonlocal interrupted
        original_replace(src, dst)
        if dst == paths.x86sim_current_link and not interrupted:
            interrupted = True
            raise KeyboardInterrupt

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", interrupt_activation)
        with pytest.raises(KeyboardInterrupt):
            install_x86sim(paths, tag="v0.12.7")
    assert (paths.x86sim_current_link / "x86sim.AppImage").read_bytes() == payload_v1
    assert get_x86sim_status(paths).tag == "v0.12.6"

    # Interrupt after the manifest is saved: the link and the manifest must still agree, even
    # when the saved manifest is damaged.
    manifest_v1 = paths.x86sim_manifest_file.read_bytes() + b"damaged"
    paths.x86sim_manifest_file.write_bytes(manifest_v1)

    def interrupt_result(**_kw: object) -> None:
        raise KeyboardInterrupt

    with monkeypatch.context() as mp:
        mp.setattr("simbox.native.installer.X86SimInstallStatus", interrupt_result)
        with pytest.raises(KeyboardInterrupt):
            install_x86sim(paths, tag="v0.12.7")
    assert (paths.x86sim_current_link / "x86sim.AppImage").read_bytes() == payload_v1
    assert paths.x86sim_manifest_file.read_bytes() == manifest_v1
    paths.x86sim_manifest_file.write_bytes(manifest_v1.removesuffix(b"damaged"))

    def fail_top_manifest(path: Path, data: object) -> None:
        if path == paths.x86sim_manifest_file:
            raise OSError("simulated ENOSPC")
        real_atomic_write(path, data)

    monkeypatch.setattr("simbox.native.installer.atomic_write_json", fail_top_manifest)
    with pytest.raises(EngineInstallError, match="simulated ENOSPC"):
        install_x86sim(paths, tag="v0.12.7")

    after_fail = get_x86sim_status(paths)
    assert after_fail.installed is True
    assert after_fail.tag == "v0.12.6"
    assert (paths.x86sim_current_link / "x86sim.AppImage").read_bytes() == payload_v1
    assert not (paths.x86sim_releases_dir / "0.12.7").exists()


def test_doctor_native_ios_installed_and_cli_full_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from simbox.cli import main
    from simbox.doctor import Severity, _check_native_ios
    from simbox.x86sim import X86SimCheckItem, X86SimGpuReport, X86SimReadiness

    paths = SimboxPaths(tmp_path / "home")
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")

    # Zero-padded uppercase vendor_id 0X000010DE classifies as NVIDIA.
    chk_nv_pad = _check_native_ios(
        paths,
        ({"device_name": "GPU", "vendor_id": "0X000010DE", "driver_name": ""},),
        udmabuf_ok=False,
    )
    assert "VK_EXT_external_memory_host" in chk_nv_pad.detail

    # get_x86sim_status OSError -> Severity.WARN (does not crash doctor).
    monkeypatch.setattr(
        "simbox.native.installer.get_x86sim_status",
        lambda _p: (_ for _ in ()).throw(OSError("permission denied")),
    )
    chk_err = _check_native_ios(paths, (), udmabuf_ok=False)
    assert chk_err.severity is Severity.WARN
    assert "permission denied" in chk_err.detail

    # Installed & ready -> Severity.OK.
    fake_bin = tmp_path / "x86sim.AppImage"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    monkeypatch.setattr(
        "simbox.native.installer.get_x86sim_status",
        lambda _p: X86SimInstallStatus(
            installed=True,
            binary_path=fake_bin,
            version="0.12.6",
            tag="v0.12.6",
            host_supported=True,
        ),
    )
    monkeypatch.setattr(
        "simbox.native.parsers.probe_x86sim_readiness",
        lambda **_kw: X86SimReadiness(
            binary_path=fake_bin,
            ready=True,
            host_capable=True,
            udmabuf_shared=True,
            rootless_darling=True,
            aot_available=True,
            can_boot_now=True,
            mem_available_mb=8192,
            checks=(X86SimCheckItem("Darling", "ok", "user namespace"),),
            gpu_summary="AMD RADV",
            darling_mode="userns",
        ),
    )
    # Default passive check does NOT invoke probe_x86sim_readiness (avoids AppImage launch).
    chk_passive = _check_native_ios(paths, (), udmabuf_ok=True)
    assert chk_passive.severity is Severity.OK
    assert "installed" in chk_passive.summary
    assert "Passive check" in chk_passive.detail

    # Explicit live probe -> Severity.OK when ready and can_boot_now.
    chk_ready = _check_native_ios(paths, (), udmabuf_ok=True, probe_live=True)
    assert chk_ready.severity is Severity.OK
    assert "x86sim ready" in chk_ready.summary

    # Explicit live probe -> Severity.WARN when prerequisites ready=True but can_boot_now=False!
    monkeypatch.setattr(
        "simbox.native.parsers.probe_x86sim_readiness",
        lambda **_kw: X86SimReadiness(
            binary_path=fake_bin,
            ready=True,
            host_capable=True,
            udmabuf_shared=True,
            rootless_darling=True,
            aot_available=True,
            can_boot_now=False,
            mem_available_mb=1400,
            boot_blockers=("1.4 GB free < 3.0 GB floor",),
            checks=(X86SimCheckItem("Darling", "ok", "user namespace"),),
            gpu_summary="AMD RADV",
            darling_mode="userns",
        ),
    )
    chk_blocked = _check_native_ios(paths, (), udmabuf_ok=True, probe_live=True)
    assert chk_blocked.severity is Severity.WARN
    assert "boot blocked" in chk_blocked.summary
    assert "1.4 GB free" in chk_blocked.summary

    # CLI: setup-xcode --from-vm with --user/--port/--json (verifies SSH config plumbing).
    captured_vm_calls: list[dict[str, object]] = []

    def fake_setup_from_vm(ssh_client: object, **kw: object) -> dict[str, object]:
        captured_vm_calls.append({"ssh": ssh_client, **kw})
        return {
            "source": (
                "vm:/Applications/Xcode.app/Contents/Resources/Packages/XcodeSystemResources.pkg"
            ),
            "applesim_output": "extracted",
            "models_extracted": [],
            "models_warning": None,
        }

    monkeypatch.setattr("simbox.cli.setup_x86sim_xcode_parts_from_vm", fake_setup_from_vm)
    assert (
        main(
            [
                "native",
                "setup-xcode",
                "--from-vm",
                "macos27",
                "--user",
                "dev",
                "--port",
                "2229",
                "--json",
            ]
        )
        == 0
    )
    out_vm = json.loads(capsys.readouterr().out)
    assert out_vm["ok"] is True
    assert captured_vm_calls and captured_vm_calls[0]["ssh"].config.user == "dev"  # type: ignore[union-attr]
    assert captured_vm_calls[0]["ssh"].config.port == 2229  # type: ignore[union-attr]

    # CLI: setup-xcode rejects SSH options without --from-vm and rejects empty --xip "".
    assert main(["native", "setup-xcode", "--xip", "/tmp/x.xip", "--port", "2229", "--json"]) == 1
    assert "only valid with --from-vm" in json.loads(capsys.readouterr().out)["error"]
    assert main(["native", "setup-xcode", "--xip", "", "--json"]) == 1
    assert "cannot be empty" in json.loads(capsys.readouterr().out)["error"]

    # CLI: full dispatch of remaining native subcommands + "ok": True precedence.
    class StubClient:
        def __init__(self, **_kw: object) -> None:
            pass

        def status(self, **_kw: object) -> X86SimReadiness:
            return X86SimReadiness(
                binary_path=fake_bin,
                ready=True,
                host_capable=True,
                udmabuf_shared=True,
                rootless_darling=True,
                aot_available=True,
                can_boot_now=True,
                mem_available_mb=8192,
                checks=(),
                darling_mode="userns",
            )

        def list_gpus(self, **_kw: object) -> X86SimGpuReport:
            return X86SimGpuReport(gpus=(X86SimGpu(0, "integrated", "AMD RADV", is_auto=True),))

        def set_gpu(self, device: str, gpu_selector: str, **_kw: object) -> X86SimGpuReport:
            return X86SimGpuReport(gpus=(), phone=device, configured_gpu=gpu_selector)

        def list_runtimes(self, _platform: str) -> list[X86SimRuntime]:
            return [X86SimRuntime("24B8117", "iOS 27.2", 8.3, "27.2", "ios", False, "", True)]

        def fetch_runtime(self, build: str, **_kw: object) -> Path:
            return tmp_path / build

        def list_models(self, **_kw: object) -> list[X86SimDeviceModel]:
            return [X86SimDeviceModel("iPhone 18 Pro", "iPhone19,2", "1206x2622", 3, "iOS")]

        def list_devices(self) -> list[X86SimDevice]:
            return [
                X86SimDevice(
                    id="a64-p1",
                    name="p1",
                    model="iPhone 18 Pro",
                    os_version="27.2",
                    installed=True,
                    state="running",
                    home=True,
                    responsive=True,
                    hung=False,
                    memory_mb=1200.0,
                    gpu_memory_mb=32.0,
                    cpu_pct=5.0,
                    processes=80,
                    uptime_ms=10000,
                    path="/tmp/p1",
                )
            ]

        def create_device(self, name: str, model: str, **_kw: object) -> dict[str, object]:
            return {"name": name, "model": model, "path": "/tmp/p1", "gpu": None}

        def delete_device(self, name: str, **_kw: object) -> dict[str, object]:
            # Deliberately return "ok": False to verify CLI envelope forces "ok": True.
            return {"name": name, "deleted": True, "ok": False}

        def start_device(self, name: str, **_kw: object) -> NativeBootResult:
            return NativeBootResult(name, 14.2, True, "running", 2048.0, "AMD RADV")

        def stop_device(self, name: str) -> str:
            return f"stopped {name}"

        def install_app(self, _name: str, _app: Path, **_kw: object) -> str:
            return "installed"

        def launch_app(self, _name: str, _bid: str, **_kw: object) -> str:
            return "pid 42"

        def open_url(self, _name: str, _url: str, **_kw: object) -> str:
            return "opened"

        def screenshot(self, _name: str, out: Path, **_kw: object) -> Path:
            return out

        def fold(self, name: str, **_kw: object) -> dict[str, object]:
            return {
                "device": name,
                "angle": 180.0,
                "posture": "unfolded",
                "ms": 600,
                "output": "ok",
            }

        def aot_status(self) -> dict[str, object]:
            return {"built": True, "ok": False}

        def aot_update(self, **_kw: object) -> str:
            return "updated"

        def benchmark(self, name: str, **_kw: object) -> NativeBenchmarkResult:
            return NativeBenchmarkResult(
                device=name,
                model="iPhone 18 Pro",
                os_version="27.2",
                gpu_name="AMD RADV",
                gpu_vendor="amd",
                gpu_buffers="Shared",
                memory_mb=2400.0,
                gpu_memory_mb=32.0,
                processes=90,
                screenshot_samples_ms=(350.0, 360.0),
                screenshot_median_ms=355.0,
                fps=60.0,
            )

    monkeypatch.setattr("simbox.cli.NativeSimulatorClient", StubClient)
    for argv in (
        ["native", "status", "--json"],
        ["native", "gpus", "--json"],
        ["native", "gpus", "--device", "p1", "--set", "cpu", "--json"],
        ["native", "runtime", "list", "ios", "--json"],
        ["native", "runtime", "fetch", "24B8117", "--json"],
        ["native", "models", "--json"],
        ["native", "devices", "--json"],
        ["native", "create", "p1", "--model", "iPhone 18 Pro", "--json"],
        ["native", "delete", "p1", "--stop", "--json"],
        ["native", "boot", "p1", "--json"],
        ["native", "stop", "p1", "--json"],
        ["native", "install", "p1", "/tmp/App.app", "--json"],
        ["native", "launch", "p1", "com.example.app", "--json"],
        ["native", "open-url", "p1", "https://example.com", "--json"],
        ["native", "screenshot", "p1", "--out", "/tmp/shot.png", "--json"],
        ["native", "fold", "p1", "--posture", "unfolded", "--json"],
        ["native", "aot", "status", "--json"],
        ["native", "aot", "update", "--json"],
        ["native", "benchmark", "p1", "--json"],
    ):
        assert main(argv) == 0, f"CLI failed for {argv}"
        parsed = json.loads(capsys.readouterr().out)
        if isinstance(parsed, dict):
            assert parsed.get("ok") is True, f"Expected ok=True for {argv}, got {parsed}"


def test_coderabbit_major_and_minor_x86sim_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression coverage for CodeRabbit PR #11 Major & Minor findings in x86sim.py."""
    from simbox.native.parsers import _x86sim_data_dir
    from simbox.native.xcode import _x86sim_devicemodels_dir
    from simbox.x86sim import NativeSimulatorClient

    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    monkeypatch.setattr(
        "shutil.disk_usage",
        lambda _p: type(
            "U", (), {"total": 100 * 1024**3, "used": 10 * 1024**3, "free": 90 * 1024**3}
        )(),
    )

    def _make_rel(tag: str, ver: str, *, prerelease: bool = False) -> dict[str, object]:
        return {
            "tag_name": tag,
            "name": f"x86sim {tag}",
            "draft": False,
            "prerelease": prerelease,
            "published_at": "2026-12-10T00:00:00Z",
            "assets": [
                {
                    "name": f"x86sim-{ver}-x86_64.AppImage",
                    "browser_download_url": (
                        f"https://github.com/x86sim/x86sim/releases/download/{tag}/"
                        f"x86sim-{ver}-x86_64.AppImage"
                    ),
                    "size": 1024,
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": (
                        f"https://github.com/x86sim/x86sim/releases/download/{tag}/SHA256SUMS"
                    ),
                    "size": 128,
                },
            ],
        }

    # 1. Relative SIMBOX_HOME publishes a valid link-parent-relative `current` symlink.
    monkeypatch.chdir(tmp_path)
    rel_paths = SimboxPaths(Path("rel-work"))
    payload_a = _fake_elf64_x86_64_bytes(b"release-A")
    sha_a = hashlib.sha256(payload_a).hexdigest()
    payload_b = _fake_elf64_x86_64_bytes(b"release-B")
    sha_b = hashlib.sha256(payload_b).hexdigest()

    monkeypatch.setattr(
        "simbox.native.installer._fetch_x86sim_releases",
        lambda **_kw: [_make_rel("v0.12.5", "0.12.5")],
    )
    monkeypatch.setattr(
        "simbox.native.installer._download_x86sim_file",
        lambda url, dest, **_kw: (
            dest.write_text(f"{sha_a}  x86sim-0.12.5-x86_64.AppImage\n", encoding="utf-8")
            if url.endswith("SHA256SUMS")
            else dest.write_bytes(payload_a),
            dest,
        )[1],
    )
    st_a = install_x86sim(rel_paths, tag="v0.12.5")
    assert st_a.tag == "v0.12.5"
    assert os.readlink(rel_paths.x86sim_current_link) == "releases/0.12.5"
    assert get_x86sim_status(rel_paths).installed is True
    assert get_x86sim_status(rel_paths).tag == "v0.12.5"

    # 2. Install B while keeping A; SIMBOX_X86SIM_BIN -> A reports A's metadata, NOT B's,
    #    and non-forced install of B checks managed `current` independently of SIMBOX_X86SIM_BIN!
    monkeypatch.setattr(
        "simbox.native.installer._fetch_x86sim_releases",
        lambda **_kw: [_make_rel("v0.12.6", "0.12.6")],
    )
    monkeypatch.setattr(
        "simbox.native.installer._download_x86sim_file",
        lambda url, dest, **_kw: (
            dest.write_text(f"{sha_b}  x86sim-0.12.6-x86_64.AppImage\n", encoding="utf-8")
            if url.endswith("SHA256SUMS")
            else dest.write_bytes(payload_b),
            dest,
        )[1],
    )
    st_b = install_x86sim(rel_paths, tag="v0.12.6")
    assert st_b.tag == "v0.12.6"

    bin_a = (rel_paths.x86sim_releases_dir / "0.12.5" / "x86sim.AppImage").resolve()
    monkeypatch.setenv("SIMBOX_X86SIM_BIN", str(bin_a))
    status_override = get_x86sim_status(rel_paths)
    assert status_override.tag == "v0.12.5"
    assert status_override.sha256 == sha_a

    # Re-installing B without --force reuses managed B (not overridden A)!
    st_b_reused = install_x86sim(rel_paths, tag="v0.12.6")
    assert st_b_reused.tag == "v0.12.6"
    assert st_b_reused.sha256 == sha_b
    monkeypatch.delenv("SIMBOX_X86SIM_BIN")

    # 3. Failed symlink restore on manifest write error must NOT delete active release C!
    payload_c = _fake_elf64_x86_64_bytes(b"release-C")
    sha_c = hashlib.sha256(payload_c).hexdigest()
    monkeypatch.setattr(
        "simbox.native.installer._fetch_x86sim_releases",
        lambda **_kw: [_make_rel("v0.12.7", "0.12.7")],
    )
    monkeypatch.setattr(
        "simbox.native.installer._download_x86sim_file",
        lambda url, dest, **_kw: (
            dest.write_text(f"{sha_c}  x86sim-0.12.7-x86_64.AppImage\n", encoding="utf-8")
            if url.endswith("SHA256SUMS")
            else dest.write_bytes(payload_c),
            dest,
        )[1],
    )
    real_atomic_write = __import__(
        "simbox.native.installer", fromlist=["atomic_write_json"]
    ).atomic_write_json
    real_swap = __import__(
        "simbox.core.dirswap", fromlist=["atomic_update_symlink"]
    ).atomic_update_symlink
    swap_calls = 0

    def swap_fail_on_rollback(link_path: Path, target: Path, **kwargs: type) -> None:
        nonlocal swap_calls
        swap_calls += 1
        if swap_calls == 2:
            raise EngineInstallError("simulated rollback symlink EIO")
        real_swap(link_path, target, **kwargs)

    def fail_top_manifest(path: Path, data: object) -> None:
        if path == rel_paths.x86sim_manifest_file:
            raise OSError("simulated ENOSPC")
        real_atomic_write(path, data)

    with monkeypatch.context() as mp:
        mp.setattr("simbox.native.installer.atomic_write_json", fail_top_manifest)
        mp.setattr("simbox.core.dirswap.atomic_update_symlink", swap_fail_on_rollback)
        with pytest.raises(EngineInstallError, match="active link still points to"):
            install_x86sim(rel_paths, tag="v0.12.7")
    # Release C is still intact because `current` still points to it!
    assert (rel_paths.x86sim_current_link / "x86sim.AppImage").is_file()
    assert (rel_paths.x86sim_releases_dir / "0.12.7" / "x86sim.AppImage").read_bytes() == payload_c

    # 4. Merged-env precedence: inherited X86SIM_DATA beats per-call XDG_DATA_HOME,
    #    while devicemodels follows XDG_DATA_HOME independently of X86SIM_DATA.
    with monkeypatch.context() as mp:
        mp.setenv("X86SIM_DATA", "/small-disk")
        mp.delenv("X86SIM_DEVICEMODELS", raising=False)
        assert _x86sim_data_dir({"XDG_DATA_HOME": "/large-disk"}) == Path("/small-disk")
        assert _x86sim_devicemodels_dir({"XDG_DATA_HOME": "/large-disk"}) == Path(
            "/large-disk/x86sim/devicemodels"
        )

    # 5. GPU set/readback use `--phone NAME` (safe for device named `list`) and preserve restart!
    fake_exe = tmp_path / "x86sim"
    fake_exe.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_exe.chmod(0o755)
    client = NativeSimulatorClient(binary_path=fake_exe)
    gpu_cmds: list[list[str]] = []
    gpu_json = json.dumps(
        {
            "schema": 1,
            "phone": "list",
            "gpu": "cpu",
            "gpu_label": "CPU",
            "renders_on": "AMD",
            "running": True,
            "changed": False,
            "needs_restart": False,
            "gpus": [{"index": 0, "type": "cpu", "name": "llvmpipe", "auto": False}],
        }
    )

    def fake_gpu_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        gpu_cmds.append(list(cmd))
        if "set" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, "GPU set to cpu. Restart the phone for the change to take effect.\n", ""
            )
        return subprocess.CompletedProcess(cmd, 0, gpu_json, "")

    with monkeypatch.context() as mp:
        mp.setattr("simbox.native.models.run_bounded", fake_gpu_run)
        rep = client.set_gpu("list", "cpu")
    assert gpu_cmds[0][1:5] == ["--phone", "list", "gpu", "set"]
    assert gpu_cmds[1][1:4] == ["--phone", "list", "gpu"]
    assert rep.changed is True
    assert rep.needs_restart is True

    # 6. start_device(..., wait_home=False) returns immediately without calling list_devices().
    start_cmds: list[list[str]] = []

    def fake_start_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        start_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "started\n", "")

    with monkeypatch.context() as mp:
        mp.setattr("simbox.native.models.run_bounded", fake_start_run)
        boot_res = client.start_device("iphone18", wait_home=False)
    assert boot_res.reached_home is False
    assert len(start_cmds) == 1
    assert start_cmds[0][1:] == ["start", "iphone18"]


def test_native_presets_and_platform_aware_runtime_disk_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from simbox.x86sim import (
        DUO_RUNTIME_BUILD,
        estimate_runtime_min_free_gb,
        infer_runtime_platform,
        list_native_device_presets,
        resolve_model_or_preset,
        resolve_native_device_preset,
    )

    all_presets = list_native_device_presets()
    aliases = {p.alias for p in all_presets}
    for expected in (
        "iphone-18-pro",
        "iphone-18-pro-max",
        "iphone-duo",
        "ipad-pro-13",
        "ipad-pro-11",
        "ipad-air",
        "ipad-mini",
        "watch-ultra-4",
        "watch-12-46",
        "apple-tv-4k",
        "apple-tv-4k-1080p",
        "vision-pro",
        "vision-pro-1080p",
    ):
        assert expected in aliases

    assert resolve_native_device_preset("iphone18promax").model == "iPhone 18 Pro Max"  # type: ignore[union-attr]
    assert resolve_native_device_preset("duo").recommended_runtime == DUO_RUNTIME_BUILD  # type: ignore[union-attr]
    assert resolve_native_device_preset("ipad").model == "iPad Pro 13-inch (M5)"  # type: ignore[union-attr]
    assert resolve_native_device_preset("watch").model == "Apple Watch Ultra 4 (49mm)"  # type: ignore[union-attr]
    assert resolve_native_device_preset("tv").model == "Apple TV 4K (4th generation)"  # type: ignore[union-attr]
    assert resolve_native_device_preset("xros").model == "Apple Vision Pro"  # type: ignore[union-attr]

    model_name, preset = resolve_model_or_preset("iphone-18-pro-max")
    assert model_name == "iPhone 18 Pro Max"
    assert preset is not None and preset.alias == "iphone-18-pro-max"

    raw_model, no_preset = resolve_model_or_preset("iPhone 17 Pro")
    assert raw_model == "iPhone 17 Pro"
    assert no_preset is None

    assert len(list_native_device_presets("ipados")) >= 4
    assert len(list_native_device_presets("watchos")) >= 3
    assert len(list_native_device_presets("tvos")) >= 3
    assert len(list_native_device_presets("xros")) == 2
    with pytest.raises(HostCheckError):
        list_native_device_presets("invalid-platform")

    assert infer_runtime_platform("24B8117") == "ios"
    assert infer_runtime_platform("24B91016s") == "ios"
    assert infer_runtime_platform("24S118") == "watchos"
    assert infer_runtime_platform("24K150") == "tvos"
    assert infer_runtime_platform("24N120") == "xros"

    assert estimate_runtime_min_free_gb("24S118", size_gb=3.9) < 20.0
    assert estimate_runtime_min_free_gb("24K150", size_gb=3.8) < 20.0
    assert estimate_runtime_min_free_gb("24B91016s", size_gb=8.3) >= 35.0
    assert estimate_runtime_min_free_gb("24N120", size_gb=7.7) >= 33.0

    # Verify watchOS/tvOS fetch succeeds on a 20 GiB free disk while iOS Duo is blocked safely.
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    catalog_json = json.dumps(
        {
            "schema": 1,
            "runtimes": [
                {
                    "version": "27.2",
                    "build": "24S118",
                    "name": "watchOS 27.2 Simulator Runtime",
                    "gb": 3.9,
                    "platform": "watchos",
                    "downloaded": False,
                },
                {
                    "version": "27.2",
                    "build": "24B91016s",
                    "name": "iOS 27.2 Simulator Runtime",
                    "gb": 8.3,
                    "platform": "ios",
                    "downloaded": False,
                },
            ],
        }
    )

    def fake_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if argv[1:4] == ["runtime", "list", "all"]:
            return subprocess.CompletedProcess(argv, 0, catalog_json, "")
        if argv[1:3] == ["runtime", "fetch"]:
            return subprocess.CompletedProcess(argv, 0, str(tmp_path / "runtimes" / argv[3]), "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)
    monkeypatch.setattr(
        "shutil.disk_usage",
        lambda _p: type(
            "U", (), {"total": 100 * 1024**3, "used": 80 * 1024**3, "free": 20 * 1024**3}
        )(),
    )
    client = NativeSimulatorClient(binary_path=exe, env_overrides={"X86SIM_DATA": str(tmp_path)})
    fetched_watch = client.fetch_runtime("24S118")
    assert fetched_watch.name == "24S118"
    with pytest.raises(DiskSpaceError, match="24B91016s"):
        client.fetch_runtime("24B91016s")


def test_native_platform_controls_pairing_delete_duo_and_darling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from simbox.x86sim import (
        parse_x86sim_pairs_json,
        parse_x86sim_runtime_delete_json,
        probe_darling_cli_tools,
    )

    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    valid_png = _minimal_valid_png()

    # Stage V68.usdz and Darling layout in isolated data dir.
    data_dir = tmp_path / "x86sim-data"
    dm_dir = data_dir / "devicemodels"
    dm_dir.mkdir(parents=True)
    (dm_dir / "V68.usdz").write_bytes(b"PK\x03\x04usdz")
    darling_bin = data_dir / "darling-prefix" / "bin" / "darling"
    darling_bin.parent.mkdir(parents=True)
    darling_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    darling_bin.chmod(0o755)
    usr_bin = data_dir / "darling-prefix" / "libexec" / "darling" / "usr" / "bin"
    usr_bin.mkdir(parents=True)
    (usr_bin / "plutil").write_text("", encoding="utf-8")
    (usr_bin / "afconvert").write_text("", encoding="utf-8")

    pairs_json = json.dumps(
        {
            "schema": 1,
            "pairs": [
                {
                    "id": "PAIR-UUID-001",
                    "watch": {"name": "watch4", "udid": "W1", "state": "running"},
                    "phone": {"name": "iphone18", "udid": "P1", "state": "running"},
                    "active": True,
                    "together": True,
                }
            ],
        }
    )
    delete_json = json.dumps(
        {
            "schema": 1,
            "dir": "watchos-27.2-24S118-arm64",
            "label": "watchOS 27.2",
            "build": "24S118",
            "runtime_bytes": 10 * 1024**3,
            "caches_bytes": 2 * 1024**3,
            "devices": [],
            "blocker": None,
        }
    )
    ios_rt_json = json.dumps(
        {
            "schema": 1,
            "runtimes": [
                {
                    "version": "27.2",
                    "build": "24B91016s",
                    "name": "iOS 27.2 Simulator Runtime",
                    "gb": 8.3,
                    "platform": "ios",
                    "downloaded": False,
                }
            ],
        }
    )

    calls: list[list[str]] = []

    def fake_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        args = argv[1:]
        if args == ["device", "models"]:
            return subprocess.CompletedProcess(argv, 0, SAMPLE_MODELS_OUTPUT, "")
        if args[:3] == ["list", "pairs", "--json"]:
            return subprocess.CompletedProcess(argv, 0, pairs_json, "")
        if args[:2] == ["pair", "watch4"]:
            return subprocess.CompletedProcess(argv, 0, "PAIR-UUID-001\n", "")
        if args[:2] == ["runtime", "url"]:
            return subprocess.CompletedProcess(
                argv, 0, "https://updates.cdn-apple.com/duo.aar\n", ""
            )
        if args[:3] == ["runtime", "list", "ios"]:
            return subprocess.CompletedProcess(argv, 0, ios_rt_json, "")
        if args[:2] == ["runtime", "delete"]:
            return subprocess.CompletedProcess(argv, 0, delete_json, "")
        if args[:3] == ["--phone", "duo", "screenshot"]:
            Path(args[3]).write_bytes(valid_png)
            return subprocess.CompletedProcess(argv, 0, "", "")
        if args[:3] == ["--phone", "ipad13", "snapshot"]:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps({"elements": [{"ref": "@e1"}]}), ""
            )
        if args[:2] == ["dev", "status"]:
            return subprocess.CompletedProcess(argv, 1, "ok Swift 6.4.3\nmissing xtool\n", "")
        return subprocess.CompletedProcess(argv, 0, "ok\n", "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)
    monkeypatch.setattr(
        "shutil.disk_usage",
        lambda _p: type(
            "U", (), {"total": 100 * 1024**3, "used": 76 * 1024**3, "free": 24 * 1024**3}
        )(),
    )

    client = NativeSimulatorClient(
        binary_path=exe,
        env_overrides={"X86SIM_DATA": str(data_dir), "X86SIM_DEVICEMODELS": str(dm_dir)},
    )

    # list_models filters iPadOS cleanly
    ipads = client.list_models(platform_filter="ipados")
    assert len(ipads) == 1 and ipads[0].identifier == "iPad17,4"

    # iPadOS / visionOS pointer, trackpad, rotate, orientation
    assert client.pointer("ipad13", "move", dx=10, dy=-5)["action"] == "move"
    assert client.pointer("ipad13", "at", nx=0.5, ny=0.5)["action"] == "at"
    assert client.pointer("ipad13", "click")["action"] == "click"
    assert client.pointer("ipad13", "down")["action"] == "down"
    assert client.pointer("ipad13", "scroll", dx=0, dy=-120)["action"] == "scroll"
    assert client.pointer("ipad13", "remove")["action"] == "remove"
    with pytest.raises(IphoneBridgeError):
        client.pointer("ipad13", "at", nx=1.5, ny=0.5)
    with pytest.raises(IphoneBridgeError):
        client.pointer("ipad13", "move", dx=True, dy=1.0)  # type: ignore[arg-type]

    assert client.trackpad("ipad13", True)["trackpad"] == "on"
    assert client.rotate("ipad13", "left")["direction"] == "left"
    assert client.orientation("ipad13", "landscapeLeft")["orientation"] == "landscapeLeft"
    with pytest.raises(IphoneBridgeError):
        client.orientation("ipad13", "upsideSideways")

    # watchOS pairing + Digital Crown + gestures
    assert client.pair_devices("watch4", "iphone18")["pair_id"] == "PAIR-UUID-001"
    pairs = client.list_pairs()
    assert len(pairs) == 1 and pairs[0].watch_name == "watch4"
    assert client.activate_pair("PAIR-UUID-001")["active"] is True
    assert client.set_pair_together("PAIR-UUID-001", False)["together"] is False
    assert client.unpair_devices("PAIR-UUID-001")["unpaired"] is True
    assert client.crown("watch4", 3.5, steps=5)["steps"] == 5
    assert client.gesture("watch4", "doubletap")["gesture"] == "doubletap"
    with pytest.raises(IphoneBridgeError):
        client.gesture("watch4", "shakefist")

    # tvOS Siri Remote & universal buttons + biometrics + fidelity + agent controls
    assert client.button("tv4k", "menu", ms=120)["button"] == "menu"
    assert client.button("tv4k", "select")["button"] == "select"
    with pytest.raises(IphoneBridgeError):
        client.button("tv4k", "invalidbtn")

    snap = client.snapshot("ipad13", diff=True, ocr=True)
    assert snap["snapshot"]["elements"][0]["ref"] == "@e1"
    assert client.tap("ipad13", "@e1", long_press_ms=600)["long_press_ms"] == 600
    assert client.tap("ipad13", x=100, y=200)["x"] == 100
    with pytest.raises(IphoneBridgeError):
        client.tap("ipad13", "@e1", x=100, y=200)
    assert client.type_text("ipad13", "hello", into="@e1", clear=True, submit=True)["length"] == 5
    with pytest.raises(IphoneBridgeError):
        client.type_text("ipad13", "--inject")
    assert client.swipe("ipad13", direction="up")["direction"] == "up"
    assert client.swipe("ipad13", x1=10, y1=20, x2=30, y2=40, ms=250)["ms"] == 250
    with pytest.raises(IphoneBridgeError):
        client.swipe("ipad13", direction="up", x1=1, y1=2, x2=3, y2=4)
    assert client.biometric("vision", "match", kind="optic")["kind"] == "optic"
    assert client.fidelity("iphone18", "fast")["mode"] == "fast"

    # Viewer & Hub
    assert client.open_hub("versions")["target"] == "versions"
    assert client.serve("start", listen="127.0.0.1:7380", ttl="2h")["action"] == "start"
    assert client.serve("status")["action"] == "status"
    assert client.serve("link", phone="iphone18", control=True, ttl="1h")["action"] == "link"
    assert client.serve("stop")["action"] == "stop"
    with pytest.raises(IphoneBridgeError):
        client.serve("start", ttl="forever")

    # Runtime delete guard & parsing
    with pytest.raises(IphoneBridgeError, match="without --yes"):
        client.delete_runtime("24S118")
    del_dry = client.delete_runtime("24S118", delete_all=True, dry_run=True)
    assert del_dry.dry_run is True and del_dry.deleted is False
    del_yes = client.delete_runtime("24S118", delete_all=True, stop=True, yes=True)
    assert del_yes.deleted is True and del_yes.runtime_bytes == 10 * 1024**3

    # Duo readiness & dual-posture screenshot
    duo = client.duo_readiness()
    assert duo.v68_usdz_present is True
    assert duo.runtime_installed is False
    assert duo.has_disk_headroom is False
    assert duo.runtime_url == "https://updates.cdn-apple.com/duo.aar"

    dual_shots = client.screenshot_dual("duo", tmp_path / "duo.png", settle_seconds=0.0)
    assert len(dual_shots["captures"]) == 2
    assert (tmp_path / "duo-folded.png").read_bytes() == valid_png
    assert (tmp_path / "duo-unfolded.png").read_bytes() == valid_png

    # Darling & dev-status probe
    darling_rep = client.dev_status()
    assert darling_rep.available is True
    assert darling_rep.swift_ready is True
    assert darling_rep.xtool_ready is False
    assert "plutil" in darling_rep.sample_tools
    assert (
        probe_darling_cli_tools(env_overrides={"X86SIM_DATA": str(tmp_path / "none")}).available
        is False
    )

    # Assert exact x86sim CLI argv shapes were emitted
    call_args = [c[1:] for c in calls]
    assert ["--phone", "ipad13", "pointer", "move", "10", "-5"] in call_args
    assert ["--phone", "ipad13", "pointer", "click"] in call_args
    assert ["--phone", "ipad13", "pointer", "button", "down"] in call_args
    assert ["--phone", "ipad13", "pointer", "scroll", "0", "-120"] in call_args
    assert ["--phone", "ipad13", "long-press", "@e1", "--ms", "600"] in call_args
    assert ["serve", "--bg", "--listen", "127.0.0.1:7380", "--ttl", "2h"] in call_args
    assert ["runtime", "delete", "24S118", "--all", "--stop", "--yes", "--json"] in call_args

    # Direct parser schema rejection checks
    with pytest.raises(HostCheckError):
        parse_x86sim_pairs_json("{}")
    with pytest.raises(HostCheckError):
        parse_x86sim_runtime_delete_json("{}")


def test_cli_native_extended_commands_and_setup_from_vm_bugfix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from simbox.cli import main

    # Presets CLI works without x86sim installed
    assert main(["native", "presets", "--platform", "watchos", "--json"]) == 0
    presets_out = json.loads(capsys.readouterr().out)
    assert any(p["alias"] == "watch-ultra-4" for p in presets_out)

    # Create requires exactly one of --model or --preset
    assert main(["native", "create", "dev1", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert (
        main(["native", "create", "dev1", "--model", "iPhone 18 Pro", "--preset", "duo", "--json"])
        == 1
    )
    assert json.loads(capsys.readouterr().out)["ok"] is False

    # Verify setup-xcode --from-vm builds SshConfig cleanly (regression for _build_ssh_config args)
    captured_ssh: dict[str, object] = {}

    def fake_from_vm(ssh_client: object, **_kw: object) -> dict[str, object]:
        captured_ssh["cfg"] = getattr(ssh_client, "config", None)
        return {
            "source": "vm:/Applications/Xcode.app",
            "applesim_output": "ok",
            "models_extracted": [],
        }

    monkeypatch.setattr("simbox.cli.setup_x86sim_xcode_parts_from_vm", fake_from_vm)
    assert (
        main(
            [
                "native",
                "setup-xcode",
                "--from-vm",
                "macos27",
                "--user",
                "simbox",
                "--port",
                "2222",
                "--json",
            ]
        )
        == 0
    )
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert captured_ssh["cfg"] is not None
    assert getattr(captured_ssh["cfg"], "port", None) == 2222

    # Verify profiles presets CLI
    assert main(["profiles", "presets", "--json"]) == 0
    mac_presets = json.loads(capsys.readouterr().out)
    assert any(p["name"] == "macbook-pro-14" and p["resolution"] == "1512x982" for p in mac_presets)


def test_native_preset_strict_validation_aliases_half_posture_and_huge_ints(
    tmp_path: Path,
) -> None:
    from simbox.native.models import validate_int_range_native, validate_non_neg_int
    from simbox.x86sim import resolve_native_device_preset

    # Friendly aliases resolve cleanly
    assert resolve_native_device_preset("apple-watch-ultra-4") is not None
    assert resolve_native_device_preset("apple-watch-ultra-4").alias == "watch-ultra-4"  # type: ignore[union-attr]
    assert resolve_native_device_preset("apple-vision-pro") is not None
    assert resolve_native_device_preset("apple-vision-pro").alias == "vision-pro"  # type: ignore[union-attr]
    assert resolve_native_device_preset("ipad-pro-13-m5") is not None
    assert resolve_native_device_preset("ipad-pro-13-m5").alias == "ipad-pro-13"  # type: ignore[union-attr]

    # Strict preset rejection (prevents passing bad preset slugs directly to x86sim --model)
    fake_bin = tmp_path / "x86sim"
    fake_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    client = NativeSimulatorClient(binary_path=fake_bin)
    with pytest.raises(IphoneBridgeError, match="Unknown native simulator preset"):
        client.create_device("baddev", "not-a-real-preset", strict_preset=True)

    # Huge-int safety (must not hit CPython's 4300-digit int-to-str limit)
    huge = 10**5000
    with pytest.raises(HostCheckError, match="bits"):
        validate_non_neg_int(-huge, label="ms")
    with pytest.raises(HostCheckError, match="bits"):
        validate_non_neg_int(huge, label="ms", max_value=100)
    with pytest.raises(IphoneBridgeError, match="bits"):
        validate_int_range_native(-huge, label="steps", minimum=1, maximum=1000)
    with pytest.raises(IphoneBridgeError, match="bits"):
        validate_int_range_native(huge, label="steps", minimum=1, maximum=1000)

    # Half posture maps to 90 degrees
    fold_res = client.fold("duo", posture="half")
    assert fold_res["angle"] == 90.0
    assert fold_res["posture"] == "half"


def test_review_r1_runtime_delete_freed_bytes_dev_status_dual_rollback_and_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from simbox.x86sim import parse_x86sim_runtime_delete_json, probe_darling_cli_tools

    # 1. Real x86sim rtdelete::Deleted JSON (`freed_bytes`, `all`) and blocked exit-1 handling
    deleted_json = json.dumps(
        {
            "schema": 1,
            "dir": "watchos-27.2-24S118-arm64",
            "label": "watchOS 27.2",
            "all": True,
            "freed_bytes": 12 * 1024**3,
        }
    )
    parsed_del = parse_x86sim_runtime_delete_json(deleted_json, build_fallback="24S118")
    assert parsed_del.deleted is True
    assert parsed_del.freed_bytes == 12 * 1024**3
    assert parsed_del.to_dict()["total_reclaimable_gb"] == 12.0

    # 2. probe_darling_cli_tools must not false-positive Swift from `ok Swift Build` / `Swift lldb`
    dev_out = (
        "missing Swift\n"
        "ok      Swift Build   1.0\n"
        "ok      Swift lldb    1.0\n"
        "ok      System packages\n"
        "missing Apple's xcresulttool\n"
    )
    rep_false = probe_darling_cli_tools(
        env_overrides={"X86SIM_DATA": str(tmp_path / "none")},
        dev_status_output=dev_out,
    )
    assert rep_false.swift_ready is False
    assert rep_false.xcresulttool_ready is False

    rep_true = probe_darling_cli_tools(
        env_overrides={"X86SIM_DATA": str(tmp_path / "none")},
        dev_status_output="ok      Swift         6.2\nok      Apple's xcresulttool  installed\n",
    )
    assert rep_true.swift_ready is True
    assert rep_true.xcresulttool_ready is True

    # 3. Blocked exit-1 JSON returns structured result; non-JSON exit-1 raises SubprocessError
    fake_bin = tmp_path / "x86sim"
    fake_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    client = NativeSimulatorClient(
        binary_path=fake_bin, env_overrides={"X86SIM_DATA": str(tmp_path)}
    )

    blocked_json = json.dumps(
        {
            "schema": 1,
            "build": "24S118",
            "dir": "watchos-27.2-24S118-arm64",
            "label": "watchOS 27.2",
            "runtime_bytes": 4 * 1024**3,
            "caches_bytes": 0,
            "devices": [{"name": "watchu4", "state": "running"}],
            "blocker": "watchu4 is running",
        }
    )
    monkeypatch.setattr(
        client,
        "_run",
        lambda args, **_kw: subprocess.CompletedProcess(
            ["x86sim", *args], 1, stdout=blocked_json, stderr=""
        ),
    )
    blocked = client.delete_runtime("24S118", yes=True)
    assert blocked.deleted is False and blocked.blocker == "watchu4 is running"

    monkeypatch.setattr(
        client,
        "_run",
        lambda args, **_kw: subprocess.CompletedProcess(
            ["x86sim", *args], 1, stdout="", stderr="runtime not found"
        ),
    )
    with pytest.raises(SubprocessError, match="runtime not found"):
        client.delete_runtime("24S118", yes=True)

    # 4. Conflicting flag & timeout validation guards
    with pytest.raises(IphoneBridgeError, match="--dry-run"):
        client.delete_runtime("24S118", dry_run=True, yes=True)
    with pytest.raises(HostCheckError, match="too large"):
        client.fetch_runtime("24S118", timeout=10**5000)
    with pytest.raises(IphoneBridgeError, match="does not accept"):
        client.pointer("ipad13", "click", dx=1.0, dy=2.0)
    with pytest.raises(IphoneBridgeError, match="does not accept"):
        client.pointer("ipad13", "at", nx=0.5, ny=0.5, dx=1.0)
    with pytest.raises(IphoneBridgeError, match="--ms"):
        client.swipe("ipad13", direction="up", ms=200)
    with pytest.raises(IphoneBridgeError, match="--compact"):
        client.snapshot("ipad13", as_json=False, compact=True)
    with pytest.raises(IphoneBridgeError, match="serve status"):
        client.serve("status", listen="127.0.0.1:7380")
    with pytest.raises(IphoneBridgeError, match="--control"):
        client.serve("start", control=True)

    # 5. serve start --foreground runs without 45s timeout and handles KeyboardInterrupt cleanly
    def fake_fg_interrupt(*_a: object, **_kw: object) -> subprocess.CompletedProcess[str]:
        raise KeyboardInterrupt()

    monkeypatch.setattr("subprocess.run", fake_fg_interrupt)
    fg_res = client.serve("start", background=False)
    assert fg_res["foreground"] is True and fg_res["interrupted"] is True

    # 6. screenshot_dual preserves pre-existing folded file when unfolded capture fails
    existing_folded = tmp_path / "duo-folded.png"
    existing_folded.write_bytes(b"ORIGINAL_FOLDED")
    valid_png = _minimal_valid_png()

    shot_count = 0

    def fake_dual_run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        nonlocal shot_count
        if "screenshot" in args:
            shot_count += 1
            if shot_count == 1:
                Path(args[-1]).write_bytes(valid_png)
                return subprocess.CompletedProcess(["x86sim", *args], 0, "", "")
            raise SubprocessError("unfolded failed", cmd=["x86sim", *args], returncode=1)
        return subprocess.CompletedProcess(["x86sim", *args], 0, "", "")

    monkeypatch.setattr(client, "_run", fake_dual_run)
    with pytest.raises(SubprocessError, match="unfolded failed"):
        client.screenshot_dual("duo", tmp_path / "duo.png", settle_seconds=0.0)
    assert existing_folded.read_bytes() == b"ORIGINAL_FOLDED"
    assert not (tmp_path / "duo-unfolded.png").exists()
    assert not list(tmp_path.glob(".simbox-*"))

    # Symlink target rejected upfront before any fold() runs
    fold_called = False

    def fail_if_called(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        nonlocal fold_called
        fold_called = True
        return subprocess.CompletedProcess(["x86sim", *args], 0, "", "")

    monkeypatch.setattr(client, "_run", fail_if_called)
    (tmp_path / "sym-unfolded.png").symlink_to(existing_folded)
    with pytest.raises(IphoneBridgeError, match="symlink or directory"):
        client.screenshot_dual("duo", tmp_path / "sym.png", settle_seconds=0.0)
    assert fold_called is False


def test_review_r2_dual_commit_rollback_backup_preservation_and_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno
    import os
    import signal

    from simbox.x86sim import estimate_runtime_min_free_gb, list_native_device_presets

    fake_bin = tmp_path / "x86sim"
    fake_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    client = NativeSimulatorClient(
        binary_path=fake_bin, env_overrides={"X86SIM_DATA": str(tmp_path)}
    )
    valid_png = _minimal_valid_png()

    def _ok_dual_run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if "screenshot" in args:
            Path(args[-1]).write_bytes(valid_png)
        return subprocess.CompletedProcess(["x86sim", *args], 0, "", "")

    monkeypatch.setattr(client, "_run", _ok_dual_run)

    # 1a. Second os.replace fails: pre-existing folded file is restored & backups cleaned up
    dir_a = tmp_path / "case_a"
    dir_a.mkdir()
    folded_a = dir_a / "shot-folded.png"
    folded_a.write_bytes(b"ORIG_FOLDED_A")
    real_replace = os.replace
    replace_calls = 0

    def fail_second_replace(src: str, dst: str, **kwargs: object) -> None:
        nonlocal replace_calls
        replace_calls += 1
        if replace_calls == 2:
            raise OSError(errno.EIO, "simulated disk error on second file")
        real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("os.replace", fail_second_replace)
    with pytest.raises(IphoneBridgeError, match="simulated disk error"):
        client.screenshot_dual("duo", dir_a / "shot.png", settle_seconds=0.0)
    assert folded_a.read_bytes() == b"ORIG_FOLDED_A"
    assert not (dir_a / "shot-unfolded.png").exists()
    assert not list(dir_a.glob(".simbox-*"))

    # 1b. Second os.replace fails: newly created folded file (no backup) is unlinked cleanly
    dir_b = tmp_path / "case_b"
    dir_b.mkdir()
    replace_calls = 0
    with pytest.raises(IphoneBridgeError, match="simulated disk error"):
        client.screenshot_dual("duo", dir_b / "shot.png", settle_seconds=0.0)
    assert not (dir_b / "shot-folded.png").exists()
    assert not (dir_b / "shot-unfolded.png").exists()
    assert not list(dir_b.glob(".simbox-*"))

    # 1c. Restore os.replace also raises OSError: backup is preserved on disk & path reported
    dir_c = tmp_path / "case_c"
    dir_c.mkdir()
    folded_c = dir_c / "shot-folded.png"
    folded_c.write_bytes(b"ORIG_FOLDED_C")
    replace_calls = 0

    def fail_second_and_restore(src: str, dst: str, **kwargs: object) -> None:
        nonlocal replace_calls
        replace_calls += 1
        if replace_calls == 2:
            raise OSError(errno.EIO, "commit failed")
        if replace_calls == 3:
            raise OSError(errno.EROFS, "restore failed")
        real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("os.replace", fail_second_and_restore)
    with pytest.raises(IphoneBridgeError, match=r"backup preserved at .*\.simbox-bak-"):
        client.screenshot_dual("duo", dir_c / "shot.png", settle_seconds=0.0)
    preserved = list(dir_c.glob(".simbox-bak-*.png"))
    assert len(preserved) == 1
    assert preserved[0].read_bytes() == b"ORIG_FOLDED_C"
    monkeypatch.setattr("os.replace", real_replace)

    # 2a. Partial temp file written before _run fails is still unlinked in finally
    dir_d = tmp_path / "case_d"
    dir_d.mkdir()

    def partial_then_fail(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if "screenshot" in args:
            Path(args[-1]).write_bytes(b"PARTIAL_BYTES")
            raise SubprocessError("crash after partial write", cmd=args, returncode=1)
        return subprocess.CompletedProcess(["x86sim", *args], 0, "", "")

    monkeypatch.setattr(client, "_run", partial_then_fail)
    with pytest.raises(SubprocessError, match="crash after partial write"):
        client.screenshot_dual("duo", dir_d / "shot.png", settle_seconds=0.0)
    assert not list(dir_d.glob(".simbox-*"))

    # 2b. Invalid PNG surfaces validate_png_file_with_identity's "reason"
    def bad_png_run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if "screenshot" in args:
            Path(args[-1]).write_bytes(b"NOT_A_PNG_AT_ALL")
        return subprocess.CompletedProcess(["x86sim", *args], 0, "", "")

    monkeypatch.setattr(client, "_run", bad_png_run)
    with pytest.raises(IphoneBridgeError, match="file_too_small"):
        client.screenshot_dual("duo", dir_d / "bad.png", settle_seconds=0.0)
    assert not list(dir_d.glob(".simbox-*"))

    # 2c. _open_dir_fd_no_follow OSError translated to IphoneBridgeError
    monkeypatch.setattr(
        "simbox.native.client._open_dir_fd_no_follow",
        lambda _p: (_ for _ in ()).throw(OSError(errno.ELOOP, "symlink loop")),
    )
    with pytest.raises(IphoneBridgeError, match="Failed to prepare screenshot directory"):
        client.screenshot_dual("duo", dir_d / "eloop.png", settle_seconds=0.0)

    # 3. serve start --foreground accepts direct POSIX -SIGINT exit code
    monkeypatch.setattr(
        "subprocess.run",
        lambda argv, **_kw: subprocess.CompletedProcess(argv, -int(signal.SIGINT)),
    )
    sig_res = client.serve("start", background=False)
    assert sig_res["foreground"] is True
    assert sig_res["interrupted"] is True
    assert sig_res["returncode"] == -int(signal.SIGINT)

    # 4. Programmatic non-string guards raise structured errors instead of AttributeError
    with pytest.raises(HostCheckError, match="Invalid preset platform"):
        list_native_device_presets(123)  # type: ignore[arg-type]
    with pytest.raises(HostCheckError, match="Invalid platform name"):
        estimate_runtime_min_free_gb("24S118", platform_name=123)  # type: ignore[arg-type]
    with pytest.raises(IphoneBridgeError, match="Unsupported foldable posture"):
        client.fold("duo", posture=123)  # type: ignore[arg-type]

    # 5. Catalog-unavailable fetch uses conservative disk guard (14 GiB blocked, 20 GiB ok)
    monkeypatch.setattr(
        client,
        "list_runtimes",
        lambda *_a, **_kw: (_ for _ in ()).throw(HostCheckError("catalog timeout")),
    )
    usage_14 = type("U", (), {"free": 14 * 1024**3, "total": 100 * 1024**3, "used": 86 * 1024**3})()
    monkeypatch.setattr("shutil.disk_usage", lambda _p: usage_14)
    with pytest.raises(DiskSpaceError, match=r"18\.0 GiB peak"):
        client.fetch_runtime("24S118")

    # 6. type_text redacts typed secret from SubprocessError message, cmd, and stderr
    secret = "SuperSecretP@ssw0rd!"
    monkeypatch.setattr(
        client,
        "_run",
        lambda args, **_kw: (_ for _ in ()).throw(
            SubprocessError(
                f"x86sim failed with {secret}",
                cmd=["x86sim", *args],
                returncode=1,
                stderr=f"echoed {secret}",
            )
        ),
    )
    with pytest.raises(SubprocessError) as exc_info:
        client.type_text("iphone18", secret)
    assert secret not in str(exc_info.value)
    assert secret not in (exc_info.value.stderr or "")
    assert all(secret not in tok for tok in (exc_info.value.cmd or []))
    assert "<redacted>" in (exc_info.value.cmd or [])


def test_review_r3_dual_rollback_unlink_and_lstat_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno
    import os

    fake_bin = tmp_path / "x86sim"
    fake_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    client = NativeSimulatorClient(
        binary_path=fake_bin, env_overrides={"X86SIM_DATA": str(tmp_path)}
    )
    valid_png = _minimal_valid_png()

    def _ok_dual_run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if "screenshot" in args:
            Path(args[-1]).write_bytes(valid_png)
        return subprocess.CompletedProcess(["x86sim", *args], 0, "", "")

    monkeypatch.setattr(client, "_run", _ok_dual_run)
    real_replace = os.replace
    real_unlink = os.unlink
    real_lstat = os.lstat

    # 1. Rollback unlink OSError on newly created destination is surfaced
    dir_e = tmp_path / "case_e"
    dir_e.mkdir()
    replace_calls = 0

    def fail_second_only(src: str, dst: str, **kwargs: object) -> None:
        nonlocal replace_calls
        replace_calls += 1
        if replace_calls == 2:
            raise OSError(errno.EIO, "second commit failed")
        real_replace(src, dst, **kwargs)  # type: ignore[arg-type]

    def fail_dest_unlink(path: object, **kwargs: object) -> None:
        if path == "shot-folded.png":
            raise OSError(errno.EPERM, "unlink denied")
        real_unlink(path, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr("os.replace", fail_second_only)
        mp.setattr("os.unlink", fail_dest_unlink)
        with pytest.raises(
            IphoneBridgeError, match=r"failed to remove newly created .*shot-folded\.png"
        ):
            client.screenshot_dual("duo", dir_e / "shot.png", settle_seconds=0.0)

    # 2. Rollback lstat OSError on newly created destination (no backup) is surfaced
    dir_f = tmp_path / "case_f"
    dir_f.mkdir()
    replace_calls = 0
    lstat_folded_calls = 0

    def fail_rollback_lstat(path: object, **kwargs: object) -> os.stat_result:
        nonlocal lstat_folded_calls
        if path == "shot-folded.png":
            lstat_folded_calls += 1
            # 1st call is upfront check; 2nd call is during rollback
            if lstat_folded_calls >= 2:
                raise OSError(errno.EACCES, "stat denied")
        return real_lstat(path, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr("os.replace", fail_second_only)
        mp.setattr("os.lstat", fail_rollback_lstat)
        with pytest.raises(
            IphoneBridgeError, match=r"could not inspect newly created .*shot-folded\.png"
        ):
            client.screenshot_dual("duo", dir_f / "shot.png", settle_seconds=0.0)


def test_start_device_settles_transient_starting_state_after_wait_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    client = NativeSimulatorClient(binary_path=exe)

    run_calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        run_calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

    list_states = iter(["starting", "starting", "running"])

    def fake_list_devices() -> list[X86SimDevice]:
        state = next(list_states, "running")
        return [
            X86SimDevice(
                id="dev-1",
                name="iphone18",
                model="iPhone 18 Pro",
                os_version="27.2",
                installed=True,
                state=state,
                home=True,
                responsive=True,
                hung=False,
                memory_mb=512.0,
                gpu_memory_mb=64.0,
                cpu_pct=1.0,
                processes=12,
                uptime_ms=1000,
                path=str(tmp_path / "iphone18"),
            )
        ]

    clock = [100.0]

    def fake_monotonic() -> float:
        return clock[0]

    def fake_sleep(seconds: float) -> None:
        clock[0] += max(0.0, float(seconds))

    monkeypatch.setattr(client, "_run", fake_run)
    monkeypatch.setattr(client, "list_devices", fake_list_devices)
    monkeypatch.setattr("simbox.native.client.time.monotonic", fake_monotonic)
    monkeypatch.setattr("simbox.native.client.time.sleep", fake_sleep)

    boot = client.start_device("iphone18", wait_home=True, home_timeout=5.0)
    assert boot.reached_home is True
    assert boot.state == "running"
    assert len(run_calls) == 2

    # If a follow-up settle list_devices() raises SimboxError, preserve the last observed state
    # (never fabricate "running"), and propagate bounded timeout into timeout-aware list_devices().
    observed_timeouts: list[float] = []
    calls = 0

    def failing_retry_list(*, timeout: float = 30.0) -> list[X86SimDevice]:
        nonlocal calls
        observed_timeouts.append(timeout)
        calls += 1
        if calls == 1:
            return [
                X86SimDevice(
                    id="dev-1",
                    name="iphone18",
                    model="iPhone 18 Pro",
                    os_version="27.2",
                    installed=True,
                    state="starting",
                    home=True,
                    responsive=True,
                    hung=False,
                    memory_mb=512.0,
                    gpu_memory_mb=64.0,
                    cpu_pct=1.0,
                    processes=12,
                    uptime_ms=1000,
                    path=str(tmp_path / "iphone18"),
                )
            ]
        raise IphoneBridgeError("transient list_devices failure")

    monkeypatch.setattr(client, "list_devices", failing_retry_list)
    boot_preserved = client.start_device("iphone18", wait_home=True, home_timeout=5.0)
    assert boot_preserved.state == "starting"
    assert len(observed_timeouts) == 2
    assert all(0.0 < t <= 5.0 for t in observed_timeouts)


def test_start_device_bounded_settle_fail_closed_and_slow_restart_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Stage 2 #66-2 + settle fail-closed regressions:
    1. Slow real-host x86sim back-to-back restart where ``wait home`` returns early while
       ``device list --json`` (~2.1s/poll) reports ``starting/home=False`` for +21s settles cleanly
       to ``running/home=True`` within the bounded post-wait budget.
    2. Initial timeout, missing target, ``starting -> missing``, ``starting -> timeout``,
       ``running/home=False``, ``running/hung=True``, and terminal ``off`` NEVER fabricate
       ``running`` / ready in ``NativeSimulatorClient`` or ``LinuxX86SimDriver.boot_device()``.
    3. ``wait_home=False`` still returns immediately without calling ``list_devices``.
    """
    from typing import Any

    from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver

    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o700)
    paths = SimboxPaths(home=tmp_path / "home")

    folder = tmp_path / "device-a64-iphone18"
    folder.mkdir()
    (folder / "data").mkdir()
    (folder / "sim.env").write_text(
        "SIMULATOR_UDID=11111111-aaaa-4bbb-8ccc-111111111111\n", encoding="utf-8"
    )

    def _run_driver_case(
        steps: list[str],
        *,
        wait_elapsed: float = 0.0,
        home_timeout: float = 180.0,
    ) -> tuple[Any, list[tuple[str, float]]]:
        clock = [100.0]

        def _advance(sec: float) -> None:
            clock[0] += max(0.0, float(sec))

        monkeypatch.setattr("simbox.native.client.time.monotonic", lambda: clock[0])
        monkeypatch.setattr("simbox.native.client.time.sleep", _advance)
        target = "iphone18" if home_timeout != 180.0 else str(folder)
        # The driver independently verifies the final inventory after native settle.
        sequence = ["off", *steps] if home_timeout == 180.0 else list(steps)
        if steps[-1] == "ready":
            sequence.append("ready")
        seq = iter(sequence)
        polls: list[tuple[str, float]] = []

        def _fake_run_bounded(
            argv: list[str], *, timeout: float = 30.0, **_kw: object
        ) -> subprocess.CompletedProcess[str]:
            args = list(argv[1:])
            if args == ["device", "list", "--json"]:
                step = next(seq, "missing")
                polls.append((step, round(timeout, 2)))
                if step == "timeout":
                    _advance(timeout)
                    raise subprocess.TimeoutExpired(argv, timeout)
                if step in {"starting", "running_no_home", "running_hung"}:
                    _advance(min(2.1, timeout))
                if step == "missing":
                    rows: list[dict[str, object]] = []
                elif step == "ready":
                    rows = [
                        {
                            "name": "iphone18",
                            "id": folder.name,
                            "path": str(folder),
                            "installed": True,
                            "state": "running",
                            "home": True,
                            "hung": False,
                        }
                    ]
                elif step == "running_no_home":
                    rows = [
                        {
                            "name": "iphone18",
                            "id": folder.name,
                            "path": str(folder),
                            "installed": True,
                            "state": "running",
                            "home": False,
                            "hung": False,
                        }
                    ]
                elif step == "running_hung":
                    rows = [
                        {
                            "name": "iphone18",
                            "id": folder.name,
                            "path": str(folder),
                            "installed": True,
                            "state": "running",
                            "home": True,
                            "hung": True,
                        }
                    ]
                else:
                    rows = [
                        {
                            "name": "iphone18",
                            "id": folder.name,
                            "path": str(folder),
                            "installed": True,
                            "state": step,
                            "home": False,
                            "hung": False,
                        }
                    ]
                return subprocess.CompletedProcess(
                    argv, 0, json.dumps({"schema": 1, "phones": rows}), ""
                )
            if args[:4] == ["--phone", target, "wait", "home"]:
                _advance(wait_elapsed)
                return subprocess.CompletedProcess(argv, 0, "ok\n", "")
            if args == ["start", target]:
                return subprocess.CompletedProcess(argv, 0, "ok\n", "")
            raise AssertionError(f"Unexpected argv: {argv}")

        monkeypatch.setattr("simbox.native.models.run_bounded", _fake_run_bounded)
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
        native = NativeSimulatorClient(binary_path=exe, paths=paths)
        if home_timeout != 180.0:
            return native.start_device("iphone18", wait_home=True, home_timeout=home_timeout), polls
        return LinuxX86SimDriver(paths=paths, client=native).boot_device("iphone18"), polls

    # 1. Slow real-host restart (+21s of starting/home=False across 10 x 2.1s polls -> ready).
    slow_res, slow_polls = _run_driver_case(["starting"] * 10 + ["ready"], wait_elapsed=13.5)
    assert slow_res.ok is True
    assert slow_res.data["boot"]["state"] == "running"
    assert slow_res.data["boot"]["reached_home"] is True
    assert [s for s, _t in slow_polls] == ["off", *(["starting"] * 10), "ready", "ready"]

    # 2. Positive transition from running/home=False -> running/home=True.
    no_home_then_ready, nh_polls = _run_driver_case(["running_no_home", "ready"])
    assert no_home_then_ready.ok is True
    assert [s for s, _t in nh_polls] == ["off", "running_no_home", "ready", "ready"]

    # 3. Fail-closed cases: none may report ok=True or fabricate state="running"!
    for fail_steps, expected_state in (
        (["timeout"], "unknown"),
        (["missing"], "unknown"),
        (["starting", "timeout"], "starting"),
        (["starting", "missing"], "starting"),
        (["off"], "off"),
        (["running_no_home", "timeout"], "running"),
        (["running_hung", "timeout"], "running"),
    ):
        res, seen_polls = _run_driver_case(fail_steps)
        assert res.ok is False, (fail_steps, res.detail, res.data)
        assert res.data["boot"]["state"] == expected_state, (fail_steps, res.data)
        assert res.data["boot"]["reached_home"] is False
        assert [s for s, _t in seen_polls] == ["off", *fail_steps]

    # 4. Huge home_timeout still caps post-wait settle strictly at 60s and query_timeout at 30s.
    capped_boot, capped_polls = _run_driver_case(["starting"] * 40, home_timeout=86_400.0)
    assert capped_boot.state == "starting"
    assert capped_boot.reached_home is False
    assert all(0.0 < t <= 30.0 for _s, t in capped_polls)
    assert capped_boot.elapsed_seconds == pytest.approx(60.0, abs=0.001)

    # 5. wait_home=False keeps existing immediate return with zero list_devices calls.
    no_wait_calls: list[list[str]] = []
    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda argv, **_kw: (
            no_wait_calls.append(list(argv[1:])) or subprocess.CompletedProcess(argv, 0, "ok\n", "")
        ),
    )
    nw_boot = NativeSimulatorClient(binary_path=exe, paths=paths).start_device(
        "iphone18", wait_home=False
    )
    assert nw_boot.reached_home is False
    assert nw_boot.state == "running"
    assert no_wait_calls == [["start", "iphone18"]]


@pytest.mark.parametrize(
    ("state", "home", "no_wait", "ok"),
    [
        ("unknown", False, False, False),
        ("off", True, False, False),
        ("starting", True, False, False),
        ("running", False, False, False),
        ("running", True, False, True),
        ("Booted", True, False, True),
        ("running", False, True, True),
    ],
)
def test_native_boot_reports_readiness(
    state: str, home: bool, no_wait: bool, ok: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    from unittest.mock import patch

    from simbox.cli import main

    result = NativeBootResult("phone", 2.0, home, state)
    args = ["native", "boot", "phone", "--json"]
    if no_wait:
        args.append("--no-wait-home")
    with patch.object(NativeSimulatorClient, "start_device", return_value=result):
        code = main(args)
    payload = json.loads(capsys.readouterr().out)
    assert (code == 0) is ok
    assert payload["ok"] is ok
    if ok:
        assert payload["state"] == state and payload["reached_home"] is home
    else:
        assert payload["type"] == "IphoneBridgeError"
        assert state in payload["error"]
        assert "simbox native devices" in payload["hint"]


def test_x86sim_device_path_validation_and_sim_env_udid_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Validate x86sim v0.12.6 folder-ID path checks, sim.env UDID parsing, and symlink guards."""
    from simbox.native import (
        read_x86sim_device_udid_from_path,
        resolve_x86sim_device_uuid,
        validate_x86sim_device_path,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

    alpha = tmp_path / "device-a64-alpha"
    alpha.mkdir()
    (alpha / "data").mkdir()
    (alpha / "sim.env").write_text(
        f"# x86sim env\nexport SIMULATOR_UDID='{udid_a.upper()}'\n",
        encoding="utf-8",
    )
    assert validate_x86sim_device_path(str(alpha), expected_id="device-a64-alpha") == alpha
    assert validate_x86sim_device_path(str(alpha), expected_id="device-a64-other") is None
    assert read_x86sim_device_udid_from_path(str(alpha), expected_id="device-a64-alpha") == udid_a

    dev = X86SimDevice(
        id="device-a64-alpha",
        name="phone",
        model="iPhone 18 Pro",
        os_version="27.2",
        installed=True,
        state="off",
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(alpha),
    )
    assert resolve_x86sim_device_uuid(dev) == udid_a

    # Symlink device directory and symlink sim.env fail closed.
    link_dir = tmp_path / "device-a64-link"
    link_dir.symlink_to(alpha)
    assert validate_x86sim_device_path(str(link_dir), expected_id="device-a64-link") is None
    assert read_x86sim_device_udid_from_path(str(link_dir), expected_id="device-a64-link") is None

    sym_dev = tmp_path / "device-a64-symenv"
    sym_dev.mkdir()
    (sym_dev / "data").mkdir()
    (sym_dev / "sim.env").symlink_to(alpha / "sim.env")
    assert validate_x86sim_device_path(str(sym_dev), expected_id="device-a64-symenv") is None
    assert read_x86sim_device_udid_from_path(str(sym_dev), expected_id="device-a64-symenv") is None

    # Conflicting SIMULATOR_UDID lines fail closed.
    bad_env = tmp_path / "device-a64-conflict"
    bad_env.mkdir()
    (bad_env / "data").mkdir()
    (bad_env / "sim.env").write_text(
        f"SIMULATOR_UDID={udid_a}\nSIMULATOR_UDID={udid_b}\n",
        encoding="utf-8",
    )
    assert (
        read_x86sim_device_udid_from_path(str(bad_env), expected_id="device-a64-conflict") is None
    )

    # Direct NativeSimulatorClient.start_device(..., expected_uuid=...) binds start+wait to path
    # and rejects an explicit invalid/mismatched device_path before dispatching start.
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o700)
    client = NativeSimulatorClient(binary_path=exe)
    called: list[list[str]] = []
    monkeypatch.setattr(
        client,
        "_run",
        lambda args, **_kw: (
            called.append(list(args)) or subprocess.CompletedProcess(args, 0, "", "")
        ),
    )
    monkeypatch.setattr(
        client,
        "list_devices",
        lambda **_kw: [
            X86SimDevice(
                id="device-a64-alpha",
                name="phone",
                model="iPhone 18 Pro",
                os_version="27.2",
                installed=True,
                state="running",
                home=True,
                responsive=True,
                hung=False,
                memory_mb=100.0,
                gpu_memory_mb=10.0,
                cpu_pct=1.0,
                processes=10,
                uptime_ms=1000,
                path=str(alpha),
            )
        ],
    )
    with pytest.raises(IphoneBridgeError, match="Invalid or unreadable x86sim device path"):
        client.start_device("phone", device_path=link_dir)
    with pytest.raises(IphoneBridgeError, match=udid_b):
        client.start_device("phone", expected_uuid=udid_b, device_path=alpha)
    assert called == []

    boot = client.start_device("phone", expected_uuid=udid_a)
    assert boot.reached_home is True
    assert boot.device_uuid == udid_a
    assert boot.device_path == str(alpha)
    assert called[0] == ["start", str(alpha)]
    assert called[1][:4] == ["--phone", str(alpha), "wait", "home"]


@pytest.mark.parametrize(
    "mode", ["bound", "name", "no_path", "empty", "no_env", "other", "flip", "stable"]
)
def test_round68_native_sim_env_nonblock_bound_gpu_and_accepted_uuid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """CR R68 #11/#12/#13 & body findings: inspect_x86sim_device_udid_from_path uses O_NONBLOCK
    and distinguishes absent vs conflicting/malformed sim.env; UUID-bound start_device verifies
    target before GPU/start, binds GPU commands to the validated path, and returns the accepted
    readiness UUID without re-reading sim.env."""
    from dataclasses import replace
    from typing import Any

    import simbox.native.client as native_client_mod
    from simbox.native import (
        inspect_x86sim_device_udid_from_path,
        resolve_x86sim_device_uuid,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o700)

    folder = tmp_path / "device-a64-alpha"
    folder.mkdir()
    (folder / "data").mkdir()
    if mode == "no_env":
        pass
    elif mode == "other":
        (folder / "sim.env").write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")
    else:
        (folder / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    # Verify O_NONBLOCK open flag & conflicting sim.env rejection on models helper.
    if mode == "bound":
        open_flags: list[int] = []
        orig_open = os.open

        def _capture_open(target: Any, flag: int, *args: Any, **kwargs: Any) -> int:
            if target == "sim.env":
                open_flags.append(flag)
            return orig_open(target, flag, *args, **kwargs)

        monkeypatch.setattr(os, "open", _capture_open)
        assert inspect_x86sim_device_udid_from_path(folder) == ("ok", udid_a)
        assert open_flags and all(fl & os.O_NONBLOCK for fl in open_flags)
        monkeypatch.setattr(os, "open", orig_open)

        conflict_dir = tmp_path / "device-a64-conflict"
        conflict_dir.mkdir()
        (conflict_dir / "data").mkdir()
        (conflict_dir / "sim.env").write_text(
            f"SIMULATOR_UDID={udid_a}\nSIMULATOR_UDID={udid_b}\n", encoding="utf-8"
        )
        assert inspect_x86sim_device_udid_from_path(conflict_dir) == ("invalid", None)
        assert resolve_x86sim_device_uuid({"id": udid_a, "path": str(conflict_dir)}) is None

    dev = X86SimDevice(
        id=folder.name,
        name="phone",
        model="iPhone 18 Pro",
        os_version="27.2",
        installed=True,
        state="running",
        home=True,
        responsive=True,
        hung=False,
        memory_mb=100.0,
        gpu_memory_mb=10.0,
        cpu_pct=1.0,
        processes=10,
        uptime_ms=1000,
        path=str(folder),
    )
    client = NativeSimulatorClient(binary_path=exe, paths=SimboxPaths(home=tmp_path / "home"))
    calls: list[list[str]] = []

    def _fake_run_bounded(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        args = list(argv[1:])
        calls.append(args)
        out = (
            json.dumps(
                {
                    "schema": 1,
                    "phone": "list",
                    "gpu": "cpu",
                    "gpu_label": "CPU",
                    "renders_on": "AMD",
                    "running": True,
                    "changed": False,
                    "needs_restart": False,
                    "gpus": [{"index": 0, "type": "cpu", "name": "llvmpipe", "auto": False}],
                }
            )
            if "gpu" in args and "set" not in args
            else ""
        )
        return subprocess.CompletedProcess(argv, 0, out, "")

    monkeypatch.setattr("simbox.native.models.run_bounded", _fake_run_bounded)
    monkeypatch.setattr(
        client,
        "list_devices",
        lambda **_kw: (
            [] if mode == "empty" else [replace(dev, path="")] if mode == "no_path" else [dev]
        ),
    )
    reads: list[tuple[str, str | None]] = []
    orig_inspect = native_client_mod.inspect_x86sim_device_identity

    def _inspect_flip(x: Any) -> tuple[str, str | None]:
        res = orig_inspect(x)
        reads.append(res)
        if mode == "flip" and len(reads) == 1:
            (folder / "sim.env").write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")
        return res

    monkeypatch.setattr(native_client_mod, "inspect_x86sim_device_identity", _inspect_flip)
    boot_result: NativeBootResult | None = None
    try:
        boot_result = client.start_device(
            "phone",
            device_path=None if mode in {"name", "no_path", "empty"} else folder,
            expected_uuid=None if mode == "name" else udid_a,
            wait_home=mode in {"flip", "stable"},
            gpu="cpu",
        )
    except IphoneBridgeError:
        boot_result = None

    if mode in {"no_path", "empty", "no_env", "other"}:
        assert calls == [] and boot_result is None
    elif mode in {"stable", "flip"}:
        assert boot_result is not None
        assert boot_result.reached_home is True
        assert boot_result.device_uuid == udid_a
    else:
        assert boot_result is not None
        expected_sel = "phone" if mode == "name" else str(folder)
        assert calls == [
            ["--phone", expected_sel, "gpu", "set", "cpu"],
            ["--phone", expected_sel, "gpu", "--json"],
            ["start", expected_sel],
        ]


def test_round69_enotdir_path_is_invalid_and_single_sim_env_read_during_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R69 PRRT_kwDOWLcHvc7EE_FP & PRRT_kwDOWLcHvc7EE_FJ:
    - ENOTDIR when traversing through a regular file returns ('invalid', None) rather than
      'absent', preventing explicit-UUID fallback from accepting broken path evidence.
    - Readiness polling reads sim.env once per observation so a concurrent rewrite cannot split
      validation and UUID resolution."""
    from dataclasses import replace

    from simbox.native import models as native_models_mod
    from simbox.native.models import (
        inspect_x86sim_device_identity,
        inspect_x86sim_device_udid_from_path,
        resolve_x86sim_device_uuid,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

    # 1. ENOTDIR through a regular file is invalid, never absent.
    blocker = tmp_path / "regular-file"
    blocker.write_text("not-a-dir", encoding="utf-8")
    enotdir_path = blocker / "device-a64-alpha"
    assert inspect_x86sim_device_udid_from_path(enotdir_path) == ("invalid", None)
    assert resolve_x86sim_device_uuid({"id": udid_a, "path": str(enotdir_path)}) is None
    assert inspect_x86sim_device_identity({"id": udid_a, "path": str(enotdir_path)}) == (
        "invalid",
        None,
    )

    # 2. Single sim.env read during readiness polling returns A and never re-reads after rewrite.
    folder = tmp_path / "device-a64-single"
    folder.mkdir()
    (folder / "data").mkdir()
    (folder / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)

    dev = X86SimDevice(
        id=folder.name,
        name="phone",
        model="iPhone 18 Pro",
        os_version="27.2",
        installed=True,
        state="Running",
        home=True,
        responsive=True,
        hung=False,
        memory_mb=100.0,
        gpu_memory_mb=10.0,
        cpu_pct=1.0,
        processes=5,
        uptime_ms=1000,
        path=str(folder),
    )
    client = NativeSimulatorClient(binary_path=exe, paths=SimboxPaths(home=tmp_path / "home"))
    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, "ok\n", ""),
    )
    poll_count = [0]

    def _list(**_kw: object) -> list[X86SimDevice]:
        poll_count[0] += 1
        if poll_count[0] == 1:
            return [replace(dev, state="Running", home=True)]
        return [replace(dev, state="Running", home=True)]

    monkeypatch.setattr(client, "list_devices", _list)
    env_reads = [0]
    orig_path_reader = native_models_mod.inspect_x86sim_device_udid_from_path

    def _counting_path_reader(
        raw_path: object, *, expected_id: str | None = None
    ) -> tuple[str, str | None]:
        env_reads[0] += 1
        result = orig_path_reader(raw_path, expected_id=expected_id)
        if env_reads[0] == 1:
            (folder / "sim.env").write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")
        return result

    monkeypatch.setattr(
        native_models_mod, "inspect_x86sim_device_udid_from_path", _counting_path_reader
    )
    res = client.start_device("phone", device_path=folder, wait_home=True, home_timeout=0.05)
    assert res.reached_home is True
    assert res.device_uuid == udid_a
    assert env_reads[0] == 1


@pytest.mark.parametrize("sibling_same_uuid", [True, False])
def test_round70_sibling_explicit_uuid_claim_blocks_readiness_with_invalid_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling_same_uuid: bool
) -> None:
    """CR R70 PRRT_kwDOWLcHvc7EGyJ2: explicit sibling UUID claims count toward ambiguity even
    when the sibling's device path / sim.env is malformed, while unrelated invalid siblings do
    not block a uniquely resolved target."""
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

    folder_a = tmp_path / "device-a64-a"
    folder_a.mkdir()
    (folder_a / "data").mkdir()
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    folder_bad = tmp_path / "device-a64-bad"
    folder_bad.mkdir()
    (folder_bad / "data").mkdir()
    (folder_bad / "sim.env").write_text("SIMULATOR_UDID=not-a-uuid\n", encoding="utf-8")

    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)

    dev_a = X86SimDevice(
        id=udid_a,
        name="phone",
        model="iPhone 18 Pro",
        os_version="27.2",
        installed=True,
        state="Running",
        home=True,
        responsive=True,
        hung=False,
        memory_mb=100.0,
        gpu_memory_mb=10.0,
        cpu_pct=1.0,
        processes=5,
        uptime_ms=1000,
        path=str(folder_a),
    )
    sibling = X86SimDevice(
        id=udid_a if sibling_same_uuid else udid_b,
        name="other",
        model="iPhone 18 Pro",
        os_version="27.2",
        installed=True,
        state="Stopped",
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(folder_bad),
    )
    client = NativeSimulatorClient(binary_path=exe, paths=SimboxPaths(home=tmp_path / "home"))
    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, "ok\n", ""),
    )
    monkeypatch.setattr(client, "list_devices", lambda **_kw: [dev_a, sibling])

    res = client.start_device(
        "phone",
        device_path=folder_a,
        expected_uuid=udid_a,
        wait_home=True,
        home_timeout=0.02,
    )
    if sibling_same_uuid:
        assert res.reached_home is False
        assert res.device_uuid is None
    else:
        assert res.reached_home is True
        assert res.device_uuid == udid_a


@pytest.mark.parametrize("sibling_env_claims_a", [True, False])
def test_round71_conflicting_sibling_folder_sim_env_blocks_uuid_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling_env_claims_a: bool
) -> None:
    """CR R71 PRRT_kwDOWLcHvc7EHzpr: a sibling whose explicit id disagrees with its sim.env
    still counts as an ambiguous claim to expected_uuid A when sim.env declares A."""
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

    folder_a = tmp_path / "device-a64-a"
    folder_a.mkdir()
    (folder_a / "data").mkdir()
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    folder_sib = tmp_path / "device-a64-sib"
    folder_sib.mkdir()
    (folder_sib / "data").mkdir()
    sib_env_uuid = udid_a if sibling_env_claims_a else udid_b
    (folder_sib / "sim.env").write_text(f"SIMULATOR_UDID={sib_env_uuid}\n", encoding="utf-8")

    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)

    dev_a = X86SimDevice(
        id=udid_a,
        name="phone",
        model="iPhone 18 Pro",
        os_version="27.2",
        installed=True,
        state="Running",
        home=True,
        responsive=True,
        hung=False,
        memory_mb=100.0,
        gpu_memory_mb=10.0,
        cpu_pct=1.0,
        processes=5,
        uptime_ms=1000,
        path=str(folder_a),
    )
    sibling = X86SimDevice(
        id=udid_b,
        name="other",
        model="iPhone 18 Pro",
        os_version="27.2",
        installed=True,
        state="Stopped",
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(folder_sib),
    )
    client = NativeSimulatorClient(binary_path=exe, paths=SimboxPaths(home=tmp_path / "home"))
    monkeypatch.setattr(
        "simbox.native.models.run_bounded",
        lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, "ok\n", ""),
    )
    monkeypatch.setattr(client, "list_devices", lambda **_kw: [dev_a, sibling])
    res = client.start_device(
        "phone",
        device_path=folder_a,
        expected_uuid=udid_a,
        wait_home=True,
        home_timeout=0.02,
    )
    assert res.reached_home is (not sibling_env_claims_a)
    assert res.device_uuid == (None if sibling_env_claims_a else udid_a)


@pytest.mark.parametrize("sibling_mode", ["conflicting_with_a", "unrelated_only"])
def test_round72_sibling_sim_env_conflicting_declarations_block_target_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sibling_mode: str
) -> None:
    """CR R72 PRRT_kwDOWLcHvc7EIoGl: a sibling reporting id=B whose sim.env declares BOTH A and B
    still blocks readiness for A while strict positive identity resolution still rejects the
    conflicting sim.env; unrelated UUID declarations do not block A."""
    import subprocess

    from simbox.native.models import resolve_x86sim_device_uuid

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    udid_c = "33333333-aaaa-4bbb-8ccc-333333333333"
    udid_d = "44444444-aaaa-4bbb-8ccc-444444444444"
    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)
    folder_a = tmp_path / "device-a64-phone"
    folder_a.mkdir()
    (folder_a / "data").mkdir()
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
    folder_sib = tmp_path / "device-a64-other"
    folder_sib.mkdir()
    (folder_sib / "data").mkdir()
    if sibling_mode == "conflicting_with_a":
        (folder_sib / "sim.env").write_text(
            f"SIMULATOR_UDID={udid_a}\nSIMULATOR_UDID={udid_b}\n", encoding="utf-8"
        )
    else:
        (folder_sib / "sim.env").write_text(
            f"SIMULATOR_UDID={udid_c}\nSIMULATOR_UDID={udid_d}\n", encoding="utf-8"
        )
    dev_a = X86SimDevice(
        name="phone",
        id=folder_a.name,
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Running",
        installed=True,
        home=True,
        responsive=True,
        hung=False,
        memory_mb=512.0,
        gpu_memory_mb=64.0,
        cpu_pct=0.0,
        processes=1,
        uptime_ms=10,
        path=str(folder_a),
    )
    sibling = X86SimDevice(
        name="other",
        id=udid_b,
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Stopped",
        installed=True,
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(folder_sib),
    )
    # Positive identity resolution stays strict and rejects conflicting sim.env.
    assert resolve_x86sim_device_uuid(sibling) is None

    client = NativeSimulatorClient(binary_path=exe, paths=SimboxPaths(home=tmp_path / "home"))
    monkeypatch.setattr(
        client,
        "_run",
        lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, "ok\n", ""),
    )
    monkeypatch.setattr(client, "list_devices", lambda **_kw: [dev_a, sibling])
    res = client.start_device(
        "phone",
        device_path=folder_a,
        expected_uuid=udid_a,
        wait_home=True,
        home_timeout=0.02,
    )
    if sibling_mode == "conflicting_with_a":
        assert res.reached_home is False
        assert res.device_uuid is None
    else:
        assert res.reached_home is True
        assert res.device_uuid == udid_a


def test_round73_start_device_path_only_checks_discovered_uuid_and_single_claim_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R73 PRRT_kwDOWLcHvc7EJVmt + Nitpick #1: path-only start_device checks sibling claims
    for any discovered UUID, still allows a first boot with no observed UUID, and reads each
    sibling's sim.env at most once per poll."""
    import simbox.native.models as native_models

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    udid_c = "33333333-aaaa-4bbb-8ccc-333333333333"
    udid_d = "44444444-aaaa-4bbb-8ccc-444444444444"

    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)

    folder_a = tmp_path / "device-a64-phone"
    (folder_a / "data").mkdir(parents=True)
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    folder_conflict = tmp_path / "device-a64-conflict"
    (folder_conflict / "data").mkdir(parents=True)
    (folder_conflict / "sim.env").write_text(
        f"SIMULATOR_UDID={udid_a}\nSIMULATOR_UDID={udid_b}\n", encoding="utf-8"
    )

    folder_unrelated = tmp_path / "device-a64-unrelated"
    (folder_unrelated / "data").mkdir(parents=True)
    (folder_unrelated / "sim.env").write_text(
        f"SIMULATOR_UDID={udid_c}\nSIMULATOR_UDID={udid_d}\n", encoding="utf-8"
    )

    folder_first = tmp_path / "device-a64-first"
    (folder_first / "data").mkdir(parents=True)

    dev_a = X86SimDevice(
        name="phone",
        id="device-a64-phone",
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Running",
        installed=True,
        home=True,
        responsive=True,
        hung=False,
        memory_mb=128.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=1,
        uptime_ms=10,
        path=str(folder_a),
    )
    sib_conflict = X86SimDevice(
        name="other",
        id=udid_b,
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Stopped",
        installed=True,
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(folder_conflict),
    )
    sib_unrelated = X86SimDevice(
        name="other2",
        id="device-a64-other2",
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Stopped",
        installed=True,
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(folder_unrelated),
    )
    dev_first = X86SimDevice(
        name="phone",
        id="device-a64-first",
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Running",
        installed=True,
        home=True,
        responsive=True,
        hung=False,
        memory_mb=128.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=1,
        uptime_ms=10,
        path=str(folder_first),
    )

    client = NativeSimulatorClient(binary_path=exe, paths=SimboxPaths(home=tmp_path / "home"))
    monkeypatch.setattr(
        client,
        "_run",
        lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, "ok\n", ""),
    )

    # 1. Path-only boot rejects discovered UUID A when sibling also claims A.
    monkeypatch.setattr(client, "list_devices", lambda **_kw: [dev_a, sib_conflict])
    res_conflict = client.start_device(
        "phone", device_path=folder_a, expected_uuid=None, wait_home=True, home_timeout=0.02
    )
    assert res_conflict.reached_home is False
    assert res_conflict.device_uuid is None

    # 2. Path-only boot succeeds with unrelated sibling and reads sibling sim.env once.
    read_calls: list[object] = []
    real_collect = native_models.collect_x86sim_device_path_uuid_claims

    def _spy_collect(raw_path: object, **kw: object) -> frozenset[str]:
        read_calls.append(raw_path)
        return real_collect(raw_path, **kw)

    monkeypatch.setattr(native_models, "collect_x86sim_device_path_uuid_claims", _spy_collect)
    monkeypatch.setattr(client, "list_devices", lambda **_kw: [dev_a, sib_unrelated])
    res_ok = client.start_device(
        "phone", device_path=folder_a, expected_uuid=None, wait_home=True, home_timeout=0.02
    )
    assert res_ok.reached_home is True
    assert res_ok.device_uuid == udid_a
    assert read_calls == [str(folder_unrelated)]

    # 3. Path-only first boot with no sim.env yet succeeds on valid path evidence.
    monkeypatch.setattr(client, "list_devices", lambda **_kw: [dev_first, sib_unrelated])
    res_first = client.start_device(
        "phone", device_path=folder_first, expected_uuid=None, wait_home=True, home_timeout=0.02
    )
    assert res_first.reached_home is True
    assert res_first.device_uuid is None
    assert res_first.device_path == str(folder_first)


def test_round74_sibling_claim_kept_when_other_folder_marker_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R74 PRRT_kwDOWLcHvc7EJ39X: competing-claim checks still read regular bounded sim.env
    files when another folder marker (e.g. 'data' as a regular file) is invalid, while strict
    identity and path validation continue rejecting the malformed folder."""
    from simbox.native import (
        collect_x86sim_device_path_uuid_claims,
        resolve_x86sim_device_uuid,
        validate_x86sim_device_path,
        x86sim_device_claims_uuid,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_c = "33333333-aaaa-4bbb-8ccc-333333333333"

    exe = tmp_path / "x86sim"
    exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    exe.chmod(0o755)

    folder_a = tmp_path / "device-a64-phone"
    (folder_a / "data").mkdir(parents=True)
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    # Sibling with invalid 'data' marker (regular file instead of dir) + readable sim.env.
    folder_sib_a = tmp_path / "device-a64-badmarker-a"
    folder_sib_a.mkdir()
    (folder_sib_a / "data").write_text("not-a-directory\n", encoding="utf-8")
    (folder_sib_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    folder_sib_c = tmp_path / "device-a64-badmarker-c"
    folder_sib_c.mkdir()
    (folder_sib_c / "data").write_text("not-a-directory\n", encoding="utf-8")
    (folder_sib_c / "sim.env").write_text(f"SIMULATOR_UDID={udid_c}\n", encoding="utf-8")

    dev_a = X86SimDevice(
        name="phone",
        id="device-a64-phone",
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Running",
        installed=True,
        home=True,
        responsive=True,
        hung=False,
        memory_mb=128.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=1,
        uptime_ms=10,
        path=str(folder_a),
    )
    sib_a = X86SimDevice(
        name="other",
        id="device-a64-badmarker-a",
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Stopped",
        installed=True,
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(folder_sib_a),
    )
    sib_c = X86SimDevice(
        name="other2",
        id="device-a64-badmarker-c",
        model="iPhone 18 Pro",
        os_version="iOS 27.2",
        state="Stopped",
        installed=True,
        home=False,
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=str(folder_sib_c),
    )

    # Strict validation rejects the malformed folder, but competing-claim check still sees A.
    assert validate_x86sim_device_path(folder_sib_a) is None
    assert resolve_x86sim_device_uuid(sib_a) is None
    assert collect_x86sim_device_path_uuid_claims(folder_sib_a) == frozenset({udid_a})
    assert x86sim_device_claims_uuid(sib_a, udid_a) is True
    assert x86sim_device_claims_uuid(sib_c, udid_a) is False

    client = NativeSimulatorClient(binary_path=exe, paths=SimboxPaths(home=tmp_path / "home"))
    monkeypatch.setattr(
        client, "_run", lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, "ok\n", "")
    )
    monkeypatch.setattr(client, "list_devices", lambda **_kw: [dev_a, sib_a])
    res_block = client.start_device(
        "phone", device_path=folder_a, expected_uuid=udid_a, wait_home=True, home_timeout=0.02
    )
    assert res_block.reached_home is False
    assert res_block.device_uuid is None

    monkeypatch.setattr(client, "list_devices", lambda **_kw: [dev_a, sib_c])
    res_allow = client.start_device(
        "phone", device_path=folder_a, expected_uuid=udid_a, wait_home=True, home_timeout=0.02
    )
    assert res_allow.reached_home is True
    assert res_allow.device_uuid == udid_a


def test_device_path_through_regular_file_invalidates_uuid(tmp_path: Path) -> None:
    from simbox.native.models import inspect_x86sim_device_identity, x86sim_device_claims_uuid

    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    path = tmp_path / "file"
    path.touch()
    device = {"id": uid, "path": str(path / "device")}
    assert inspect_x86sim_device_identity(device) == ("invalid", None)
    assert x86sim_device_claims_uuid(device, uid)


def test_start_device_start_timeout_tracks_boot_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression for issue #67: x86sim start must get the boot timeout budget.

    The start subprocess used to be hard-coded to 60 s while --timeout only
    applied to the later wait-home step, so a first boot taking longer than a
    minute failed with: x86sim command timed out after 60.0s: start <name>.
    """
    fake_exe = tmp_path / "x86sim"
    fake_exe.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_exe.chmod(0o755)
    client = NativeSimulatorClient(binary_path=fake_exe)
    start_timeouts: list[float] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if "start" in cmd:
            timeout = kwargs.get("timeout")
            assert isinstance(timeout, float)
            start_timeouts.append(timeout)
        return subprocess.CompletedProcess(cmd, 0, "ok\n", "")

    monkeypatch.setattr("simbox.native.models.run_bounded", fake_run)
    client.start_device("iphone18", wait_home=False)
    client.start_device("iphone18", wait_home=False, home_timeout=180.0)
    client.start_device("iphone18", wait_home=False, wait_slot_seconds=30, home_timeout=420.0)
    client.start_device("iphone18", wait_home=False, wait_slot_seconds=30, home_timeout=5.0)
    client.start_device("iphone18", wait_home=False, wait_slot_seconds=30, home_timeout=86_400.0)
    assert start_timeouts == [360.0, 180.0, 450.0, 90.0, 86_400.0]


def test_native_boot_allows_late_frame_and_reports_missing_frame(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Replay #67 through the CLI, including x86sim's exit-1 stdout diagnostic."""
    from simbox.cli import main
    from simbox.x86sim import DEFAULT_X86SIM_BOOT_TIMEOUT

    exe = tmp_path / "x86sim"
    exe.write_text(
        """#!/bin/sh
echo "$*" >> "$HOME/calls"
case "$*" in
    "start iphone18max") echo "booting (pid 123)" ;;
    "--phone iphone18max wait home "*)
        if [ "$5" -lt 301 ]; then echo "no frame"; exit 1; fi ;;
    "device list --json")
        echo '{"schema":1,"phones":[{"name":"iphone18max","id":"device-a64-iphone18max",
            "state":"running","home":true,"hung":false}]}' ;;
    *) exit 2 ;;
esac
""",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    monkeypatch.setenv("SIMBOX_X86SIM_BIN", str(exe))
    args = ["native", "boot", "iphone18max", "--json"]
    calls = Path.home() / "calls"
    assert main([*args, "--timeout", "180"]) == 1
    failure = json.loads(capsys.readouterr().out)
    assert failure["ok"] is False
    assert failure["type"] == "SubprocessError"
    assert "wait home 180 failed with exit code 1: no frame" in failure["error"]
    assert "simbox native devices --json" in failure["hint"]
    assert calls.read_text().splitlines() == [
        "start iphone18max",
        "--phone iphone18max wait home 180",
    ]

    calls.unlink()
    assert main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["reached_home"] is True
    assert calls.read_text().splitlines() == [
        "start iphone18max",
        f"--phone iphone18max wait home {DEFAULT_X86SIM_BOOT_TIMEOUT:g}",
        "device list --json",
    ]


def test_schema1_preserves_conflicting_uuid_claims() -> None:
    from simbox.native.models import inspect_x86sim_device_identity, x86sim_device_claims_uuid
    from simbox.native.parsers import parse_x86sim_devices_json

    a, b = "11111111-aaaa-4bbb-8ccc-111111111111", "22222222-aaaa-4bbb-8ccc-222222222222"
    row = {"name": "phone", "id": a, "udid": b}
    (device,) = parse_x86sim_devices_json(json.dumps({"schema": 1, "phones": [row]}))
    assert inspect_x86sim_device_identity(device) == ("invalid", None)
    for claim in (a, b):
        assert x86sim_device_claims_uuid(device, claim)
        assert x86sim_device_claims_uuid(device.to_dict(), claim)


def test_dual_screenshot_closes_directory_on_interrupt_and_locks_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl
    from unittest.mock import MagicMock

    from simbox.native import client as native

    client = NativeSimulatorClient()
    observed = []
    original_open = native._open_dir_fd_no_follow

    def observe(path: Path) -> int:
        fd = original_open(path)
        observed.append(fd)
        return fd

    monkeypatch.setattr(native, "_open_dir_fd_no_follow", observe)
    with monkeypatch.context() as mp:
        mp.setattr(native.tempfile, "mkdtemp", MagicMock(side_effect=KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            client.screenshot_dual("duo", tmp_path / "capture.png", settle_seconds=0)
    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(observed[0])

    def run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if "screenshot" in args:
            Path(args[-1]).write_bytes(_minimal_valid_png())
        return subprocess.CompletedProcess(args, 0, "", "")

    real_replace = os.replace
    commits = []

    def replace(source: str, target: str, **kw: int) -> None:
        other = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            commits.append(target)
            real_replace(source, target, **kw)
        finally:
            os.close(other)

    monkeypatch.setattr(client, "_run", run)
    monkeypatch.setattr(os, "replace", replace)
    client.screenshot_dual("duo", tmp_path / "capture.png", settle_seconds=0)
    assert commits == ["capture-folded.png", "capture-unfolded.png"]


def test_no_frame_hint_survives_unrelated_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    client = NativeSimulatorClient()

    def run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if "wait" in args:
            raise SubprocessError(
                "wait failed", returncode=1, stdout="no frame\n", stderr="warning"
            )
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(client, "_run", run)
    with pytest.raises(SubprocessError) as error:
        client.start_device("phone", wait_home=True)
    assert "simbox native devices" in (error.value.hint or "")


def test_fetch_runtime_streams_progress_to_stderr(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_bin = bin_dir / "x86sim"
    fake_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "sys.stderr.write('downloading 50%\\n')\n"
        "sys.stderr.flush()\n"
        "sys.stdout.write('/tmp/runtime-24B8117\\n')\n",
        encoding="utf-8",
    )
    fake_bin.chmod(0o755)
    client = NativeSimulatorClient(
        binary_path=fake_bin,
        env_overrides={"XDG_DATA_HOME": str(tmp_path)},
    )
    monkeypatch.setattr(client, "list_runtimes", lambda *_a, **_k: [])
    result = client.fetch_runtime("24B8117", min_free_gb=0.001, stream_progress=True)
    captured = capsys.readouterr()
    assert result == Path("/tmp/runtime-24B8117")
    assert "downloading 50%" in captured.err
    assert captured.out == ""


def test_install_x86sim_resumes_persistent_download_across_retries(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("platform.machine", lambda: "x86_64")
    monkeypatch.setattr(
        "shutil.disk_usage",
        lambda _p: type(
            "U", (), {"total": 100 * 1024**3, "used": 10 * 1024**3, "free": 90 * 1024**3}
        )(),
    )
    payload = _fake_elf64_x86_64_bytes() + b"appimage-tail-bytes"
    split = len(_fake_elf64_x86_64_bytes())
    digest = hashlib.sha256(payload).hexdigest()
    sums_body = f"{digest}  x86sim-0.12.6-x86_64.AppImage\n".encode()
    releases = [
        {
            "tag_name": "v0.12.6",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": "x86sim-0.12.6-x86_64.AppImage",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.12.6/x86sim-0.12.6-x86_64.AppImage",
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": "https://github.com/x86sim/x86sim/releases/download/v0.12.6/SHA256SUMS",
                },
            ],
        }
    ]

    class _Resp:
        def __init__(self, data: bytes, headers: dict[str, str], status: int = 200) -> None:
            self._chunks = [data]
            self.headers = headers
            self.status = status

        def read(self, _size: int = -1) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    seen_appimage_headers: list[tuple[str | None, str | None]] = []
    appimage_responses = [
        _Resp(payload[:split], {"Content-Length": str(len(payload)), "ETag": '"etag-1"'}, 200),
        _Resp(
            payload[split:],
            {
                "Content-Length": str(len(payload) - split),
                "Content-Range": f"bytes {split}-{len(payload) - 1}/{len(payload)}",
            },
            206,
        ),
    ]

    class _Opener:
        def open(self, req: object, **_kw: object) -> _Resp:
            assert hasattr(req, "full_url") and hasattr(req, "get_header")
            if req.full_url.endswith("SHA256SUMS"):
                return _Resp(sums_body, {"Content-Length": str(len(sums_body))}, 200)
            seen_appimage_headers.append((req.get_header("Range"), req.get_header("If-range")))
            return appimage_responses.pop(0)

    monkeypatch.setattr("simbox.native.installer._fetch_x86sim_releases", lambda **_kw: releases)
    monkeypatch.setattr("simbox.native.installer._build_url_opener", lambda _hosts: _Opener())

    paths = SimboxPaths(tmp_path / "simbox-home")
    with pytest.raises(EngineInstallError, match="truncated"):
        install_x86sim(paths, tag="v0.12.6")

    downloads_dir = paths.x86sim_dir / ".downloads"
    part = downloads_dir / ".x86sim-0.12.6-x86_64.AppImage.part"
    assert part.read_bytes() == payload[:split]

    status = install_x86sim(paths, tag="v0.12.6")
    assert status.installed is True
    assert status.sha256 == digest
    assert seen_appimage_headers == [(None, None), (f"bytes={split}-", '"etag-1"')]
    assert not part.exists()
    assert not (downloads_dir / "x86sim-0.12.6-x86_64.AppImage").exists()

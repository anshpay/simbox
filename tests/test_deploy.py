"""Unit tests for clean-room cloud deploy gateway, probes, SSRF guards, and templates."""

from __future__ import annotations

import contextlib
import http.client
import http.server
import json
import os
import re
import socket
import stat
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from simbox.cli import build_parser, main
from simbox.core.fs import unlock_and_close
from simbox.deploy.models import (
    DeployConfig,
    HostCapabilityReport,
    is_ipv6_host,
    is_loopback_host,
    validate_auth_token,
    validate_listen_host,
    validate_preset_slug,
    validate_xcode_upload_filename,
    validate_xcode_url_syntax,
)
from simbox.deploy.onboarding import (
    OnboardingManager,
    acquire_stage_lock,
    cleanup_abandoned_staging_dirs,
    download_user_xcode_url,
    validate_public_https_url,
)
from simbox.deploy.probe import (
    detect_platform_hint,
    probe_darling_namespaces,
    probe_host_capabilities,
)
from simbox.deploy.server import (
    SimboxDeployServer,
    create_deploy_server,
    resolve_or_create_deploy_token,
)
from simbox.deploy.ui import CONSOLE_HTML
from simbox.errors import DiskSpaceError, HostCheckError
from simbox.native import (
    X86SimCheckItem,
    X86SimReadiness,
    X86SimRuntime,
    parse_x86sim_check_json,
    resolve_native_device_preset,
)
from simbox.paths import SimboxPaths

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_fake_caps(mode: str = "native") -> HostCapabilityReport:
    return HostCapabilityReport(
        platform_hint="fly",
        arch="x86_64",
        userns_available=(mode != "dev-only"),
        userns_detail="unprivileged user+mount namespaces available",
        kvm_available=(mode == "full"),
        fuse_available=False,
        udmabuf_available=False,
        gpu_vendor="cpu",
        gpu_summary="lavapipe software Vulkan",
        mem_total_mb=8192,
        mem_available_mb=6144,
        disk_free_gb=48.5,
        data_dir="/data/simbox",
        mode=mode,
        mode_reason="synthetic test capability",
        warnings=(),
    )


class TestDeployConfigAndValidators:
    def test_loopback_ipv6_and_fail_closed_public_bind(self) -> None:
        assert is_loopback_host("127.0.0.1") is True
        assert is_loopback_host("::1") is True
        assert is_loopback_host("[::1]") is True
        assert is_loopback_host("localhost") is True
        assert is_loopback_host("::ffff:127.0.0.1") is True
        assert is_loopback_host("0.0.0.0") is False
        assert is_loopback_host("10.0.0.5") is False
        assert is_ipv6_host("::1") is True
        assert is_ipv6_host("127.0.0.1") is False
        assert validate_listen_host("[::1]") == "::1"

        local_cfg = DeployConfig.from_env_and_args(env={})
        assert local_cfg.host == "127.0.0.1"
        assert local_cfg.port == 8080

        with pytest.raises(HostCheckError, match="Refusing to bind unauthenticated"):
            DeployConfig.from_env_and_args(env={"PORT": "9000"})

        paas_cfg = DeployConfig.from_env_and_args(
            env={
                "PORT": "9000",
                "SIMBOX_AUTH_TOKEN": "super-secret-token-value-1234",
                "SIMBOX_AUTO_FETCH_RUNTIME": "default",
                "SIMBOX_DEV_MODE": "no-xcode",
                "SIMBOX_XCODE_URL": "https://cdn.example.com/XcodeSystemResources.pkg",
            }
        )
        assert paas_cfg.host == "0.0.0.0"
        assert paas_cfg.port == 9000
        assert paas_cfg.auto_fetch_runtime == "24B8117"
        assert paas_cfg.auto_dev_mode == "no-xcode"
        assert "super-secret" not in json.dumps(paas_cfg.to_safe_dict())

    def test_provider_assigned_port_only_moves_implicit_upstream(self) -> None:
        env = {"PORT": "8081", "SIMBOX_AUTO_TOKEN": "1"}
        cfg = DeployConfig.from_env_and_args(env=env)
        assert cfg.port == 8081
        assert cfg.upstream_port == 8082
        with pytest.raises(HostCheckError, match="must differ"):
            DeployConfig.from_env_and_args(env={**env, "SIMBOX_UPSTREAM_PORT": "8081"})

    def test_rejects_bad_tokens_empty_cli_flags_presets_and_filenames(self) -> None:
        with pytest.raises(HostCheckError, match="too short"):
            validate_auth_token("short")
        with pytest.raises(HostCheckError, match="whitespace"):
            validate_auth_token("token with spaces 12345")
        with pytest.raises(HostCheckError, match="printable ASCII"):
            validate_auth_token("héllo-non-ascii-token-1234")
        with pytest.raises(HostCheckError, match="must differ"):
            DeployConfig.from_env_and_args(env={}, port=8080, upstream_port=8080)
        with pytest.raises(HostCheckError, match="Invalid boolean"):
            DeployConfig.from_env_and_args(env={"SIMBOX_AUTO_TOKEN": "maybe"})
        with pytest.raises(HostCheckError, match="Unknown device preset"):
            validate_preset_slug("ipad-pro-m5")
        assert validate_preset_slug("ipad-pro-13") == "ipad-pro-13"

        # Explicit empty CLI overrides must raise instead of clearing or falling back.
        with pytest.raises(HostCheckError, match="--token"):
            DeployConfig.from_env_and_args(
                env={"SIMBOX_AUTH_TOKEN": "valid-token-value-1234"},
                auth_token="",
            )
        with pytest.raises(HostCheckError, match="--auto-fetch-runtime"):
            DeployConfig.from_env_and_args(env={}, auto_fetch_runtime="")
        with pytest.raises(HostCheckError, match="--xcode-url"):
            DeployConfig.from_env_and_args(env={}, xcode_url="")
        with pytest.raises(HostCheckError, match="Only HTTPS"):
            DeployConfig.from_env_and_args(env={"SIMBOX_XCODE_URL": "http://example.com/a.pkg"})

        assert validate_xcode_upload_filename("XcodeSystemResources.pkg") == ".pkg"
        assert validate_xcode_upload_filename("Xcode%2027.2.XIP") == ".xip"
        with pytest.raises(HostCheckError, match="Unsupported upload file type"):
            validate_xcode_upload_filename("evil.tar.gz")
        with pytest.raises(HostCheckError, match="Invalid upload filename"):
            validate_xcode_upload_filename("foo\nbar.pkg")

    def test_auto_token_persists_with_0600_rejects_symlinks_and_bad_utf8(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        cfg = DeployConfig.from_env_and_args(
            env={"PORT": "8080", "SIMBOX_AUTO_TOKEN": "1"},
        )
        tok1, created1 = resolve_or_create_deploy_token(paths, cfg)
        assert created1 is True
        assert tok1 is not None and len(tok1) >= 32
        token_file = paths.home / "deploy-token"
        assert stat.S_IMODE(token_file.stat().st_mode) == 0o600

        tok2, created2 = resolve_or_create_deploy_token(paths, cfg)
        assert created2 is False
        assert tok2 == tok1

        # Invalid UTF-8 translates cleanly to HostCheckError.
        token_file.write_bytes(b"\xff\xfe\xfd" * 10)
        with pytest.raises(HostCheckError, match="invalid UTF-8"):
            resolve_or_create_deploy_token(paths, cfg)

        # Symlink attack at deploy-token fails closed via O_NOFOLLOW.
        token_file.unlink()
        target = tmp_path / "other"
        target.write_text("secret-token-value-123456\n", encoding="utf-8")
        token_file.symlink_to(target)
        with pytest.raises(HostCheckError, match="non-regular"):
            resolve_or_create_deploy_token(paths, cfg)


class TestHostCapabilityProbes:
    def test_detect_platform_hint_isolated(self) -> None:
        assert detect_platform_hint({"FLY_APP_NAME": "my-sim"}) == "fly"
        assert detect_platform_hint({"RAILWAY_PROJECT_ID": "abc"}) == "railway"
        assert detect_platform_hint({"RENDER_SERVICE_ID": "srv-1"}) == "render"
        assert detect_platform_hint({"RUNPOD_POD_ID": "pod-1"}) == "runpod"
        assert detect_platform_hint({"COOLIFY_APP_ID": "1"}) == "coolify"
        assert detect_platform_hint({"container": "podman"}) == "podman"
        assert detect_platform_hint({}) == "linux-vm"

    def test_probe_darling_namespaces_root_and_nonroot(self, tmp_path: Path) -> None:
        # Root without unshare fails closed (never fail-open).
        with (
            patch("simbox.deploy.probe.os.geteuid", return_value=0),
            patch("simbox.deploy.probe.shutil.which", return_value=None),
        ):
            ok, detail = probe_darling_namespaces()
        assert ok is False
        assert "unshare" in detail

        # Root with unshare succeeding returns True.
        fake_ok = subprocess.CompletedProcess(["unshare"], 0, "", "")
        with (
            patch("simbox.deploy.probe.os.geteuid", return_value=0),
            patch("simbox.deploy.probe.shutil.which", return_value="/usr/bin/unshare"),
            patch("simbox.deploy.probe.run_argv", return_value=fake_ok),
        ):
            ok, detail = probe_darling_namespaces()
        assert ok is True
        assert "mount" in detail

        # Non-root blocked by kernel sysctl returns False immediately.
        sysctl = tmp_path / "unprivileged_userns_clone"
        sysctl.write_text("0\n", encoding="utf-8")
        with (
            patch("simbox.deploy.probe.os.geteuid", return_value=1000),
            patch("simbox.deploy.probe._USERNS_SYSCTL", sysctl),
        ):
            ok, detail = probe_darling_namespaces()
        assert ok is False
        assert "unprivileged_userns_clone=0" in detail

    @pytest.mark.parametrize(
        ("machine", "kvm", "namespaces"),
        [("aarch64", False, False), ("arm64", True, True), ("aarch64", True, False)],
    )
    def test_arm64_console_and_mesh_without_local_x86sim(
        self, tmp_path: Path, machine: str, kvm: bool, namespaces: bool
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "console")
        config = DeployConfig(host="127.0.0.1", port=0, auto_token=True)
        with (
            patch("simbox.deploy.probe.platform.system", return_value="Linux"),
            patch("simbox.deploy.probe.platform.machine", return_value=machine),
            patch("simbox.deploy.probe._has_usable_kvm", return_value=kvm),
            patch(
                "simbox.deploy.probe.probe_darling_namespaces",
                return_value=(namespaces, "available" if namespaces else "blocked"),
            ),
            patch("simbox.deploy.probe.has_usable_fuse", return_value=False),
            patch("simbox.deploy.probe.has_usable_udmabuf", return_value=False),
            patch("simbox.deploy.probe._probe_disk_free_gb", return_value=32.0),
        ):
            server, token, generated = create_deploy_server(paths, config)
        with server:
            assert generated and token
            assert server.mesh is not None and server.mesh.list_nodes() == []
            manager = server.manager
            assert manager.start_auto_bootstrap() is None
            with patch("simbox.deploy.onboarding.get_x86sim_status") as status:
                status.return_value.installed = False
                state = manager.snapshot_state()
            assert state["ok"] is True and state["simulator"] == "unavailable"
            assert state["onboarding"]["xcode_parts_ready"] is False
            assert state["onboarding"]["runtimes_ready"] is False
            caps = state["capabilities"]
            assert caps["arch"] == "aarch64" and caps["mode"] == "dev-only"
            assert caps["gpu_vendor"] == "cpu" and not caps["fuse_available"]
            assert caps["userns_available"] is namespaces
            assert caps["kvm_available"] is kvm
            assert "x86sim requires Linux x86_64" in caps["mode_reason"]
            assert ("native ARM64 macOS VMs" in caps["mode_reason"]) is kvm
            assert any("/dev/kvm unavailable" in w for w in caps["warnings"]) is not kvm
            with pytest.raises(HostCheckError, match="dev-only"):
                manager.trigger_boot_device()

    def test_amd64_with_kvm_namespaces_and_render_node(self, tmp_path: Path) -> None:
        dri = tmp_path / "dri"
        dri.mkdir()
        (dri / "renderD128").touch()
        with (
            patch("simbox.deploy.probe.platform.system", return_value="Linux"),
            patch("simbox.deploy.probe.platform.machine", return_value="AMD64"),
            patch("simbox.deploy.probe._has_usable_kvm", return_value=True),
            patch("simbox.deploy.probe.probe_darling_namespaces", return_value=(True, "ok")),
            patch("simbox.deploy.probe.has_usable_fuse", return_value=True),
            patch("simbox.deploy.probe.has_usable_udmabuf", return_value=True),
            patch("simbox.deploy.probe._DEV_DRI", dri),
            patch("simbox.deploy.probe._probe_disk_free_gb", return_value=64.0),
        ):
            report = probe_host_capabilities(SimboxPaths(home=tmp_path), env={})
        assert report.arch == "x86_64"
        assert report.mode == "full"
        assert report.gpu_vendor == "drm"
        assert report.warnings == ()

    def test_kvm_requires_access_to_the_kvm_api(self) -> None:
        from simbox.deploy import probe

        with (
            patch.object(probe, "_DEV_KVM", Path(os.devnull)),
            patch("simbox.deploy.probe.fcntl.ioctl", side_effect=[PermissionError(), 12]),
        ):
            assert not probe._has_usable_kvm()
            assert probe._has_usable_kvm()

    def test_probe_classifies_full_native_and_dev_only(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "data")
        paths.home.mkdir(parents=True)

        with (
            patch("simbox.deploy.probe.platform.system", return_value="Linux"),
            patch("simbox.deploy.probe.platform.machine", return_value="x86_64"),
            patch(
                "simbox.deploy.probe.probe_darling_namespaces",
                return_value=(False, "EPERM blocked by seccomp"),
            ),
            patch("simbox.deploy.probe.has_usable_fuse", return_value=False),
            patch("simbox.deploy.probe.has_usable_udmabuf", return_value=False),
            patch("simbox.deploy.probe._read_proc_meminfo_mb", return_value=(8192, 6000)),
        ):
            report = probe_host_capabilities(paths, env={"RAILWAY_PROJECT_ID": "p1"})
        assert report.platform_hint == "railway"
        assert report.mode == "dev-only"
        assert "seccomp" in report.mode_reason

        with (
            patch("simbox.deploy.probe.platform.system", return_value="Linux"),
            patch("simbox.deploy.probe.platform.machine", return_value="x86_64"),
            patch(
                "simbox.deploy.probe.probe_darling_namespaces",
                return_value=(True, "unprivileged user+mount namespaces available"),
            ),
            patch("simbox.deploy.probe.has_usable_fuse", return_value=False),
            patch("simbox.deploy.probe.has_usable_udmabuf", return_value=False),
            patch("simbox.deploy.probe._read_proc_meminfo_mb", return_value=(8192, 6000)),
        ):
            native_report = probe_host_capabilities(paths, env={"FLY_APP_NAME": "simbox-fly"})
        assert native_report.platform_hint == "fly"
        assert native_report.mode == "native"


class TestSsrfAndDownloadGuards:
    def test_xcode_url_distinguishes_zero_port_from_default(self) -> None:
        with pytest.raises(HostCheckError, match="Invalid URL port"):
            validate_xcode_url_syntax("https://example.org:0/Xcode.xip")
        assert validate_xcode_url_syntax("https://example.org/Xcode.xip")[2] == 443

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://example.com/XcodeSystemResources.pkg",
            "file:///etc/passwd",
            "https://user:pass@example.com/XcodeSystemResources.pkg",
            "https://example.com/XcodeSystemResources.pkg#frag",
            "https://example.com/\r\nfoo.pkg",
            "",
        ],
    )
    def test_rejects_bad_schemes_credentials_and_control_chars(self, bad_url: str) -> None:
        with pytest.raises(HostCheckError):
            validate_public_https_url(bad_url)

    @pytest.mark.parametrize(
        "private_ip",
        [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "0.0.0.0",
        ],
    )
    def test_blocks_non_public_ips_and_cloud_metadata(self, private_ip: str) -> None:
        fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (private_ip, 443))]
        with (
            patch("simbox.deploy.onboarding.socket.getaddrinfo", return_value=fake_addrinfo),
            pytest.raises(HostCheckError, match="non-public IP"),
        ):
            validate_public_https_url("https://metadata.example.test/XcodeSystemResources.pkg")

    def test_download_revalidates_redirect_rejects_oversized_cl_and_checks_chunked_disk(
        self, tmp_path: Path
    ) -> None:
        def _dns(host: str, port: int, **_kw: Any) -> list[Any]:
            if host == "public.example.com":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

        class _RedirectConn:
            def __init__(self, **_kw: Any) -> None:
                self.sock = None

            def connect(self) -> None:
                pass

            def request(self, *_a: Any, **_kw: Any) -> None:
                pass

            def getresponse(self) -> Any:
                resp = MagicMock()
                resp.status = 302
                resp.getheader.side_effect = lambda name: (
                    "https://internal.example.test/a.pkg" if name == "Location" else None
                )
                return resp

            def close(self) -> None:
                pass

        with (
            patch("simbox.deploy.onboarding.socket.getaddrinfo", side_effect=_dns),
            patch("simbox.deploy.onboarding._PinnedHttpsConnection", _RedirectConn),
            pytest.raises(HostCheckError, match="non-public IP"),
        ):
            download_user_xcode_url(
                "https://public.example.com/XcodeSystemResources.pkg",
                tmp_path,
                max_bytes=1024 * 1024,
            )

        # Oversized 400-digit Content-Length must raise HostCheckError (never OverflowError).
        class _HugeClConn(_RedirectConn):
            def getresponse(self) -> Any:
                resp = MagicMock()
                resp.status = 200
                resp.headers = http.client.HTTPMessage()
                resp.headers["Content-Length"] = "9" * 400
                resp.getheader.side_effect = resp.headers.get
                return resp

        with (
            patch("simbox.deploy.onboarding.socket.getaddrinfo", side_effect=_dns),
            patch("simbox.deploy.onboarding._PinnedHttpsConnection", _HugeClConn),
            pytest.raises(HostCheckError, match="Oversized Content-Length"),
        ):
            download_user_xcode_url(
                "https://public.example.com/XcodeSystemResources.pkg",
                tmp_path,
                max_bytes=1024 * 1024,
            )

        # Chunked download enforces upfront disk-space headroom guard.
        class _ChunkedConn(_RedirectConn):
            def getresponse(self) -> Any:
                resp = MagicMock()
                resp.status = 200
                resp.chunked = True
                resp.headers = http.client.HTTPMessage()
                resp.headers["Transfer-Encoding"] = "chunked"
                resp.getheader.side_effect = resp.headers.get
                return resp

        with (
            patch("simbox.deploy.onboarding.socket.getaddrinfo", side_effect=_dns),
            patch("simbox.deploy.onboarding._PinnedHttpsConnection", _ChunkedConn),
            patch("simbox.deploy.onboarding.shutil.disk_usage") as mock_du,
        ):
            mock_du.return_value.free = 10 * 1024 * 1024  # 10 MiB (< 1 GiB headroom)
            with pytest.raises(DiskSpaceError, match="Insufficient free disk space"):
                download_user_xcode_url(
                    "https://public.example.com/XcodeSystemResources.pkg",
                    tmp_path,
                    max_bytes=1024 * 1024,
                )


class TestOnboardingManagerBehavior:
    def test_fetch_runtime_result_is_json_serializable_and_bootstrap_filters_downloaded(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        paths.home.mkdir(parents=True)
        cfg = DeployConfig(
            host="127.0.0.1",
            port=8080,
            auto_bootstrap=True,
            auto_install_engine=False,
            auto_fetch_runtime="24B8117",
        )
        mgr = OnboardingManager(paths, cfg, capabilities=_make_fake_caps("native"))

        # 1. trigger_fetch_runtime stores Path as str so snapshot_state() JSON-serializes cleanly.
        with patch("simbox.deploy.onboarding.NativeSimulatorClient") as mock_cls:
            mock_cls.return_value.fetch_runtime.return_value = tmp_path / "runtimes" / "24B8117"
            job = mgr.trigger_fetch_runtime("24B8117")
            assert job["status"] == "running"
            for t in list(mgr._worker_threads):
                t.join(timeout=5.0)

        with patch("simbox.deploy.onboarding.get_x86sim_status") as mock_st:
            mock_st.return_value.installed = False
            mock_st.return_value.tag = None
            mock_st.return_value.source = "missing"
            state = mgr.snapshot_state()
        encoded = json.dumps(state, allow_nan=False)
        assert "24B8117" in encoded
        assert state["last_job"]["status"] == "succeeded"
        assert isinstance(state["last_job"]["result"]["runtime_dir"], str)

        # 2. start_auto_bootstrap queries list_runtimes("all") & fetches downloaded=False builds.
        fetched: list[str] = []
        catalog = [
            X86SimRuntime(
                build="24B8117",
                name="iOS 27.2",
                size_gb=8.5,
                version="27.2",
                platform="ios",
                downloaded=False,
            ),
            X86SimRuntime(
                build="24S118",
                name="watchOS 27.2",
                size_gb=4.2,
                version="27.2",
                platform="watchos",
                downloaded=True,
            ),
        ]
        ready_obj = X86SimReadiness(
            binary_path=tmp_path / "x86sim",
            ready=True,
            host_capable=True,
            udmabuf_shared=False,
            rootless_darling=True,
            aot_available=True,
            can_boot_now=True,
            mem_available_mb=6000,
            checks=(
                X86SimCheckItem("Apple's simulator parts", "ok", "ok", ""),
                X86SimCheckItem("Runtime iOS 27.2", "ok", "24B8117, AOT image current", ""),
            ),
            missing_assets=(),
            boot_blockers=(),
            gpu_summary="lavapipe",
            darling_mode="userns",
        )
        with (
            patch("simbox.deploy.onboarding.get_x86sim_status") as mock_st,
            patch("simbox.deploy.onboarding.NativeSimulatorClient") as mock_cls,
            patch.object(mgr, "_ensure_upstream_serve", return_value=False),
        ):
            mock_st.return_value.installed = True
            mock_client = mock_cls.return_value
            mock_client.list_runtimes.return_value = catalog
            mock_client.fetch_runtime.side_effect = HostCheckError("interrupted download")
            mgr.start_auto_bootstrap()
            for worker in list(mgr._worker_threads):
                worker.join(timeout=5.0)
            assert mgr.snapshot_state()["last_job"]["status"] == "failed"

            # A subsequent startup can retry the missing build without a stuck job.
            mock_client.fetch_runtime.side_effect = lambda b: fetched.append(b) or tmp_path / b
            mock_client.status.return_value = ready_obj
            mgr.start_auto_bootstrap()
            for t in list(mgr._worker_threads):
                t.join(timeout=5.0)
            mock_client.list_runtimes.assert_called_with("all", timeout=20.0)
            snap = mgr.snapshot_state()
            assert snap["last_job"]["status"] == "succeeded"
            assert snap["onboarding"]["runtimes_ready"] is True
            assert snap["onboarding"]["xcode_parts_ready"] is True
        assert fetched == ["24B8117"]


class TestDeployHttpServer:
    def _start_test_server(
        self,
        tmp_path: Path,
        *,
        token: str | None,
        allow_unauthenticated: bool = False,
        host: str = "127.0.0.1",
        upstream_port: int = 18081,
    ) -> tuple[Any, int, threading.Thread]:
        paths = SimboxPaths(home=tmp_path / "simbox")
        paths.home.mkdir(parents=True, exist_ok=True)
        cfg = DeployConfig(
            host=host,
            port=0,
            upstream_port=upstream_port,
            auth_token=token,
            allow_unauthenticated=allow_unauthenticated,
            max_upload_bytes=1024 * 1024,
        )
        with patch(
            "simbox.deploy.onboarding.probe_host_capabilities",
            return_value=_make_fake_caps("native"),
        ):
            server, _tok, _gen = create_deploy_server(paths, cfg)
        bound_port = int(server.server_address[1])
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        return server, bound_port, thread

    def test_keepalive_auth_csrf_smuggling_rate_limit_upload_and_proxy(
        self, tmp_path: Path
    ) -> None:
        upstream_seen_headers: dict[str, str] = {}

        class _FakeUpstream(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                upstream_seen_headers.clear()
                upstream_seen_headers.update({k.lower(): v for k, v in self.headers.items()})
                if self.path == "/stream":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"data: frame1\n\n")
                    self.wfile.flush()
                    self.wfile.write(b"data: frame2\n\n")
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "/inner")
                    self.send_header("Set-Cookie", "simbox_session=evil; Path=/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"hello-from-x86sim-serve"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Set-Cookie", "evil=1")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        upstream = http.server.HTTPServer(("127.0.0.1", 0), _FakeUpstream)
        upstream_port = int(upstream.server_address[1])
        upstream_thread = threading.Thread(
            target=upstream.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        upstream_thread.start()

        token = "test-deploy-secret-token-12345"
        server, port, thread = self._start_test_server(
            tmp_path,
            token=token,
            upstream_port=upstream_port,
        )
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)

            # 1. /healthz works unauthenticated.
            conn.request("GET", "/healthz")
            r = conn.getresponse()
            body = json.loads(r.read().decode("utf-8"))
            assert r.status == 200 and body["ok"] is True

            # 2. Non-ASCII token returns 401 (never TypeError crash).
            conn.request(
                "POST",
                "/api/auth/login",
                body=json.dumps({"token": "héllo-non-ascii"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 401

            # 3. Valid login sets HttpOnly SameSite=Strict cookie; rightmost X-Forwarded-Proto wins.
            conn.request(
                "POST",
                "/api/auth/login",
                body=json.dumps({"token": token}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Forwarded-Proto": "http, https",
                },
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 200
            set_cookie = r.getheader("Set-Cookie") or ""
            assert "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie
            assert "Secure" in set_cookie
            assert token not in set_cookie
            cookie_kv = set_cookie.split(";", 1)[0]

            # 4. Keep-alive desync regression: POST /api/actions/install-engine with '{}'
            #    followed by GET /api/status on the SAME HTTP/1.1 connection succeeds!
            with (
                patch("simbox.deploy.onboarding.install_x86sim") as mock_inst,
                patch("simbox.deploy.onboarding.get_x86sim_status") as mock_st,
            ):
                mock_inst.return_value.to_dict.return_value = {"installed": True}
                mock_st.return_value.installed = False
                mock_st.return_value.tag = None
                mock_st.return_value.source = "missing"
                conn.request(
                    "POST",
                    "/api/actions/install-engine",
                    body=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "Cookie": cookie_kv,
                        "X-Simbox-Request": "1",
                    },
                )
                r1 = conn.getresponse()
                r1.read()
                assert r1.status == 202

                conn.request("GET", "/api/status", headers={"Cookie": cookie_kv})
                r2 = conn.getresponse()
                status_doc = json.loads(r2.read().decode("utf-8"))
                assert r2.status == 200 and status_doc["ok"] is True
                for t in list(server.manager._worker_threads):
                    t.join(timeout=5.0)

            # 5. Strict boolean validation rejects string "false" for include_3d_models.
            conn.request(
                "POST",
                "/api/actions/setup-xcode-url",
                body=json.dumps(
                    {
                        "url": "https://cdn.example.com/XcodeSystemResources.pkg",
                        "include_3d_models": "false",
                    }
                ).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                },
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 400

            # 6. Duplicate Content-Length smuggling attempt fails with 400 + Connection: close.
            raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                raw_sock.sendall(
                    b"POST /api/auth/login HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Length: 0\r\n"
                    b"Content-Length: 5\r\n\r\nhello"
                )
                raw_resp = raw_sock.recv(4096)
                assert b"400 Bad Request" in raw_resp
                assert b"Connection: close" in raw_resp
            finally:
                raw_sock.close()

            # 6b. HTTP/0.9 request fails cleanly with 505 (never AttributeError).
            raw_v09 = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                raw_v09.sendall(b"GET /healthz\r\n")
                raw_v09.shutdown(socket.SHUT_WR)
                v09_resp = raw_v09.recv(4096)
                assert b"505" in v09_resp
            finally:
                raw_v09.close()

            # 6c. Cookie-auth POST /sim/* rejects Origin: null + empty Host and http:// over https.
            raw_csrf = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                raw_csrf.sendall(
                    (
                        "POST /sim/action HTTP/1.0\r\n"
                        f"Cookie: {cookie_kv}\r\n"
                        "Origin: null\r\n"
                        "Content-Length: 0\r\n\r\n"
                    ).encode("ascii")
                )
                csrf_resp = raw_csrf.recv(4096)
                assert b"403 Forbidden" in csrf_resp
            finally:
                raw_csrf.close()

            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            conn.request(
                "POST",
                "/sim/action",
                body=b"",
                headers={
                    "Cookie": cookie_kv,
                    "Origin": f"http://127.0.0.1:{port}",
                    "X-Forwarded-Proto": "https",
                },
            )
            r = conn.getresponse()
            r.read()
            assert r.status == 403

            # 7. GET /sim redirects cleanly to /sim/; /sim/* strips Set-Cookie, rewrites Location,
            #    strips Authorization/Cookie from upstream, and streams non-CL responses live!
            conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            conn.request("GET", "/sim", headers={"Authorization": f"Bearer {token}"})
            r = conn.getresponse()
            r.read()
            assert r.status == 308 and r.getheader("Location") == "/sim/"

            conn.request("GET", "/sim/redir", headers={"Authorization": f"Bearer {token}"})
            r = conn.getresponse()
            r.read()
            assert r.status == 302
            assert r.getheader("Location") == "/sim/inner"
            assert r.getheader("Set-Cookie") is None

            conn.request(
                "GET",
                "/sim/test-path",
                headers={"Authorization": f"Bearer {token}", "Cookie": cookie_kv},
            )
            r = conn.getresponse()
            assert r.status == 200 and r.read() == b"hello-from-x86sim-serve"
            assert r.getheader("Set-Cookie") is None
            assert "authorization" not in upstream_seen_headers
            assert "cookie" not in upstream_seen_headers

            conn.request("GET", "/sim/stream", headers={"Authorization": f"Bearer {token}"})
            r = conn.getresponse()
            streamed = r.read()
            assert r.status == 200 and streamed == b"data: frame1\n\ndata: frame2\n\n"
            conn.close()

            # 8. Upload endpoint streams to disk, calls setup_x86sim_xcode_parts, and cleans up.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            captured_paths: list[Path] = []

            def _fake_setup_xcode(src: Path | str, **_kwargs: Any) -> dict[str, Any]:
                p = Path(src)
                captured_paths.append(p)
                assert p.read_bytes() == b"fake-xar-pkg-payload"
                return {"source": str(p), "applesim_output": "ok", "models_extracted": []}

            with (
                patch(
                    "simbox.deploy.onboarding.setup_x86sim_xcode_parts",
                    side_effect=_fake_setup_xcode,
                ),
                patch("simbox.deploy.server.shutil.disk_usage") as mock_du,
            ):
                mock_du.return_value.free = 10 * 1024**3
                payload = b"fake-xar-pkg-payload"
                conn.request(
                    "POST",
                    "/api/actions/upload-xcode",
                    body=payload,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "X-Simbox-Filename": "Xcode%20SystemResources.pkg",
                        "Content-Length": str(len(payload)),
                    },
                )
                r = conn.getresponse()
                resp_doc = json.loads(r.read().decode("utf-8"))
                assert r.status == 202 and resp_doc["ok"] is True
                for t in list(server.manager._worker_threads):
                    t.join(timeout=5.0)
                assert len(captured_paths) == 1
                assert not captured_paths[0].exists()
                assert not captured_paths[0].parent.exists()

            # 9. Bearer brute-force hits 429 rate limit!
            for _ in range(10):
                conn.request("GET", "/api/status", headers={"Authorization": "Bearer wrong-tok"})
                r = conn.getresponse()
                r.read()
                assert r.status in {401, 429}
            conn.request("GET", "/api/status", headers={"Authorization": "Bearer wrong-tok"})
            r = conn.getresponse()
            r.read()
            assert r.status == 429
            assert r.getheader("Retry-After") is not None
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)
            upstream.shutdown()
            upstream.server_close()
            upstream_thread.join(timeout=5.0)

    def test_live_sse_streaming_and_upstream_te_cl_desync_protection(self, tmp_path: Path) -> None:
        upstream_released = [False]
        upstream_release = threading.Event()

        class _LiveUpstream(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                if self.path == "/live-sse":
                    # Chunked stream that stays open until client reads the first small event.
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    chunk1 = b"data: hello\n\n"
                    self.wfile.write(f"{len(chunk1):x}\r\n".encode("ascii") + chunk1 + b"\r\n")
                    self.wfile.flush()
                    upstream_released[0] = upstream_release.wait(timeout=5.0)
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    return
                if self.path == "/te-cl":
                    # Malicious/buggy upstream sends BOTH Transfer-Encoding: chunked AND CL: 5.
                    self.send_response(200)
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Content-Length", "5")
                    self.send_header("Location", "http://127.0.0.1:99999/bad-port")
                    self.end_headers()
                    body = b"12345EXTRA_SMUGGLED"
                    self.wfile.write(f"{len(body):x}\r\n".encode("ascii") + body + b"\r\n0\r\n\r\n")
                    self.wfile.flush()
                    return
                if self.path == "/sim-redir":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/sim")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LiveUpstream)
        upstream_port = int(upstream.server_address[1])
        upstream_thread = threading.Thread(
            target=upstream.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        upstream_thread.start()

        tok = "live-stream-secret-token-12345"
        server, port, thread = self._start_test_server(
            tmp_path,
            token=tok,
            upstream_port=upstream_port,
        )
        try:
            # 1. Client MUST receive the 13-byte SSE event immediately BEFORE upstream closes!
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            conn.request("GET", "/sim/live-sse", headers={"Authorization": f"Bearer {tok}"})
            r = conn.getresponse()
            assert r.status == 200
            first = r.read1(1024)
            assert first == b"data: hello\n\n"
            upstream_release.set()
            assert r.read() == b""
            conn.close()
            assert upstream_released[0] is True

            # 2. Upstream TE+CL strips CL, forces Connection: close, drops bad port Location.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            conn.request("GET", "/sim/te-cl", headers={"Authorization": f"Bearer {tok}"})
            r = conn.getresponse()
            assert r.status == 200
            assert r.getheader("Content-Length") is None
            assert (r.getheader("Connection") or "").lower() == "close"
            assert r.getheader("Location") is None
            assert r.read() == b"12345EXTRA_SMUGGLED"
            conn.close()

            # 3. Upstream Location pointing to /sim does not double to /sim/sim.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            conn.request("GET", "/sim/sim-redir", headers={"Authorization": f"Bearer {tok}"})
            r = conn.getresponse()
            r.read()
            assert r.status == 302
            assert r.getheader("Location") == "/sim"
            conn.close()
        finally:
            upstream_release.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)
            upstream.shutdown()
            upstream.server_close()
            upstream_thread.join(timeout=5.0)

    def test_websocket_csp_rewrite_and_x86sim_root_api_proxy(self, tmp_path: Path) -> None:
        import base64
        import hashlib

        seen_xff: list[str | None] = []

        class _WsAndApiUpstream(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                seen_xff.append(self.headers.get("X-Forwarded-For"))
                if self.path.startswith("/ws/"):
                    ws_key = self.headers.get("Sec-WebSocket-Key") or ""
                    accept = base64.b64encode(
                        hashlib.sha1(
                            (ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii"),
                            usedforsecurity=False,
                        ).digest()
                    ).decode("ascii")
                    self.wfile.write(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n"
                            "Set-Cookie: bad=1\r\n\r\n"
                        ).encode("ascii")
                    )
                    self.wfile.flush()
                    data = bytearray()
                    while len(data) < 4:
                        chunk = self.connection.recv(4 - len(data))
                        if not chunk:
                            break
                        data.extend(chunk)
                    if data:
                        self.connection.sendall(b"echo:" + bytes(data))
                    self.close_connection = True
                    return

                if self.path == "/api/me":
                    body = b'{"local":true,"role":"control"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                body = b"<html>x86sim</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
                )
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _WsAndApiUpstream)
        upstream_port = int(upstream.server_address[1])
        upstream_thread = threading.Thread(
            target=upstream.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        upstream_thread.start()

        tok = "ws-csp-proxy-secret-token-1234"
        server, port, thread = self._start_test_server(
            tmp_path,
            token=tok,
            upstream_port=upstream_port,
        )
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            # 1. CSP frame-ancestors 'none' is rewritten to 'self' for iframe embedding.
            conn.request("GET", "/sim/", headers={"Authorization": f"Bearer {tok}"})
            r = conn.getresponse()
            r.read()
            csp = r.getheader("Content-Security-Policy") or ""
            assert r.status == 200
            assert "frame-ancestors 'self'" in csp
            assert "frame-ancestors 'none'" not in csp

            # 2. Root /api/me is proxied cleanly and strips X-Forwarded-For.
            conn.request(
                "GET",
                "/api/me",
                headers={"Authorization": f"Bearer {tok}", "X-Forwarded-For": "198.51.100.7"},
            )
            r = conn.getresponse()
            me = json.loads(r.read().decode("utf-8"))
            assert r.status == 200 and me["local"] is True
            assert seen_xff[-1] is None
            conn.close()

            # 3. WebSocket upgrade tunnels bidirectionally and strips upstream Set-Cookie.
            ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
            sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                sock.sendall(
                    (
                        "GET /ws/device-1 HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Authorization: Bearer {tok}\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n"
                    ).encode("ascii")
                )
                resp_buf = bytearray()
                while b"\r\n\r\n" not in resp_buf:
                    chunk = sock.recv(4096)
                    assert chunk, "Unexpected EOF waiting for 101 headers"
                    resp_buf.extend(chunk)
                resp_head = bytes(resp_buf[: resp_buf.index(b"\r\n\r\n")])
                assert b"101 Switching Protocols" in resp_head
                assert b"Set-Cookie" not in resp_head
                sock.sendall(b"ping")
                echo = bytearray()
                while len(echo) < len(b"echo:ping"):
                    part = sock.recv(64)
                    if not part:
                        break
                    echo.extend(part)
                assert bytes(echo) == b"echo:ping"
            finally:
                sock.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)
            upstream.shutdown()
            upstream.server_close()
            upstream_thread.join(timeout=5.0)

    def test_websocket_security_pipelining_cswsh_and_validation(self, tmp_path: Path) -> None:
        import base64
        import hashlib

        def _recv_headers(sock: socket.socket) -> tuple[bytes, bytes]:
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            sep = buf.find(b"\r\n\r\n")
            if sep < 0:
                return bytes(buf), b""
            return bytes(buf[:sep]), bytes(buf[sep + 4 :])

        def _recv_exact(sock: socket.socket, n: int, prefix: bytes = b"") -> bytes:
            out = bytearray(prefix)
            while len(out) < n:
                chunk = sock.recv(min(16384, n - len(out)))
                if not chunk:
                    break
                out.extend(chunk)
            return bytes(out)

        idle_started = threading.Event()

        class _WsEdgeUpstream(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def _accept_for(self) -> str:
                ws_key = self.headers.get("Sec-WebSocket-Key") or ""
                return base64.b64encode(
                    hashlib.sha1(
                        (ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii"),
                        usedforsecurity=False,
                    ).digest()
                ).decode("ascii")

            def do_GET(self) -> None:
                if self.path == "/ws/bad-accept":
                    self.wfile.write(
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Upgrade: websocket\r\n"
                        b"Connection: Upgrade\r\n"
                        b"Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n"
                    )
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if self.path == "/ws/bad-cl":
                    accept = self._accept_for()
                    self.wfile.write(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n"
                            "Content-Length: 5\r\n\r\n"
                        ).encode("ascii")
                    )
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if self.path == "/ws/pipeline":
                    accept = self._accept_for()
                    self.wfile.write(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode("ascii")
                    )
                    self.wfile.flush()
                    expected_len = 48 * 1024
                    recvd = bytearray()
                    while len(recvd) < expected_len:
                        data = self.rfile.read(min(16384, expected_len - len(recvd)))
                        if not data:
                            break
                        recvd.extend(data)
                    self.connection.sendall(bytes(recvd))
                    self.close_connection = True
                    return
                if self.path == "/ws/http10":
                    if (self.headers.get("Upgrade") or "").lower() == "websocket":
                        accept = self._accept_for()
                        self.wfile.write(
                            (
                                "HTTP/1.1 101 Switching Protocols\r\n"
                                "Upgrade: websocket\r\n"
                                "Connection: Upgrade\r\n"
                                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                            ).encode("ascii")
                        )
                        self.wfile.flush()
                        self.close_connection = True
                        return
                    body = b"http10-plain"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/ws/exact-16k":
                    accept = self._accept_for()
                    prefix = (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n"
                        "X-Pad: "
                    ).encode("ascii")
                    pad = b"p" * (16 * 1024 - len(prefix))
                    # Send exact 16 KiB header bytes first, then split \r\n\r\n terminator.
                    self.connection.sendall(prefix + pad)
                    time.sleep(0.02)
                    self.connection.sendall(b"\r\n\r\n")
                    self.close_connection = True
                    return
                if self.path == "/ws/idle":
                    accept = self._accept_for()
                    self.wfile.write(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode("ascii")
                    )
                    self.wfile.flush()
                    idle_started.set()
                    with contextlib.suppress(OSError):
                        self.connection.settimeout(5.0)
                        self.connection.recv(16)
                    self.close_connection = True
                    return
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _WsEdgeUpstream)
        upstream_port = int(upstream.server_address[1])
        upstream_thread = threading.Thread(
            target=upstream.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        upstream_thread.start()

        tok = "ws-edge-security-token-123456"
        ws_key = "dGhlIHNhbXBsZSBub25jZQ=="
        try:
            server, port, thread = self._start_test_server(
                tmp_path / "auth",
                token=tok,
                upstream_port=upstream_port,
            )
            try:
                # Obtain a real HttpOnly session cookie.
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                conn.request(
                    "POST",
                    "/api/auth/login",
                    body=json.dumps({"token": tok}),
                    headers={"Content-Type": "application/json"},
                )
                r = conn.getresponse()
                r.read()
                assert r.status == 200
                cookie = (r.getheader("Set-Cookie") or "").split(";", 1)[0]
                conn.close()

                # 1. Unauthenticated WS -> 401.
                s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                try:
                    s.sendall(
                        (
                            "GET /ws/pipeline HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                        ).encode("ascii")
                    )
                    head, _ = _recv_headers(s)
                    assert head.startswith(b"HTTP/1.1 401 ")
                finally:
                    s.close()

                # 2. Cookie WS with cross-origin Origin or Sec-Fetch-Site: cross-site -> 403.
                for extra in (
                    "Origin: http://evil.example\r\n",
                    f"Origin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\n",
                ):
                    s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                    try:
                        s.sendall(
                            (
                                "GET /ws/pipeline HTTP/1.1\r\n"
                                f"Host: 127.0.0.1:{port}\r\n"
                                f"Cookie: {cookie}\r\n"
                                f"{extra}"
                                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                            ).encode("ascii")
                        )
                        head, _ = _recv_headers(s)
                        assert head.startswith(b"HTTP/1.1 403 ")
                    finally:
                        s.close()

                # 3. Pipelined WS payload > 16 KiB (48 KiB) with same-origin cookie upgrade.
                payload = bytes(i % 251 for i in range(48 * 1024))
                s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                try:
                    req = (
                        "GET /ws/pipeline HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"Cookie: {cookie}\r\n"
                        f"Origin: http://127.0.0.1:{port}\r\n"
                        "Sec-Fetch-Site: same-origin\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    ).encode("ascii")
                    s.sendall(req + payload)
                    head, rest = _recv_headers(s)
                    assert head.startswith(b"HTTP/1.1 101 ")
                    echoed = _recv_exact(s, len(payload), prefix=rest)
                    assert echoed == payload
                finally:
                    s.close()

                # 4. Bad Sec-WebSocket-Key -> 400; HTTP/1.0 does not forward upgrade (200).
                s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                try:
                    s.sendall(
                        (
                            "GET /ws/pipeline HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Authorization: Bearer {tok}\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            "Sec-WebSocket-Key: not-a-valid-key\r\n"
                            "Sec-WebSocket-Version: 13\r\n\r\n"
                        ).encode("ascii")
                    )
                    head, _ = _recv_headers(s)
                    assert head.startswith(b"HTTP/1.1 400 ")
                finally:
                    s.close()

                s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                try:
                    s.sendall(
                        (
                            "GET /ws/http10 HTTP/1.0\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Authorization: Bearer {tok}\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                        ).encode("ascii")
                    )
                    head, rest = _recv_headers(s)
                    assert head.startswith(b"HTTP/1.1 200 ")
                    body = _recv_exact(s, len(b"http10-plain"), prefix=rest)
                    assert body == b"http10-plain"
                finally:
                    s.close()

                # 4b. Split \r\n\r\n terminator at exact 16 KiB header limit still succeeds (101).
                s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                try:
                    s.sendall(
                        (
                            "GET /ws/exact-16k HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Authorization: Bearer {tok}\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                        ).encode("ascii")
                    )
                    head, _ = _recv_headers(s)
                    assert head.startswith(b"HTTP/1.1 101 ")
                finally:
                    s.close()

                # 5. Upstream bad Sec-WebSocket-Accept and forbidden Content-Length on 101 -> 502.
                for bad_path in ("/ws/bad-accept", "/ws/bad-cl"):
                    s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                    try:
                        s.sendall(
                            (
                                f"GET {bad_path} HTTP/1.1\r\n"
                                f"Host: 127.0.0.1:{port}\r\n"
                                f"Authorization: Bearer {tok}\r\n"
                                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                                f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                            ).encode("ascii")
                        )
                        head, _ = _recv_headers(s)
                        assert head.startswith(b"HTTP/1.1 502 "), (
                            f"Expected 502 for {bad_path}: {head!r}"
                        )
                    finally:
                        s.close()

                # 6. Idle WebSocket tunnel wakes immediately on server shutdown (no 300s hang).
                idle_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                try:
                    idle_sock.sendall(
                        (
                            "GET /ws/idle HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{port}\r\n"
                            f"Authorization: Bearer {tok}\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                        ).encode("ascii")
                    )
                    head, _ = _recv_headers(idle_sock)
                    assert head.startswith(b"HTTP/1.1 101 ")
                    assert idle_started.wait(timeout=3.0)
                    t0 = time.monotonic()
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=3.0)
                    assert not thread.is_alive()
                    # Confirm shutdown woke tunnel promptly (well below 5s poll/idle timers).
                    idle_sock.settimeout(2.0)
                    assert idle_sock.recv(16) == b""
                    assert (time.monotonic() - t0) < 3.0
                finally:
                    idle_sock.close()
            finally:
                if thread.is_alive():
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=5.0)

            # 7. --allow-unauthenticated still blocks browser CSWSH/CSRF with cross-origin Origin.
            unauth_server, unauth_port, unauth_thread = self._start_test_server(
                tmp_path / "unauth",
                token=None,
                allow_unauthenticated=True,
                upstream_port=upstream_port,
            )
            try:
                s = socket.create_connection(("127.0.0.1", unauth_port), timeout=5.0)
                try:
                    s.sendall(
                        (
                            "GET /ws/pipeline HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{unauth_port}\r\n"
                            "Origin: http://evil.example\r\n"
                            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                        ).encode("ascii")
                    )
                    head, _ = _recv_headers(s)
                    assert head.startswith(b"HTTP/1.1 403 ")
                finally:
                    s.close()

                conn = http.client.HTTPConnection("127.0.0.1", unauth_port, timeout=5.0)
                conn.request(
                    "PUT",
                    "/api/phones/dev1",
                    body=b"{}",
                    headers={"Origin": "http://evil.example"},
                )
                r = conn.getresponse()
                r.read()
                assert r.status == 403

                # Cross-origin POST /api/actions/* (e.g. text/plain no-cors CSRF) -> 403,
                # while same-origin console and non-browser CLI (no Origin/Sec-Fetch-Site) succeed.
                conn.request(
                    "POST",
                    "/api/actions/setup-xcode-url",
                    body=b'{"url":"https://attacker.example/evil.pkg"}',
                    headers={"Origin": "http://evil.example", "Content-Type": "text/plain"},
                )
                r = conn.getresponse()
                r.read()
                assert r.status == 403

                with patch.object(
                    unauth_server.manager,
                    "trigger_install_engine",
                    return_value={"job_id": "ok", "status": "running"},
                ):
                    # Same-origin browser request succeeds.
                    conn.request(
                        "POST",
                        "/api/actions/install-engine",
                        body=b"{}",
                        headers={
                            "Origin": f"http://127.0.0.1:{unauth_port}",
                            "Sec-Fetch-Site": "same-origin",
                        },
                    )
                    r = conn.getresponse()
                    r.read()
                    assert r.status == 202

                    # Non-browser CLI (curl) omitting Origin & Sec-Fetch-Site succeeds.
                    conn.request("POST", "/api/actions/install-engine", body=b"{}")
                    r = conn.getresponse()
                    r.read()
                    assert r.status == 202
                conn.close()
            finally:
                unauth_server.shutdown()
                unauth_server.server_close()
                unauth_thread.join(timeout=5.0)
        finally:
            upstream.shutdown()
            upstream.server_close()
            upstream_thread.join(timeout=5.0)

    def test_proxy_traversal_headers_cors_and_csp_edge_cases(self, tmp_path: Path) -> None:
        from simbox.deploy.server import _rewrite_upstream_csp

        # Structural CSP rewriting edge cases.
        assert (
            _rewrite_upstream_csp("default-src 'self'; frame-ancestors *; x-frame-ancestors 'none'")
            == "default-src 'self'; frame-ancestors 'self'; x-frame-ancestors 'none'"
        )
        assert (
            _rewrite_upstream_csp(
                "frame-ancestors 'none' 'self', frame-ancestors http://127.0.0.1:8081"
            )
            == "frame-ancestors 'self', frame-ancestors 'self'"
        )

        seen_headers: list[dict[str, str]] = []

        class _HeaderInspectUpstream(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def _reply(self) -> None:
                seen_headers.append({k.lower(): v for k, v in self.headers.items()})
                length = int(self.headers.get("Content-Length") or "0")
                if length:
                    self.rfile.read(length)
                body = f"{self.command}:{self.path}".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Access-Control-Allow-Origin", "https://evil.example")
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Trailer", "Digest")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._reply()

            def do_PUT(self) -> None:
                self._reply()

            def do_DELETE(self) -> None:
                self._reply()

            def do_PATCH(self) -> None:
                self._reply()

        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HeaderInspectUpstream)
        upstream_port = int(upstream.server_address[1])
        upstream_thread = threading.Thread(
            target=upstream.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        upstream_thread.start()

        tok = "proxy-hardening-token-123456"
        server, port, thread = self._start_test_server(
            tmp_path,
            token=tok,
            upstream_port=upstream_port,
        )
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            # 1. Path traversal on root prefixes rejected (404/400, never reaches upstream).
            for bad_path in (
                "/api/hub/../../secret",
                "/ws/../secret",
                "/devicemodel/%2e%2e%2fsecret",
                "/sim/../../etc/passwd",
                "/sim/foo\\bar",
            ):
                conn.request("GET", bad_path, headers={"Authorization": f"Bearer {tok}"})
                r = conn.getresponse()
                r.read()
                assert r.status in {400, 404}
            assert seen_headers == []

            # 2. Non-ASCII target returns clean 400 (no uncaught UnicodeEncodeError).
            raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                raw_sock.sendall(
                    b"GET /sim/\xff HTTP/1.1\r\n"
                    + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                    + f"Authorization: Bearer {tok}\r\n\r\n".encode("ascii")
                )
                raw_resp = raw_sock.recv(4096)
                assert raw_resp.startswith(b"HTTP/1.1 400 ")
            finally:
                raw_sock.close()

            # 3. Cloud proxy headers & Origin stripped on request; CORS stripped on response.
            conn.request(
                "PUT",
                "/api/phones/dev-1",
                body=b'{"x":1}',
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Origin": f"http://127.0.0.1:{port}",
                    "X-Forwarded-For": "198.51.100.1",
                    "X-Real-IP": "198.51.100.1",
                    "Forwarded": "for=198.51.100.1",
                    "X-Forwarded-Host": "evil.example",
                    "CF-Connecting-IP": "198.51.100.1",
                    "Fly-Client-IP": "198.51.100.1",
                },
            )
            r = conn.getresponse()
            body = r.read()
            assert r.status == 200
            assert body == b"PUT:/api/phones/dev-1"
            assert r.getheader("Access-Control-Allow-Origin") is None
            assert r.getheader("Access-Control-Allow-Credentials") is None
            assert r.getheader("Trailer") is None
            forwarded = seen_headers[-1]
            for stripped in (
                "origin",
                "x-forwarded-for",
                "x-real-ip",
                "forwarded",
                "x-forwarded-host",
                "cf-connecting-ip",
                "fly-client-ip",
            ):
                assert stripped not in forwarded

            for method in ("PATCH", "DELETE"):
                conn.request(
                    method,
                    "/api/phones/dev-1",
                    headers={"Authorization": f"Bearer {tok}"},
                )
                r = conn.getresponse()
                assert r.status == 200
                assert r.read() == f"{method}:/api/phones/dev-1".encode()
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)
            upstream.shutdown()
            upstream.server_close()
            upstream_thread.join(timeout=5.0)

    def test_shutdown_cancels_active_upload_and_never_logs_auto_token(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        from simbox.deploy.server import run_deploy_server

        # 1. Active upload interrupted by shutdown cleans up its staging dir completely.
        tok = "upload-cancel-secret-token-123"
        paths = SimboxPaths(home=tmp_path / "cancel-home")
        cfg = DeployConfig(
            host="127.0.0.1",
            port=0,
            upstream_port=18999,
            auth_token=tok,
        )
        with patch(
            "simbox.deploy.onboarding.probe_host_capabilities",
            return_value=_make_fake_caps("native"),
        ):
            server, _t, _g = create_deploy_server(paths, cfg)
        port = int(server.server_address[1])
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            with patch(
                "simbox.deploy.server.shutil.disk_usage",
                return_value=MagicMock(free=10 * 1024**3),
            ):
                # Declare 4 MiB upload, send only 64 KiB, then trigger server shutdown.
                headers = (
                    "POST /api/actions/upload-xcode HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {tok}\r\n"
                    "X-Simbox-Filename: XcodeSystemResources.pkg\r\n"
                    f"Content-Length: {4 * 1024 * 1024}\r\n\r\n"
                ).encode("ascii")
                sock.sendall(headers + b"A" * (64 * 1024))
                tmp_root = paths.home / "tmp"
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if any(p.name.startswith("xcode-upload-") for p in tmp_root.iterdir()):
                        break
                    time.sleep(0.02)
                assert any(p.name.startswith("xcode-upload-") for p in tmp_root.iterdir())

                server.manager.request_shutdown()
                server.shutdown()
                server.server_close()
                server.wait_for_active_uploads(timeout=5.0)
                thread.join(timeout=5.0)
                assert [p for p in tmp_root.iterdir() if p.name.startswith("xcode-")] == []
                # New jobs are atomically rejected once shutdown has begun.
                with pytest.raises(HostCheckError, match="shutting down"):
                    server.manager.start_job("noop", "noop", lambda: {})
        finally:
            sock.close()
            if thread.is_alive():
                server.shutdown()
                server.server_close()
                thread.join(timeout=5.0)

        # 2. run_deploy_server with auto_token=True NEVER logs the secret value.
        log_paths = SimboxPaths(home=tmp_path / "auto-log-home")
        log_cfg = DeployConfig(
            host="127.0.0.1",
            port=0,
            upstream_port=18998,
            auto_token=True,
        )
        with (
            patch(
                "simbox.deploy.onboarding.probe_host_capabilities",
                return_value=_make_fake_caps("native"),
            ),
            patch.object(SimboxDeployServer, "serve_forever", return_value=None),
            caplog.at_level("WARNING", logger="simbox.deploy"),
        ):
            rc = run_deploy_server(log_paths, log_cfg)
        assert rc == 0
        saved_tok = (log_paths.home / "deploy-token").read_text(encoding="utf-8").strip()
        assert len(saved_tok) >= 12
        combined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
        assert "deploy-token" in combined_logs
        assert saved_tok not in combined_logs

    def test_trusted_proxies_isolate_rate_limits_and_abandoned_stage_cleanup(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        tmp_root = paths.home / "tmp"
        tmp_root.mkdir(parents=True)

        # 1. Abandoned staging cleanup reclaims unlocked dir but preserves live-locked dir.
        abandoned = tmp_root / "xcode-upload-stale"
        abandoned.mkdir()
        (abandoned / "upload.pkg").write_bytes(b"stale")

        live = tmp_root / "xcode-url-live"
        live.mkdir()
        (live / "upload.pkg").write_bytes(b"active")
        live_lock_fd = acquire_stage_lock(live)
        try:
            removed = cleanup_abandoned_staging_dirs(paths)
            assert removed == 1
            assert not abandoned.exists()
            assert live.exists()

            # When the staging-root lock is busy, cleanup defers promptly without deleting.
            deferred = tmp_root / "xcode-upload-deferred"
            deferred.mkdir()
            root_fd = os.open(
                tmp_root / ".simbox-stage-root.lock",
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
            )
            try:
                import fcntl

                fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                assert cleanup_abandoned_staging_dirs(paths, timeout=0.05) == 0
                assert deferred.exists()
            finally:
                unlock_and_close(root_fd)
            assert cleanup_abandoned_staging_dirs(paths) == 1
            assert not deferred.exists()
        finally:
            unlock_and_close(live_lock_fd)

        # 2. Trusted proxy XFF isolates per-client rate limiting without locking out other users.
        tok = "trusted-proxy-secret-token-12345"

        cfg = DeployConfig(
            host="127.0.0.1",
            port=0,
            upstream_port=18997,
            auth_token=tok,
            trusted_proxies=("::ffff:127.0.0.0/120", "::1", "::ffff:192.0.2.0/120"),
        )
        # Also verify from_env_and_args normalizes IPv4-mapped CIDRs cleanly.
        env_cfg = DeployConfig.from_env_and_args(
            env={
                "SIMBOX_AUTH_TOKEN": tok,
                "SIMBOX_TRUSTED_PROXIES": "::ffff:127.0.0.0/120,::1,::ffff:192.0.2.0/120",
            },
            host="127.0.0.1",
        )
        assert "127.0.0.0/24" in env_cfg.trusted_proxies
        assert "192.0.2.0/24" in env_cfg.trusted_proxies
        with patch(
            "simbox.deploy.onboarding.probe_host_capabilities",
            return_value=_make_fake_caps("native"),
        ):
            server, _t, _g = create_deploy_server(paths, cfg)
        port = int(server.server_address[1])
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            for _ in range(11):
                conn.request(
                    "GET",
                    "/api/status",
                    headers={
                        "Authorization": "Bearer wrong-token",
                        "X-Forwarded-For": "203.0.113.10",
                    },
                )
                r = conn.getresponse()
                r.read()
            # Client 203.0.113.10 is now rate-limited (429), even when spoofing left-hand XFF...
            for xff in ("203.0.113.10", "198.51.100.99, 203.0.113.10, 127.0.0.1"):
                conn.request(
                    "GET",
                    "/api/status",
                    headers={
                        "Authorization": f"Bearer {tok}",
                        "X-Forwarded-For": xff,
                    },
                )
                r_blocked = conn.getresponse()
                r_blocked.read()
                assert r_blocked.status == 429

            # ...while a distinct client 203.0.113.20 behind the SAME trusted proxy succeeds!
            with patch("simbox.deploy.onboarding.get_x86sim_status") as mock_st:
                mock_st.return_value.installed = False
                mock_st.return_value.tag = None
                mock_st.return_value.source = "missing"
                conn.request(
                    "GET",
                    "/api/status",
                    headers={
                        "Authorization": f"Bearer {tok}",
                        "X-Forwarded-For": "203.0.113.20",
                    },
                )
                r_ok = conn.getresponse()
                r_ok.read()
                assert r_ok.status == 200

            # Malformed right-hand XFF fails closed to peer IP (127.0.0.1), never trusting left hop.
            for _ in range(11):
                conn.request(
                    "GET",
                    "/api/status",
                    headers={
                        "Authorization": "Bearer wrong-token",
                        "X-Forwarded-For": "198.51.100.77, not-an-ip",
                    },
                )
                r = conn.getresponse()
                r.read()
            conn.request(
                "GET",
                "/api/status",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "X-Forwarded-For": "198.51.100.88, still-not-an-ip",
                },
            )
            r_peer_limited = conn.getresponse()
            r_peer_limited.read()
            assert r_peer_limited.status == 429
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)

    def test_unauthenticated_loopback_requires_one_literal_local_host(self, tmp_path: Path) -> None:
        server, port, thread = self._start_test_server(tmp_path, token=None)
        try:
            assert not server.auth.enabled
            for method, path in (
                ("GET", "/api/status"),
                ("HEAD", "/healthz"),
                ("POST", "/api/actions/install-engine"),
                ("PUT", "/sim/a"),
                ("DELETE", "/sim/a"),
                ("GET", "/sim/socket"),
            ):
                with contextlib.closing(
                    http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                ) as conn:
                    headers = {
                        "Host": "attacker.example",
                        "Origin": "http://attacker.example",
                        "X-Simbox-Request": "1",
                    }
                    if path.endswith("socket"):
                        headers.update({"Connection": "Upgrade", "Upgrade": "websocket"})
                    conn.request(method, path, headers=headers)
                    response = conn.getresponse()
                    assert response.status == 403
                    response.read()
            for hosts, status in (
                ([], 403),
                (["localhost", "example.org"], 403),
                (["localhost:0"], 403),
                (["localhost@evil.test"], 403),
                (["localhost.evil.test"], 403),
                (["localhost:65536"], 403),
                (["[::1]"], 200),
                ([f"127.0.0.1:{port}"], 200),
                (["LOCALHOST"], 200),
            ):
                with contextlib.closing(
                    http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                ) as conn:
                    conn.putrequest("GET", "/healthz", skip_host=True)
                    for host in hosts:
                        conn.putheader("Host", host)
                    conn.endheaders()
                    response = conn.getresponse()
                    assert response.status == status
                    response.read()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_ipv6_loopback_bind(self, tmp_path: Path) -> None:
        if not socket.has_ipv6:
            pytest.skip("IPv6 not enabled")
        try:
            test_sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            test_sock.bind(("::1", 0))
            test_sock.close()
        except OSError:
            pytest.skip("IPv6 loopback unavailable in test sandbox")

        ipv6_tok = "ipv6-secret-token-123456"
        server, port, thread = self._start_test_server(
            tmp_path,
            token=ipv6_tok,
            host="::1",
        )
        try:
            conn = http.client.HTTPConnection("::1", port, timeout=5.0)
            conn.request("GET", "/healthz")
            r = conn.getresponse()
            doc = json.loads(r.read().decode("utf-8"))
            assert r.status == 200 and doc["ok"] is True
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)

    @pytest.mark.parametrize("ready", [True, False])
    def test_boot_job_checks_readiness_before_starting_proxy(
        self, tmp_path: Path, ready: bool
    ) -> None:
        from simbox.native import NativeBootResult

        mgr = OnboardingManager(
            SimboxPaths(home=tmp_path / "simbox"),
            DeployConfig(host="127.0.0.1", port=8080),
            capabilities=_make_fake_caps(),
        )
        with (
            patch("simbox.deploy.onboarding.NativeSimulatorClient") as client,
            patch.object(mgr, "_ensure_upstream_serve", return_value=True) as proxy,
            patch.object(mgr, "_probe_native_state", return_value={"engine_installed": False}),
        ):
            client.return_value.list_devices.return_value = []
            client.return_value.start_device.return_value = NativeBootResult(
                "iphone18", 2.0, ready, "running"
            )
            mgr.trigger_boot_device(name="iphone18", preset="iphone-18-pro")
            mgr.wait_for_shutdown()
            job = mgr.snapshot_state()["last_job"]
        if ready:
            assert job["status"] == "succeeded"
            proxy.assert_called_once_with(mgr.capabilities)
        else:
            assert job["status"] == "failed"
            assert "iphone18" in job["error"]
            assert "simbox native devices" in job["hint"]
            proxy.assert_not_called()

    def test_dev_only_mode_blocks_local_boot_cleanly(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        cfg = DeployConfig(host="127.0.0.1", port=8080)
        mgr = OnboardingManager(paths, cfg, capabilities=_make_fake_caps("dev-only"))
        with pytest.raises(HostCheckError, match="dev-only"):
            mgr.trigger_boot_device(name="iphone18", preset="iphone-18-pro")


class TestServeCliAndUiConsistency:
    def test_apple_notice_before_onboarding_actions(self) -> None:
        notice = CONSOLE_HTML.index("NOTICE.md#apple-licensing-risks")
        assert CONSOLE_HTML.index('id="onboarding-card"') < notice
        assert notice < CONSOLE_HTML.index('id="btn-install-engine"')

    def test_console_html_presets_all_resolve(self) -> None:
        select_match = re.search(
            r'<select id="dev-preset"[^>]*>(.*?)</select>',
            CONSOLE_HTML,
            re.DOTALL,
        )
        assert select_match is not None
        options = re.findall(r'<option\s+value="([^"]+)"', select_match.group(1))
        assert len(options) >= 5
        for slug in options:
            assert resolve_native_device_preset(slug) is not None, f"Invalid UI preset: {slug!r}"

    def test_serve_check_cli_json(self, capsys: pytest.CaptureFixture[str]) -> None:
        with patch("simbox.cli.probe_host_capabilities", return_value=_make_fake_caps("native")):
            rc = main(["serve", "check", "--json"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["mode"] == "native"
        assert payload["platform_hint"] == "fly"

    def test_cli_import_does_not_eagerly_load_deploy_or_http_server(self) -> None:
        code = (
            "import sys, simbox.cli; "
            "simbox.cli.build_parser(); "
            "loaded = [m for m in ('simbox.deploy', 'http.server', 'http.client', 'ssl') "
            "if m in sys.modules]; "
            "assert loaded == [], f'Eagerly imported: {loaded}'"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env={"PYTHONPATH": str(REPO_ROOT / "src")},
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    def test_parser_registers_serve_subcommands(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["serve", "start", "--port", "9090", "--auto-token"])
        assert args.command == "serve"
        assert args.serve_cmd == "start"
        assert args.port == 9090
        assert args.auto_token is True


class TestDeployTemplatesCleanRoomAndSyntax:
    def test_docker_targets_use_native_packages_and_opt_in_bootstrap(self) -> None:
        instructions = "\n".join(
            line
            for line in (REPO_ROOT / "Dockerfile").read_text().splitlines()
            if not line.lstrip().startswith("#")
        )
        assert not re.search(r"amd64|x86[_-]64|x64", instructions, re.IGNORECASE)
        assert "mesa-vulkan-drivers" in instructions
        assert "FROM cpu AS runtime" in instructions and "FROM cpu AS gpu" in instructions
        assert "SIMBOX_AUTO_BOOTSTRAP=0" in instructions

    def test_all_deploy_templates_parse_and_contain_zero_apple_assets(self) -> None:
        assert (REPO_ROOT / "Dockerfile").is_file()
        assert (REPO_ROOT / ".dockerignore").is_file()
        assert (REPO_ROOT / "deploy" / "README.md").is_file()

        for rel in (
            "deploy/fly/fly.toml",
            "deploy/fly/fly.gpu.toml",
            "deploy/railway/railway.toml",
        ):
            parsed = tomllib.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
            assert isinstance(parsed, dict)

        # Ensure fly.gpu.toml uses valid gpu_kind syntax without invalid size+cpus clash.
        fly_gpu = tomllib.loads((REPO_ROOT / "deploy/fly/fly.gpu.toml").read_text(encoding="utf-8"))
        vm_block = fly_gpu["vm"][0]
        assert vm_block["gpu_kind"] == "l40s"
        assert "cpus" not in vm_block

        for rel in (
            "deploy/railway/railway.json",
            "deploy/runpod/template.json",
        ):
            parsed = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
            assert isinstance(parsed, dict)

        dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        assert "/healthz" in dockerfile
        assert "APPIMAGE_EXTRACT_AND_RUN=1" in dockerfile
        assert "SIMBOX_PORT" in dockerfile

        cloud_init = (REPO_ROOT / "deploy/cloud-init.yaml").read_text(encoding="utf-8")
        assert "--project-directory /opt/simbox" in cloud_init
        assert "-f /opt/simbox/docker-compose.yml" not in cloud_init

        kvm_overlay = (REPO_ROOT / "deploy/docker-compose.kvm.yml").read_text(encoding="utf-8")
        assert "/dev/kvm:/dev/kvm" in kvm_overlay
        assert "/dev/dri:/dev/dri" not in kvm_overlay

        for rel in (
            "render.yaml",
            "deploy/docker-compose.yml",
            "deploy/docker-compose.nvidia.yml",
            "deploy/docker-compose.amd.yml",
            "deploy/docker-compose.kvm.yml",
            ".do/deploy.template.yaml",
            "deploy/digitalocean/app-spec.yaml",
            "deploy/cloud-init.yaml",
        ):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            assert len(text) > 50
            assert "simbox" in text


def test_export_report_omits_host_details(capsys: pytest.CaptureFixture[str]) -> None:
    with patch("simbox.cli.probe_host_capabilities", return_value=_make_fake_caps()):
        assert main(["serve", "check", "--export-report"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert set(report) == {
        "version",
        "platform",
        "arch",
        "mode",
        "namespaces",
        "kvm",
        "fuse",
        "gpu",
    }
    assert report["platform"] == "fly"
    assert report["mode"] == "native"


@pytest.mark.parametrize(
    ("mode", "installed", "ready", "boot", "expected"),
    [
        ("dev-only", True, True, True, "unavailable"),
        ("native", False, False, False, "install-engine"),
        ("native", True, False, True, "setup-required"),
        ("full", True, True, False, "boot-blocked"),
        ("native", True, True, True, "ready"),
    ],
)
def test_simulator_readiness_is_separate_from_gateway(
    tmp_path: Path, mode: str, installed: bool, ready: bool, boot: bool, expected: str
) -> None:
    manager = OnboardingManager(
        SimboxPaths(home=tmp_path),
        DeployConfig(host="127.0.0.1", port=8080),
        capabilities=_make_fake_caps(mode),
    )
    state = {"engine_installed": installed, "native_ready": ready, "can_boot_now": boot}
    with patch.object(manager, "_probe_native_state", return_value=state):
        snapshot = manager.snapshot_state()
    assert snapshot["ok"] is True
    assert snapshot["simulator"] == expected
    assert snapshot["feedback_report"]["simulator"] == expected
    if mode == "dev-only":
        with pytest.raises(HostCheckError, match="dev-only"):
            manager.trigger_fetch_runtime("24B8117")


def test_deployment_checks_container_memory_and_low_disk(tmp_path: Path) -> None:
    mem = tmp_path / "meminfo"
    mem.write_text("MemTotal: 8388608 kB\nMemAvailable: 6291456 kB\n")
    (tmp_path / "memory.max").write_text(str(512 * 1024**2))
    (tmp_path / "memory.current").write_text(str(64 * 1024**2))
    with (
        patch("simbox.deploy.probe._PROC_MEMINFO", mem),
        patch("simbox.deploy.probe._CGROUP", tmp_path),
        patch("simbox.deploy.probe._probe_disk_free_gb", return_value=1.0),
    ):
        caps = probe_host_capabilities(SimboxPaths(home=tmp_path), env={})
    assert caps.mem_total_mb == 512
    assert caps.mem_available_mb == 448
    assert any("512 MiB" in message for message in caps.warnings)
    assert any("1.0 GiB" in message for message in caps.warnings)


_COPY_MODE = "runs without root or namespaces (nonroot mode: each device's prefix is a copy)"


@pytest.mark.parametrize(
    ("uid", "level", "detail", "failure", "expected"),
    [
        (1000, "ok", _COPY_MODE, "", "setup-required"),
        (0, "ok", _COPY_MODE, "", "unavailable"),
        (1000, "warn", _COPY_MODE, "", "unavailable"),
        (1000, "ok", "runs without root (user namespace)", "", "unavailable"),
        (1000, "ok", "runs without root", "", "unavailable"),
        (1000, "ok", _COPY_MODE, "Programs", "unavailable"),
        (1000, "ok", _COPY_MODE, "Disk space", "unavailable"),
    ],
)
def test_nonroot_engine_evidence(
    tmp_path: Path, uid: int, level: str, detail: str, failure: str, expected: str
) -> None:
    manager = OnboardingManager(
        SimboxPaths(home=tmp_path), DeployConfig(), capabilities=_make_fake_caps("dev-only")
    )
    checks = [
        {"name": "Darling", "level": level, "detail": detail},
        {"name": "Runtimes", "level": "fail", "detail": "none installed"},
    ]
    if failure:
        checks.append({"name": failure, "level": "fail", "detail": "unavailable"})
    report = parse_x86sim_check_json(
        json.dumps(
            {
                "schema": 1,
                "ready": False,
                "checks": checks,
                "limits": {"can_boot": True},
            }
        )
    )
    with (
        patch("simbox.deploy.probe.platform.system", return_value="Linux"),
        patch("simbox.deploy.probe.os.geteuid", return_value=uid),
        patch("simbox.deploy.onboarding.get_x86sim_status") as installed,
        patch("simbox.deploy.onboarding.NativeSimulatorClient") as client,
        patch("simbox.deploy.onboarding.check_tcp_loopback_open", return_value=False),
        patch.object(manager, "start_job") as start,
    ):
        installed.return_value.installed = True
        client.return_value.status.return_value = report
        result = manager.snapshot_state()
        assert result["simulator"] == expected
        assert result["feedback_report"]["namespaces"] is False
        with pytest.raises(HostCheckError):
            manager.trigger_boot_device()
        if expected == "unavailable":
            assert result["capabilities"]["mode"] == "dev-only"
            if failure:
                assert failure in result["capabilities"]["mode_reason"]
            with pytest.raises(HostCheckError):
                manager.trigger_fetch_runtime("24B8117")
            start.assert_not_called()
        else:
            assert result["capabilities"]["mode"] == "native"
            manager.trigger_fetch_runtime("24B8117")
            start.assert_called_once()
            manager.invalidate_state_cache()
            client.return_value.status.side_effect = HostCheckError("check timed out")
            assert manager.snapshot_state()["simulator"] == "unavailable"


def test_nonroot_boot_requires_limits_and_passes_verified_mode_to_proxy(tmp_path: Path) -> None:
    manager = OnboardingManager(
        SimboxPaths(home=tmp_path), DeployConfig(), capabilities=_make_fake_caps("dev-only")
    )
    state = dict(
        engine_installed=True,
        namespace_free_darling=True,
        host_capable=True,
        native_ready=True,
        can_boot_now=False,
    )
    with (
        patch("simbox.deploy.probe.platform.system", return_value="Linux"),
        patch("simbox.deploy.probe.os.geteuid", return_value=1000),
        patch.object(manager, "_probe_native_state", return_value=state),
        patch("simbox.deploy.onboarding.NativeSimulatorClient") as client,
        patch("simbox.deploy.onboarding.check_tcp_loopback_open", return_value=False),
        patch("simbox.deploy.onboarding.get_x86sim_status") as installed,
        patch("simbox.deploy.onboarding.NativeTurboClient") as turbo,
    ):
        installed.return_value.installed = True
        assert manager.snapshot_state()["simulator"] == "boot-blocked"
        with pytest.raises(HostCheckError, match="boot checks"):
            manager.trigger_boot_device()
        state["can_boot_now"] = True
        assert manager.snapshot_state()["simulator"] == "ready"
        manager.trigger_boot_device(name="iphone18", preset="iphone-18-pro")
        manager.wait_for_shutdown(timeout=5.0)
        client.return_value.start_device.assert_called_once()
        turbo.return_value.serve_start.assert_called_once_with(
            background=True, listen=f"127.0.0.1:{manager.config.upstream_port}", timeout=30.0
        )


def test_nonroot_boot_rechecks_after_setup_completes_mid_probe(tmp_path: Path) -> None:
    manager = OnboardingManager(
        SimboxPaths(home=tmp_path), DeployConfig(), capabilities=_make_fake_caps("dev-only")
    )
    finish_setup = threading.Event()

    def setup() -> dict[str, Any]:
        assert finish_setup.wait(5)
        return {}

    def status(*, timeout: float) -> X86SimReadiness:
        ready = manager.state_event.is_set()
        if not ready:
            finish_setup.set()
            assert manager.state_event.wait(5)
        return X86SimReadiness(
            binary_path=None,
            ready=ready,
            host_capable=True,
            udmabuf_shared=False,
            rootless_darling=False,
            aot_available=False,
            can_boot_now=ready,
            mem_available_mb=None,
            checks=(X86SimCheckItem("Darling", "ok", _COPY_MODE),),
        )

    with (
        patch("simbox.deploy.probe.platform.system", return_value="Linux"),
        patch("simbox.deploy.probe.os.geteuid", return_value=1000),
        patch("simbox.deploy.onboarding.get_x86sim_status") as installed,
        patch("simbox.deploy.onboarding.NativeSimulatorClient") as client,
        patch("simbox.deploy.onboarding.check_tcp_loopback_open", return_value=False),
    ):
        installed.return_value.installed = True
        client.return_value.status.side_effect = status
        manager.start_job("setup", "installing", setup)
        with patch.object(manager, "start_job") as boot:
            manager.trigger_boot_device()
            boot.assert_called_once()
        assert manager.snapshot_state()["simulator"] == "ready"
        assert client.return_value.status.call_count == 2


def test_native_probe_stops_after_two_invalidations(tmp_path: Path) -> None:
    manager = OnboardingManager(
        SimboxPaths(home=tmp_path), DeployConfig(), capabilities=_make_fake_caps()
    )

    def invalidate(port: int) -> bool:
        manager.invalidate_state_cache()
        return False

    with (
        patch("simbox.deploy.onboarding.get_x86sim_status") as installed,
        patch("simbox.deploy.onboarding.check_tcp_loopback_open", side_effect=invalidate) as probe,
    ):
        installed.return_value.installed = False
        assert not manager.snapshot_state()["onboarding"]["can_boot_now"]
        assert probe.call_count == 2
        assert manager._native_cache is None


def test_upload_deadline_bounds_each_recv_and_rejects_late_final_byte(tmp_path: Path) -> None:
    from simbox.deploy.server import _DeployRequestHandler

    handler = object.__new__(_DeployRequestHandler)
    handler.headers = {"X-Simbox-Filename": "Xcode.xip"}
    handler.server = MagicMock(
        config=DeployConfig(), paths=SimboxPaths(home=tmp_path), _shutdown_signaled=False
    )
    manager = handler.server.manager
    manager.stop_event = threading.Event()
    handler.connection = MagicMock()
    handler.connection.gettimeout.return_value = 30.0
    handler._declared_body_len = 2
    handler.rfile = MagicMock()
    handler.rfile.read1.side_effect = [b"a", b"b"]
    with (
        patch("simbox.deploy.server.time") as clock,
        patch("simbox.deploy.server.shutil.disk_usage", return_value=MagicMock(free=10**10)),
    ):
        clock.monotonic.side_effect = [0.0, 1.0, 1799.5, 1799.75, 1800.0]
        with pytest.raises(HostCheckError, match="wall-clock deadline"):
            handler._handle_upload_xcode()
    assert [call.args[0] for call in handler.connection.settimeout.call_args_list] == [
        30.0,
        0.25,
        30.0,
    ]
    assert handler.rfile.read1.call_count == 2
    handler.rfile.read.assert_not_called()
    manager.trigger_setup_xcode_staged_file.assert_not_called()
    manager.release_upload_slot.assert_called_once()
    assert not list((tmp_path / "tmp").glob("xcode-upload-*"))


def test_snapshot_rechecks_when_setup_finishes_after_probe(tmp_path: Path) -> None:
    manager = OnboardingManager(
        SimboxPaths(home=tmp_path), DeployConfig(), capabilities=_make_fake_caps()
    )
    finish = threading.Event()

    def work() -> dict[str, Any]:
        assert finish.wait(5)
        return {}

    manager.start_job("install-engine", "installing", work)

    def probe() -> dict[str, Any]:
        installed = finish.is_set()
        finish.set()
        for thread in manager._worker_threads:
            thread.join(timeout=2)
            assert not thread.is_alive()
        return {"engine_installed": installed, "can_boot_now": False, "native_ready": False}

    with patch.object(manager, "_probe_native_state", side_effect=probe):
        state = manager.snapshot_state()
    assert state["last_job"]["status"] == "succeeded"
    assert state["onboarding"]["engine_installed"] is True
    assert state["simulator"] == "setup-required"


def test_status_resamples_memory_disk_and_warnings_without_full_probe(tmp_path: Path) -> None:
    manager = OnboardingManager(
        SimboxPaths(home=tmp_path), DeployConfig(), capabilities=_make_fake_caps()
    )
    with (
        patch("simbox.deploy.onboarding.probe_host_capabilities") as full,
        patch.object(manager, "_probe_native_state", return_value={"engine_installed": False}),
        patch("simbox.deploy.probe._read_proc_meminfo_mb", side_effect=[(512, 300), (16384, 9000)]),
        patch("simbox.deploy.probe._probe_disk_free_gb", side_effect=[1.0, 100.0]),
    ):
        low = manager.snapshot_state()["capabilities"]
        normal = manager.snapshot_state()["capabilities"]
    full.assert_not_called()
    assert (low["mem_available_mb"], low["disk_free_gb"]) == (300, 1.0)
    assert (normal["mem_available_mb"], normal["disk_free_gb"]) == (9000, 100.0)
    assert low["warnings"] and not normal["warnings"]


def test_nonroot_auto_bootstrap_and_setup_start_checked_proxy(tmp_path: Path) -> None:
    manager = OnboardingManager(
        SimboxPaths(home=tmp_path),
        DeployConfig(auto_bootstrap=True, auto_fetch_runtime="24B8117"),
        capabilities=_make_fake_caps("dev-only"),
    )
    state = {"engine_installed": True, "namespace_free_darling": True, "host_capable": True}
    with (
        patch("simbox.deploy.probe.platform.system", return_value="Linux"),
        patch("simbox.deploy.probe.os.geteuid", return_value=1000),
        patch.object(manager, "_probe_native_state", return_value=state),
        patch("simbox.deploy.onboarding.NativeSimulatorClient") as client,
        patch("simbox.deploy.onboarding.check_tcp_loopback_open", return_value=False),
        patch("simbox.deploy.onboarding.get_x86sim_status") as installed,
        patch("simbox.deploy.onboarding.NativeTurboClient") as turbo,
    ):
        installed.return_value.installed = True
        manager.start_auto_bootstrap()
        for thread in manager._worker_threads:
            thread.join(timeout=3)
            assert not thread.is_alive()
        client.return_value.fetch_runtime.assert_called_once_with("24B8117")
        turbo.return_value.serve_start.assert_called_once()
        assert manager._ensure_upstream_serve()
        assert turbo.return_value.serve_start.call_count == 2
        state["namespace_free_darling"] = False
        assert not manager._ensure_upstream_serve()


def test_is_loopback_authority_accepts_full_loopback_range_and_rejects_dns() -> None:
    from simbox.deploy.models import is_loopback_authority

    for valid in (
        "localhost",
        "LOCALHOST:8080",
        "127.0.0.1",
        "127.0.0.2:8080",
        "127.255.255.254:1",
        "[::1]",
        "[::1]:65535",
        "[::ffff:127.0.0.2]:8080",
    ):
        assert is_loopback_authority(valid), valid

    for invalid in (
        "",
        "evil.com",
        "localhost.evil.com:8080",
        "127.0.0.1.nip.io",
        "192.168.1.1:8080",
        "::1",
        "[127.0.0.1]",
        "[::1%25lo]:8080",
        "127.0.0.2:0",
        "127.0.0.2:65536",
        "127.0.0.2:",
    ):
        assert not is_loopback_authority(invalid), invalid

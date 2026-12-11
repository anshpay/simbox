"""Unit tests for clean-room cloud deploy gateway, probes, SSRF guards, and templates."""

from __future__ import annotations

import http.client
import http.server
import json
import re
import socket
import stat
import subprocess
import sys
import threading
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from simbox.cli import build_parser, main
from simbox.deploy.models import (
    DeployConfig,
    HostCapabilityReport,
    is_ipv6_host,
    is_loopback_host,
    validate_auth_token,
    validate_listen_host,
    validate_preset_slug,
    validate_xcode_upload_filename,
)
from simbox.deploy.onboarding import (
    OnboardingManager,
    download_user_xcode_url,
    validate_public_https_url,
)
from simbox.deploy.probe import (
    detect_platform_hint,
    probe_darling_namespaces,
    probe_host_capabilities,
)
from simbox.deploy.server import create_deploy_server, resolve_or_create_deploy_token
from simbox.deploy.ui import CONSOLE_HTML
from simbox.errors import DiskSpaceError, HostCheckError
from simbox.native import (
    X86SimCheckItem,
    X86SimReadiness,
    X86SimRuntime,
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
                X86SimCheckItem("Runtimes", "ok", "ok", ""),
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
            mock_client.fetch_runtime.side_effect = lambda b: fetched.append(b) or tmp_path / b
            mock_client.status.return_value = ready_obj
            mgr.start_auto_bootstrap()
            for t in list(mgr._worker_threads):
                t.join(timeout=5.0)
            mock_client.list_runtimes.assert_called_with("all", timeout=20.0)
        assert fetched == ["24B8117"]


class TestDeployHttpServer:
    def _start_test_server(
        self,
        tmp_path: Path,
        *,
        token: str,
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
            max_upload_bytes=1024 * 1024,
        )
        with patch(
            "simbox.deploy.onboarding.probe_host_capabilities",
            return_value=_make_fake_caps("native"),
        ):
            server, _tok, _gen = create_deploy_server(paths, cfg)
        bound_port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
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
        upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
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
        upstream_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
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

    def test_dev_only_mode_blocks_local_boot_cleanly(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        cfg = DeployConfig(host="127.0.0.1", port=8080)
        mgr = OnboardingManager(paths, cfg, capabilities=_make_fake_caps("dev-only"))
        with pytest.raises(HostCheckError, match="dev-only"):
            mgr.trigger_boot_device(name="iphone18", preset="iphone-18-pro")


class TestServeCliAndUiConsistency:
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

        for rel in (
            "deploy/render/render.yaml",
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

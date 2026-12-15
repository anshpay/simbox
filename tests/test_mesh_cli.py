"""Host-isolated unit tests for ``simbox join`` and ``simbox mesh`` CLI commands."""

from __future__ import annotations

import getpass
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from simbox.cli import main
from simbox.errors import FabricError
from simbox.fabric.mesh_protocol import MeshNodeRecord
from simbox.fabric.models import BackendKind, HardwareProvenance

_VALID_JOIN_CODE = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
_FAKE_WORKER_KEY = "Wk_secret_worker_bearer_token_0123456789abcdef"
_FAKE_OPERATOR_TOKEN = "op_console_bearer_token_9876543210"
_CONSOLE_URL = "https://console.simbox.example"


@pytest.fixture(autouse=True)
def _isolate_mesh_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear mesh-specific environment variables so host env never leaks into tests."""
    for var in (
        "SIMBOX_JOIN_CODE",
        "SIMBOX_CONSOLE_URL",
        "SIMBOX_AUTH_TOKEN",
        "CUSTOM_JOIN_CODE",
        "CUSTOM_CONSOLE_TOKEN",
    ):
        monkeypatch.delenv(var, raising=False)


class _TtyStringIO(io.StringIO):
    def isatty(self) -> bool:
        return True


def _sample_join_result(*, resumed: bool = False, once: bool = False) -> dict[str, Any]:
    return {
        "ok": True,
        "origin": _CONSOLE_URL,
        "node_id": "mac-studio-01",
        "backend": "mac-native",
        "provenance": "apple-hardware",
        "labels": ["remote", "ci", "arm64"],
        "resumed": resumed,
        "once": once,
        "credential_path": "/tmp/simbox/mesh/worker-mac-studio-01.json",
    }


def _sample_nodes() -> list[MeshNodeRecord]:
    return [
        MeshNodeRecord(
            node_id="mac-studio-01",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            online=True,
            labels=("remote", "signing", "m4"),
            last_seen_age_seconds=1.5,
            active_jobs=2,
        ),
        MeshNodeRecord(
            node_id="linux-gpu-02",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            online=False,
            labels=("remote", "gpu"),
            last_seen_age_seconds=120.0,
            active_jobs=0,
        ),
    ]


class TestSimboxJoinCli:
    def test_missing_url_without_resume_fails_closed(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(["join"]) == 1
        err = capsys.readouterr().err
        assert "console_url" in err

        assert main(["join", "--json"]) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["type"] == "FabricError"
        assert "error" in payload
        assert "hint" in payload

    def test_rejects_cli_code_flag_for_secret_safety(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with pytest.raises(SystemExit) as excinfo:
            main(["join", _CONSOLE_URL, "--code", _VALID_JOIN_CODE])
        assert excinfo.value.code == 2
        assert "unrecognized arguments" in capsys.readouterr().err

    def test_join_reads_code_from_default_env_and_passes_options(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("SIMBOX_JOIN_CODE", _VALID_JOIN_CODE)
        mock_run = MagicMock(return_value=_sample_join_result(once=True))

        with patch("simbox.cli.run_mesh_worker", mock_run):
            rc = main(
                [
                    "join",
                    _CONSOLE_URL,
                    "--node-id",
                    "mac-studio-01",
                    "--backend",
                    "mac-native",
                    "--label",
                    "ci",
                    "--label",
                    "arm64",
                    "--once",
                ]
            )
        assert rc == 0
        mock_run.assert_called_once()
        _paths, cfg = mock_run.call_args.args
        kwargs = mock_run.call_args.kwargs
        assert cfg.origin == _CONSOLE_URL
        assert cfg.node_id == "mac-studio-01"
        assert cfg.backend == BackendKind.MAC_NATIVE
        assert cfg.labels == ("ci", "arm64")
        assert cfg.resume is False
        assert cfg.once is True
        assert kwargs["join_code"] == _VALID_JOIN_CODE

        captured = capsys.readouterr()
        assert "mac-studio-01" in captured.out
        assert "mac-native" in captured.out
        assert "single-cycle" in captured.out
        assert _VALID_JOIN_CODE not in captured.out
        assert _VALID_JOIN_CODE not in captured.err

    def test_join_reads_code_from_custom_code_env(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("CUSTOM_JOIN_CODE", _VALID_JOIN_CODE)
        mock_run = MagicMock(return_value=_sample_join_result())
        with patch("simbox.cli.run_mesh_worker", mock_run):
            rc = main(
                [
                    "join",
                    _CONSOLE_URL,
                    "--code-env",
                    "CUSTOM_JOIN_CODE",
                    "--backend",
                    "linux-x86sim",
                    "--json",
                ]
            )
        assert rc == 0
        assert mock_run.call_args.kwargs["join_code"] == _VALID_JOIN_CODE
        assert mock_run.call_args.args[1].backend == BackendKind.LINUX_X86SIM
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["node_id"] == "mac-studio-01"

    def test_join_reads_code_from_non_tty_stdin(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(sys, "stdin", io.StringIO(f"  {_VALID_JOIN_CODE}\n"))
        mock_run = MagicMock(return_value=_sample_join_result())
        with patch("simbox.cli.run_mesh_worker", mock_run):
            rc = main(["join", _CONSOLE_URL, "--backend", "linux-kvm-vm"])
        assert rc == 0
        assert mock_run.call_args.kwargs["join_code"] == _VALID_JOIN_CODE
        assert mock_run.call_args.args[1].backend == BackendKind.LINUX_KVM_VM
        captured = capsys.readouterr()
        assert _VALID_JOIN_CODE not in captured.out
        assert _VALID_JOIN_CODE not in captured.err

    def test_join_reads_code_from_tty_getpass(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(sys, "stdin", _TtyStringIO())
        monkeypatch.setattr(getpass, "getpass", lambda _prompt="": f"{_VALID_JOIN_CODE}\n")
        mock_run = MagicMock(return_value=_sample_join_result())
        with patch("simbox.cli.run_mesh_worker", mock_run):
            rc = main(["join", _CONSOLE_URL])
        assert rc == 0
        assert mock_run.call_args.kwargs["join_code"] == _VALID_JOIN_CODE
        captured = capsys.readouterr()
        assert _VALID_JOIN_CODE not in captured.out
        assert _VALID_JOIN_CODE not in captured.err

    def test_join_rejects_empty_and_invalid_code_without_leaking_secret(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        assert main(["join", _CONSOLE_URL, "--json"]) == 1
        empty_payload = json.loads(capsys.readouterr().out)
        assert empty_payload["ok"] is False
        assert empty_payload["type"] == "FabricError"

        bad_secret = "not-a-valid-secret-code!@#$"
        monkeypatch.setenv("SIMBOX_JOIN_CODE", bad_secret)
        assert main(["join", _CONSOLE_URL, "--json"]) == 1
        captured = capsys.readouterr()
        invalid_payload = json.loads(captured.out)
        assert invalid_payload["ok"] is False
        assert invalid_payload["type"] == "FabricError"
        assert bad_secret not in captured.out
        assert bad_secret not in captured.err

    def test_join_resume_without_url_skips_code_prompt(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        mock_run = MagicMock(return_value=_sample_join_result(resumed=True, once=True))
        with patch("simbox.cli.run_mesh_worker", mock_run):
            rc = main(["join", "--resume", "--node-id", "mac-studio-01", "--once", "--json"])
        assert rc == 0
        _paths, cfg = mock_run.call_args.args
        assert cfg.origin is None
        assert cfg.resume is True
        assert cfg.once is True
        assert cfg.node_id == "mac-studio-01"
        assert mock_run.call_args.kwargs["join_code"] is None
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["resumed"] is True

    def test_join_never_leaks_credentials_in_json_or_human_output(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("SIMBOX_JOIN_CODE", _VALID_JOIN_CODE)
        leaky_result = {
            **_sample_join_result(),
            "key": _FAKE_WORKER_KEY,
            "code": _VALID_JOIN_CODE,
            "token": _FAKE_OPERATOR_TOKEN,
        }
        with patch("simbox.cli.run_mesh_worker", return_value=leaky_result):
            assert main(["join", _CONSOLE_URL, "--json"]) == 0
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert parsed["ok"] is True
        for forbidden in ("key", "code", "token"):
            assert forbidden not in parsed
        for secret in (_FAKE_WORKER_KEY, _VALID_JOIN_CODE, _FAKE_OPERATOR_TOKEN):
            assert secret not in captured.out
            assert secret not in captured.err

        with patch("simbox.cli.run_mesh_worker", return_value=leaky_result):
            assert main(["join", _CONSOLE_URL]) == 0
        captured = capsys.readouterr()
        for secret in (_FAKE_WORKER_KEY, _VALID_JOIN_CODE, _FAKE_OPERATOR_TOKEN):
            assert secret not in captured.out
            assert secret not in captured.err


class TestSimboxMeshOperatorCli:
    def test_mesh_code_human_and_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("SIMBOX_AUTH_TOKEN", _FAKE_OPERATOR_TOKEN)
        mock_client = MagicMock()
        mock_client.origin = _CONSOLE_URL
        mock_client.issue_join_code.return_value = {
            "code": _VALID_JOIN_CODE,
            "node_id": "mac-builder-1",
            "labels": ["signing", "arm64"],
            "expires_in": 180,
        }
        mock_cls = MagicMock(return_value=mock_client)

        with patch("simbox.cli.RemoteMeshClient", mock_cls):
            rc = main(
                [
                    "mesh",
                    "code",
                    "--console",
                    _CONSOLE_URL,
                    "--node-id",
                    "mac-builder-1",
                    "--label",
                    "signing",
                    "--label",
                    "arm64",
                    "--ttl",
                    "180",
                ]
            )
        assert rc == 0
        mock_cls.assert_called_once_with(_CONSOLE_URL, _FAKE_OPERATOR_TOKEN)
        mock_client.issue_join_code.assert_called_once_with(
            node_id="mac-builder-1",
            labels=("signing", "arm64"),
            ttl_seconds=180,
        )
        out = capsys.readouterr().out
        assert _VALID_JOIN_CODE in out
        assert f"SIMBOX_JOIN_CODE={_VALID_JOIN_CODE} simbox join {_CONSOLE_URL}" in out
        assert _FAKE_OPERATOR_TOKEN not in out

        with patch("simbox.cli.RemoteMeshClient", mock_cls):
            rc = main(["mesh", "code", "--console", _CONSOLE_URL, "--json"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["code"] == _VALID_JOIN_CODE
        assert payload["console"] == _CONSOLE_URL

    def test_mesh_code_rejects_out_of_range_ttl(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("SIMBOX_AUTH_TOKEN", _FAKE_OPERATOR_TOKEN)
        assert main(["mesh", "code", "--console", _CONSOLE_URL, "--ttl", "10", "--json"]) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["type"] == "FabricError"
        assert "--ttl" in payload["error"]

    def test_mesh_nodes_human_table_empty_and_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("SIMBOX_CONSOLE_URL", _CONSOLE_URL)
        monkeypatch.setenv("CUSTOM_CONSOLE_TOKEN", _FAKE_OPERATOR_TOKEN)

        mock_client = MagicMock()
        mock_client.origin = _CONSOLE_URL
        mock_client.list_nodes.return_value = _sample_nodes()
        mock_cls = MagicMock(return_value=mock_client)

        with patch("simbox.cli.RemoteMeshClient", mock_cls):
            rc = main(["mesh", "nodes", "--token-env", "CUSTOM_CONSOLE_TOKEN"])
        assert rc == 0
        mock_cls.assert_called_once_with(_CONSOLE_URL, _FAKE_OPERATOR_TOKEN)
        out = capsys.readouterr().out
        assert "NODE_ID" in out
        assert "STATUS" in out
        assert "ACTIVE_JOBS" in out
        assert "mac-studio-01" in out
        assert "online" in out
        assert "apple-hardware" in out
        assert "linux-gpu-02" in out
        assert "offline" in out

        with patch("simbox.cli.RemoteMeshClient", mock_cls):
            rc = main(["mesh", "nodes", "--token-env", "CUSTOM_CONSOLE_TOKEN", "--json"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["count"] == 2
        assert [item["node_id"] for item in payload["nodes"]] == ["mac-studio-01", "linux-gpu-02"]

        mock_client.list_nodes.return_value = []
        with patch("simbox.cli.RemoteMeshClient", mock_cls):
            rc = main(["mesh", "nodes", "--token-env", "CUSTOM_CONSOLE_TOKEN"])
        assert rc == 0
        assert "No remote mesh nodes enrolled." in capsys.readouterr().out

    def test_mesh_revoke_human_and_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("SIMBOX_CONSOLE_URL", _CONSOLE_URL)
        monkeypatch.setenv("SIMBOX_AUTH_TOKEN", _FAKE_OPERATOR_TOKEN)

        mock_client = MagicMock()
        mock_client.origin = _CONSOLE_URL
        mock_client.revoke_node.return_value = True
        mock_cls = MagicMock(return_value=mock_client)

        with patch("simbox.cli.RemoteMeshClient", mock_cls):
            assert main(["mesh", "revoke", "mac-studio-01"]) == 0
        assert "Revoked mesh node 'mac-studio-01'" in capsys.readouterr().out

        mock_client.revoke_node.return_value = False
        with patch("simbox.cli.RemoteMeshClient", mock_cls):
            assert main(["mesh", "revoke", "ghost-node", "--json"]) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload == {"ok": True, "node_id": "ghost-node", "revoked": False}

    def test_mesh_rejects_cli_token_flag_and_supports_stdin_token(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        with pytest.raises(SystemExit) as excinfo:
            main(["mesh", "nodes", "--console", _CONSOLE_URL, "--token", _FAKE_OPERATOR_TOKEN])
        assert excinfo.value.code == 2
        assert "unrecognized arguments" in capsys.readouterr().err

        monkeypatch.setattr(sys, "stdin", io.StringIO(f"{_FAKE_OPERATOR_TOKEN}\n"))
        mock_client = MagicMock()
        mock_client.origin = _CONSOLE_URL
        mock_client.list_nodes.return_value = []
        mock_cls = MagicMock(return_value=mock_client)
        with patch("simbox.cli.RemoteMeshClient", mock_cls):
            rc = main(["mesh", "nodes", "--console", _CONSOLE_URL, "--token-env", "-", "--json"])
        assert rc == 0
        mock_cls.assert_called_once_with(_CONSOLE_URL, _FAKE_OPERATOR_TOKEN)
        assert json.loads(capsys.readouterr().out) == {"ok": True, "nodes": [], "count": 0}

    def test_mesh_missing_console_or_token_or_remote_error_json_contract(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        assert main(["mesh", "nodes", "--json"]) == 1
        no_url = json.loads(capsys.readouterr().out)
        assert no_url["ok"] is False
        assert no_url["type"] == "FabricError"
        assert "hint" in no_url

        assert main(["mesh", "nodes", "--console", _CONSOLE_URL, "--json"]) == 1
        no_tok = json.loads(capsys.readouterr().out)
        assert no_tok["ok"] is False
        assert no_tok["type"] == "FabricError"
        assert "SIMBOX_AUTH_TOKEN" in no_tok["error"]
        assert "hint" in no_tok

        monkeypatch.setenv("SIMBOX_AUTH_TOKEN", _FAKE_OPERATOR_TOKEN)
        failing_client = MagicMock()
        failing_client.origin = _CONSOLE_URL
        failing_client.list_nodes.side_effect = FabricError(
            "Mesh console GET /api/mesh/nodes returned HTTP 401",
            hint="Check SIMBOX_AUTH_TOKEN.",
        )
        with patch("simbox.cli.RemoteMeshClient", return_value=failing_client):
            assert main(["mesh", "nodes", "--console", _CONSOLE_URL, "--json"]) == 1
        remote_err = json.loads(capsys.readouterr().out)
        assert remote_err["ok"] is False
        assert remote_err["type"] == "FabricError"
        assert "401" in remote_err["error"]
        assert remote_err["hint"] == "Check SIMBOX_AUTH_TOKEN."


class TestMeshCompletionAndLazyImports:
    def test_bash_completion_includes_join_and_mesh_and_parses(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(["completion", "bash"]) == 0
        script = capsys.readouterr().out
        assert "join" in script
        assert "mesh" in script
        assert '"simbox mesh"' in script
        assert "code" in script and "nodes" in script and "revoke" in script

        bash = shutil.which("bash") or "/bin/bash"
        proc = subprocess.run(
            [bash, "-n"],
            input=script,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 0, f"bash -n failed: {proc.stderr}"

    def test_pep562_lazy_cli_imports_do_not_load_deploy_fabric_or_http(self) -> None:
        repo_src = str(Path(__file__).resolve().parents[1] / "src")
        probe = (
            "import json, sys\n"
            "import simbox.cli\n"
            "parser = simbox.cli.build_parser()\n"
            "forbidden = ['simbox.deploy', 'simbox.fabric', 'http.client', 'urllib.request']\n"
            "loaded = [m for m in forbidden if m in sys.modules]\n"
            "expected_lazy = [\n"
            "    'MeshWorkerConfig', 'run_mesh_worker', 'RemoteMeshClient',\n"
            "    'collect_remote_mesh_manifests', 'MeshBroker',\n"
            "]\n"
            "dir_entries = set(dir(simbox.cli))\n"
            "missing_dir = [name for name in expected_lazy if name not in dir_entries]\n"
            "print(json.dumps({'loaded': loaded, 'missing_dir': missing_dir, "
            "'has_parser': parser is not None}))\n"
        )
        env = {**os.environ, "PYTHONPATH": repo_src}
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, f"Subprocess failed: {proc.stderr}"
        data = json.loads(proc.stdout)
        assert data["has_parser"] is True
        assert data["loaded"] == [], f"Eagerly imported modules: {data['loaded']}"
        assert data["missing_dir"] == [], f"Missing lazy dir() entries: {data['missing_dir']}"

    def test_lazy_mesh_attrs_resolve_via_simbox_cli(self) -> None:
        import simbox.cli as cli_pkg

        for name in (
            "MeshWorkerConfig",
            "run_mesh_worker",
            "RemoteMeshClient",
            "collect_remote_mesh_manifests",
            "MeshBroker",
        ):
            assert getattr(cli_pkg, name) is not None

    def test_join_parser_accepts_slice4a_backends(self) -> None:
        from simbox.cli import build_parser

        parser = build_parser()
        for backend in ("android", "physical-ios", "mac-tart-vm"):
            ns = parser.parse_args(
                ["join", "https://console.example.com", "--backend", backend, "--once"]
            )
            assert ns.backend == backend

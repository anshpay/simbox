"""Host-isolated unit tests for tamper-evident .simtrace bundles and redaction."""

from __future__ import annotations

import dataclasses
import gzip
import hashlib
import io
import json
import math
import tarfile
import tomllib
from pathlib import Path

import pytest

from simbox.errors import FabricError
from simbox.fabric import archive_publish, simtrace
from simbox.fabric.models import BackendKind, DivergenceKind, HardwareProvenance
from simbox.fabric.simtrace import (
    REDACTED_PLACEHOLDER,
    SIMTRACE_SCHEMA_VERSION,
    SimtraceBundle,
    SimtraceCrashLog,
    SimtraceDiff,
    SimtraceNetworkEntry,
    SimtraceReplayMetadata,
    SimtraceRun,
    create_simtrace,
    extract_simtrace,
    load_simtrace,
    redact_sensitive_data,
    redact_sensitive_text,
)
from simbox.fabric.visual_diff import compare_png_bytes, encode_rgba8_png


def _make_png(rgba: tuple[int, int, int, int], width: int = 4, height: int = 3) -> bytes:
    return encode_rgba8_png(width, height, bytes(rgba) * (width * height))


def _sample_runs() -> tuple[SimtraceRun, SimtraceRun]:
    run_linux = SimtraceRun(
        run_id="linux-x86sim-1",
        node_id="linux-local",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        ok=True,
        status="completed",
        exit_code=0,
        duration_ms=142.5,
        device_name="iPhone 17 Pro",
        platform="ios",
        preset="iPhone 17 Pro",
        runtime="iOS 27.2",
        locale="en_US",
        appearance="dark",
        warnings=("slow shader cache",),
        data={"fps": 60, "note": "ok"},
    )
    run_mac = SimtraceRun(
        run_id="mac-native-1",
        node_id="mac-studio",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        ok=True,
        status="completed",
        exit_code=0,
        duration_ms=98.2,
        device_name="iPhone 17 Pro",
        platform="ios",
        preset="iPhone 17 Pro",
        runtime="iOS 27.2",
        locale="en_US",
        appearance="dark",
        warnings=(),
        data={"fps": 60},
    )
    return run_linux, run_mac


def _sample_diff_and_png(base_png: bytes, cand_png: bytes) -> tuple[SimtraceDiff, bytes]:
    report = compare_png_bytes(base_png, cand_png, include_diff_png=True)
    assert report.diff_png is not None
    diff = SimtraceDiff(
        pair_id="linux-vs-mac",
        baseline_run_id="mac-native-1",
        candidate_run_id="linux-x86sim-1",
        comparable=report.comparable,
        diff_ratio=report.diff_ratio,
        max_channel_delta_8bit=report.max_channel_delta_8bit,
        mean_abs_error_8bit=report.mean_abs_error_8bit,
        passed=report.passed,
        reason=report.reason,
    )
    return diff, report.diff_png


def _write_raw_tar_gz(path: Path, entries: list[tuple[tarfile.TarInfo, bytes]]) -> None:
    with (
        path.open("wb") as raw_fh,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, compresslevel=6, mtime=0) as gz_fh,
        tarfile.open(fileobj=gz_fh, mode="w|", format=tarfile.PAX_FORMAT) as tf,
    ):
        for info, data in entries:
            tf.addfile(info, io.BytesIO(data) if info.isreg() else None)


def _read_raw_tar_gz_members(path: Path) -> list[tuple[tarfile.TarInfo, bytes]]:
    out: list[tuple[tarfile.TarInfo, bytes]] = []
    with tarfile.open(path, mode="r:gz") as tf:
        for member in tf.getmembers():
            ef = tf.extractfile(member) if member.isreg() else None
            payload = ef.read() if ef is not None else b""
            out.append((member, payload))
    return out


class TestDeterministicRoundTrip:
    def test_create_load_roundtrip_is_byte_for_byte_deterministic(self, tmp_path: Path) -> None:
        run_linux, run_mac = _sample_runs()
        shot_linux = _make_png((20, 40, 200, 255))
        shot_mac = _make_png((20, 40, 200, 255))
        diff, diff_png = _sample_diff_and_png(shot_mac, shot_linux)
        replay = SimtraceReplayMetadata(
            device_name="iPhone 17 Pro",
            platform="ios",
            preset="iPhone 17 Pro",
            runtime="iOS 27.2",
            bundle_id="com.example.DemoApp",
            artifact_id="a" * 64,
            max_diff_ratio=0.02,
            target_backends=(BackendKind.LINUX_X86SIM, BackendKind.MAC_NATIVE),
            target_nodes=("linux-local", "mac-studio"),
        )
        spec_text = '[project]\nname = "demo"\n'

        out_a = tmp_path / "a.simtrace"
        out_b = tmp_path / "b.simtrace"
        fixed_ts = "2026-05-01T12:00:00Z"

        bundle_a = create_simtrace(
            out_a,
            classification=DivergenceKind.PASS,
            summary="Linux x86sim matched Apple hardware baseline",
            runs=[run_linux, run_mac],
            diffs=[diff],
            replay=replay,
            spec_toml_text=spec_text,
            run_logs={"linux-x86sim-1": "boot ok\n", "mac-native-1": "boot ok\n"},
            run_screenshots={"linux-x86sim-1": shot_linux, "mac-native-1": shot_mac},
            diff_pngs={"linux-vs-mac": diff_png},
            trace_id="trace-deterministic-1",
            created_at=fixed_ts,
        )
        bundle_b = create_simtrace(
            out_b,
            classification=DivergenceKind.PASS,
            summary="Linux x86sim matched Apple hardware baseline",
            runs=[run_linux, run_mac],
            diffs=[diff],
            replay=replay,
            spec_toml_text=spec_text,
            run_logs={"linux-x86sim-1": "boot ok\n", "mac-native-1": "boot ok\n"},
            run_screenshots={"linux-x86sim-1": shot_linux, "mac-native-1": shot_mac},
            diff_pngs={"linux-vs-mac": diff_png},
            trace_id="trace-deterministic-1",
            created_at=fixed_ts,
        )

        assert out_a.read_bytes() == out_b.read_bytes()
        assert bundle_a == bundle_b
        assert bundle_a.schema_version == SIMTRACE_SCHEMA_VERSION
        assert bundle_a.redacted is True
        assert "trace.json" not in bundle_a.member_hashes

        # Verify tar member metadata determinism and sorted order
        raw_members = _read_raw_tar_gz_members(out_a)
        names = [m.name for m, _ in raw_members]
        assert names == sorted(names)
        for member, _ in raw_members:
            assert member.mtime == 0
            assert member.uid == 0
            assert member.gid == 0
            assert member.uname == ""
            assert member.gname == ""
            assert member.mode == 0o644

        loaded = load_simtrace(out_a)
        assert loaded == bundle_a
        assert SimtraceBundle.from_dict(loaded.to_dict()) == loaded


class TestSecretRedaction:
    def test_redact_sensitive_text_covers_all_credential_formats(self) -> None:
        raw = "\n".join(
            [
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig",
                "mesh header: Mesh msh_super_secret_token_99",
                "worker header: Worker wrk_top_secret_42",
                'url = "https://alice:hunter2@mesh.example.com:8443/v1?api_key=sk-123&mode=fast"',
                "cmd = simbox join --token=tok_cli_1 --auth-token \"tok cli 2\" --password 'pw3'",
                "SIMBOX_AUTH_TOKEN=env_secret_value_77",
                "Cookie: session=abc123; csrf=xyz789",
                "Set-Cookie: sid=topsecretcookie; HttpOnly",
                'passwd = "legacy_pw"',
                '{"api_key": "sk-json-secret", "device_name": "iPhone 17 Pro"}',
                "-----BEGIN RSA PRIVATE KEY-----",
                "MIIEowIBAAKCAQEAsecretkeymaterial",
                "-----END RSA PRIVATE KEY-----",
                'benign = "https://example.com/ok"',
            ]
        )
        redacted = redact_sensitive_text(raw)

        for secret in (
            "eyJhbGciOiJIUzI1NiJ9",
            "secretpayload",
            "msh_super_secret_token_99",
            "wrk_top_secret_42",
            "alice:hunter2",
            "sk-123",
            "tok_cli_1",
            "tok cli 2",
            "pw3",
            "env_secret_value_77",
            "abc123",
            "xyz789",
            "topsecretcookie",
            "legacy_pw",
            "sk-json-secret",
            "MIIEowIBAAKCAQEAsecretkeymaterial",
        ):
            assert secret not in redacted

        assert "Bearer [REDACTED]" in redacted
        assert "Mesh [REDACTED]" in redacted
        assert "Worker [REDACTED]" in redacted
        assert (
            "https://[REDACTED]@mesh.example.com:8443/v1?api_key=[REDACTED]&mode=fast" in redacted
        )
        assert "--token=[REDACTED]" in redacted
        assert '--auth-token "[REDACTED]"' in redacted
        assert "--password '[REDACTED]'" in redacted
        assert "SIMBOX_AUTH_TOKEN=[REDACTED]" in redacted
        assert "iPhone 17 Pro" in redacted
        assert 'benign = "https://example.com/ok"' in redacted

        # Redaction must be strictly idempotent
        assert redact_sensitive_text(redacted) == redacted

    def test_redact_sensitive_text_keeps_toml_valid(self) -> None:
        toml_in = (
            "[project]\n"
            'name = "demo"\n'
            'endpoint = "https://user:pass@mesh.example.com/api?token=abc"\n'
            'api_key = "sk-secret"\n'
            "password = 'hunter2'\n"
            'private_key = """\n'
            "-----BEGIN PRIVATE KEY-----\n"
            "SUPERSECRETKEYDATA\n"
            "-----END PRIVATE KEY-----\n"
            '"""\n'
        )
        redacted = redact_sensitive_text(toml_in)
        parsed = tomllib.loads(redacted)
        assert parsed["project"]["name"] == "demo"
        assert parsed["project"]["endpoint"] == (
            "https://[REDACTED]@mesh.example.com/api?token=[REDACTED]"
        )
        assert parsed["project"]["api_key"] == REDACTED_PLACEHOLDER
        assert parsed["project"]["password"] == REDACTED_PLACEHOLDER
        assert parsed["project"]["private_key"] == REDACTED_PLACEHOLDER

    def test_redact_sensitive_data_nested_structures(self) -> None:
        payload = {
            "token": "secret1",
            "api_key": "secret2",
            "password": "secret3",
            "passwd": "secret4",
            "auth_token": "secret5",
            "authorization": "Bearer secret6",
            "cookie": "sid=secret7",
            "private_key": "pem-secret8",
            "client_secret": "secret9",
            "nested": [
                {"X-Auth-Token": "secret10", "safe": "Bearer inline_secret11"},
                ("https://u:p@host.internal/x", 42, None),
            ],
            "ok": True,
        }
        redacted = redact_sensitive_data(payload)
        assert redacted["token"] == REDACTED_PLACEHOLDER
        assert redacted["api_key"] == REDACTED_PLACEHOLDER
        assert redacted["password"] == REDACTED_PLACEHOLDER
        assert redacted["passwd"] == REDACTED_PLACEHOLDER
        assert redacted["auth_token"] == REDACTED_PLACEHOLDER
        assert redacted["authorization"] == REDACTED_PLACEHOLDER
        assert redacted["cookie"] == REDACTED_PLACEHOLDER
        assert redacted["private_key"] == REDACTED_PLACEHOLDER
        assert redacted["client_secret"] == REDACTED_PLACEHOLDER
        assert redacted["nested"][0]["X-Auth-Token"] == REDACTED_PLACEHOLDER
        assert redacted["nested"][0]["safe"] == "Bearer [REDACTED]"
        assert redacted["nested"][1] == ("https://[REDACTED]@host.internal/x", 42, None)
        assert redacted["ok"] is True

    def test_create_simtrace_redacts_before_hashing_and_packing(self, tmp_path: Path) -> None:
        run = SimtraceRun(
            run_id="r1",
            node_id="n1",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            ok=False,
            status="failed",
            warnings=("Authorization: Bearer warn_tok_999",),
            data={"auth_token": "dict_secret_888", "url": "https://me:pw777@example.com"},
        )
        bundle_path = tmp_path / "redacted.simtrace"
        bundle = create_simtrace(
            bundle_path,
            classification=DivergenceKind.INFRA_ERROR,
            summary="Failed reaching https://admin:topsecret@mesh.example.com",
            runs=[run],
            spec_toml_text='[mesh]\nauth_token = "toml_secret_555"\n',
            run_logs={"r1": "SIMBOX_AUTH_TOKEN=log_secret_666\nMesh mesh_tok_444\n"},
        )
        assert "topsecret" not in bundle.summary
        assert bundle.runs[0].data["auth_token"] == REDACTED_PLACEHOLDER
        assert "pw777" not in bundle.runs[0].data["url"]
        assert "warn_tok_999" not in bundle.runs[0].warnings[0]

        extract_dir = tmp_path / "extracted"
        loaded, _ = extract_simtrace(bundle_path, extract_dir)
        assert loaded == bundle

        for rel in ("trace.json", "spec/simbox.toml", "runs/r1/logs.txt"):
            text = (extract_dir / rel).read_text(encoding="utf-8")
            for leaked in (
                "warn_tok_999",
                "dict_secret_888",
                "pw777",
                "topsecret",
                "toml_secret_555",
                "log_secret_666",
                "mesh_tok_444",
            ):
                assert leaked not in text

    def test_redact_sensitive_text_and_data_cover_toml_command_arrays_and_quoted_headers(
        self,
    ) -> None:
        toml_in = (
            "[steps.verify]\n"
            'command = ["curl", "--verbose", "--token", "tok-arr-secret", '
            '"--api-key=eq-arr-secret", "-H", "Authorization: Bearer hdr_bearer_secret", '
            '"-H", "Authorization: Token hdr_raw_secret", '
            '"-H", "Cookie: session=ck_s1; csrf=ck_s2"]\n'
            "args = ['--password', 'pw-single-secret', '--auth-token', \"auth-tok-secret\"]\n"
            "multiline = [\n"
            '  "tool",\n'
            '  "--client-secret", # inline comment\n'
            '  "multi-line-arr-secret",\n'
            "]\n"
            'tokens = ["arr_tok_1", "arr_tok_2"]\n'
            'cli_note = "tool --verbose --token space_tok_secret"\n'
        )
        redacted = redact_sensitive_text(toml_in)
        for secret in (
            "tok-arr-secret",
            "eq-arr-secret",
            "hdr_bearer_secret",
            "hdr_raw_secret",
            "ck_s1",
            "ck_s2",
            "pw-single-secret",
            "auth-tok-secret",
            "multi-line-arr-secret",
            "arr_tok_1",
            "arr_tok_2",
            "space_tok_secret",
        ):
            assert secret not in redacted

        parsed = tomllib.loads(redacted)
        assert parsed["steps"]["verify"]["command"] == [
            "curl",
            "--verbose",
            "--token",
            REDACTED_PLACEHOLDER,
            f"--api-key={REDACTED_PLACEHOLDER}",
            "-H",
            f"Authorization: Bearer {REDACTED_PLACEHOLDER}",
            "-H",
            f"Authorization: {REDACTED_PLACEHOLDER}",
            "-H",
            f"Cookie: {REDACTED_PLACEHOLDER}",
        ]
        assert parsed["steps"]["verify"]["args"] == [
            "--password",
            REDACTED_PLACEHOLDER,
            "--auth-token",
            REDACTED_PLACEHOLDER,
        ]
        assert parsed["steps"]["verify"]["multiline"] == [
            "tool",
            "--client-secret",
            REDACTED_PLACEHOLDER,
        ]
        assert parsed["steps"]["verify"]["tokens"] == [REDACTED_PLACEHOLDER]
        assert parsed["steps"]["verify"]["cli_note"] == (
            f"tool --verbose --token {REDACTED_PLACEHOLDER}"
        )
        assert redact_sensitive_text(redacted) == redacted

        data_redacted = redact_sensitive_data(
            {
                "command": [
                    "curl",
                    "--verbose",
                    "--token",
                    "data_arr_secret",
                    "--api-key=data_eq_secret",
                ],
                "tuple_args": ("tool", "--password", "tuple_pw_secret"),
            }
        )
        assert data_redacted["command"] == [
            "curl",
            "--verbose",
            "--token",
            REDACTED_PLACEHOLDER,
            f"--api-key={REDACTED_PLACEHOLDER}",
        ]
        assert data_redacted["tuple_args"] == ("tool", "--password", REDACTED_PLACEHOLDER)

    def test_create_simtrace_redacts_diff_reason_status_warnings_and_toml_arrays_in_raw_tar(
        self, tmp_path: Path
    ) -> None:
        run_a = SimtraceRun(
            run_id="r1",
            node_id="n1",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            ok=False,
            status="failed --token status_tok_secret",
            warnings=("warning Authorization: Bearer warn_arr_secret",),
            data={
                "command": ["tool", "--token", "data_cmd_secret", "--api-key=data_key_secret"],
            },
        )
        run_b = SimtraceRun(
            run_id="r2",
            node_id="n2",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            ok=True,
            status="completed",
        )
        diff = SimtraceDiff(
            pair_id="r1-vs-r2",
            baseline_run_id="r2",
            candidate_run_id="r1",
            comparable=False,
            diff_ratio=1.0,
            max_channel_delta_8bit=0.0,
            mean_abs_error_8bit=0.0,
            passed=False,
            reason="error https://u:diff_reason_secret@host/img?token=diff_q_secret",
        )
        spec_toml = (
            "[project]\n"
            'name = "demo"\n'
            "[steps.test]\n"
            'command = ["tool", "--token", "tok-arr-secret", "--api-key=eq-arr-secret"]\n'
            'args = ["--password", "pw-arr-secret", "-H", '
            '"Authorization: Bearer toml_hdr_secret"]\n'
        )
        bundle_path = tmp_path / "full-redaction.simtrace"
        bundle = create_simtrace(
            bundle_path,
            classification=DivergenceKind.INFRA_ERROR,
            summary="failed --password sum_pw_secret",
            runs=[run_a, run_b],
            diffs=[diff],
            spec_toml_text=spec_toml,
            run_logs={"r1": "tool --verbose --token log_tok_secret\n"},
            trace_id="trace-redaction-full",
            created_at="2026-05-01T00:00:00Z",
        )

        # Inspect the raw decompressed tar stream so no member can leak any secret.
        raw_tar_bytes = gzip.decompress(bundle_path.read_bytes())
        for secret in (
            "status_tok_secret",
            "warn_arr_secret",
            "data_cmd_secret",
            "data_key_secret",
            "diff_reason_secret",
            "diff_q_secret",
            "tok-arr-secret",
            "eq-arr-secret",
            "pw-arr-secret",
            "toml_hdr_secret",
            "log_tok_secret",
            "sum_pw_secret",
        ):
            assert secret.encode("utf-8") not in raw_tar_bytes

        loaded = load_simtrace(bundle_path)
        assert loaded == bundle
        assert loaded.runs[0].status == f"failed --token {REDACTED_PLACEHOLDER}"
        assert loaded.diffs[0].reason == (
            f"error https://{REDACTED_PLACEHOLDER}@host/img?token={REDACTED_PLACEHOLDER}"
        )

        extract_dir = tmp_path / "extracted-redacted"
        extract_simtrace(bundle_path, extract_dir)
        parsed_spec = tomllib.loads((extract_dir / "spec/simbox.toml").read_text(encoding="utf-8"))
        assert parsed_spec["steps"]["test"]["command"] == [
            "tool",
            "--token",
            REDACTED_PLACEHOLDER,
            f"--api-key={REDACTED_PLACEHOLDER}",
        ]
        assert parsed_spec["steps"]["test"]["args"] == [
            "--password",
            REDACTED_PLACEHOLDER,
            "-H",
            f"Authorization: Bearer {REDACTED_PLACEHOLDER}",
        ]


class TestTamperDetectionAndArchiveHardening:
    def _build_valid_trace(self, tmp_path: Path) -> Path:
        run_linux, run_mac = _sample_runs()
        shot_a = _make_png((10, 20, 30, 255))
        shot_b = _make_png((200, 20, 30, 255))
        diff, diff_png = _sample_diff_and_png(shot_a, shot_b)
        path = tmp_path / "valid.simtrace"
        create_simtrace(
            path,
            classification=DivergenceKind.RUNTIME_DIVERGENCE,
            summary="Visual divergence detected",
            runs=[run_linux, run_mac],
            diffs=[diff],
            spec_toml_text='[project]\nname = "demo"\n',
            run_logs={"linux-x86sim-1": "line1\nline2\n"},
            run_screenshots={"linux-x86sim-1": shot_b, "mac-native-1": shot_a},
            diff_pngs={"linux-vs-mac": diff_png},
            trace_id="trace-tamper-base",
            created_at="2026-05-01T00:00:00Z",
        )
        return path

    @pytest.mark.parametrize(
        "target_member",
        [
            "runs/linux-x86sim-1/logs.txt",
            "spec/simbox.toml",
            "runs/linux-x86sim-1/screenshot.png",
        ],
    )
    def test_tamper_single_byte_flip_detected(self, tmp_path: Path, target_member: str) -> None:
        valid = self._build_valid_trace(tmp_path)
        members = _read_raw_tar_gz_members(valid)
        tampered: list[tuple[tarfile.TarInfo, bytes]] = []
        for info, payload in members:
            if info.name == target_member:
                if target_member.endswith(".png"):
                    # Replace with a different VALID PNG so PNG check passes and SHA-256 catches it
                    payload = _make_png((99, 88, 77, 255))
                else:
                    mutated = bytearray(payload)
                    mutated[0] ^= 0x01
                    payload = bytes(mutated)
                info = tarfile.TarInfo(name=info.name)
                info.size = len(payload)
            tampered.append((info, payload))

        bad_path = tmp_path / "tampered.simtrace"
        _write_raw_tar_gz(bad_path, tampered)
        with pytest.raises(FabricError, match="SHA-256 mismatch"):
            load_simtrace(bad_path)

    def test_tamper_corrupted_png_byte_flip_detected(self, tmp_path: Path) -> None:
        valid = self._build_valid_trace(tmp_path)
        members = _read_raw_tar_gz_members(valid)
        tampered: list[tuple[tarfile.TarInfo, bytes]] = []
        for info, payload in members:
            if info.name == "runs/mac-native-1/screenshot.png":
                mutated = bytearray(payload)
                mutated[-1] ^= 0xFF
                payload = bytes(mutated)
                info = tarfile.TarInfo(name=info.name)
                info.size = len(payload)
            tampered.append((info, payload))
        bad_path = tmp_path / "corrupt-png.simtrace"
        _write_raw_tar_gz(bad_path, tampered)
        with pytest.raises(FabricError, match="Invalid PNG"):
            load_simtrace(bad_path)

    def test_extra_unhashed_member_rejected(self, tmp_path: Path) -> None:
        valid = self._build_valid_trace(tmp_path)
        members = _read_raw_tar_gz_members(valid)
        extra_info = tarfile.TarInfo(name="runs/extra.txt")
        extra_data = b"sneaky"
        extra_info.size = len(extra_data)
        members.append((extra_info, extra_data))
        bad_path = tmp_path / "extra.simtrace"
        _write_raw_tar_gz(bad_path, members)
        with pytest.raises(FabricError, match="unhashed extra member"):
            load_simtrace(bad_path)

    def test_missing_listed_member_rejected(self, tmp_path: Path) -> None:
        valid = self._build_valid_trace(tmp_path)
        members = [
            (info, data)
            for info, data in _read_raw_tar_gz_members(valid)
            if info.name != "spec/simbox.toml"
        ]
        bad_path = tmp_path / "missing.simtrace"
        _write_raw_tar_gz(bad_path, members)
        with pytest.raises(FabricError, match="missing listed member"):
            load_simtrace(bad_path)

    def test_missing_trace_json_rejected(self, tmp_path: Path) -> None:
        valid = self._build_valid_trace(tmp_path)
        members = [
            (info, data)
            for info, data in _read_raw_tar_gz_members(valid)
            if info.name != "trace.json"
        ]
        bad_path = tmp_path / "no-manifest.simtrace"
        _write_raw_tar_gz(bad_path, members)
        with pytest.raises(FabricError, match=r"missing required 'trace\.json'"):
            load_simtrace(bad_path)

    def test_streaming_reader_never_calls_getmembers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        valid = self._build_valid_trace(tmp_path)

        def _forbid_getmembers(self: object) -> object:
            raise AssertionError("tar.getmembers() must never be called")

        monkeypatch.setattr(tarfile.TarFile, "getmembers", _forbid_getmembers)
        loaded = load_simtrace(valid)
        assert loaded.trace_id == "trace-tamper-base"
        extracted_bundle, dest = extract_simtrace(valid, tmp_path / "out")
        assert extracted_bundle.trace_id == "trace-tamper-base"
        assert (dest / "trace.json").is_file()

    def test_rejects_symlinks_hardlinks_devices_fifos_and_dirs(self, tmp_path: Path) -> None:
        cases: list[tuple[str, tarfile.TarInfo]] = []

        sym = tarfile.TarInfo(name="runs/link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        cases.append(("symlink", sym))

        lnk = tarfile.TarInfo(name="runs/hardlink")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "trace.json"
        cases.append(("hardlink", lnk))

        fifo = tarfile.TarInfo(name="runs/pipe")
        fifo.type = tarfile.FIFOTYPE
        cases.append(("special node", fifo))

        chr_dev = tarfile.TarInfo(name="runs/null")
        chr_dev.type = tarfile.CHRTYPE
        cases.append(("special node", chr_dev))

        directory = tarfile.TarInfo(name="runs")
        directory.type = tarfile.DIRTYPE
        cases.append(("non-regular member", directory))

        for idx, (match_re, bad_info) in enumerate(cases):
            archive = tmp_path / f"bad-type-{idx}.simtrace"
            _write_raw_tar_gz(archive, [(bad_info, b"")])
            with pytest.raises(FabricError, match=match_re):
                load_simtrace(archive)

    @pytest.mark.parametrize(
        ("bad_name", "match_re"),
        [
            ("/etc/passwd", "absolute"),
            ("../escape.txt", "traversal"),
            ("runs/../../escape.txt", "traversal"),
            ("runs\\r1\\logs.txt", "backslash"),
            ("runs//r1/logs.txt", "empty path segment"),
        ],
    )
    def test_rejects_unsafe_member_paths(
        self, tmp_path: Path, bad_name: str, match_re: str
    ) -> None:
        info = tarfile.TarInfo(name=bad_name)
        info.size = 4
        archive = tmp_path / "unsafe-path.simtrace"
        _write_raw_tar_gz(archive, [(info, b"data")])
        with pytest.raises(FabricError, match=match_re):
            load_simtrace(archive)

    def test_rejects_duplicate_normalized_paths(self, tmp_path: Path) -> None:
        i1 = tarfile.TarInfo(name="runs/r1/logs.txt")
        i1.size = 2
        i2 = tarfile.TarInfo(name="./runs/r1/logs.txt")
        i2.size = 2
        archive = tmp_path / "dup.simtrace"
        _write_raw_tar_gz(archive, [(i1, b"aa"), (i2, b"bb")])
        with pytest.raises(FabricError, match="duplicate normalized path"):
            load_simtrace(archive)

    def test_rejects_oversized_wire_members_uncompressed_and_json(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        valid = self._build_valid_trace(tmp_path)

        # Wire byte cap
        monkeypatch.setattr(simtrace, "MAX_SIMTRACE_WIRE_BYTES", 64)
        with pytest.raises(FabricError, match="MAX_SIMTRACE_WIRE_BYTES"):
            load_simtrace(valid)
        monkeypatch.undo()

        # Member count cap
        monkeypatch.setattr(simtrace, "MAX_SIMTRACE_MEMBERS", 2)
        with pytest.raises(FabricError, match="MAX_SIMTRACE_MEMBERS"):
            load_simtrace(valid)
        monkeypatch.undo()

        # JSON size cap
        monkeypatch.setattr(simtrace, "MAX_SIMTRACE_JSON_BYTES", 32)
        with pytest.raises(FabricError, match="MAX_SIMTRACE_JSON_BYTES"):
            load_simtrace(valid)
        monkeypatch.undo()

        # Uncompressed byte cap (also catches highly compressible gzip bombs)
        bomb_archive = tmp_path / "bomb.simtrace"
        bomb_info = tarfile.TarInfo(name="runs/r1/logs.txt")
        bomb_data = b"\x00" * (256 * 1024)
        bomb_info.size = len(bomb_data)
        _write_raw_tar_gz(bomb_archive, [(bomb_info, bomb_data)])
        monkeypatch.setattr(simtrace, "MAX_SIMTRACE_UNCOMPRESSED_BYTES", 1024)
        with pytest.raises(
            FabricError, match=r"MAX_SIMTRACE_UNCOMPRESSED_BYTES|decompressed stream"
        ):
            load_simtrace(bomb_archive)

    def test_rejects_symlink_bundle_path(self, tmp_path: Path) -> None:
        valid = self._build_valid_trace(tmp_path)
        link = tmp_path / "link.simtrace"
        link.symlink_to(valid)
        with pytest.raises(FabricError, match="symlink"):
            load_simtrace(link)


class TestSafeExtraction:
    def _make_bundle(self, tmp_path: Path) -> tuple[Path, SimtraceBundle]:
        run_linux, _ = _sample_runs()
        shot = _make_png((50, 100, 150, 255))
        bundle_path = tmp_path / "sample.simtrace"
        bundle = create_simtrace(
            bundle_path,
            classification=DivergenceKind.PASS,
            summary="Clean pass",
            runs=[run_linux],
            spec_toml_text='[project]\nname = "extract-test"\n',
            run_logs={"linux-x86sim-1": "hello log\n"},
            run_screenshots={"linux-x86sim-1": shot},
            trace_id="trace-extract-1",
            created_at="2026-05-01T00:00:00Z",
        )
        return bundle_path, bundle

    def test_extract_new_dir_and_empty_dir(self, tmp_path: Path) -> None:
        bundle_path, expected = self._make_bundle(tmp_path)

        # Nested new directory
        dest_new = tmp_path / "nested" / "out"
        loaded, out_path = extract_simtrace(bundle_path, dest_new)
        assert loaded == expected
        assert out_path == dest_new
        assert (dest_new / "trace.json").is_file()
        assert (dest_new / "spec/simbox.toml").read_text(encoding="utf-8") == (
            '[project]\nname = "extract-test"\n'
        )
        for rel, expected_sha in expected.member_hashes.items():
            actual_sha = hashlib.sha256((dest_new / rel).read_bytes()).hexdigest()
            assert actual_sha == expected_sha

        # Existing empty directory allowed with force=False
        empty_dir = tmp_path / "empty_dest"
        empty_dir.mkdir()
        loaded2, out_path2 = extract_simtrace(bundle_path, empty_dir, force=False)
        assert loaded2 == expected
        assert out_path2 == empty_dir
        assert (empty_dir / "runs/linux-x86sim-1/logs.txt").read_text(encoding="utf-8") == (
            "hello log\n"
        )

    def test_extract_refuses_non_empty_dir_without_force_and_allows_force(
        self, tmp_path: Path
    ) -> None:
        bundle_path, expected = self._make_bundle(tmp_path)
        non_empty = tmp_path / "occupied"
        non_empty.mkdir()
        sentinel = non_empty / "keep.txt"
        sentinel.write_text("important user file", encoding="utf-8")

        with pytest.raises(FabricError, match="not empty") as exc_info:
            extract_simtrace(bundle_path, non_empty, force=False)
        assert exc_info.value.hint is not None
        assert "force=True" in exc_info.value.hint
        assert sentinel.read_text(encoding="utf-8") == "important user file"

        loaded, out_path = extract_simtrace(bundle_path, non_empty, force=True)
        assert loaded == expected
        assert out_path == non_empty
        assert not sentinel.exists()
        assert (non_empty / "trace.json").is_file()

    def test_extract_refuses_symlinks_along_dest_dir(self, tmp_path: Path) -> None:
        bundle_path, _ = self._make_bundle(tmp_path)
        real_dir = tmp_path / "real"
        real_dir.mkdir()

        # Symlink ancestor
        sym_parent = tmp_path / "sym_parent"
        sym_parent.symlink_to(real_dir)
        with pytest.raises(FabricError, match="symlink"):
            extract_simtrace(bundle_path, sym_parent / "child")

        # Dangling symlink leaf
        dangling = tmp_path / "dangling_leaf"
        dangling.symlink_to(tmp_path / "does_not_exist")
        with pytest.raises(FabricError, match="symlink"):
            extract_simtrace(bundle_path, dangling)

    def test_extract_leaves_no_partial_dir_on_tampered_archive(self, tmp_path: Path) -> None:
        bundle_path, _ = self._make_bundle(tmp_path)
        members = _read_raw_tar_gz_members(bundle_path)
        tampered: list[tuple[tarfile.TarInfo, bytes]] = []
        for info, payload in members:
            if info.name == "spec/simbox.toml":
                payload = b"tampered!"
                info = tarfile.TarInfo(name=info.name)
                info.size = len(payload)
            tampered.append((info, payload))
        bad_bundle = tmp_path / "bad.simtrace"
        _write_raw_tar_gz(bad_bundle, tampered)

        dest = tmp_path / "fresh_parent" / "out"
        with pytest.raises(FabricError, match="SHA-256 mismatch"):
            extract_simtrace(bad_bundle, dest)
        assert not dest.exists()
        assert not dest.parent.exists()

    def test_extract_fallback_swap_and_rollback_without_renameat2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bundle_path, expected = self._make_bundle(tmp_path)
        monkeypatch.setattr(simtrace, "try_atomic_dir_exchange", lambda _a, _b: False)

        occupied = tmp_path / "occupied_fallback"
        occupied.mkdir()
        (occupied / "old.txt").write_text("old", encoding="utf-8")

        loaded, out = extract_simtrace(bundle_path, occupied, force=True)
        assert loaded == expected
        assert out == occupied
        assert not (occupied / "old.txt").exists()
        assert (occupied / "trace.json").is_file()

        # Verify rollback restores original directory if second rename fails
        rollback_dir = tmp_path / "rollback_target"
        rollback_dir.mkdir()
        (rollback_dir / "keep.txt").write_text("original", encoding="utf-8")

        real_rename = archive_publish.rename_exclusive
        calls = 0

        def _fail_second_rename(src: object, dst: object) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("simulated rename failure")
            real_rename(src, dst)  # type: ignore[arg-type]

        monkeypatch.setattr(archive_publish, "rename_exclusive", _fail_second_rename)
        with pytest.raises(FabricError, match="Failed to publish extracted simtrace"):
            extract_simtrace(bundle_path, rollback_dir, force=True)
        assert (rollback_dir / "keep.txt").read_text(encoding="utf-8") == "original"

    def test_extract_force_false_on_empty_dir_never_calls_atomic_exchange(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bundle_path, expected = self._make_bundle(tmp_path)

        def _forbid_exchange(_a: Path, _b: Path) -> bool:
            raise AssertionError("try_atomic_dir_exchange must not be called when force=False")

        monkeypatch.setattr(simtrace, "try_atomic_dir_exchange", _forbid_exchange)

        empty_dir = tmp_path / "empty_no_exchange"
        empty_dir.mkdir()
        loaded, out = extract_simtrace(bundle_path, empty_dir, force=False)
        assert loaded == expected
        assert out == empty_dir
        assert (empty_dir / "trace.json").is_file()

        # Simulate a concurrent file appearing in empty_dir right before os.replace():
        # POSIX atomic os.replace fails with ENOTEMPTY and preserves the concurrent file.
        raced_dir = tmp_path / "raced_empty"
        raced_dir.mkdir()
        real_replace = simtrace.os.replace

        def _inject_file_before_replace(src: object, dst: object) -> None:
            if Path(str(dst)) == raced_dir:
                (raced_dir / "concurrent.txt").write_text("concurrent user data", encoding="utf-8")
            real_replace(src, dst)  # type: ignore[arg-type]

        monkeypatch.setattr(simtrace.os, "replace", _inject_file_before_replace)
        with pytest.raises(FabricError, match="became non-empty"):
            extract_simtrace(bundle_path, raced_dir, force=False)
        assert (raced_dir / "concurrent.txt").read_text(encoding="utf-8") == "concurrent user data"

    def test_extract_force_fallback_keyboard_interrupt_restores_or_preserves_backup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bundle_path, _ = self._make_bundle(tmp_path)
        monkeypatch.setattr(simtrace, "try_atomic_dir_exchange", lambda _a, _b: False)

        # Case 1: KeyboardInterrupt on second rename -> original dir restored cleanly.
        target_restore = tmp_path / "ki_restore"
        target_restore.mkdir()
        (target_restore / "keep.txt").write_text("original-1", encoding="utf-8")

        real_rename = archive_publish.rename_exclusive
        calls = 0

        def _ki_on_second_rename(src: object, dst: object) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise KeyboardInterrupt("simulated interrupt during publish")
            real_rename(src, dst)  # type: ignore[arg-type]

        monkeypatch.setattr(archive_publish, "rename_exclusive", _ki_on_second_rename)
        with pytest.raises(KeyboardInterrupt):
            extract_simtrace(bundle_path, target_restore, force=True)
        assert (target_restore / "keep.txt").read_text(encoding="utf-8") == "original-1"
        assert not list(tmp_path.glob(".simbox-trace-bak-*"))
        assert not list(tmp_path.glob(".simbox-trace-stage-*"))

        # Case 2: KeyboardInterrupt on second rename AND OSError on restore -> backup preserved!
        target_preserve = tmp_path / "ki_preserve"
        target_preserve.mkdir()
        (target_preserve / "keep.txt").write_text("original-2", encoding="utf-8")

        calls2 = 0

        def _ki_then_restore_fail(src: object, dst: object) -> None:
            nonlocal calls2
            calls2 += 1
            if calls2 == 2:
                raise KeyboardInterrupt("simulated interrupt during publish")
            if calls2 == 3:
                raise OSError("simulated restore failure")
            real_rename(src, dst)  # type: ignore[arg-type]

        monkeypatch.setattr(archive_publish, "rename_exclusive", _ki_then_restore_fail)
        with pytest.raises(KeyboardInterrupt):
            extract_simtrace(bundle_path, target_preserve, force=True)
        preserved = list(tmp_path.glob(".simbox-trace-bak-*"))
        assert len(preserved) == 1
        assert (preserved[0] / "keep.txt").read_text(encoding="utf-8") == "original-2"
        assert not list(tmp_path.glob(".simbox-trace-stage-*"))

        # Case 3: KeyboardInterrupt on second rename AND KeyboardInterrupt during restore
        # -> backup STILL preserved on disk, never deleted by finally!
        sub_dir = tmp_path / "case3"
        sub_dir.mkdir()
        target_double_ki = sub_dir / "ki_double"
        target_double_ki.mkdir()
        (target_double_ki / "keep.txt").write_text("original-3", encoding="utf-8")

        calls3 = 0

        def _double_ki(src: object, dst: object) -> None:
            nonlocal calls3
            calls3 += 1
            if calls3 in (2, 3):
                raise KeyboardInterrupt("simulated double interrupt")
            real_rename(src, dst)  # type: ignore[arg-type]

        monkeypatch.setattr(archive_publish, "rename_exclusive", _double_ki)
        with pytest.raises(KeyboardInterrupt):
            extract_simtrace(bundle_path, target_double_ki, force=True)
        preserved3 = list(sub_dir.glob(".simbox-trace-bak-*"))
        assert len(preserved3) == 1
        assert (preserved3[0] / "keep.txt").read_text(encoding="utf-8") == "original-3"
        assert not list(sub_dir.glob(".simbox-trace-stage-*"))

        # Case 4: fsync_dir fails after second rename -> backup preserved until fsync succeeds.
        monkeypatch.setattr(archive_publish, "rename_exclusive", real_rename)
        sub_dir4 = tmp_path / "case4"
        sub_dir4.mkdir()
        target_fsync = sub_dir4 / "fsync_fail"
        target_fsync.mkdir()
        (target_fsync / "keep.txt").write_text("original-4", encoding="utf-8")

        real_fsync_dir = simtrace.fsync_dir
        fsync_calls = 0

        def _ki_on_parent_fsync(directory: Path) -> None:
            nonlocal fsync_calls
            fsync_calls += 1
            if directory == sub_dir4:
                raise KeyboardInterrupt("simulated interrupt during parent fsync")
            real_fsync_dir(directory)

        monkeypatch.setattr(archive_publish, "fsync_dir", _ki_on_parent_fsync)
        with pytest.raises(KeyboardInterrupt):
            extract_simtrace(bundle_path, target_fsync, force=True)
        assert (target_fsync / "trace.json").is_file()
        preserved4 = list(sub_dir4.glob(".simbox-trace-bak-*"))
        assert len(preserved4) == 1
        assert (preserved4[0] / "keep.txt").read_text(encoding="utf-8") == "original-4"

    def test_extract_refuses_source_bundle_inside_dest_dir(self, tmp_path: Path) -> None:
        container = tmp_path / "container"
        container.mkdir()
        bundle_path, _ = self._make_bundle(container)
        with pytest.raises(FabricError, match="containing source bundle"):
            extract_simtrace(bundle_path, container, force=True)


class TestReplayMetadataSecurityBoundary:
    def test_replay_metadata_has_no_shell_env_or_path_fields(self) -> None:
        field_names = {f.name for f in dataclasses.fields(SimtraceReplayMetadata)}
        assert field_names == {
            "device_name",
            "platform",
            "preset",
            "runtime",
            "bundle_id",
            "artifact_id",
            "max_diff_ratio",
            "target_backends",
            "target_nodes",
            "baseline_node_id",
            "channel_tolerance",
            "settle_seconds",
            "launch_args_omitted",
            "target_scope",
        }
        forbidden = {"command", "cmd", "shell", "env", "path", "cwd", "script", "args"}
        assert field_names.isdisjoint(forbidden)

    def test_replay_metadata_comparison_settings_roundtrip_and_backward_compat(
        self, tmp_path: Path
    ) -> None:
        # Backward compatibility: older trace.json omitting all 5 new fields loads cleanly.
        legacy_dict = {
            "device_name": "iPhone 17 Pro",
            "platform": "ios",
            "preset": "iPhone 17 Pro",
            "runtime": "iOS 27.2",
            "bundle_id": "com.example.DemoApp",
            "artifact_id": "b" * 64,
            "max_diff_ratio": 0.05,
            "target_backends": ["linux-x86sim"],
            "target_nodes": ["linux-local"],
        }
        legacy = SimtraceReplayMetadata.from_dict(legacy_dict)
        assert legacy.baseline_node_id is None
        assert legacy.channel_tolerance is None
        assert legacy.settle_seconds is None
        assert legacy.launch_args_omitted is False
        assert legacy.target_scope is None

        # Full roundtrip including all 5 new declarative fields in a .simtrace bundle.
        replay = SimtraceReplayMetadata(
            device_name="iPhone 17 Pro",
            platform="ios",
            preset="iPhone 17 Pro",
            runtime="iOS 27.2",
            bundle_id="com.example.DemoApp",
            artifact_id="c" * 64,
            max_diff_ratio=0.01,
            target_backends=(BackendKind.LINUX_X86SIM, BackendKind.MAC_NATIVE),
            target_nodes=("linux-local", "mac-studio"),
            baseline_node_id="mac-studio",
            channel_tolerance=4,
            settle_seconds=2.5,
            launch_args_omitted=True,
            target_scope="explicit",
        )
        as_dict = replay.to_dict()
        assert as_dict["baseline_node_id"] == "mac-studio"
        assert as_dict["channel_tolerance"] == 4
        assert as_dict["settle_seconds"] == 2.5
        assert as_dict["launch_args_omitted"] is True
        assert as_dict["target_scope"] == "explicit"
        assert SimtraceReplayMetadata.from_dict(as_dict) == replay

        # Boundary values: 0 / 255 / 0.0 / 30.0 / "auto"
        boundary = SimtraceReplayMetadata(
            baseline_node_id="node-0",
            channel_tolerance=0,
            settle_seconds=0.0,
            launch_args_omitted=False,
            target_scope="auto",
        )
        assert SimtraceReplayMetadata.from_dict(boundary.to_dict()) == boundary
        boundary_max = SimtraceReplayMetadata(
            channel_tolerance=255,
            settle_seconds=30.0,
            target_scope="explicit",
        )
        assert SimtraceReplayMetadata.from_dict(boundary_max.to_dict()) == boundary_max

        run_linux, run_mac = _sample_runs()
        bundle_path = tmp_path / "replay-meta.simtrace"
        created = create_simtrace(
            bundle_path,
            classification=DivergenceKind.PASS,
            summary="Replay settings persisted",
            runs=[run_linux, run_mac],
            replay=replay,
            trace_id="trace-replay-settings",
            created_at="2026-05-01T00:00:00Z",
        )
        loaded = load_simtrace(bundle_path)
        assert loaded == created
        assert loaded.replay == replay

    @pytest.mark.parametrize(
        "bad_payload",
        [
            {"command": "rm -rf /"},
            {"shell": "/bin/sh"},
            {"env": {"LD_PRELOAD": "/tmp/evil.so"}},
            {"path": "/etc/passwd"},
            {"cwd": "/tmp"},
            {"artifact_id": "not-a-64-hex-sha256"},
            {"artifact_id": "A" * 64},
            {"device_name": "; rm -rf /"},
            {"device_name": "../escape"},
            {"preset": "-flag-injection"},
            {"bundle_id": "com.example/bad"},
            {"max_diff_ratio": True},
            {"max_diff_ratio": math.nan},
            {"max_diff_ratio": math.inf},
            {"max_diff_ratio": 1.5},
            {"baseline_node_id": "../escape"},
            {"baseline_node_id": "-bad-node"},
            {"baseline_node_id": 123},
            {"channel_tolerance": True},
            {"channel_tolerance": False},
            {"channel_tolerance": -1},
            {"channel_tolerance": 256},
            {"channel_tolerance": 1.5},
            {"channel_tolerance": "2"},
            {"settle_seconds": True},
            {"settle_seconds": -0.1},
            {"settle_seconds": 30.1},
            {"settle_seconds": math.nan},
            {"settle_seconds": math.inf},
            {"settle_seconds": "2.0"},
            {"launch_args_omitted": 1},
            {"launch_args_omitted": "true"},
            {"launch_args_omitted": None},
            {"target_scope": "all"},
            {"target_scope": ""},
            {"target_scope": "AUTO"},
            {"target_scope": 123},
        ],
    )
    def test_replay_metadata_rejects_unsafe_inputs(self, bad_payload: dict[str, object]) -> None:
        with pytest.raises(FabricError):
            SimtraceReplayMetadata.from_dict(bad_payload)

    def test_crafted_trace_json_with_shell_field_in_replay_is_rejected(
        self, tmp_path: Path
    ) -> None:
        payload = {
            "schema_version": 1,
            "trace_id": "trace-evil",
            "created_at": "2026-05-01T00:00:00Z",
            "simbox_version": "0.1.1",
            "classification": "pass",
            "summary": "test",
            "redacted": True,
            "spec_sha256": None,
            "spec_member": None,
            "replay": {"command": "id", "env": {"FOO": "bar"}},
            "runs": [],
            "diffs": [],
            "member_hashes": {},
        }
        raw_json = json.dumps(payload).encode("utf-8")
        info = tarfile.TarInfo(name="trace.json")
        info.size = len(raw_json)
        archive = tmp_path / "evil-replay.simtrace"
        _write_raw_tar_gz(archive, [(info, raw_json)])
        with pytest.raises(FabricError, match="unknown/disallowed field"):
            load_simtrace(archive)

    def test_rejects_nan_json_invalid_png_even_with_matching_hash_and_bad_create_inputs(
        self, tmp_path: Path
    ) -> None:
        # 1. NaN in trace.json rejected by strict_json_loads
        nan_json = b'{"schema_version": 1, "duration_ms": NaN}'
        info = tarfile.TarInfo(name="trace.json")
        info.size = len(nan_json)
        nan_archive = tmp_path / "nan.simtrace"
        _write_raw_tar_gz(nan_archive, [(info, nan_json)])
        with pytest.raises(FabricError, match=r"Invalid trace\.json"):
            load_simtrace(nan_archive)

        # 2. Invalid PNG bytes with matching SHA-256 still rejected by PNG validator
        fake_png = b"definitely not a png payload"
        fake_sha = hashlib.sha256(fake_png).hexdigest()
        manifest = {
            "schema_version": 1,
            "trace_id": "trace-fake-png",
            "created_at": "2026-05-01T00:00:00Z",
            "simbox_version": "0.1.1",
            "classification": "pass",
            "summary": "bad png",
            "redacted": True,
            "spec_sha256": None,
            "spec_member": None,
            "replay": {},
            "runs": [
                {
                    "run_id": "r1",
                    "node_id": "n1",
                    "backend": "linux-x86sim",
                    "provenance": "linux-emulated",
                    "ok": True,
                    "status": "completed",
                    "screenshot_member": "runs/r1/screenshot.png",
                    "screenshot_sha256": fake_sha,
                }
            ],
            "diffs": [],
            "member_hashes": {"runs/r1/screenshot.png": fake_sha},
        }
        m_bytes = json.dumps(manifest).encode("utf-8")
        m_info = tarfile.TarInfo(name="trace.json")
        m_info.size = len(m_bytes)
        p_info = tarfile.TarInfo(name="runs/r1/screenshot.png")
        p_info.size = len(fake_png)
        bad_png_archive = tmp_path / "fake-png.simtrace"
        _write_raw_tar_gz(bad_png_archive, [(p_info, fake_png), (m_info, m_bytes)])
        with pytest.raises(FabricError, match="Invalid PNG"):
            load_simtrace(bad_png_archive)

        # 3. create_simtrace rejects invalid PNG, unknown run_id, and control chars in dest_path
        run, _ = _sample_runs()
        with pytest.raises(FabricError, match="Invalid PNG"):
            create_simtrace(
                tmp_path / "bad-shot.simtrace",
                classification=DivergenceKind.PASS,
                summary="test",
                runs=[run],
                run_screenshots={"linux-x86sim-1": b"not-a-png"},
            )
        with pytest.raises(FabricError, match="unknown run_id"):
            create_simtrace(
                tmp_path / "unknown-run.simtrace",
                classification=DivergenceKind.PASS,
                summary="test",
                runs=[run],
                run_logs={"missing-run": "hello"},
            )
        with pytest.raises(FabricError, match="Invalid dest_path"):
            create_simtrace(
                "bad\x00.simtrace",
                classification=DivergenceKind.PASS,
                summary="test",
                runs=[run],
            )

    def test_spec_toml_structured_redaction_handles_multiline_arrays_and_fails_closed(
        self, tmp_path: Path
    ) -> None:
        import tomllib

        run, _ = _sample_runs()
        spec_toml = (
            "# comment_secret_66 should be stripped\n"
            "[project]\n"
            'name = "demo"\n'
            "retries = 3\n"
            "ratio = 0.25\n"
            "strict = true\n"
            'tokens = ["""line1\nsecret_ml_arr_99"""]\n'
            "[steps.build]\n"
            'args = ["--token", """line1\nsecret_ml_arg_88""", '
            "\"--api-key\", '''single_ml_77''']\n"
            "[secrets]\n"
            'prod = "table_secret_55"\n'
            "[[hooks]]\n"
            'name = "post"\n'
            'password = "step_pw_44"\n'
        )
        bundle_path = tmp_path / "toml-structured.simtrace"
        create_simtrace(
            bundle_path,
            classification=DivergenceKind.PASS,
            summary="structured toml check",
            runs=[run],
            spec_toml_text=spec_toml,
            trace_id="trace-toml-struct",
            created_at="2026-05-01T00:00:00Z",
        )
        raw_tar_bytes = gzip.decompress(bundle_path.read_bytes())
        for secret in (
            "secret_ml_arr_99",
            "secret_ml_arg_88",
            "single_ml_77",
            "comment_secret_66",
            "table_secret_55",
            "step_pw_44",
        ):
            assert secret.encode("utf-8") not in raw_tar_bytes

        extract_dir = tmp_path / "extracted-toml"
        extract_simtrace(bundle_path, extract_dir)
        parsed = tomllib.loads((extract_dir / "spec" / "simbox.toml").read_text(encoding="utf-8"))
        assert parsed["project"]["name"] == "demo"
        assert parsed["project"]["retries"] == 3
        assert parsed["project"]["ratio"] == 0.25
        assert parsed["project"]["strict"] is True
        assert parsed["project"]["tokens"] == REDACTED_PLACEHOLDER
        assert parsed["steps"]["build"]["args"] == [
            "--token",
            REDACTED_PLACEHOLDER,
            "--api-key",
            REDACTED_PLACEHOLDER,
        ]
        assert parsed["secrets"] == REDACTED_PLACEHOLDER
        assert parsed["hooks"] == [{"name": "post", "password": REDACTED_PLACEHOLDER}]

        # Free-text redaction also handles multiline triple-quoted string arrays
        free_text = 'tokens = ["""line1\nfree_ml_secret"""]'
        assert "free_ml_secret" not in redact_sensitive_text(free_text)

        # Invalid TOML MUST fail closed instead of embedding unparsed text with redacted=True
        bad_bundle = tmp_path / "bad-toml.simtrace"
        with pytest.raises(FabricError, match="not valid TOML"):
            create_simtrace(
                bad_bundle,
                classification=DivergenceKind.PASS,
                summary="invalid toml",
                runs=[run],
                spec_toml_text='[broken\nsecret = "never_write"\n',
            )
        assert not bad_bundle.exists()


class TestSimtraceDiagnostics:
    def _create(
        self,
        path: Path,
        logs: tuple[SimtraceCrashLog, ...] = (),
        entries: tuple[SimtraceNetworkEntry, ...] = (),
    ) -> SimtraceBundle:
        return create_simtrace(
            path,
            classification=DivergenceKind.PASS,
            summary="demo",
            runs=_sample_runs(),
            crash_logs=logs,
            network_entries=entries,
            trace_id="demo",
            created_at="2026-05-01T00:00:00Z",
        )

    def test_legacy_layout(self, tmp_path: Path) -> None:
        path = tmp_path / "legacy.simtrace"
        self._create(path)
        [(info, payload)] = _read_raw_tar_gz_members(path)
        assert info.name == "trace.json"
        manifest = json.loads(payload)
        assert manifest["schema_version"] == 1
        assert manifest["member_hashes"] == {}
        assert {"crash_logs", "network_entries"}.isdisjoint(manifest)
        bundle = simtrace.verify_simtrace(path)
        assert bundle.crash_logs == bundle.network_entries == ()
        assert simtrace.inspect_simtrace(path) == {
            "crash_log_count": 0,
            "network_entry_count": 0,
            "failed_network_count": 0,
        }

    def test_round_trip_and_raw_tar(self, tmp_path: Path) -> None:
        linux, mac = _sample_runs()
        path = tmp_path / "extended.simtrace"
        raw = (
            "SIGABRT\nAuthorization: Bearer privateBearer\nX-API-Key: apiValue\n"
            "Cookie: sid=cookieOne; csrf=cookieTwo\r\nApple ID: user42@example.com\n"
            "accessToken=privateToken\n"
            "-----BEGIN PRIVATE KEY-----\npemData\n-----END PRIVATE KEY-----\n" + "€" * 100000
        )
        logs = (
            SimtraceCrashLog(mac.run_id, "Demo.ips", raw),
            SimtraceCrashLog(linux.run_id, "tombstone", "signal 11"),
        )
        entries = (
            SimtraceNetworkEntry(
                mac.run_id,
                "POST",
                "https://alice:secret@api.example.com/v1/pathKey?token=xyz&foo=bar#frag",
                503,
                12.5,
                40,
                72,
                error="Authorization: Bearer errorKey",
            ),
            SimtraceNetworkEntry(linux.run_id, "GET", "https://example.org:8443", 200),
            SimtraceNetworkEntry(linux.run_id, "HEAD", "http://[::1]/", error="timeout"),
            SimtraceNetworkEntry(mac.run_id, "GET", "https://example.org/", 404),
        )
        created = self._create(path, logs, entries)
        second = tmp_path / "second.simtrace"
        self._create(second, logs, entries)
        assert path.read_bytes() == second.read_bytes()
        unpacked = gzip.decompress(path.read_bytes())
        for secret in (
            "privateBearer",
            "apiValue",
            "cookieOne",
            "cookieTwo",
            "user42",
            "privateToken",
            "pemData",
            "alice",
            "secret",
            "pathKey",
            "token=xyz",
            "foo=bar",
            "frag",
            "errorKey",
            "Authorization",
            "Cookie",
        ):
            assert secret.encode() not in unpacked
        loaded = simtrace.read_simtrace(path)
        assert loaded == created
        report, small = loaded.crash_logs
        assert report.truncated and report.original_bytes == len(raw.encode())
        assert report.content.startswith("SIGABRT\n[REDACTED]")
        assert (
            simtrace.MAX_SIMTRACE_CRASH_LOG_BYTES - 2
            <= len(report.content.encode())
            <= simtrace.MAX_SIMTRACE_CRASH_LOG_BYTES
        )
        assert small.content == "signal 11" and not small.truncated
        assert loaded.network_entries[0].url == "https://api.example.com"
        assert loaded.network_entries[0].error == REDACTED_PLACEHOLDER
        assert loaded.network_entries[2].error == "timeout"
        assert simtrace.inspect_simtrace(path) == {
            "crash_log_count": 2,
            "network_entry_count": 4,
            "failed_network_count": 3,
        }
        extracted, dest = extract_simtrace(path, tmp_path / "out")
        assert extracted == created
        assert (dest / "crashes/mac-native-1/Demo.ips.log").read_text() == report.content.replace(
            "\r\n", "\n"
        )
        metadata = json.loads((dest / "manifest.json").read_bytes())
        assert metadata["network"]["sha256"] == loaded.member_hashes["network/summary.json"]
        assert metadata["crash_logs"][0]["sha256"] == loaded.member_hashes[report.member]
        assert set(json.loads((dest / "network/summary.json").read_bytes())[0]) == {
            "run_id",
            "method",
            "url",
            "status_code",
            "duration_ms",
            "request_bytes",
            "response_bytes",
            "error",
        }

    @pytest.mark.parametrize(
        "name", ["../oops", "a/b", "a\\b", "bad\n", "\ud800", ".", "-flag", "a" * 129]
    )
    def test_unsafe_name(self, name: str) -> None:
        with pytest.raises(FabricError):
            SimtraceCrashLog("run", name, "text")

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("duration_ms", math.inf),
            ("duration_ms", math.nan),
            ("duration_ms", -1),
            ("duration_ms", 10**400),
            ("request_bytes", -1),
            ("response_bytes", -1),
            ("request_bytes", True),
            ("status_code", 99),
            ("status_code", 600),
            ("method", "get"),
            ("method", "GÉT"),
            ("method", "GET\n"),
            ("url", "file:///tmp/log"),
            ("url", "https://[bad"),
            ("url", "https://example.com:bad"),
        ],
    )
    def test_invalid_network(self, field: str, value: object) -> None:
        entry = SimtraceNetworkEntry("run", "GET", "https://example.com")
        with pytest.raises(FabricError):
            dataclasses.replace(entry, **{field: value})

    @pytest.mark.parametrize(
        "error", ["unlabelled response content", '{"payload":"value"}', "timeout\nprivate"]
    )
    def test_network_error_cannot_carry_response_body(self, error: str) -> None:
        entry = SimtraceNetworkEntry("run", "POST", "https://example.org", error=error)
        assert entry.error == REDACTED_PLACEHOLDER

    def test_limits_and_run_binding(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        path = tmp_path / "limits.simtrace"
        log = SimtraceCrashLog("mac-native-1", "app.crash", "a" * 5000)
        entry = SimtraceNetworkEntry("mac-native-1", "GET", "https://example.com")
        with pytest.raises(FabricError, match="MAX_SIMTRACE_CRASH_LOGS"):
            self._create(path, (log,) * 33)
        with pytest.raises(FabricError, match="MAX_SIMTRACE_NETWORK_ENTRIES"):
            self._create(path, entries=(entry,) * 257)
        with pytest.raises(FabricError, match="Duplicate"):
            self._create(path, (log, log))
        with pytest.raises(FabricError, match="unknown run_id"):
            self._create(path, (dataclasses.replace(log, run_id="other"),))
        with pytest.raises(FabricError, match="unknown run_id"):
            self._create(path, entries=(dataclasses.replace(entry, run_id="other"),))
        assert not path.exists()
        self._create(path, (log,))
        with monkeypatch.context() as patch:
            patch.setattr(simtrace, "MAX_SIMTRACE_CRASH_LOG_BYTES", 4999)
            with pytest.raises(FabricError, match="byte limit"):
                load_simtrace(path)
        monkeypatch.setattr(simtrace, "MAX_SIMTRACE_UNCOMPRESSED_BYTES", 5000)
        with pytest.raises(FabricError, match="MAX_SIMTRACE_UNCOMPRESSED_BYTES"):
            self._create(path, (log,), (entry,))
        with pytest.raises(FabricError, match="MAX_SIMTRACE_UNCOMPRESSED_BYTES"):
            load_simtrace(path)

    @pytest.mark.parametrize(
        "member", ["crashes/mac-native-1/Demo.ips.log", "network/summary.json", "manifest.json"]
    )
    def test_hash_verification(self, tmp_path: Path, member: str) -> None:
        path = tmp_path / "bad.simtrace"
        self._create(
            path,
            (SimtraceCrashLog("mac-native-1", "Demo.ips", "crash"),),
            (SimtraceNetworkEntry("mac-native-1", "GET", "https://example.com"),),
        )
        rows = _read_raw_tar_gz_members(path)
        _write_raw_tar_gz(
            path, [(info, b"!" + data[1:] if info.name == member else data) for info, data in rows]
        )
        with pytest.raises(FabricError, match="SHA-256 mismatch"):
            simtrace.verify_simtrace(path)

    @pytest.mark.parametrize("extra", [False, True])
    def test_rehashed_network_payload(self, tmp_path: Path, extra: bool) -> None:
        path = tmp_path / "foreign.simtrace"
        self._create(
            path, entries=(SimtraceNetworkEntry("mac-native-1", "GET", "https://example.com"),)
        )
        data = {info.name: payload for info, payload in _read_raw_tar_gz_members(path)}
        rows = json.loads(data["network/summary.json"])
        rows[0].update(url="https://me:pw@example.com/path?key=unsafe", error="Cookie: sid=opaque")
        if extra:
            rows[0]["body"] = "unexpected"
        data["network/summary.json"] = json.dumps(rows).encode()
        metadata = json.loads(data["manifest.json"])
        metadata["network"]["sha256"] = hashlib.sha256(data["network/summary.json"]).hexdigest()
        data["manifest.json"] = json.dumps(metadata, sort_keys=True).encode()
        trace = json.loads(data["trace.json"])
        for name in trace["member_hashes"]:
            trace["member_hashes"][name] = hashlib.sha256(data[name]).hexdigest()
        data["trace.json"] = json.dumps(trace).encode()
        members = []
        for name, payload in data.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            members.append((info, payload))
        _write_raw_tar_gz(path, members)
        if extra:
            with pytest.raises(FabricError, match="diagnostic payload"):
                load_simtrace(path)
        else:
            (entry,) = load_simtrace(path).network_entries
            assert entry.url == "https://example.com"
            assert entry.error == REDACTED_PLACEHOLDER
            with pytest.raises(FabricError, match="unredacted"):
                extract_simtrace(path, tmp_path / "out")
            assert not (tmp_path / "out").exists()

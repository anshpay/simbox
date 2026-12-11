"""Unit tests for simbox.compat upstream baseline compatibility warnings."""

from __future__ import annotations

import logging
from unittest.mock import patch

import pytest

from simbox.cli import main
from simbox.compat import (
    UPSTREAM_COMPAT_BASELINES,
    check_upstream_compatibility,
    get_upstream_baseline,
    normalize_version_tag,
)
from simbox.engine.models import EngineStatus
from simbox.native.models import X86SimInstallStatus


class TestUpstreamCompatibility:
    def test_baselines_present_and_aliases_resolve(self) -> None:
        assert "x86sim" in UPSTREAM_COMPAT_BASELINES
        assert "reims-vgpu" in UPSTREAM_COMPAT_BASELINES
        assert UPSTREAM_COMPAT_BASELINES["x86sim"].verified_tag == "v0.12.9"
        assert UPSTREAM_COMPAT_BASELINES["x86sim"].verified_version == "0.12.9"
        assert UPSTREAM_COMPAT_BASELINES["reims-vgpu"].verified_tag == "2026-12-07.abc5591"
        assert UPSTREAM_COMPAT_BASELINES["reims-vgpu"].verified_version == "2026-12-07.abc5591"
        assert get_upstream_baseline("native") == UPSTREAM_COMPAT_BASELINES["x86sim"]
        assert get_upstream_baseline("reims") == UPSTREAM_COMPAT_BASELINES["reims-vgpu"]
        assert get_upstream_baseline("unknown-engine") is None

    def test_normalize_version_tag(self) -> None:
        assert normalize_version_tag("v0.12.9") == "0.12.9"
        assert normalize_version_tag("V0.12.9 ") == "0.12.9"
        assert normalize_version_tag("0.12.9") == "0.12.9"
        assert normalize_version_tag("2026-12-07.abc5591") == "2026-12-07.abc5591"
        assert normalize_version_tag("  2026-12-07.abc5591  ") == "2026-12-07.abc5591"
        assert normalize_version_tag("nightly-2026-12-11.945a4de") == "nightly-2026-12-11.945a4de"
        assert normalize_version_tag("   ") is None
        assert normalize_version_tag("") is None
        assert normalize_version_tag(None) is None

    def test_matching_baseline_emits_no_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        x86_baseline = UPSTREAM_COMPAT_BASELINES["x86sim"]
        reims_baseline = UPSTREAM_COMPAT_BASELINES["reims-vgpu"]
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            assert check_upstream_compatibility("x86sim", x86_baseline.verified_tag) is None
            assert check_upstream_compatibility("x86sim", x86_baseline.verified_version) is None
            assert check_upstream_compatibility("native", "V0.12.9 ") is None
            assert check_upstream_compatibility("x86sim", None) is None
            assert check_upstream_compatibility("reims-vgpu", reims_baseline.verified_tag) is None
            assert (
                check_upstream_compatibility("reims-vgpu", reims_baseline.verified_version) is None
            )
            assert check_upstream_compatibility("reims", " 2026-12-07.abc5591 ") is None
            assert check_upstream_compatibility("reims-vgpu", None) is None
        assert caplog.records == []

    def test_mismatched_version_returns_and_logs_warning(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            msg = check_upstream_compatibility("x86sim", "v99.0.0")
        assert msg is not None
        assert "v99.0.0" in msg
        assert "--tag v0.12.9" in msg
        assert any("v99.0.0" in rec.getMessage() for rec in caplog.records)

    def test_reims_nightly_and_date_tag_drift_recommends_real_date_tag(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            msg = check_upstream_compatibility("reims-vgpu", "nightly-2026-12-11.945a4de")
        assert msg is not None
        assert "nightly-2026-12-11.945a4de" in msg
        assert "--tag 2026-12-07.abc5591" in msg
        assert "v0.4.0" not in msg
        assert any("nightly-2026-12-11.945a4de" in rec.getMessage() for rec in caplog.records)

    def test_emit_warning_false_suppresses_log(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            msg = check_upstream_compatibility(
                "reims-vgpu", "2026-12-10.deadbee", emit_warning=False
            )
        assert msg is not None
        assert "--tag 2026-12-07.abc5591" in msg
        assert caplog.records == []

    def test_engine_status_cli_compat_checks_real_tags(
        self, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
    ) -> None:
        matching_reims = EngineStatus(
            installed=True,
            source="prebuilt",
            tag="2026-12-07.abc5591",
            version="2026-12-07.abc5591",
            engine_root=None,
            reims_ctl=None,
            qemu_x86_64=None,
            qemu_aarch64=None,
            tools={},
            manifest_path=None,
        )
        matching_x86sim = X86SimInstallStatus(
            installed=True,
            binary_path=None,
            tag="v0.12.9",
            version="0.12.9",
            source="github-release",
        )
        with (
            patch("simbox.cli.get_engine_status", return_value=matching_reims),
            patch("simbox.cli.get_x86sim_status", return_value=matching_x86sim),
            caplog.at_level(logging.WARNING, logger="simbox.compat"),
        ):
            assert main(["engine", "status", "--backend", "all", "--json"]) == 0
        capsys.readouterr()
        assert caplog.records == []

        # Whitespace-only tag falls back to version cleanly.
        nightly_reims = EngineStatus(
            installed=True,
            source="prebuilt",
            tag="   ",
            version="nightly-2026-12-11.945a4de",
            engine_root=None,
            reims_ctl=None,
            qemu_x86_64=None,
            qemu_aarch64=None,
            tools={},
            manifest_path=None,
        )
        with (
            patch("simbox.cli.get_engine_status", return_value=nightly_reims),
            caplog.at_level(logging.WARNING, logger="simbox.compat"),
        ):
            assert main(["engine", "status", "--json"]) == 0
        capsys.readouterr()
        assert len(caplog.records) == 1
        assert "nightly-2026-12-11.945a4de" in caplog.records[0].getMessage()
        assert "--tag 2026-12-07.abc5591" in caplog.records[0].getMessage()

"""Unit tests for simbox.compat upstream baselines, version helpers, and warnings."""

from __future__ import annotations

import logging
from typing import Any
from unittest.mock import patch

import pytest

from simbox.cli import main
from simbox.compat import (
    UPSTREAM_COMPAT_BASELINES,
    X86SIM_NONBLOCKING_AOT_MIN_VERSION,
    assess_upstream_compatibility,
    check_upstream_compatibility,
    get_upstream_baseline,
    is_at_least_version,
    normalize_version_tag,
    supports_nonblocking_aot_install,
)
from simbox.engine.models import EngineStatus
from simbox.native.models import X86SimInstallStatus


class TestUpstreamCompatibility:
    def test_baselines_present_and_aliases_resolve(self) -> None:
        assert "x86sim" in UPSTREAM_COMPAT_BASELINES
        assert "reims-vgpu" in UPSTREAM_COMPAT_BASELINES
        assert "xtool" in UPSTREAM_COMPAT_BASELINES

        assert UPSTREAM_COMPAT_BASELINES["x86sim"].verified_tag == "v0.12.9"
        assert UPSTREAM_COMPAT_BASELINES["x86sim"].verified_version == "0.12.9"

        assert UPSTREAM_COMPAT_BASELINES["reims-vgpu"].verified_tag == "2026-12-07.abc5591"
        assert UPSTREAM_COMPAT_BASELINES["reims-vgpu"].verified_version == "2026-12-07.abc5591"

        xtool_baseline = UPSTREAM_COMPAT_BASELINES["xtool"]
        assert xtool_baseline.engine == "xtool"
        assert xtool_baseline.repo == "xtool-org/xtool"
        assert xtool_baseline.verified_tag == "2.0.0-beta.2"
        assert xtool_baseline.verified_version == "2.0.0-beta.2"
        assert xtool_baseline.to_dict()["repo"] == "xtool-org/xtool"

        assert get_upstream_baseline("native") == UPSTREAM_COMPAT_BASELINES["x86sim"]
        assert get_upstream_baseline("reims") == UPSTREAM_COMPAT_BASELINES["reims-vgpu"]
        assert get_upstream_baseline("xtool") == xtool_baseline
        assert get_upstream_baseline("  XTOOL ") == xtool_baseline
        assert get_upstream_baseline("unknown-engine") is None
        bad_engine: Any = None
        assert get_upstream_baseline(bad_engine) is None
        assert get_upstream_baseline("xtool\x00") is None

    @pytest.mark.parametrize(
        ("release", "status", "aot"),
        [
            ("v0.12.6", "older", False),
            ("0.12.9-rc.1", "older", False),
            (" V0.12.9 ", "matched", False),
            ("0.12.9+local", "unknown", False),
            ("0.12.10", "newer", False),
            ("v0.13.1-rc.1", "newer", False),
            ("v0.13.1", "newer", True),
            ("0.13.1+build.42", "newer", True),
            ("0.15.2-beta.1", "newer", True),
            ("v0.15.2", "newer", True),
            ("v0.15.2oops", "unknown", False),
            ("vv0.15.2", "unknown", False),
            ("0.15.\uff12", "unknown", False),
        ],
    )
    def test_x86sim_assessment(
        self, release: str, status: str, aot: bool, caplog: pytest.LogCaptureFixture
    ) -> None:
        result = assess_upstream_compatibility(" Native ", release)
        assert result.engine == "x86sim"
        assert result.observed == normalize_version_tag(release)
        assert result.verified_tag == "v0.12.9"
        assert result.verified_version == "0.12.9"
        assert result.status == status
        assert result.features == {"nonblocking_aot_install": aot}
        assert result.warning == check_upstream_compatibility("x86sim", release, emit_warning=False)
        assert caplog.records == []
        if status == "matched":
            assert result.warning is None
        else:
            assert result.warning is not None
            assert "differs from simbox's verified compatibility baseline" in result.warning
            assert "--tag v0.12.9" in result.warning
            if status in ("older", "newer"):
                assert status in result.warning

    @pytest.mark.parametrize("release", [None, " ", "0.15.2\n", "v0.15.2\x00"])
    def test_missing_or_invalid_observation(self, release: str | None) -> None:
        result = assess_upstream_compatibility("x86sim", release)
        assert result.observed is None
        assert result.status == "unknown"
        assert result.warning is None
        assert result.features == {"nonblocking_aot_install": False}

    def test_other_engines_have_no_x86sim_features(self) -> None:
        unknown = assess_upstream_compatibility("other", "v0.15.2")
        assert unknown.status == "unknown"
        assert unknown.verified_tag is unknown.verified_version is unknown.warning is None
        assert unknown.features == {}

        nightly = assess_upstream_compatibility("reims", "nightly-2026-12-11.945a4de")
        assert nightly.engine == "reims-vgpu"
        assert nightly.status == "unknown"
        assert nightly.warning is not None and "~7 days" in nightly.warning
        assert nightly.features == {}
        assert assess_upstream_compatibility("reims", "2026-12-07.abc5591").status == "matched"

        xtool = assess_upstream_compatibility("xtool", "2.0.0-beta.10")
        assert xtool.status == "newer"
        assert xtool.features == {}

    def test_normalize_version_tag(self) -> None:
        assert normalize_version_tag("v0.12.9") == "0.12.9"
        assert normalize_version_tag("V0.12.9 ") == "0.12.9"
        assert normalize_version_tag("0.12.9") == "0.12.9"
        assert normalize_version_tag("2.0.0-beta.2") == "2.0.0-beta.2"
        assert normalize_version_tag("v2.0.0-beta.2") == "2.0.0-beta.2"
        assert normalize_version_tag("2026-12-07.abc5591") == "2026-12-07.abc5591"
        assert normalize_version_tag("  2026-12-07.abc5591  ") == "2026-12-07.abc5591"
        assert normalize_version_tag("nightly-2026-12-11.945a4de") == "nightly-2026-12-11.945a4de"
        assert normalize_version_tag("   ") is None
        assert normalize_version_tag("") is None
        assert normalize_version_tag(None) is None
        # Reject control characters, line separators, lone surrogates, and non-strings.
        assert normalize_version_tag("v0.12.9\x00") is None
        assert normalize_version_tag("v0.12.9\n") is None
        assert normalize_version_tag("v0.12.9\r\n") is None
        assert normalize_version_tag("v0.12\t9") is None
        assert normalize_version_tag("\x1b[31mv0.12.9") is None
        assert normalize_version_tag("v0.12.9\x7f") is None
        assert normalize_version_tag("v0.12.9\u2028") is None
        assert normalize_version_tag("v0.12.9\ud800") is None
        non_str: Any = 12345
        assert normalize_version_tag(non_str) is None

    def test_matching_baseline_emits_no_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        x86_baseline = UPSTREAM_COMPAT_BASELINES["x86sim"]
        reims_baseline = UPSTREAM_COMPAT_BASELINES["reims-vgpu"]
        xtool_baseline = UPSTREAM_COMPAT_BASELINES["xtool"]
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
            assert check_upstream_compatibility("xtool", xtool_baseline.verified_tag) is None
            assert check_upstream_compatibility("xtool", xtool_baseline.verified_version) is None
            assert check_upstream_compatibility("xtool", "v2.0.0-beta.2") is None
            assert check_upstream_compatibility("XTOOL", " V2.0.0-beta.2 ") is None
            assert check_upstream_compatibility("xtool", None) is None
            assert check_upstream_compatibility("x86sim", "v99.0.0\x00") is None
        assert caplog.records == []

    def test_mismatched_version_returns_and_logs_warning(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            msg = check_upstream_compatibility("x86sim", "v99.0.0")
        assert msg is not None
        assert "v99.0.0" in msg
        assert "--tag v0.12.9" in msg
        assert "nightly-*" not in msg
        assert any("v99.0.0" in rec.getMessage() for rec in caplog.records)

    def test_xtool_mismatched_version_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            msg = check_upstream_compatibility("xtool", "2.0.0-beta.3")
        assert msg is not None
        assert "2.0.0-beta.3" in msg
        assert "--tag 2.0.0-beta.2" in msg
        assert "--tag v2.0.0-beta.2" not in msg
        assert "nightly-*" not in msg
        assert len(caplog.records) == 1

        # Observed v-prefixed drift tag also recommends the unprefixed upstream tag.
        prefixed_msg = check_upstream_compatibility("xtool", "v2.0.0-beta.3", emit_warning=False)
        assert prefixed_msg is not None
        assert "v2.0.0-beta.3" in prefixed_msg
        assert "--tag 2.0.0-beta.2" in prefixed_msg
        assert "--tag v2.0.0-beta.2" not in prefixed_msg

    def test_reims_nightly_tag_includes_expiry_guidance(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            msg = check_upstream_compatibility("reims-vgpu", "nightly-2026-12-11.945a4de")
        assert msg is not None
        assert "nightly-2026-12-11.945a4de" in msg
        assert "--tag 2026-12-07.abc5591" in msg
        assert "steelbrain/reims-vgpu" in msg
        assert "~7 days" in msg
        assert "weekly" in msg.lower()
        assert "latest-stable" in msg
        assert "v0.4.0" not in msg
        assert any(
            "nightly-2026-12-11.945a4de" in rec.getMessage() and "~7 days" in rec.getMessage()
            for rec in caplog.records
        )

        # Alias and uppercase NIGHTLY- prefix are also caught cleanly.
        alias_msg = check_upstream_compatibility(
            "reims", "  NIGHTLY-2026-12-12.1234567  ", emit_warning=False
        )
        assert alias_msg is not None
        assert "~7 days" in alias_msg
        assert "2026-12-07.abc5591" in alias_msg

    def test_reims_weekly_tag_drift_omits_nightly_expiry_note(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING, logger="simbox.compat"):
            msg = check_upstream_compatibility(
                "reims-vgpu", "2026-12-10.deadbee", emit_warning=False
            )
        assert msg is not None
        assert "--tag 2026-12-07.abc5591" in msg
        assert "~7 days" not in msg
        assert "nightly-*" not in msg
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
        assert "~7 days" in caplog.records[0].getMessage()


class TestVersionHelpers:
    def test_is_at_least_version_basic_and_v_prefix(self) -> None:
        assert is_at_least_version("0.13.1", "0.13.1") is True
        assert is_at_least_version("v0.13.1", "0.13.1") is True
        assert is_at_least_version("V0.13.1 ", "v0.13.1") is True
        assert is_at_least_version("0.13.2", "0.13.1") is True
        assert is_at_least_version("0.14.0", "0.13.1") is True
        assert is_at_least_version("1.0.0", "0.13.1") is True
        assert is_at_least_version("0.13.0", "0.13.1") is False
        assert is_at_least_version("v0.12.9", "0.13.1") is False
        assert is_at_least_version("0.13", "0.13.0") is True
        assert is_at_least_version("0.13", "0.13.1") is False
        assert is_at_least_version("0.14", "0.13.1") is True
        assert is_at_least_version("0.13.1+build.42", "0.13.1") is True
        assert is_at_least_version("0.13.1", "0.13.1+build.99") is True

    def test_is_at_least_version_prerelease_semver_precedence(self) -> None:
        assert is_at_least_version("v2.0.0-beta.2", "2.0.0-beta.2") is True
        assert is_at_least_version("2.0.0-beta.2", "v2.0.0-beta.2") is True
        assert is_at_least_version("2.0.0-beta.10", "2.0.0-beta.2") is True
        assert is_at_least_version("2.0.0-beta.2", "2.0.0-beta.10") is False
        assert is_at_least_version("2.0.0-beta.1", "2.0.0-beta.2") is False
        assert is_at_least_version("2.0.0-alpha.9", "2.0.0-beta.2") is False
        assert is_at_least_version("2.0.0-rc.1", "2.0.0-beta.2") is True
        assert is_at_least_version("2.0.0-beta", "2.0.0-beta.2") is False
        assert is_at_least_version("2.0.0-beta.2", "2.0.0-beta") is True
        assert is_at_least_version("2.0.0-1", "2.0.0-alpha") is False
        assert is_at_least_version("2.0.0-alpha", "2.0.0-1") is True
        # Final release sorts higher than any prerelease of the same core version.
        assert is_at_least_version("2.0.0", "2.0.0-beta.2") is True
        assert is_at_least_version("2.0.0-beta.2", "2.0.0") is False
        assert is_at_least_version("0.13.1-rc.1", "0.13.1") is False
        assert is_at_least_version("0.13.2-alpha.1", "0.13.1") is True

    def test_is_at_least_version_rejects_unicode_digits(self) -> None:
        # Fullwidth and Arabic-Indic Unicode digits must never satisfy ASCII semver regexes.
        fullwidth = "\uff10.\uff11\uff13.\uff11"
        arabic_indic = "\u0660.\u0661\u0663.\u0661"
        assert is_at_least_version(fullwidth, "0.13.1") is False
        assert is_at_least_version("v\uff10.13.1", "0.13.1") is False
        assert is_at_least_version(arabic_indic, "0.13.1") is False
        assert is_at_least_version("0.13.\u00b2", "0.13.1") is False
        assert is_at_least_version("2.0.0-beta.\uff12", "2.0.0-beta.2") is False
        assert is_at_least_version("0.13.1", fullwidth) is False

    def test_is_at_least_version_malformed_non_strings_and_control_chars(self) -> None:
        bad_inputs: list[Any] = [
            None,
            "",
            "   ",
            "v",
            "1",
            "vv0.13.1",
            "0.13.1abc",
            "0.13.1.0",
            "-0.13.1",
            "0.13.1-",
            "0.13.1+",
            "0.13.1-beta..2",
            "0.13.1+build..1",
            "2026-12-07.abc5591",
            "nightly-2026-12-11.945a4de",
            "v0.13.1\x00",
            "v0.13.1\n",
            "v0.13.1\r\n",
            "\x1b[31m0.13.1",
            "v0.13.1\ud800",
            13,
            0.13,
            True,
            ["0.13.1"],
            10**5000,
        ]
        for value in bad_inputs:
            assert is_at_least_version(value, "0.13.1") is False
            assert is_at_least_version("0.13.1", value) is False

    def test_is_at_least_version_huge_numbers_never_crash(self) -> None:
        # Both large 64-bit+ numbers and >4300-digit numbers (above CPython's int_max_str_digits).
        huge_5000 = "9" * 5000
        huge_5001 = "9" * 5001
        zeros_5000 = "0" * 5000

        assert is_at_least_version("999999999999999999999999.0.0", "0.13.1") is True
        assert is_at_least_version(f"{huge_5000}.0.0", "0.13.1") is True
        assert is_at_least_version("0.13.1", f"{huge_5000}.0.0") is False
        assert is_at_least_version(f"{huge_5000}.0.0", f"{huge_5001}.0.0") is False
        assert is_at_least_version(f"{huge_5001}.0.0", f"{huge_5000}.0.0") is True
        assert is_at_least_version(f"0.13.{huge_5000}", "0.13.1") is True
        assert is_at_least_version(f"2.0.0-beta.{huge_5000}", "2.0.0-beta.2") is True
        assert is_at_least_version(f"{zeros_5000}.13.1", "0.13.1") is True

    def test_supports_nonblocking_aot_install(self) -> None:
        assert X86SIM_NONBLOCKING_AOT_MIN_VERSION == "0.13.1"
        assert supports_nonblocking_aot_install("v0.12.9") is False
        assert supports_nonblocking_aot_install("0.12.9") is False
        assert supports_nonblocking_aot_install("v0.13.0") is False
        assert supports_nonblocking_aot_install("0.13.0") is False
        assert supports_nonblocking_aot_install("v0.13.1-beta.1") is False
        assert supports_nonblocking_aot_install("v0.13.1") is True
        assert supports_nonblocking_aot_install("V0.13.1 ") is True
        assert supports_nonblocking_aot_install("0.13.1") is True
        assert supports_nonblocking_aot_install("0.13.1+build.1") is True
        assert supports_nonblocking_aot_install("v0.13.2") is True
        assert supports_nonblocking_aot_install("v1.0.0") is True
        assert supports_nonblocking_aot_install(None) is False
        assert supports_nonblocking_aot_install("") is False
        assert supports_nonblocking_aot_install("\uff10.\uff11\uff13.\uff11") is False
        assert supports_nonblocking_aot_install("v0.13.1\n") is False
        assert supports_nonblocking_aot_install("2026-12-07.abc5591") is False

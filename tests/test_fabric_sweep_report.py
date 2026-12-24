"""Offline sweep reports and CLI publication."""

from __future__ import annotations

import base64
import html
import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest
from test_fabric_sweep import _FakeSweepDriver, _solid_png

from simbox.cli import main
from simbox.errors import FabricError
from simbox.fabric.sweep import (
    A11yAuditReport,
    A11yViolation,
    SweepCell,
    SweepCellResult,
    SweepReport,
)
from simbox.fabric.sweep_report import render_sweep_html_report, write_sweep_html_report

PNG = _solid_png(2, 2, (10, 20, 30, 255))
PREFIX = "data:image/png;base64,"


def _report() -> SweepReport:
    cell = SweepCell("cell1", "duo", "ios", "iphone-duo", runtime="27.2", posture="folded")
    result = SweepCellResult(cell, None, None, None, True, "passed", 12.5, screenshot_png=PNG)
    return SweepReport("demo", True, False, 1, 1, 0, 0, 0, (result,), bundle_id="com.example.app")


def test_offline_document() -> None:
    doc = render_sweep_html_report(_report(), title="Review")
    assert doc.startswith("<!doctype html>")
    assert '<meta http-equiv="Content-Security-Policy"' in doc
    assert "default-src 'none'; style-src 'unsafe-inline'; img-src data:;" in doc
    for forbidden in ("<script", "<link", "http:", "https:", "@import", "url("):
        assert forbidden not in doc.lower()
    assert PREFIX + base64.b64encode(PNG).decode() in doc
    for value in ("Review", "demo", "com.example.app", "PASS", "folded", "27.2", "12.5 ms"):
        assert value in doc


def test_escape_and_redact_every_section() -> None:
    report = _report()
    result = report.cells[0]
    payload = """<script>alert(1)</script>"><img onerror='oops'>&"""
    # Simulate an untrusted result even for identifiers normally validated during planning.
    object.__setattr__(result.cell, "device", payload)
    issue = A11yViolation("missing_label", "error", payload + " token=hiddenA", label=payload)
    audit = A11yAuditReport(False, False, 1, 1, (issue,), warnings=("Bearer hiddenB",))
    result = replace(
        result, detail=payload + " password=hiddenC", warnings=(payload,), a11y_report=audit
    )
    report = replace(
        report,
        cells=(result,),
        warnings=(payload,),
        cleanup_warnings=("token=hiddenD",),
        trace_error=payload,
        bundle_id=payload,
    )
    doc = render_sweep_html_report(report, title=payload)
    assert doc.count(html.escape(payload, quote=True)) >= 10
    assert "<script" not in doc and "<img onerror" not in doc
    assert "hidden" not in doc
    assert "missing_label" in doc and "1 issue" in doc


def test_shared_limit_and_invalid_png(tmp_path: Path) -> None:
    report = _report()
    path = tmp_path / "large.png"
    with path.open("wb") as handle:
        handle.write(PNG)
        handle.truncate(128 * 1024 * 1024)
    first = replace(report.cells[0], baseline_path=str(path), diff_png_path=str(path))
    second = replace(first, screenshot_png=b"<svg/>", baseline_path=None, diff_png_path=None)
    report = replace(report, cells=(first, second, first))
    doc = render_sweep_html_report(report, max_embed_bytes=len(PNG) + 6)
    assert doc.count(PREFIX) == 1
    assert "invalid PNG" in doc
    assert doc.count("size limit") == 5
    assert PREFIX not in render_sweep_html_report(report, max_embed_bytes=0)
    with pytest.raises(FabricError, match="max_embed_bytes"):
        render_sweep_html_report(report, max_embed_bytes=-1)


def test_atomic_publication_and_invalid_paths(tmp_path: Path) -> None:
    dest = tmp_path / "reports" / "matrix.html"
    report = _report()
    assert write_sweep_html_report(report, str(dest)) == dest
    assert dest.read_text() == render_sweep_html_report(report)
    with (
        patch("simbox.core.fs.os.replace", side_effect=OSError("disk full")),
        pytest.raises(FabricError, match="disk full"),
    ):
        write_sweep_html_report(report, dest, title="new")
    assert dest.read_text() == render_sweep_html_report(report)
    assert list(dest.parent.iterdir()) == [dest]
    link = tmp_path / "alias"
    link.symlink_to(dest)
    for invalid in (link, dest.parent, tmp_path / "a\nb", tmp_path / "a\ud800", "bad\x00name"):
        with pytest.raises(FabricError, match="html-report"):
            write_sweep_html_report(report, invalid)
    dest.unlink()
    with pytest.raises(FabricError, match="symlink"):
        write_sweep_html_report(report, link)


@pytest.fixture
def driver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _FakeSweepDriver:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    monkeypatch.setattr("simbox.fabric.spec.discover_project_spec", lambda *a, **kw: None)
    fake = _FakeSweepDriver()
    manifest = fake.probe_capabilities()
    monkeypatch.setattr(
        "simbox.fabric.sweep.discover_fabric_executors",
        lambda paths, **kw: ({manifest.node_id: fake}, [manifest]),
    )
    return fake


def test_cli_matrix(
    tmp_path: Path, driver: _FakeSweepDriver, capsys: pytest.CaptureFixture[str]
) -> None:
    dest = tmp_path / "review.html"
    args = [
        "sweep",
        "--device",
        "duo",
        "--bundle-id",
        "com.example.demo",
        "--baselines-dir",
        str(tmp_path / "base"),
        "--html-report",
        str(dest),
    ]
    assert main([*args, "--dry-run", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["html_report_path"] is None
    assert not dest.exists() and not driver.calls
    assert main([*args, "--update-baselines"]) == 0
    assert f"html_report_path: {dest}" in capsys.readouterr().out
    assert "PASS" in dest.read_text()
    baseline = next((tmp_path / "base").glob("*.png"))
    driver.calls.clear()
    assert main([*args[:-1], str(baseline), "--json"]) != 0
    assert "overwrite a sweep artifact" in capsys.readouterr().out
    assert not driver.calls
    driver.screenshot_by_appearance["light"] = _solid_png(120, 120, (200, 0, 0, 255))
    assert main([*args, "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["html_report_path"] == str(dest)
    assert payload["failed_cells"] == 1
    doc = dest.read_text()
    assert doc.count(PREFIX) == 3
    for value in ("runtime-divergence", "FAIL", "100.00%", "com.example.demo"):
        assert value in doc


def test_cli_path_errors(
    tmp_path: Path, driver: _FakeSweepDriver, capsys: pytest.CaptureFixture[str]
) -> None:
    dest = tmp_path / "bad"
    dest.symlink_to(tmp_path / "missing")
    args = [
        "sweep",
        "--device",
        "duo",
        "--bundle-id",
        "com.example.demo",
        "--html-report",
        str(dest),
        "--json",
    ]
    assert main(args) != 0
    assert not driver.calls
    assert "symlink" in capsys.readouterr().out
    dest.unlink()
    assert main([*args, "--trace-out", str(dest)]) != 0
    assert "--trace-out" in capsys.readouterr().out
    assert not driver.calls
    with patch("simbox.fabric.sweep_report.atomic_write_text", side_effect=OSError("disk full")):
        assert main(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed_cells"] == 1
    assert payload["html_report_path"] is None
    assert "disk full" in payload["warnings"][0]


def test_parser_stays_lazy() -> None:
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, simbox.cli; simbox.cli.build_parser(); "
            "assert 'simbox.fabric.sweep_report' not in sys.modules",
        ],
        env={
            **os.environ,
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "LC_ALL": "C",
        },
        check=True,
        timeout=20,
    )

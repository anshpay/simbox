"""Offline contract checks. No Xcode, device or live receipt required."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import pytest

ROOT = Path(__file__).parents[1] / "examples" / "apple-expenses"


@pytest.fixture
def modules(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    monkeypatch.syspath_prepend(str(ROOT))
    import native
    import preflight
    import runner

    return SimpleNamespace(native=native, preflight=preflight, runner=runner)


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--con"],
        ["--offline", "--consent"],
        ["--offline", "--runtime", "27.3"],
        ["--offline", "--runtime", "private-path"],
        ["--consent"],
        ["--consent", "--revision", "ab" * 20],
    ],
)
def test_consent_alone_cannot_generate_live_evidence(tmp_path: Path, args: list[str]) -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "runner.py"), *args],
        env={**os.environ, "PATH": "", "SIMBOX_HOME": str(tmp_path / "private"), "LC_ALL": "C"},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert "private-path" not in proc.stdout
    assert proc.returncode != 0
    if proc.returncode != 2:
        report = json.loads(proc.stdout)
        assert report["ok"] is report["live_claim"] is report["side_effects"] is False
        if "--consent" in args:
            assert "xcodebuild" in report["missing_tools"]
    else:
        assert not proc.stdout
    assert not (tmp_path / "private").exists()


def test_shared_projects() -> None:
    demo = ROOT.parent / "linux-mac"
    spec = tomllib.loads((demo / "simbox.toml").read_text())
    argv = spec["workflows"]["build-app"]["command"]
    assert argv[argv.index("-scheme") + 1] == "Demo"
    assert argv[argv.index("-project") + 1] == "examples/linux-mac/Demo.xcodeproj"
    assert argv[argv.index("-derivedDataPath") + 1] == ".simbox/DerivedData"
    assert (
        ".simbox/DerivedData/Build/Products/Debug-iphonesimulator/Demo.app"
        in (demo / "run.py").read_text()
    )
    for path, name, sources in [
        (demo, "Demo", ["Demo.swift"]),
        (ROOT, "Expenses", ["Expenses.swift", "ExpenseStore.swift", "ExpenseStoreTests.swift"]),
    ]:
        project = path / (name + ".xcodeproj")
        pbx = (project / "project.pbxproj").read_text()
        scheme = ET.parse(project / f"xcshareddata/xcschemes/{name}.xcscheme")  # noqa: S314
        for ref in scheme.findall(".//BuildableReference"):
            assert ref.attrib["ReferencedContainer"] == f"container:{name}.xcodeproj"
            assert (
                ref.attrib["BlueprintIdentifier"] + " /* " + ref.attrib["BlueprintName"] + " */ = {"
                in pbx
            )
            assert "path = " + ref.attrib["BuildableName"] + ";" in pbx
        assert (
            scheme.find(".//LaunchAction//BuildableReference").attrib["BuildableName"]
            == name + ".app"
        )
        assert "SimboxProbe" not in pbx
        for source in sources:
            assert (path / source).is_file() and source + " in Sources" in pbx
        if path == ROOT:
            assert (
                scheme.find(".//TestableReference/BuildableReference").attrib["BuildableName"]
                == "ExpensesTests.xctest"
            )
            assert "com.apple.product-type.bundle.unit-test" in pbx


def test_preflight_inventory(modules: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    from simbox.fabric import darwin_host

    p = modules.preflight
    monkeypatch.setattr(p.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(p.shutil, "which", lambda name: name)
    monkeypatch.setattr(p.shutil, "disk_usage", lambda path: SimpleNamespace(free=20 * 1024**3))
    monkeypatch.setattr(
        darwin_host,
        "probe_darwin_hardware_provenance",
        lambda: SimpleNamespace(is_bare_metal_apple_silicon=True),
    )
    monkeypatch.setattr(p, "checkout", lambda: "ab" * 20)
    monkeypatch.setattr(p, "command", lambda *args: "Xcode 27.2\nBuild version 17C52")
    runtime = {
        "version": "27.2",
        "identifier": p.RUNTIME_ID,
        "isAvailable": True,
        "buildversion": "27B123",
    }
    inventory = {"runtimes": [runtime], "devicetypes": [{"identifier": p.DEVICE}]}
    monkeypatch.setattr(p, "sim", lambda *args: json.dumps(inventory))
    assert p.check("27.2")["selected_runtime"] == {"version": "27.2", "build": "27B123"}
    assert p.check("27.2")["ok"]
    inventory["runtimes"] = [runtime, dict(runtime, buildversion="private-path")]
    assert not p.check("27.2")["ok"]
    inventory["runtimes"] = [runtime, runtime.copy()]
    assert not p.check("27.2")["ok"]
    other = dict(
        runtime,
        identifier=p.RUNTIME_ID[:-1] + "3",
        version="27.3",
        buildversion="24C64",
        path="private-path",
    )
    inventory["runtimes"] = [
        other,
        dict(other, identifier="com.apple.CoreSimulator.SimRuntime.tvOS-27-3"),
        dict(runtime, buildversion="private-path"),
        dict(runtime, isAvailable=False),
    ]
    result = p.check("27.2")
    assert not result["ok"]
    assert result["available_runtimes"] == [{"version": "27.3", "build": "24C64"}]
    assert "private-path" not in json.dumps(result)
    inventory["runtimes"] = [runtime]
    runtime["version"] = "27.3"
    assert not p.check("27.2")["ok"]
    runtime.update(version="27.2", isAvailable=False)
    assert not p.check("27.2")["ok"]
    monkeypatch.setattr(p, "sim", lambda *args: "[]")
    assert p.check("27.2")["error"] == "invalid runtime inventory"
    monkeypatch.setattr(p, "command", lambda *args: "private-path")
    assert "private-path" not in json.dumps(p.check("27.2"))


def post(url: str, rows: list[dict[str, Any]]) -> None:
    endpoint = urlsplit(url)
    client = HTTPConnection("127.0.0.1", endpoint.port, timeout=3)
    try:
        client.request(
            "POST",
            endpoint.path,
            json.dumps([{"id": r["id"], "amount": r["amount"]} for r in rows]),
        )
        assert client.getresponse().status == 200
    finally:
        client.close()


@pytest.mark.parametrize(
    "fault", ["none", "wrong amount", "missing retry", "bad pending", "missing lunch"]
)
def test_upgrade_sequence(
    modules: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fault: str
) -> None:
    n = modules.native
    report: dict[str, Any] = {}
    experiment = n.Experiment(tmp_path, report)
    experiment.device = str(uuid4()).upper()
    docs = tmp_path / "Documents"
    docs.mkdir()
    monkeypatch.setattr(experiment, "documents", lambda: docs)
    actions = []
    installed = []
    file = docs / "expenses.json"

    def build(variant: str, version: int) -> Path:
        return tmp_path / variant

    def sim(op: str, device: str, *args: str) -> str:
        assert device == experiment.device
        if op == "install":
            installed.append(Path(args[0]).name)
        elif op == "uninstall":
            file.unlink()
        elif op == "launch":
            bundle, flag, action, nonce, *urls = args
            assert (bundle, flag) == (n.BUNDLE, "--expense")
            actions.append(action)
            variant = installed[-1]
            rows = (
                json.loads(json.dumps(n.SEED))
                if action == "seed"
                else json.loads(file.read_bytes())["expenses"]
            )
            if action == "change":
                rows = []
            if variant == "broken" or (fault == "missing lunch" and variant == "fixed"):
                rows = rows[:1]
            if urls:
                if not (fault == "missing retry" and action == "retry"):
                    post(urls[0], rows)
                for row in rows:
                    row["pending"] = 0 if fault == "bad pending" else False
            if fault == "wrong amount" and variant == "stable":
                rows[0]["amount"] = "0"
            raw = json.dumps({"expenses": rows, "variant": variant})
            file.write_text(raw)
            (docs / (nonce + ".json")).write_text(raw)
        else:
            assert op == "terminate"
        return ""

    monkeypatch.setattr(experiment, "build", build)
    monkeypatch.setattr(n, "sim", sim)
    if fault != "none":
        with pytest.raises(modules.preflight.Rejected, match=r"unexpected app state|sync mismatch"):
            experiment.upgrades()
        if fault in ("wrong amount", "bad pending", "missing lunch"):
            assert report["mismatch"] in ("amount", "pending", "count")
        return
    experiment.upgrades()
    assert installed == ["seed", "seed", "stable", "seed", "broken", "seed", "fixed"]
    assert actions == ["seed", "change"] + ["inspect", "inspect", "reconnect", "retry"] * 3
    assert report["observations"]["broken/retry"]["server"] == {"coffee": "4.50"}
    assert report["observations"]["fixed/retry"]["server"] == {"coffee": "4.50", "lunch": "12.00"}
    assert "live_claim" not in report


@pytest.mark.parametrize(
    ("first", "cleanup"),
    [
        ("owned", "owned"),
        ("owned", "foreign"),
        ("foreign", "foreign"),
        ("timeout", "owned"),
        ("timeout", "foreign"),
        ("timeout", "timeout"),
    ],
)
def test_failure_receipt_and_cleanup(
    modules: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    first: str,
    cleanup: str,
) -> None:
    n = modules.native
    r = modules.runner
    revision = "ab" * 20
    device = str(uuid4()).upper()
    calls = []
    inventory = iter((first, cleanup))

    def sim(op: str, *args: str) -> str:
        calls.append((op, *args))
        if op == "create":
            return device
        if op == "list":
            identity = next(inventory)
            if identity == "timeout":
                raise subprocess.TimeoutExpired("sensitive data", 1)
            row = {
                "udid": device,
                "name": calls[0][1] if identity == "owned" else "foreign",
                "deviceTypeIdentifier": n.DEVICE,
            }
            return json.dumps({"devices": {n.RUNTIME_ID: [row]}})
        if op == "bootstatus":
            raise subprocess.TimeoutExpired("sensitive data", 1)
        assert op == "delete"
        return ""

    monkeypatch.setattr(n, "sim", sim)
    monkeypatch.setattr(r, "check", lambda runtime: ready(revision))
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["runner", "--consent", "--revision", revision])
    assert r.main() == 1
    out = capsys.readouterr().out
    assert device not in out and "sensitive" not in out
    report = json.loads(out)
    assert report["ok"] is report["live_claim"] is False
    expected = ["create", "list"]
    if first == "owned":
        expected.append("bootstatus")
    expected.append("list")
    if cleanup == "owned":
        expected.append("delete")
        assert calls[-1] == ("delete", device)
    assert [c[0] for c in calls] == expected
    (receipt,) = tmp_path.rglob("receipt.*.json")
    assert receipt.stat().st_mode & 0o777 == 0o600
    private = json.loads(receipt.read_text())
    assert private["observations"] == {} and "observations" not in report
    assert (
        private["cleanup"]
        == report["cleanup"]
        == ("deleted" if cleanup == "owned" else "unconfirmed")
    )
    assert report["failure_stage"] == ("boot" if first == "owned" else "create")
    assert report["duration_seconds"] >= 0 and report["revision"] == revision


@pytest.mark.parametrize("passed", [0, 3])
def test_probe_and_xctest_commands(
    modules: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, passed: int
) -> None:
    n = modules.native
    report: dict[str, Any] = {"revision": "ab" * 20}
    experiment = n.Experiment(tmp_path, report)
    experiment.device = str(uuid4()).upper()
    commands = []
    operations = []

    def command(*argv: str, timeout: int = 60) -> str:
        commands.append(argv)
        if argv[0] == "xcrun":
            assert argv[1:5] == ("xcresulttool", "get", "test-results", "summary")
            return json.dumps(
                dict(
                    result="Passed",
                    totalTestCount=passed,
                    passedTests=passed,
                    failedTests=0,
                    skippedTests=0,
                )
            )
        assert argv[0] == "xcodebuild"
        assert "platform=iOS Simulator,id=" + experiment.device in argv
        assert timeout == 900
        scheme = argv[argv.index("-scheme") + 1]
        product = (
            Path(argv[argv.index("-derivedDataPath") + 1])
            / "Build/Products/Debug-iphonesimulator"
            / (scheme + ".app")
        )
        product.mkdir(parents=True)
        (product / scheme).write_text(scheme)
        return ""

    def sim(op: str, device: str, *argv: str) -> str:
        assert device == experiment.device
        operations.append(op)
        if op == "io":
            Path(argv[-1]).write_bytes(b"offline")
        return ""

    def check_frame(data: bytes, revision: str) -> str:
        assert data == b"offline" and revision == report["revision"]
        return "offline"

    monkeypatch.setattr(n, "command", command)
    monkeypatch.setattr(n, "sim", sim)
    monkeypatch.setattr(n, "check_frame", check_frame)
    monkeypatch.setattr(n, "time", SimpleNamespace(sleep=lambda _: None))
    experiment.probe()
    assert operations == [
        "install",
        "launch",
        "ui",
        "io",
        "ui",
        "io",
        "terminate",
        "shutdown",
        "bootstatus",
    ]
    assert "SIMBOX_SOURCE_REVISION=" + report["revision"] in commands[0]
    if not passed:
        with pytest.raises(modules.preflight.Rejected, match="incomplete XCTest"):
            experiment.build("tests", 1)
        return
    experiment.build("tests", 1)
    assert commands[1][-1] == "test"
    for version, variant in enumerate(("seed", "stable", "broken", "fixed"), 1):
        experiment.build(variant, version)
        assert "SWIFT_ACTIVE_COMPILATION_CONDITIONS=" + variant.upper() in commands[-1]
    assert "live_claim" not in report


def ready(revision: str) -> dict[str, Any]:
    return {
        "ok": True,
        "revision": revision,
        "side_effects": False,
        "selected_runtime": {"version": "27.2", "build": "24B123"},
    }


@pytest.mark.parametrize("change", ["build", "revision", "missing", "both missing"])
def test_drift_before_creation(
    modules: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    change: str,
) -> None:
    r = modules.runner
    revision = "ab" * 20
    latest = ready(revision)
    if change == "build":
        latest["selected_runtime"]["build"] = "24B124"
    elif change == "revision":
        latest["revision"] = "cd" * 20
    else:
        latest.pop("selected_runtime")
    initial = ready(revision)
    if change == "both missing":
        initial.pop("selected_runtime")
    reports = iter([initial, latest])
    monkeypatch.setattr(r, "check", lambda runtime: next(reports))
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox"))
    monkeypatch.setattr(sys, "argv", ["runner", "--consent", "--revision", revision])
    monkeypatch.setattr(modules.native, "sim", lambda *args: pytest.fail("unexpected simulator"))
    assert r.main() == 1
    result = json.loads(capsys.readouterr().out)
    assert (
        not result["live_claim"] and not result["side_effects"] and result["stage"] == "preflight"
    )
    assert not (tmp_path / "simbox").exists()


@pytest.mark.parametrize("write_fails", [False, True])
def test_private_receipt_and_public_summary(
    modules: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    write_fails: bool,
) -> None:
    from simbox.core import fs

    revision = "ab" * 20
    r = modules.runner
    monkeypatch.setattr(r, "check", lambda runtime: ready(revision))
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["runner", "--consent", "--revision", revision])

    def run(self: Any) -> None:
        self.report.update(
            cleanup="deleted",
            artifacts={"seed": "private-path"},
            retention={"stable": "preserved", "other": "private-path"},
            xctest={
                "totalTestCount": 3,
                "passedTests": 3,
                "failedTests": 0,
                "skippedTests": 0,
                "raw": "private-path",
            },
            observations={"fixed/inspect": {"raw": "private-path"}},
        )

    monkeypatch.setattr(modules.native.Experiment, "run", run)
    write = fs.atomic_write_json

    def write_receipt(path: Path, content: dict[str, Any], **kwargs: Any) -> None:
        if write_fails and content["ok"]:
            raise OSError("private-path")
        write(path, content, **kwargs)

    monkeypatch.setattr(fs, "atomic_write_json", write_receipt)
    assert r.main() == int(write_fails)
    stdout = capsys.readouterr().out
    assert "private-path" not in stdout and "observations" not in stdout
    summary = json.loads(stdout)
    assert summary["ok"] is summary["live_claim"] is (not write_fails)
    assert summary["xctest"] == {
        "totalTestCount": 3,
        "passedTests": 3,
        "failedTests": 0,
        "skippedTests": 0,
    }
    assert summary["retention"] == {"stable": "preserved"}
    (receipt,) = tmp_path.rglob("receipt.*.json")
    assert receipt.stat().st_mode & 0o777 == 0o600
    private = json.loads(receipt.read_text())
    assert private["ok"] is private["live_claim"] is (not write_fails)
    if write_fails:
        assert summary["stage"] == "receipt" and summary["error"] == "private receipt unavailable"
    else:
        assert private["observations"]["fixed/inspect"]["raw"] == "private-path"


def test_summary_rejects_nested_private_values(modules: SimpleNamespace) -> None:
    summary = modules.runner.summary(
        {
            "available_runtimes": [{"version": "27.2", "build": "private-path"}],
            "selected_runtime": {"version": "private-path", "build": "24B123"},
            "missing_tools": ["private-path", "git"],
            "retention": {"broken": "private-path"},
            "xctest": {
                "totalTestCount": 3,
                "passedTests": True,
                "failedTests": 0,
                "skippedTests": 0,
            },
            "observations": {"raw": "private-path"},
            "mismatch": "private-path",
        }
    )
    assert summary == {"available_runtimes": [], "missing_tools": ["git"], "retention": {}}

"""Execute the reviewed iPhone simulator experiment, retaining only checked observations."""

from __future__ import annotations

import hashlib
import json
import shutil
import time
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from preflight import DEVICE, ROOT, RUNTIME_ID, Rejected, checkout, command, require, sim
from sync_service import Service, isolated_service

from simbox.core.fs import atomic_write_bytes
from simbox.fabric.acceptance import check_frame

BUNDLE = "org.example.Expenses"
SEED = [
    {"id": "coffee", "amount": "4.50", "pending": True},
    {"id": "lunch", "amount": "12.00", "pending": True},
]


def mismatch(value: object, variant: str, rows: list[dict[str, Any]]) -> str | None:
    """Compare the complete fixture without exposing unexpected values."""
    if not isinstance(value, dict) or value.keys() != {"variant", "expenses"}:
        return "shape"
    if value["variant"] != variant:
        return "variant"
    actual = value["expenses"]
    if not isinstance(actual, list):
        return "shape"
    if len(actual) != len(rows):
        return "count"
    for row, expected in zip(actual, rows, strict=True):
        if not isinstance(row, dict) or row.keys() != expected.keys():
            return "shape"
        for key, wanted in expected.items():
            # Python treats False and 0 as equal, but the app must persist a JSON boolean.
            if type(row[key]) is not type(wanted) or row[key] != wanted:
                return key
    return None


def digest(app: Path) -> str:
    require((app / app.stem).is_file(), "missing product executable")
    tree = hashlib.sha256()
    for path in sorted(app.rglob("*")):
        require(not path.is_symlink(), "unexpected product link")
        if path.is_file():
            tree.update(path.relative_to(app).as_posix().encode() + b"\0")
            with path.open("rb") as stream:
                tree.update(hashlib.file_digest(stream, "sha256").digest())
    return tree.hexdigest()


class Experiment:
    def __init__(self, root: Path, report: dict[str, Any]) -> None:
        self.root = root
        self.report = report
        self.name = "Expenses-" + uuid4().hex
        self.device = ""
        self.report.update(artifacts={}, observations={}, frames={}, cleanup="not created")

    def verify_device(self) -> None:
        devices = json.loads(sim("list", "devices", "-j"))["devices"][RUNTIME_ID]
        rows = [d for d in devices if d["udid"] == self.device]
        require(
            len(rows) == 1
            and rows[0]["name"] == self.name
            and rows[0]["deviceTypeIdentifier"] == DEVICE,
            "simulator identity mismatch",
        )

    def build(self, variant: str, version: int) -> Path:
        self.report["stage"] = "build " + variant
        derived = self.root / variant
        scheme = "Expenses"
        folder = ROOT
        settings = [
            "SWIFT_ACTIVE_COMPILATION_CONDITIONS=" + variant.upper(),
            f"CURRENT_PROJECT_VERSION={version}",
        ]
        if variant == "probe":
            scheme = "SimboxProbe"
            folder = ROOT.parent / "physical-ios"
            settings = ["SIMBOX_SOURCE_REVISION=" + self.report["revision"]]
        # Xcode may write workspace metadata. Keep it outside the reviewed checkout.
        source = self.root / ("source-" + variant)
        source.mkdir()
        files = (
            ["Probe.swift"]
            if scheme == "SimboxProbe"
            else ["Expenses.swift", "ExpenseStore.swift", "ExpenseStoreTests.swift"]
        )
        for filename in [
            *files,
            "Info.plist",
            f"{scheme}.xcodeproj/project.pbxproj",
            f"{scheme}.xcodeproj/xcshareddata/xcschemes/{scheme}.xcscheme",
        ]:
            destination = source / filename
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(folder / filename, destination)
        args = [
            "xcodebuild",
            "-project",
            str(source / f"{scheme}.xcodeproj"),
            "-scheme",
            scheme,
            "-configuration",
            "Debug",
            "-destination",
            "platform=iOS Simulator,id=" + self.device,
            "-derivedDataPath",
            str(derived),
        ]
        if variant == "tests":
            result = self.root / "Tests.xcresult"
            test_exit_ok = True
            try:
                command(
                    *args,
                    "-parallel-testing-enabled",
                    "NO",
                    "-resultBundlePath",
                    str(result),
                    "test",
                    timeout=900,
                )
            except Rejected:
                # A failing test still produces counts. Never accept a nonzero build exit.
                if not result.is_dir():
                    raise
                test_exit_ok = False
            summary = json.loads(
                command(
                    "xcrun", "xcresulttool", "get", "test-results", "summary", "--path", str(result)
                )
            )
            counts = {
                key: summary[key]
                for key in ("totalTestCount", "passedTests", "failedTests", "skippedTests")
            }
            require(all(type(n) is int for n in counts.values()), "invalid XCTest counts")
            self.report["xctest"] = counts
            require(
                test_exit_ok
                and summary["result"] == "Passed"
                and counts["passedTests"] == counts["totalTestCount"] == 3
                and counts["failedTests"] == counts["skippedTests"] == 0,
                "incomplete XCTest",
            )
        else:
            command(*args, *settings, "build", timeout=900)
        product = derived / "Build/Products/Debug-iphonesimulator" / f"{scheme}.app"
        self.report["artifacts"][variant] = digest(product)
        return product

    def probe(self) -> None:
        product = self.build("probe", 1)
        self.report["stage"] = "revision frame"
        sim("install", self.device, str(product))
        sim("launch", self.device, "org.example.SimboxProbe")
        for style in ("light", "dark"):
            sim("ui", self.device, "appearance", style)
            time.sleep(2)
            png = self.root / f"{style}.png"
            sim("io", self.device, "screenshot", str(png))
            self.report["frames"][style] = check_frame(png.read_bytes(), self.report["revision"])
        sim("terminate", self.device, "org.example.SimboxProbe")
        self.report["stage"] = "reboot"
        sim("shutdown", self.device)
        sim("bootstatus", self.device, "-b")

    def documents(self) -> Path:
        container = Path(sim("get_app_container", self.device, BUNDLE, "data"))
        base = (
            Path.home()
            / "Library/Developer/CoreSimulator/Devices"
            / self.device
            / "data/Containers/Data/Application"
        )
        require(
            container.is_absolute()
            and container.parent.resolve() == base.resolve()
            and str(UUID(container.name)).upper() == container.name.upper(),
            "invalid app container",
        )
        docs = container / "Documents"
        require(
            docs.is_dir() and not docs.is_symlink() and not container.is_symlink(),
            "unsafe app container",
        )
        return docs

    def observe(
        self, variant: str, action: str, rows: list[dict[str, Any]], service: Service | None = None
    ) -> bytes:
        stage = f"{variant}/{action}"
        self.report["stage"] = stage
        docs = self.documents()
        nonce = str(uuid4())
        answer = docs / (nonce + ".json")
        sim(
            "launch",
            self.device,
            BUNDLE,
            "--expense",
            action,
            nonce,
            *([service.endpoint] if service else []),
        )
        deadline = time.monotonic() + 30
        while not answer.is_file():
            require(time.monotonic() < deadline, "missing launch observation")
            time.sleep(0.1)
        sim("terminate", self.device, BUNDLE)
        raw = (docs / "expenses.json").read_bytes()
        expected = {"variant": variant, "expenses": rows}
        response = answer.read_bytes()
        observed = json.loads(response)
        entry: dict[str, Any] = {
            "expected": expected,
            "file_sha256": hashlib.sha256(raw).hexdigest(),
            "response_sha256": hashlib.sha256(response).hexdigest(),
        }
        self.report["observations"][stage] = entry
        for value in (observed, json.loads(raw)):
            if field := mismatch(value, variant, rows):
                self.report["mismatch"] = field
                raise Rejected("unexpected app state")
        entry["observed"] = observed
        if service:
            payload = [{"id": row["id"], "amount": row["amount"]} for row in rows]
            attempts = 1 if action == "reconnect" else 2
            require(
                service.requests == [payload] * attempts
                and service.records == {r["id"]: r["amount"] for r in rows},
                "sync mismatch",
            )
            entry.update(server=service.records.copy(), requests=len(service.requests))
        return raw

    def upgrades(self) -> None:
        seed = self.build("seed", 1)
        sim("install", self.device, str(seed))
        snapshot = self.observe("seed", "seed", SEED)
        self.report["snapshot_sha256"] = hashlib.sha256(snapshot).hexdigest()
        self.observe("seed", "change", [])
        sim("uninstall", self.device, BUNDLE)
        for version, variant in enumerate(("stable", "broken", "fixed"), start=3):
            product = self.build(variant, version)
            self.report["stage"] = variant + "/restore"
            sim("install", self.device, str(seed))
            file = self.documents() / "expenses.json"
            require(not file.exists(), "unexpected pre-existing state")
            atomic_write_bytes(file, snapshot, mode=0o600)
            require(file.read_bytes() == snapshot, "restore mismatch")
            self.observe("seed", "inspect", SEED)
            self.report["observations"][variant + "/restore"] = self.report["observations"].pop(
                "seed/inspect"
            )
            sim("install", self.device, str(product))
            rows = SEED[:1] if variant == "broken" else SEED
            self.observe(variant, "inspect", rows)
            # The defective build must reproduce loss. Keep its retention verdict separate.
            actual = self.report["observations"][variant + "/inspect"]["observed"]
            self.report.setdefault("retention", {})[variant] = (
                "preserved" if actual["expenses"] == SEED else "lost lunch"
            )
            with isolated_service() as service:
                synced = [dict(row, pending=False) for row in rows]
                for action in ("reconnect", "retry"):
                    self.observe(variant, action, synced, service)
            sim("uninstall", self.device, BUNDLE)

    def run(self) -> None:
        self.report.update(stage="create", cleanup="unconfirmed")
        self.device = str(UUID(sim("create", self.name, DEVICE, RUNTIME_ID))).upper()
        try:
            self.verify_device()
            self.report["stage"] = "boot"
            sim("bootstatus", self.device, "-b")
            self.probe()
            self.build("tests", 1)
            self.upgrades()
            self.report["stage"] = "source recheck"
            require(checkout() == self.report["revision"], "revision changed")
            self.report["stage"] = "delete"
        finally:
            self.verify_device()
            sim("delete", self.device)
            self.report["cleanup"] = "deleted"

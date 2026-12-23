"""Tests for guided setup, friendly device selection, and the everyday commands."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from simbox import quickstart
from simbox.cli import main
from simbox.compat import UPSTREAM_COMPAT_BASELINES
from simbox.doctor import CheckResult, DoctorReport, HostInfo, Severity, format_doctor_report
from simbox.errors import HostCheckError, SimboxError, SubprocessError
from simbox.native import (
    NativeBootResult,
    X86SimCheckItem,
    X86SimDevice,
    X86SimInstallStatus,
    X86SimReadiness,
    X86SimRuntime,
)
from simbox.paths import SimboxPaths
from simbox.quickstart import SetupOptions, StepState, inspect_setup, run_setup, select_device

PARTS = "Apple's simulator parts"
SUPPORTED = UPSTREAM_COMPAT_BASELINES["x86sim"].verified_version


def _device(name: str, model: str = "iPhone 18 Pro", state: str = "off") -> X86SimDevice:
    return X86SimDevice(
        id=f"device-a64-{name}",
        name=name,
        model=model,
        os_version="iOS 27.2",
        installed=True,
        state=state,
        home=state == "running",
        responsive=None,
        hung=False,
        memory_mb=0.0,
        gpu_memory_mb=0.0,
        cpu_pct=0.0,
        processes=0,
        uptime_ms=0,
        path=f"/x/{name}",
    )


@dataclass
class FakeMachine:
    """A stand-in for the host: the fake clients and installers below read and change it."""

    engine: bool = True
    version: str | None = SUPPORTED  # as the engine itself reports it
    parts: bool = True
    hinge_model: bool = False
    runtimes: set[str] = field(default_factory=lambda: {"24B8117"})
    devices: list[X86SimDevice] = field(default_factory=list)
    dev_ready: bool = False
    host_fail: bool = False
    catalog_offline: bool = False
    serve_error: str | None = None
    serve_output: str | None = None
    calls: list[str] = field(default_factory=list)
    while_downloading: Callable[[], None] = lambda: None

    # NativeSimulatorClient
    def engine_version(self) -> str | None:
        return self.version

    def status(self, *, no_aot: bool = False) -> X86SimReadiness:
        checks = [X86SimCheckItem(f"Runtime {b}", "ok", f"{b}, AOT") for b in sorted(self.runtimes)]
        if not self.parts:
            checks.append(X86SimCheckItem(PARTS, "fail", "not set up"))
        if self.host_fail:
            checks.append(X86SimCheckItem("Darling", "fail", "no user namespaces", "enable them"))
        return X86SimReadiness(
            binary_path=Path("/x/x86sim"),
            ready=self.parts,
            host_capable=not self.host_fail,
            udmabuf_shared=True,
            rootless_darling=True,
            aot_available=True,
            can_boot_now=True,
            mem_available_mb=9000,
            checks=tuple(checks),
            missing_assets=() if self.parts else (PARTS,),
            gpu_summary="Test GPU",
        )

    def list_devices(self) -> list[X86SimDevice]:
        return list(self.devices)

    def list_runtimes(self, platform: str) -> list[X86SimRuntime]:
        if self.catalog_offline:
            raise SubprocessError("offline")
        return [X86SimRuntime(build="24S118", name="watchOS 27.2", size_gb=3.9)]

    def duo_readiness(self, *, resolve_url: bool) -> Any:
        return type("Duo", (), {"v68_usdz_present": self.hinge_model})()

    def fetch_runtime(self, build: str) -> None:
        self.calls.append(f"fetch {build}")
        self.runtimes.add(build)

    def create_device(self, name: str, model: str, *, gpu: str | None = None) -> None:
        self.calls.append(f"create {name} {model} gpu={gpu}")
        self.devices.append(_device(name, model))

    def start_device(
        self, name: str, *, home_timeout: float, gpu: str | None = None
    ) -> NativeBootResult:
        self.calls.append(f"start {name} {home_timeout:g}")
        return NativeBootResult(name, 1.5, True, "running")

    def stop_device(self, name: str) -> str:
        self.calls.append(f"stop {name}")
        return ""

    def open_hub(self, target: str) -> dict[str, Any]:
        self.calls.append(f"open {target}")
        return {}

    def screenshot(self, name: str, out: Path) -> Path:
        self.calls.append(f"shot {name} {out}")
        return out

    def serve(
        self,
        action: str = "status",
        *,
        listen: str | None = None,
        phone: str | None = None,
        background: bool = True,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        self.calls.append(f"serve {action} listen={listen} phone={phone} bg={background}")
        if self.serve_error is not None:
            raise SimboxError(self.serve_error)
        if self.serve_output is not None:
            return {"action": action, "output": self.serve_output}
        addr = listen or "127.0.0.1:7380"
        return {"action": action, "output": f"Live viewer ready at http://{addr}/?phone={phone}"}

    # NativeTurboClient
    def dev_status(self) -> dict[str, Any]:
        return {
            "ready_sim": self.dev_ready,
            "pieces": [
                {
                    "id": "sdk",
                    "title": "iOS SDK",
                    "state": "ok" if self.dev_ready else "missing",
                    "detail": "from Xcode",
                    "fix": "x86sim dev setup sdk --xip X.xip",
                }
            ],
        }

    def dev_setup(self, step: str, *, xip_path: Path | None, timeout: float) -> str:
        self.calls.append(f"dev_setup {step} {xip_path.name if xip_path else None}")
        self.dev_ready = True
        return ""

    def dev_new(self, name: str, *, parent_dir: Path) -> str:
        self.calls.append(f"new {name} {parent_dir}")
        return "created"

    def dev_run(self, project: Path, **kwargs: Any) -> str:
        self.calls.append(f"run {project} {kwargs['device']} start={kwargs['start']}")
        return "launched"


@pytest.fixture
def machine(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeMachine:
    fake = FakeMachine()

    def _install(paths: SimboxPaths, *, tag: str | None = None, **hooks: Any) -> None:
        fake.while_downloading()
        hooks["before_activate"]()
        fake.calls.append(f"engine {tag}")
        fake.engine = True
        fake.version = (tag or SUPPORTED).removeprefix("v")

    def _extract(source: Path, **_kwargs: Any) -> dict[str, Any]:
        fake.calls.append(f"extract {source.name}")
        fake.parts = fake.hinge_model = True
        return {}

    monkeypatch.setattr(quickstart, "install_x86sim", _install)
    monkeypatch.setattr(quickstart, "setup_x86sim_xcode_parts", _extract)
    monkeypatch.setattr(
        quickstart, "check_x86sim_host_supported", lambda: (True, "Linux x86_64", "")
    )
    monkeypatch.setattr(
        quickstart,
        "get_x86sim_status",
        lambda _p: X86SimInstallStatus(fake.engine, Path("/x/x86sim"), version=None),
    )
    monkeypatch.setattr("simbox.cli.NativeSimulatorClient", lambda **_k: fake, raising=False)
    monkeypatch.setattr("simbox.cli.NativeTurboClient", lambda **_k: fake, raising=False)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    return fake


def _xip(directory: Path, name: str = "Xcode_27.2.xip") -> Path:
    path = directory / name
    path.write_bytes(b"xar!")
    return path


class TestSetup:
    def test_fresh_machine_runs_every_step_in_order(
        self, machine: FakeMachine, tmp_path: Path
    ) -> None:
        machine.engine = machine.parts = False
        machine.runtimes.clear()
        options = SetupOptions(xcode_source=_xip(tmp_path), dev_tools=True, gpu="amd")
        plan = run_setup(SimboxPaths(), options, native=machine, turbo=machine)  # type: ignore[arg-type]
        assert plan.ready
        assert machine.calls == [
            "engine None",
            "extract Xcode_27.2.xip",
            "dev_setup all Xcode_27.2.xip",
            "fetch 24B8117",
            "create iphone iPhone 18 Pro gpu=amd",
        ]

    def test_finished_machine_changes_nothing(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.devices = [_device("mine")]
        assert main(["setup"]) == 0
        assert machine.calls == []
        assert "simbox start mine" in capsys.readouterr().out

    def test_missing_xcode_blocks_before_any_download(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.parts = False
        machine.runtimes.clear()
        assert main(["setup", "--yes"]) == 1
        assert machine.calls == []
        captured = capsys.readouterr()
        assert "developer.apple.com/download" in captured.out
        assert "Apple simulator parts" in captured.err

        assert main(["setup", "--yes", "--json"]) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert "developer.apple.com/download" in payload["hint"]

    def test_xcode_archive_is_found_in_downloads(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.parts = False
        downloads = Path.home() / "Downloads"
        downloads.mkdir()
        _xip(downloads)
        assert main(["setup", "--yes"]) == 0
        assert "extract Xcode_27.2.xip" in machine.calls

    def test_xcode_flag_is_validated_first(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.engine = False
        for bad, message in (("gone.xip", "does not exist"), ("Xcode.zip", "Unsupported")):
            assert main(["setup", "--yes", "--xcode", bad]) == 1
            assert message in capsys.readouterr().err
        assert machine.calls == []

    @pytest.mark.parametrize("suffix", [".xip", ".pkg", ".app"])
    def test_xcode_type_checked_before_download(
        self, machine: FakeMachine, tmp_path: Path, suffix: str
    ) -> None:
        machine.engine = False
        machine.parts = False
        bad = tmp_path / ("bad" + suffix)
        good = tmp_path / ("good" + suffix)
        if suffix == ".app":
            bad.touch()
            good.mkdir()
        else:
            bad.mkdir()
            good.touch()
        assert main(["setup", "--yes", "--xcode", str(bad)]) == 1
        assert machine.calls == []
        alias = tmp_path / ("link" + suffix)
        alias.symlink_to(good)
        assert quickstart.validate_xcode_source(alias) == alias

    def test_needs_confirmation(
        self,
        machine: FakeMachine,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
        assert main(["setup"]) == 1
        assert "--yes" in capsys.readouterr().err

        monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
        for answer, expected_rc in (("n\n", 1), ("", 1), ("\n", 0)):
            monkeypatch.setattr("sys.stdin.readline", lambda a=answer: a, raising=False)
            assert main(["setup"]) == expected_rc
            assert bool(machine.calls) is (expected_rc == 0)

    def test_android_refused_before_install(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.engine = False
        assert main(["setup", "android", "--yes"]) == 1
        assert machine.calls == []
        assert "simbox verify --platform android" in capsys.readouterr().err

    def test_custom_name_is_looked_up_once_the_engine_can_list_devices(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.engine = False
        machine.runtimes = set()
        assert main(["setup", "toaster", "--yes"]) == 1
        assert machine.calls == ["engine None"]
        assert "simbox native presets" in capsys.readouterr().err

        machine.engine = False
        machine.runtimes = {"24B8117"}
        machine.devices = [_device("toaster", "iPhone 17")]
        assert main(["setup", "toaster", "--yes"]) == 0

    def test_dry_run_changes_nothing(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.engine = False
        assert main(["setup", "watch", "--dry-run", "--json"]) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["target"]["model"] == "Apple Watch Ultra 4 (49mm)"
        assert payload["ready"] is False
        assert [s["state"] for s in payload["steps"]][:3] == ["done", "todo", "pending"]
        assert machine.calls == []

    def test_step_that_does_not_take_effect_stops_instead_of_looping(
        self, machine: FakeMachine, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        machine.parts = False
        monkeypatch.setattr(
            quickstart, "setup_x86sim_xcode_parts", lambda *_a, **_k: {"models_warning": "bad xip"}
        )
        with pytest.raises(SimboxError, match="still incomplete: bad xip"):
            run_setup(
                SimboxPaths(),
                SetupOptions(xcode_source=_xip(tmp_path)),
                native=machine,  # type: ignore[arg-type]
            )

    def test_step_details(self, machine: FakeMachine, tmp_path: Path) -> None:
        def _states(options: SetupOptions) -> dict[str, tuple[StepState, str]]:
            plan = inspect_setup(
                SimboxPaths(),
                options,
                native=machine,  # type: ignore[arg-type]
                turbo=machine,  # type: ignore[arg-type]
            )
            return {s.key: (s.state, s.detail) for s in plan.steps}

        watch = _states(SetupOptions(device="watch"))
        assert watch["runtime"][0] is StepState.TODO
        assert "3.9 GB download" in watch["runtime"][1]

        machine.catalog_offline = True
        assert _states(SetupOptions(device="watch"))["runtime"][0] is StepState.TODO

        # iPhone Duo needs a 3D model in addition to the usual parts.
        assert _states(SetupOptions(device="duo"))["apple-parts"][0] is StepState.BLOCKED
        machine.hinge_model = True
        assert _states(SetupOptions(device="duo"))["apple-parts"][0] is StepState.DONE

        # The SDK needs a .xip; an Xcode.app is not enough.
        app = tmp_path / "Xcode.app"
        tools = _states(SetupOptions(dev_tools=True, xcode_source=app))["dev-tools"]
        assert tools[0] is StepState.BLOCKED

        machine.host_fail = True
        host = _states(SetupOptions())["host"]
        assert host == (StepState.BLOCKED, "Darling: no user namespaces")

    def test_unsupported_host_is_blocked_with_advice(
        self,
        machine: FakeMachine,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(
            quickstart, "check_x86sim_host_supported", lambda: (False, "ARM64 host", "Use a VM.")
        )
        assert main(["setup", "--yes"]) == 1
        assert "Use a VM." in capsys.readouterr().out

    @pytest.mark.parametrize("old", ["0.12.9", None])
    def test_older_engine_is_replaced_before_anything_it_complains_about(
        self,
        machine: FakeMachine,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
        old: str | None,
    ) -> None:
        # The old engine says the host is not good enough; the new one does not.
        machine.version, machine.host_fail = old, True
        real_install = quickstart.install_x86sim

        def _install(paths: SimboxPaths, **kwargs: Any) -> Any:
            real_install(paths, **kwargs)
            machine.host_fail = False

        monkeypatch.setattr(quickstart, "install_x86sim", _install)
        machine.devices = [_device("mine")]
        assert main(["setup", "--dry-run"]) == 0
        assert f"but Simbox needs v{SUPPORTED}" in capsys.readouterr().out
        assert main(["setup", "--yes"]) == 0
        assert machine.calls == ["engine None"]

    @pytest.mark.parametrize("change", ["simulator started", "newer engine", "same engine"])
    def test_a_change_during_the_download_stops_the_replacement(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str], change: str
    ) -> None:
        machine.version, machine.devices = "0.12.9", [_device("mine")]

        def _meanwhile() -> None:
            if change != "newer engine":
                machine.devices = [replace(machine.devices[0], state="running")]
            if change != "simulator started":
                machine.version = "99.0.0" if change == "newer engine" else SUPPORTED

        machine.while_downloading = _meanwhile
        assert main(["setup", "--yes"]) == 1
        shown = "".join(capsys.readouterr())
        expected = {"simulator started": "native stop mine", "newer engine": "v99.0.0"}
        assert expected.get(change, "Run the command again") in shown
        assert machine.calls == []

    @pytest.mark.parametrize("version", ["", "\x1b[32m0.20.0\x1b[0m"])
    def test_unreadable_version_is_replaced_only_when_the_user_pins_one(
        self,
        machine: FakeMachine,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
        version: str,
    ) -> None:
        machine.version = version
        assert main(["setup", "--yes"]) == 1
        out = capsys.readouterr().out
        assert "whose version Simbox cannot read" in out
        assert "simbox engine install --backend x86sim" in out
        assert "SIMBOX_X86SIM_TAG" not in out
        assert machine.calls == []
        assert main(["status", "--json"]) == 0

        monkeypatch.setenv("SIMBOX_X86SIM_TAG", SUPPORTED)
        assert main(["setup", "--yes"]) == 0
        assert machine.calls[0] == f"engine {SUPPORTED}"

    @pytest.mark.parametrize("version", ["99.0.0", "0.18.0+local.1"])
    def test_newer_engine_is_never_replaced_or_used_silently(
        self,
        version: str,
        machine: FakeMachine,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        machine.version = version
        machine.dev_ready = True
        machine.devices = [_device("mine")]
        assert main(["run", "--yes"]) == 1
        out = capsys.readouterr().out
        assert "simbox engine install --backend x86sim" in out
        assert f"export SIMBOX_X86SIM_TAG=v{version}" in out
        assert machine.calls == []
        # status must not send the user back to the command that just refused.
        assert main(["status"]) == 0
        assert "Next: simbox setup" not in capsys.readouterr().out

        # Following the second suggestion works, for status as well as run.
        monkeypatch.setenv("SIMBOX_X86SIM_TAG", f"v{version}")
        assert main(["status"]) == 0
        assert "Next: simbox start mine" in capsys.readouterr().out
        assert main(["run", "--yes"]) == 0
        assert "run . mine start=True" in machine.calls

    def test_pinned_release_is_installed_over_the_supported_one(
        self, machine: FakeMachine, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SIMBOX_X86SIM_TAG", "v0.17.0")
        assert main(["setup", "--yes"]) == 0
        assert machine.calls[0] == "engine v0.17.0"

    def test_wrong_engine_chosen_by_environment_is_left_to_the_user(
        self,
        machine: FakeMachine,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("SIMBOX_X86SIM_BIN", "/x/x86sim")
        machine.version = "0.12.9"
        assert main(["setup", "--yes"]) == 1
        assert "Unset it to let Simbox install" in capsys.readouterr().out
        assert machine.calls == []

    def test_missing_engine_chosen_by_environment_is_not_answered_with_an_install(
        self,
        machine: FakeMachine,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("SIMBOX_X86SIM_BIN", "/missing/x86sim")
        machine.engine = False
        assert main(["setup", "--yes"]) == 1
        assert "unset SIMBOX_X86SIM_BIN" in capsys.readouterr().out
        assert machine.calls == []

    @pytest.mark.parametrize("version", ["0.12.9", "99.0.0"])
    @pytest.mark.parametrize("state", ["running", "starting", "unresponsive"])
    def test_engine_is_not_replaced_under_a_running_simulator(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str], version: str, state: str
    ) -> None:
        machine.version = version
        machine.devices = [_device("mine", state=state), _device("other")]
        assert main(["setup", "--yes"]) == 1
        out = capsys.readouterr().out
        assert "simbox native stop mine" in out
        assert "stop other" not in out
        assert machine.calls == []

    def test_simulator_started_during_the_question_still_protects_the_engine(
        self, machine: FakeMachine, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        machine.version = "0.12.9"
        machine.devices = [_device("mine")]

        def _confirm() -> bool:
            machine.devices = [_device("mine", state="running")]
            return True

        monkeypatch.setattr("simbox.cli.everyday._confirm", _confirm)
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        assert main(["setup"]) == 1
        assert machine.calls == []


class TestDeviceSelection:
    def test_setup_target_names(self) -> None:
        phones = [_device("a"), _device("b", state="running")]
        resolve = quickstart.resolve_setup_target
        assert resolve(None, []).name == "iphone"
        assert resolve(None, phones).name == "b"
        assert resolve("a", phones).exists
        assert resolve("iphone", phones).name == "a"
        assert resolve("iPad", phones) == replace(resolve("ipad", []), name="ipad")
        # An alias that is not a legal device name falls back to the preset's own name.
        assert resolve("iphone19,4", []).name == "iphone-duo"
        with pytest.raises(HostCheckError, match="Unknown device 'toaster'"):
            resolve("toaster", phones)

    def test_select_device(self) -> None:
        phone = _device("work", state="running")
        pad = _device("pad", "iPad Pro 13-inch (M5)")
        assert select_device([phone], None) is phone
        assert select_device([phone, pad], "pad") is pad
        assert select_device([phone, pad], "ipad") is pad
        assert select_device([phone, pad], None, running_only=True) is phone
        for devices, requested, running_only, message in (
            ([], None, False, "no simulators yet"),
            ([phone, pad], None, False, "Several simulators match: work, pad"),
            ([phone], "watch", False, "No simulator called 'watch'"),
            ([pad], None, True, "pad is not running"),
            ([pad, _device("x")], None, True, "No simulator is running"),
        ):
            with pytest.raises(HostCheckError, match=message):
                select_device(devices, requested, running_only=running_only)

    def test_find_xcode_archive_prefers_newest(self, tmp_path: Path) -> None:
        import os

        old, new = _xip(tmp_path, "Xcode_26.xip"), _xip(tmp_path, "Xcode_27.xip")
        os.utime(old, (1, 1))
        _xip(tmp_path, "Other.xip")
        assert quickstart.find_xcode_archive([tmp_path, tmp_path / "missing"]) == new
        assert quickstart.find_xcode_archive([tmp_path / "missing"]) is None


class TestEverydayCommands:
    def test_bare_command_shows_grouped_help(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert main([]) == 0
        out = capsys.readouterr().out
        assert out.index("Everyday commands") < out.index("  setup") < out.index("  native")

    def test_start_stop_open_screenshot(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.devices = [_device("mine")]
        assert main(["start"]) == 0
        assert main(["open"]) == 0
        assert main(["stop"]) == 1  # not running
        machine.devices = [_device("mine", state="running")]
        assert main(["start"]) == 0  # already running: no second boot
        assert main(["screenshot", "-o", "a.png"]) == 0
        assert main(["screenshot"]) == 0
        assert main(["stop"]) == 0
        assert main(["stop", "--all", "--json"]) == 0
        assert machine.calls[:3] == ["start mine 360", "open mine", "shot mine a.png"]
        assert machine.calls[3].startswith("shot mine mine-2")
        assert machine.calls[4:] == ["stop mine", "stop mine"]
        assert main(["stop", "mine", "--all"]) == 1
        capsys.readouterr()

    def test_start_requires_confirmed_readiness(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.devices = [replace(_device("mine", state="running"), hung=True)]
        assert main(["start", "--json"]) == 1
        assert "hung" in json.loads(capsys.readouterr().out)["error"]
        assert not machine.calls
        machine.devices = [_device("mine")]
        result = NativeBootResult("mine", 1.0, False, "unknown")
        with patch.object(machine, "start_device", return_value=result):
            assert main(["start", "--json"]) == 1
        assert "home screen" in json.loads(capsys.readouterr().out)["error"]

    def test_start_uses_configured_device_and_refuses_unfinished_setup(
        self,
        machine: FakeMachine,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        machine.devices = [_device("one"), _device("two")]
        monkeypatch.setenv("SIMBOX_DEVICE", "two")
        assert main(["start", "--timeout", "9"]) == 0
        assert machine.calls == ["start two 9"]
        machine.parts = False
        assert main(["start"]) == 1
        assert "simbox setup" in capsys.readouterr().err

    def test_missing_engine_points_to_setup(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.engine = False
        for argv in (["start"], ["stop"], ["open"], ["screenshot"], ["new", "App"]):
            assert main(argv) == 1
            assert "simbox setup" in capsys.readouterr().err
        assert main(["status"]) == 0
        assert "Next: simbox setup" in capsys.readouterr().out

    def test_new_and_run(
        self, machine: FakeMachine, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.devices = [_device("mine")]
        assert main(["new", "App"]) == 0
        assert machine.calls == [f"new App {Path.cwd()}"]
        assert main(["run"]) == 1
        captured = capsys.readouterr()
        assert "App build tools" in captured.err
        assert "NOTICE.md#apple-licensing-risks" in captured.out
        machine.dev_ready = True
        assert main(["run", "--json"]) == 0
        assert machine.calls[-2] == "run . mine start=True"
        assert machine.calls[-1] == "serve start listen=127.0.0.1:7380 phone=mine bg=True"
        payload = json.loads(capsys.readouterr().out)
        assert payload["device"] == "mine"
        assert payload["browser_url"] == "http://127.0.0.1:7380/?phone=mine"
        assert isinstance(payload["elapsed_seconds"], float) and payload["elapsed_seconds"] >= 0.0
        assert main(["run", "nowhere"]) == 1

    def test_run_disclosure_dry_run_and_non_tty_refusal(
        self,
        machine: FakeMachine,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        machine.engine = machine.parts = False
        machine.runtimes.clear()
        assert main(["run", "--dry-run"]) == 0
        out = capsys.readouterr().out
        assert "Downloads required:" in out
        assert "x86sim simulator engine" in out
        assert "Apple runtime (24B8117)" in out
        assert "checked after engine install" in out
        assert "~7-12 GB Xcode.xip" not in out
        assert "https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks" in out
        assert machine.calls == []

        # When engine is installed and apple-parts is BLOCKED, disclosure reports Xcode.xip size.
        machine.engine = True
        assert main(["setup", "--dry-run"]) == 0
        blocked_out = capsys.readouterr().out
        assert "~7-12 GB Xcode.xip from Apple" in blocked_out
        machine.engine = False

        assert main(["setup", "--dry-run"]) == 0
        setup_out = capsys.readouterr().out
        assert "Downloads required:" in setup_out
        assert "NOTICE.md#apple-licensing-risks" in setup_out

        monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
        assert main(["run"]) == 1
        captured = capsys.readouterr()
        assert "Downloads required:" in captured.out
        assert "--yes" in captured.err
        assert machine.calls == []

    def test_run_auto_setup_browser_and_fallback(
        self,
        machine: FakeMachine,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        machine.engine = machine.parts = False
        machine.runtimes.clear()
        xip = _xip(tmp_path)
        assert main(["run", "--yes", "--xcode", str(xip), "--listen", "127.0.0.1:7399"]) == 0
        out = capsys.readouterr().out
        assert "Live browser viewer: http://127.0.0.1:7399/?phone=iphone" in out
        assert "First screen ready in " in out
        assert "engine None" in machine.calls
        assert "fetch 24B8117" in machine.calls
        assert "run . iphone start=True" in machine.calls

        assert main(["run", "--no-browser", "--json"]) == 0
        no_browser_payload = json.loads(capsys.readouterr().out)
        assert no_browser_payload["browser_url"] is None

        machine.serve_error = None
        machine.serve_output = "started viewer daemon in background"
        assert main(["run", "--json"]) == 0
        no_url_payload = json.loads(capsys.readouterr().out)
        assert no_url_payload["browser_url"] is None
        assert main(["run"]) == 0
        no_url_out = capsys.readouterr().out
        assert "simbox native serve status" in no_url_out
        assert "http://127.0.0.1:7380" not in no_url_out
        machine.serve_output = None

        machine.serve_error = "port 7380 already in use"
        assert main(["run"]) == 0
        captured = capsys.readouterr()
        assert "port 7380 already in use" in captured.err
        assert "simbox native serve start" in captured.err
        assert "First screen ready in " in captured.out

    def test_status_suggests_the_next_command(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        machine.devices = [_device("mine")]
        for state, expected in (
            ("off", "simbox start mine"),
            ("running", "simbox screenshot mine"),
        ):
            machine.devices = [_device("mine", state=state)]
            assert main(["status"]) == 0
            assert f"Next: {expected}" in capsys.readouterr().out
        machine.parts = False
        assert main(["status", "--json"]) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["next"].startswith("simbox setup --xcode")
        assert payload["devices"][0]["name"] == "mine"


class TestFriendlierReports:
    def test_dev_status_is_readable_and_names_simbox_commands(
        self, machine: FakeMachine, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(["dev", "status"]) == 0
        out = capsys.readouterr().out
        assert "[MISS] iOS SDK" in out
        assert "Fix: simbox dev setup sdk" in out
        assert "x86sim dev setup" not in out

    @pytest.mark.parametrize(("failing", "vm_only"), [("kernel", True), ("vulkan", False)])
    def test_doctor_says_when_only_vms_are_affected(self, failing: str, vm_only: bool) -> None:
        host = HostInfo("6.17", (6, 17, 0), "x86_64", 8, 16.0, 0.0, 100.0, "btrfs", ())
        check = CheckResult(name=failing, severity=Severity.FAIL, summary="bad")
        with patch.dict("os.environ", {"NO_COLOR": "1"}):
            text = format_doctor_report(DoctorReport(host=host, checks=(check,)))
        assert "Result: FAILED (1 blocking check(s))" in text
        assert ("Only macOS VMs" in text) is vm_only

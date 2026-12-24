"""Tests for Simbox's declarative simbox.toml parser, validator, discovery, and scaffolder."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from simbox.errors import FabricError
from simbox.fabric.models import (
    DEFAULT_APPLE_HARDWARE_STEPS,
    BackendKind,
    DeviceSpec,
    NodeSpec,
    PolicyConfig,
    PolicyRule,
    SimboxProjectSpec,
    StepKind,
    SweepAxisSpec,
    WorkflowStepSpec,
)
from simbox.fabric.spec import (
    DEFAULT_SPEC_FILENAME,
    MAX_SPEC_BYTES,
    discover_project_spec,
    init_project_spec,
    load_project_spec,
    parse_project_spec_toml,
    render_default_simbox_toml,
    validate_project_spec,
)

FULL_SCHEMA_TOML = """\
schema_version = 1

[project]
name = "my-apple-app"

[policy]
default_rule = "any"
require_apple_hardware_for = ["sign", "archive", "release", "kmp-link", "xcode-asset"]
allow_linux_emulation = true
allow_linux_kvm = true
require_provenance_audit = true

[policy.step_rules]
verify = "apple-hardware-only"

[devices.iphone18]
platform = "ios"
preset = "iphone-18-pro"
runtime = "24B8117"
appearance = "dark"
locale = "en_US"
permissions = ["camera", "notifications"]

[devices.iphone18.env]
SIMBOX_ENV = "ci"

[devices.watch11]
platform = "watchos"
preset = "apple-watch-series-11"
paired_with = "iphone18"

[nodes.office-mac]
backend = "mac-native"
ssh_host = "mac-mini.local"
ssh_port = 22
ssh_user = "ci"
labels = ["apple-silicon", "signing"]

[sweeps.pr-visual]
devices = ["iphone18"]
postures = ["default"]
appearances = ["light", "dark"]
dynamic_types = ["L", "AX3"]
locales = ["en_US", "ar_SA"]
max_diff_ratio = 0.01
launch_budget_ms = 2500
memory_budget_mb = 512

[workflows.test-pr]
kind = "xctest"
device = "iphone18"
command = ["xcodebuild", "test-without-building"]
preferred_backends = ["mac-native", "linux-x86sim"]
required_labels = ["apple-silicon"]
timeout_seconds = 300
"""


class TestRenderAndRoundTrip:
    def test_default_template_round_trips_cleanly_without_warnings(self) -> None:
        rendered = render_default_simbox_toml()
        spec = parse_project_spec_toml(rendered)

        assert spec.schema_version == 1
        assert spec.project_name == "my-apple-app"
        assert spec.policy.default_rule == PolicyRule.ANY
        assert spec.policy.require_apple_hardware_for == DEFAULT_APPLE_HARDWARE_STEPS
        assert spec.policy.allow_linux_emulation is True
        assert spec.policy.allow_linux_kvm is True
        assert spec.policy.require_provenance_audit is True

        device_map = {device.name: device for device in spec.devices}
        assert set(device_map) == {"iphone18", "duo"}
        assert device_map["duo"].postures == ("0", "90", "180")

        node_map = {node.name: node for node in spec.nodes}
        assert set(node_map) == {"local-mac", "local-linux"}
        assert node_map["local-mac"].backend == BackendKind.MAC_NATIVE
        assert node_map["local-linux"].backend == BackendKind.LINUX_X86SIM

        assert [sweep.name for sweep in spec.sweeps] == ["pr-visual"]
        assert spec.sweeps[0].devices == ("iphone18", "duo")
        assert spec.sweeps[0].postures == ("0", "90", "180")

        assert [wf.name for wf in spec.workflows] == ["verify-pr"]
        assert spec.workflows[0].kind == StepKind.PREFLIGHT
        assert not spec.workflows[0].command
        assert "probed" in rendered.lower()

        assert validate_project_spec(spec) == []

    def test_render_variants_without_mac_node_or_duo(self) -> None:
        rendered = render_default_simbox_toml(
            "demo-ios",
            include_mac_node=False,
            include_duo=False,
        )
        spec = parse_project_spec_toml(rendered)

        assert spec.project_name == "demo-ios"
        assert [device.name for device in spec.devices] == ["iphone18"]
        assert [node.name for node in spec.nodes] == ["local-linux"]
        assert spec.sweeps[0].devices == ("iphone18",)
        assert spec.sweeps[0].postures == ("default",)
        assert not spec.workflows[0].preferred_backends

        warnings = validate_project_spec(spec)
        assert any(
            "Apple hardware" in warning or "Apple-hardware-only" in warning for warning in warnings
        )

    def test_render_rejects_invalid_project_name(self) -> None:
        with pytest.raises(FabricError) as exc_info:
            render_default_simbox_toml('bad"name\n[evil]')
        assert exc_info.value.hint is not None

    def test_full_schema_toml_parses_all_fields(self) -> None:
        spec = parse_project_spec_toml(FULL_SCHEMA_TOML, source_path="/repo/simbox.toml")

        assert spec.source_path == "/repo/simbox.toml"
        assert spec.policy.step_rules == ((StepKind.VERIFY, PolicyRule.APPLE_HARDWARE_ONLY),)

        iphone = spec.devices[0]
        assert iphone.name == "iphone18"
        assert iphone.runtime == "24B8117"
        assert iphone.env == (("SIMBOX_ENV", "ci"),)
        assert iphone.permissions == ("camera", "notifications")

        watch = spec.devices[1]
        assert watch.paired_with == "iphone18"

        mac = spec.nodes[0]
        assert mac.ssh_host == "mac-mini.local"
        assert mac.ssh_port == 22
        assert mac.ssh_user == "ci"
        assert mac.labels == ("apple-silicon", "signing")

        sweep = spec.sweeps[0]
        assert sweep.max_diff_ratio == pytest.approx(0.01)
        assert sweep.launch_budget_ms == 2500
        assert sweep.memory_budget_mb == 512

        wf = spec.workflows[0]
        assert wf.kind == StepKind.XCTEST
        assert wf.command == ("xcodebuild", "test-without-building")
        assert wf.preferred_backends == (BackendKind.MAC_NATIVE, BackendKind.LINUX_X86SIM)
        assert wf.required_labels == ("apple-silicon",)
        assert wf.timeout_seconds == 300.0

        assert validate_project_spec(spec) == []

    def test_empty_toml_uses_defaults(self) -> None:
        spec = parse_project_spec_toml("")
        assert spec.schema_version == 1
        assert spec.project_name == "simbox-app"
        assert spec.devices == ()
        assert spec.nodes == ()


class TestInitAndDiscovery:
    def test_init_reports_blocked_parent(self, tmp_path: Path) -> None:
        parent = tmp_path / "project"
        parent.write_text("existing")
        with pytest.raises(FabricError, match="Failed to write") as failure:
            init_project_spec(parent / DEFAULT_SPEC_FILENAME)
        assert "--force" not in (failure.value.hint or "")
        assert parent.read_text() == "existing"

    def test_init_project_spec_writes_atomically_and_refuses_overwrite(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "nested" / DEFAULT_SPEC_FILENAME
        created = init_project_spec(target, project_name="sample-app")

        assert created == target.resolve()
        assert target.is_file()
        loaded = load_project_spec(target)
        assert loaded.project_name == "sample-app"
        assert loaded.source_path == str(target.resolve())

        with pytest.raises(FabricError, match="already exists") as exc_info:
            init_project_spec(target, project_name="other-app")
        assert exc_info.value.hint is not None

        init_project_spec(target, project_name="other-app", force=True)
        assert load_project_spec(target).project_name == "other-app"

    def test_init_project_spec_force_false_concurrent_create_preserves_existing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project_dir = tmp_path / "project"
        target = project_dir / DEFAULT_SPEC_FILENAME
        existing_toml = render_default_simbox_toml(project_name="winner-app")
        real_link = os.link

        def racing_link(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
            if Path(dst) == target:
                target.write_text(existing_toml, encoding="utf-8")
            real_link(src, dst)

        monkeypatch.setattr(os, "link", racing_link)

        with pytest.raises(FabricError, match="already exists") as exc_info:
            init_project_spec(target, project_name="loser-app", force=False)
        assert exc_info.value.hint is not None
        assert load_project_spec(target).project_name == "winner-app"
        # Ensure the staging temp file was unlinked in finally.
        assert list(project_dir.iterdir()) == [target]

    def test_init_project_spec_handles_dangling_symlink_via_lexists(self, tmp_path: Path) -> None:
        dangling = tmp_path / DEFAULT_SPEC_FILENAME
        os.symlink(tmp_path / "does-not-exist.toml", dangling)
        assert not dangling.exists()
        assert os.path.lexists(dangling)

        with pytest.raises(FabricError, match="already exists") as exc_info:
            init_project_spec(dangling, force=False)
        assert exc_info.value.hint is not None
        assert dangling.is_symlink()

        init_project_spec(dangling, project_name="forced-app", force=True)
        assert not dangling.is_symlink()
        assert dangling.is_file()
        assert load_project_spec(dangling).project_name == "forced-app"

    def test_init_project_spec_rejects_directory_target(self, tmp_path: Path) -> None:
        with pytest.raises(FabricError, match="directory") as exc_info:
            init_project_spec(tmp_path, force=True)
        assert exc_info.value.hint is not None

    def test_discover_project_spec_walks_parent_dirs(self, tmp_path: Path) -> None:
        root_spec = tmp_path / DEFAULT_SPEC_FILENAME
        init_project_spec(root_spec, project_name="root-app")
        deep = tmp_path / "a" / "b" / "c"
        deep.mkdir(parents=True)

        found = discover_project_spec(deep)
        assert found == root_spec.resolve()

        nested_spec = tmp_path / "a" / DEFAULT_SPEC_FILENAME
        init_project_spec(nested_spec, project_name="nested-app")
        assert discover_project_spec(deep) == nested_spec.resolve()

        # Also works when passed a file path inside the directory tree.
        src_file = deep / "App.swift"
        src_file.write_text("// swift\n", encoding="utf-8")
        assert discover_project_spec(src_file) == nested_spec.resolve()

    def test_discover_project_spec_returns_none_when_absent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        nested = tmp_path / "a" / "b"
        nested.mkdir(parents=True)
        resolved_root = tmp_path.resolve()
        real_is_file = Path.is_file

        def bounded_is_file(self: Path) -> bool:
            if self != resolved_root and resolved_root not in self.parents:
                return False
            return real_is_file(self)

        monkeypatch.setattr(Path, "is_file", bounded_is_file)
        assert discover_project_spec(nested) is None

    def test_discover_project_spec_ignores_permission_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root_spec = tmp_path / DEFAULT_SPEC_FILENAME
        init_project_spec(root_spec)
        child = tmp_path / "blocked"
        child.mkdir()
        blocked_candidate = (child / DEFAULT_SPEC_FILENAME).resolve()

        real_is_file = Path.is_file

        def fake_is_file(self: Path) -> bool:
            if self == blocked_candidate:
                raise PermissionError("simulated permission denied")
            return real_is_file(self)

        monkeypatch.setattr(Path, "is_file", fake_is_file)
        assert discover_project_spec(child) == root_spec.resolve()

    @pytest.mark.parametrize("linked", [False, True])
    def test_load_project_spec_discovers_from_start_dir(self, tmp_path: Path, linked: bool) -> None:
        spec_file = tmp_path / ("shared.toml" if linked else DEFAULT_SPEC_FILENAME)
        init_project_spec(spec_file, project_name="discovered-app")
        if linked:
            (tmp_path / DEFAULT_SPEC_FILENAME).symlink_to(spec_file)
        subdir = tmp_path / "Sources" / "App"
        subdir.mkdir(parents=True)

        loaded = load_project_spec(start_dir=subdir)
        assert loaded.project_name == "discovered-app"
        assert loaded.source_path == str(tmp_path.resolve() / DEFAULT_SPEC_FILENAME)

    def test_load_project_spec_missing_raises_fabric_error_with_hint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with pytest.raises(FabricError, match="not found") as exc_info:
            load_project_spec(tmp_path / "missing.toml")
        assert exc_info.value.hint is not None

        monkeypatch.setattr("simbox.fabric.spec.discover_project_spec", lambda **_kwargs: None)
        with pytest.raises(FabricError, match="Could not find") as exc_info2:
            load_project_spec(start_dir=tmp_path)
        assert exc_info2.value.hint is not None


class TestIoAndParsingHardening:
    def test_invalid_utf8_bytes_raises_fabric_error(self, tmp_path: Path) -> None:
        bad = tmp_path / DEFAULT_SPEC_FILENAME
        bad.write_bytes(b"\xff\xfe\x00\x80")

        with pytest.raises(FabricError, match="UTF-8") as exc_info:
            load_project_spec(bad)
        assert exc_info.value.hint is not None

    def test_malformed_toml_raises_fabric_error(self, tmp_path: Path) -> None:
        bad = tmp_path / DEFAULT_SPEC_FILENAME
        bad.write_text("[project\nname = 'unclosed\n", encoding="utf-8")

        with pytest.raises(FabricError, match="Failed to parse") as exc_info:
            load_project_spec(bad)
        assert exc_info.value.hint is not None

    def test_duplicate_toml_table_raises_fabric_error(self) -> None:
        dup = """\
[devices.iphone18]
platform = "ios"
preset = "iphone-18-pro"

[devices.iphone18]
platform = "ios"
preset = "iphone-18-pro"
"""
        with pytest.raises(FabricError, match="Failed to parse") as exc_info:
            parse_project_spec_toml(dup)
        assert exc_info.value.hint is not None

    def test_oversized_file_is_rejected(self, tmp_path: Path) -> None:
        big = tmp_path / DEFAULT_SPEC_FILENAME
        big.write_bytes(b"#" * (MAX_SPEC_BYTES + 1))

        with pytest.raises(FabricError, match="exceeds maximum allowed size") as exc_info:
            load_project_spec(big)
        assert exc_info.value.hint is not None

    def test_special_files_and_directories_rejected_without_hanging(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with pytest.raises(FabricError, match="not a regular file") as dir_exc:
            load_project_spec(tmp_path)
        assert dir_exc.value.hint is not None

        fifo = tmp_path / "spec.fifo"
        os.mkfifo(fifo)
        with pytest.raises(FabricError, match="not a regular file") as fifo_exc:
            load_project_spec(fifo)
        assert fifo_exc.value.hint is not None

        fake_char = tmp_path / "char.dev"
        fake_char.write_text("", encoding="utf-8")
        target_stat = fake_char.stat()
        real_fstat = os.fstat

        def fake_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if os.path.samestat(st, target_stat):
                return os.stat_result(
                    (
                        stat.S_IFCHR | 0o666,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        monkeypatch.setattr(os, "fstat", fake_fstat)
        with pytest.raises(FabricError, match="not a regular file") as dev_exc:
            load_project_spec(fake_char)
        assert dev_exc.value.hint is not None

    @pytest.mark.parametrize("bad_path_str", ["bad\x00path/simbox.toml", "bad\npath/simbox.toml"])
    def test_control_chars_in_paths_rejected_before_resolve(self, bad_path_str: str) -> None:
        bad_path = Path(bad_path_str)
        with pytest.raises(FabricError, match="control"):
            load_project_spec(bad_path)
        with pytest.raises(FabricError, match="control"):
            discover_project_spec(bad_path)
        with pytest.raises(FabricError, match="control"):
            init_project_spec(bad_path)


class TestStrictSchemaAndCrossRefs:
    @pytest.mark.parametrize(
        "toml_text",
        [
            "unknown_top = 1\n",
            '[project]\nname = "ok"\nextra = true\n',
            '[policy]\ntypo_rule = "any"\n',
            '[devices.d1]\nplatform = "ios"\npreset = "iphone"\nextra_key = "x"\n',
            '[nodes.n1]\nbackend = "mac-native"\nextra_key = 1\n',
            "[sweeps.s1]\nextra_key = 1\n",
            '[workflows.w1]\nkind = "test"\nextra_key = 1\n',
        ],
    )
    def test_unknown_keys_rejected_at_every_level(self, toml_text: str) -> None:
        with pytest.raises(FabricError, match="Unknown key") as exc_info:
            parse_project_spec_toml(toml_text)
        assert exc_info.value.hint is not None

    def test_cross_ref_bad_paired_with_and_self_pairing_rejected(self) -> None:
        missing_partner = """\
[devices.watch]
platform = "watchos"
preset = "apple-watch"
paired_with = "nonexistent-iphone"
"""
        with pytest.raises(FabricError, match="unknown paired_with") as exc_info:
            parse_project_spec_toml(missing_partner)
        assert exc_info.value.hint is not None

        self_paired = """\
[devices.iphone18]
platform = "ios"
preset = "iphone-18-pro"
paired_with = "iphone18"
"""
        with pytest.raises(FabricError, match=r"cannot reference itself|cannot be paired") as exc2:
            parse_project_spec_toml(self_paired)
        assert exc2.value.hint is not None

    def test_cross_ref_unknown_device_in_sweep_or_workflow_rejected(self) -> None:
        bad_sweep = """\
[devices.iphone18]
platform = "ios"
preset = "iphone-18-pro"

[sweeps.visual]
devices = ["iphone18", "ghost-phone"]
"""
        with pytest.raises(FabricError, match="unknown device 'ghost-phone'") as exc1:
            parse_project_spec_toml(bad_sweep)
        assert exc1.value.hint is not None

        bad_workflow = """\
[devices.iphone18]
platform = "ios"
preset = "iphone-18-pro"

[workflows.test]
kind = "xctest"
device = "ghost-phone"
"""
        with pytest.raises(FabricError, match="unknown device 'ghost-phone'") as exc2:
            parse_project_spec_toml(bad_workflow)
        assert exc2.value.hint is not None

    @pytest.mark.parametrize(
        "toml_text",
        [
            "schema_version = true\n",
            "schema_version = false\n",
            "schema_version = 1.0\n",
            "schema_version = 0\n",
            "schema_version = 2\n",
            f"schema_version = {'9' * 5000}\n",
            '[nodes.mac]\nbackend = "mac-native"\nssh_port = true\n',
            '[nodes.mac]\nbackend = "mac-native"\nssh_port = 22.0\n',
            '[nodes.mac]\nbackend = "mac-native"\nssh_port = 0\n',
            '[nodes.mac]\nbackend = "mac-native"\nssh_port = 70000\n',
            "[sweeps.s]\nlaunch_budget_ms = true\n",
            "[sweeps.s]\nlaunch_budget_ms = 0\n",
            "[sweeps.s]\nmemory_budget_mb = false\n",
            "[sweeps.s]\nmemory_budget_mb = -10\n",
            "[sweeps.s]\nmax_diff_ratio = true\n",
            "[sweeps.s]\nmax_diff_ratio = nan\n",
            "[sweeps.s]\nmax_diff_ratio = inf\n",
            "[sweeps.s]\nmax_diff_ratio = -inf\n",
            "[sweeps.s]\nmax_diff_ratio = -0.1\n",
            "[sweeps.s]\nmax_diff_ratio = 1.5\n",
            '[workflows.w]\nkind = "test"\ntimeout_seconds = true\n',
            '[workflows.w]\nkind = "test"\ntimeout_seconds = nan\n',
            '[workflows.w]\nkind = "test"\ntimeout_seconds = inf\n',
            '[workflows.w]\nkind = "test"\ntimeout_seconds = -inf\n',
            '[workflows.w]\nkind = "test"\ntimeout_seconds = 0\n',
            '[workflows.w]\nkind = "test"\ntimeout_seconds = -5.0\n',
        ],
    )
    def test_bool_nan_inf_and_out_of_range_numerics_rejected(self, toml_text: str) -> None:
        with pytest.raises(FabricError) as exc_info:
            parse_project_spec_toml(toml_text)
        assert exc_info.value.hint is not None

    def test_non_string_env_or_bare_string_command_rejected(self) -> None:
        bad_env = """\
[devices.iphone18]
platform = "ios"
preset = "iphone-18-pro"
[devices.iphone18.env]
PORT = 8080
"""
        with pytest.raises(FabricError, match="expected a string"):
            parse_project_spec_toml(bad_env)

        bad_cmd = """\
[workflows.test]
kind = "test"
command = "xcodebuild test"
"""
        with pytest.raises(FabricError, match="expected a TOML array"):
            parse_project_spec_toml(bad_cmd)


class TestValidateProjectSpec:
    def test_non_fatal_warnings_for_empty_devices_watch_pairing_and_missing_apple_node(
        self,
    ) -> None:
        empty_spec = SimboxProjectSpec()
        warnings = validate_project_spec(empty_spec)
        assert any("No devices defined" in w for w in warnings)
        assert any("Apple-hardware-only" in w for w in warnings)

        watch_with_mac = SimboxProjectSpec(
            devices=(
                DeviceSpec(name="mac-dev", platform="macos", preset="mac-mini"),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-11",
                    paired_with="mac-dev",
                ),
            ),
            nodes=(NodeSpec(name="mac", backend=BackendKind.MAC_NATIVE, enabled=True),),
        )
        watch_warnings = validate_project_spec(watch_with_mac)
        assert any("Watch device 'watch11'" in w and "mac-dev" in w for w in watch_warnings)

        watch_with_ipad = SimboxProjectSpec(
            devices=(
                DeviceSpec(name="ipad", platform="ios", preset="ipad-pro-13"),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-11",
                    paired_with="ipad",
                ),
            ),
            nodes=(NodeSpec(name="mac", backend=BackendKind.MAC_NATIVE, enabled=True),),
        )
        ipad_warnings = validate_project_spec(watch_with_ipad)
        assert any("non-iPhone" in w for w in ipad_warnings)

    def test_disabled_apple_node_triggers_warning(self) -> None:
        spec = SimboxProjectSpec(
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
            nodes=(
                NodeSpec(name="mac", backend=BackendKind.MAC_NATIVE, enabled=False),
                NodeSpec(name="linux", backend=BackendKind.LINUX_X86SIM, enabled=True),
            ),
            policy=PolicyConfig(allow_linux_emulation=False),
            sweeps=(SweepAxisSpec(name="empty-sweep", postures=()),),
        )
        warnings = validate_project_spec(spec)
        assert any("no enabled Apple hardware node" in w for w in warnings)
        assert any("allow_linux_emulation is false" in w for w in warnings)
        assert any("empty matrix" in w for w in warnings)

    def test_validate_project_spec_raises_on_fatal_structural_errors(self) -> None:
        bad_workflow_spec = SimboxProjectSpec(
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
            workflows=(WorkflowStepSpec(name="w", kind=StepKind.TEST, device="missing"),),
        )
        with pytest.raises(FabricError, match="unknown device 'missing'"):
            validate_project_spec(bad_workflow_spec)

        bad_version_spec = SimboxProjectSpec(schema_version=2)
        with pytest.raises(FabricError, match="Unsupported schema_version"):
            validate_project_spec(bad_version_spec)

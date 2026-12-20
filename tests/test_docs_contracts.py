"""Documentation contract tests verifying published specs, CLI commands, and enums."""

from __future__ import annotations

import argparse
import json
import re
import shlex
from pathlib import Path

import pytest
from _native_cli_helpers import (
    NATIVE_VERBS,
    NATIVE_VERIFY_FLAGS,
    build_native_parser,
    extract_mcp_tool_names_from_rust,
    extract_native_dispatch_from_rust,
    is_native_simbox_argv,
    parse_simbox_argv,
)

from simbox.cli import build_parser, main
from simbox.fabric.models import (
    DEFAULT_APPLE_HARDWARE_STEPS,
    BackendKind,
    HardwareProvenance,
)
from simbox.fabric.spec import parse_project_spec_toml, validate_project_spec
from simbox.fabric.sweep import sweep_plan_from_spec

REPO_ROOT = Path(__file__).resolve().parents[1]
ARCHITECTURE_PATH = REPO_ROOT / "ARCHITECTURE.md"
README_PATH = REPO_ROOT / "README.md"
ROADMAP_PATH = REPO_ROOT / "ROADMAP.md"
PARITY_PATH = REPO_ROOT / "docs" / "PARITY.md"
BUILDING_APPS_PATH = REPO_ROOT / "docs" / "building-apps.md"

_DOC_PATHS: tuple[Path, ...] = (README_PATH, PARITY_PATH, ROADMAP_PATH, BUILDING_APPS_PATH)

_FENCED_BLOCK_RE = re.compile(
    r"^```(?P<lang>[A-Za-z0-9_-]*)[ \t]*\n(?P<body>.*?)^```[ \t]*$",
    re.MULTILINE | re.DOTALL,
)
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_SIMBOX_TOML_MARKERS: tuple[str, ...] = (
    "simbox.toml",
    "schema_version",
    "[devices.",
    "[policy]",
    "[nodes.",
    "[sweeps.",
    "[workflows.",
    "[targets.",
    "version =",
)


def _extract_fenced_blocks(markdown: str, languages: frozenset[str]) -> list[str]:
    blocks: list[str] = []
    for match in _FENCED_BLOCK_RE.finditer(markdown):
        lang = match.group("lang").strip().lower()
        if lang in languages:
            blocks.append(match.group("body"))
    return blocks


def _subparser_choices(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


def _is_simbox_toml_block(body: str) -> bool:
    return any(marker in body for marker in _SIMBOX_TOML_MARKERS)


def _extract_shell_commands(markdown: str) -> list[str]:
    commands: list[str] = []
    for block in _extract_fenced_blocks(markdown, frozenset({"bash", "sh", "shell"})):
        for raw_line in block.replace("\\\n", " ").splitlines():
            # Include commented runtime alternatives as well as active examples.
            line = raw_line.strip().removeprefix("# ")
            if line.startswith("simbox "):
                commands.append(line)
    return commands


def _extract_inline_fabric_commands(markdown: str) -> list[str]:
    # Strip fenced code blocks first so inline backticks inside code blocks are not double-scanned.
    without_fences = _FENCED_BLOCK_RE.sub("", markdown)
    commands: list[str] = []
    for match in _INLINE_CODE_RE.finditer(without_fences):
        snippet = match.group(1).strip()
        if (
            snippet == "simbox fabric"
            or snippet.startswith("simbox fabric ")
            or snippet == "simbox up"
            or snippet.startswith("simbox up ")
            or snippet == "simbox down"
            or snippet.startswith("simbox down ")
        ):
            commands.append(snippet)
    return commands


def _parse_backend_status_table(parity_md: str) -> list[tuple[str, str]]:
    """Extract ``(backend_id, provenance)`` pairs from the Backend Status Overview table."""
    section_match = re.search(
        r"^## Backend Status Overview\s*\n(?P<section>.*?)(?:^---\s*$|^## )",
        parity_md,
        re.MULTILINE | re.DOTALL,
    )
    assert section_match is not None, (
        "Missing '## Backend Status Overview' section in docs/PARITY.md"
    )
    rows: list[tuple[str, str]] = []
    for raw_line in section_match.group("section").splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 4:
            continue
        first_cell = cells[0]
        if first_cell.startswith("Backend ID") or set(first_cell) <= {"-", " ", ":"}:
            continue
        backend_codes = _INLINE_CODE_RE.findall(first_cell)
        prov_codes = _INLINE_CODE_RE.findall(cells[3])
        assert len(backend_codes) == 1, f"Expected single backtick backend ID in row: {line!r}"
        assert len(prov_codes) == 1, f"Expected single backtick provenance class in row: {line!r}"
        rows.append((backend_codes[0], prov_codes[0]))
    return rows


class TestDocsContracts:
    def test_published_simbox_toml_blocks_parse_and_validate(self, tmp_path: Path) -> None:
        readme_text = README_PATH.read_text(encoding="utf-8")
        readme_toml_blocks = _extract_fenced_blocks(readme_text, frozenset({"toml"}))
        assert len(readme_toml_blocks) >= 1, "README.md must include at least one simbox.toml block"

        for doc_path in _DOC_PATHS:
            text = doc_path.read_text(encoding="utf-8")
            for idx, block in enumerate(_extract_fenced_blocks(text, frozenset({"toml"}))):
                if doc_path != README_PATH and not _is_simbox_toml_block(block):
                    continue
                spec = parse_project_spec_toml(block, source_path=f"{doc_path.name}#toml-{idx}")
                warnings = validate_project_spec(spec)
                assert spec.schema_version == 1
                assert len(spec.devices) >= 1, (
                    f"{doc_path.name} simbox.toml block #{idx} should define at least one device"
                )
                if doc_path == README_PATH:
                    path = tmp_path / "simbox.toml"
                    path.write_text(block, encoding="utf-8")
                    assert main(["fabric", "validate", "--spec", str(path)]) == 0
                    for sweep in spec.sweeps:
                        sweep_plan_from_spec(
                            spec, sweep.name, bundle_id="com.example.MyApp", spec_toml_text=block
                        )
                    assert warnings == [], (
                        f"README.md simbox.toml block #{idx} emitted warnings: {warnings}"
                    )

    def test_shell_commands_parse_with_build_parser(self) -> None:
        parser = build_parser()
        native_parser = build_native_parser()
        top_choices = _subparser_choices(parser)
        assert {"fabric", "up", "down"} <= set(top_choices)
        fabric_choices = _subparser_choices(top_choices["fabric"])
        artifact_choices = _subparser_choices(fabric_choices["artifact"])

        checked_commands: list[str] = []
        for doc_path in _DOC_PATHS:
            text = doc_path.read_text(encoding="utf-8")
            for cmd in _extract_shell_commands(text):
                argv = shlex.split(cmd, comments=True)
                assert argv[0] == "simbox"
                if argv[1] == "fabric":
                    assert len(argv) >= 3, f"Incomplete fabric command in {doc_path.name}: {cmd!r}"
                    assert argv[2] in fabric_choices, (
                        f"Unknown fabric subcommand {argv[2]!r} in {doc_path.name}: {cmd!r}. "
                        f"Registered choices: {sorted(fabric_choices)}"
                    )
                    if argv[2] == "artifact":
                        assert len(argv) >= 4 and argv[3] in artifact_choices, (
                            f"Unknown fabric artifact subcommand in {doc_path.name}: {cmd!r}. "
                            f"Registered choices: {sorted(artifact_choices)}"
                        )
                try:
                    parsed = parse_simbox_argv(
                        argv[1:],
                        python_parser=parser,
                        native_parser=native_parser,
                    )
                except SystemExit as exc:
                    pytest.fail(
                        f"CLI command in {doc_path.name} failed parser: {cmd!r} (exit={exc.code})"
                    )
                assert parsed.command == argv[1]
                if parsed.command in {"fabric", "up", "down"}:
                    checked_commands.append(cmd)

        assert len(checked_commands) >= 8, (
            f"Expected fabric/up/down quickstart commands in docs, found {checked_commands!r}"
        )
        assert any(cmd.startswith("simbox fabric plan --console-url ") for cmd in checked_commands)
        assert any(cmd.startswith("simbox fabric init") for cmd in checked_commands)
        assert any(cmd.startswith("simbox fabric validate") for cmd in checked_commands)
        assert any(cmd.startswith("simbox fabric nodes") for cmd in checked_commands)
        assert any(cmd.startswith("simbox fabric route") for cmd in checked_commands)
        assert any(cmd.startswith("simbox fabric status") for cmd in checked_commands)
        assert any(cmd.startswith("simbox up --dry-run") for cmd in checked_commands)
        assert any(cmd == "simbox up" for cmd in checked_commands)
        assert any(cmd == "simbox down" for cmd in checked_commands)

    def test_readme_inline_commands_parse(self) -> None:
        parser = build_parser()
        native_parser = build_native_parser()
        text = _FENCED_BLOCK_RE.sub("", README_PATH.read_text(encoding="utf-8"))
        for snippet in _INLINE_CODE_RE.findall(text):
            if not snippet.startswith("simbox "):
                continue
            args = shlex.split(snippet)[1:]
            if not is_native_simbox_argv(args):
                # Headings and credits also name command groups, e.g. "simbox native".
                group = parser
                for arg in args:
                    child = _subparser_choices(group).get(arg)
                    if child is None:
                        break
                    group = child
                else:
                    if _subparser_choices(group):
                        continue
            try:
                parse_simbox_argv(
                    args,
                    python_parser=parser,
                    native_parser=native_parser,
                )
            except SystemExit as exc:
                pytest.fail(f"Invalid README command {snippet!r} (exit={exc.code})")

    def test_inline_fabric_up_down_commands_match_argparse_choices(self) -> None:
        parser = build_parser()
        top_choices = _subparser_choices(parser)
        fabric_choices = _subparser_choices(top_choices["fabric"])
        artifact_choices = _subparser_choices(fabric_choices["artifact"])

        bare_positional_defaults: dict[tuple[str, ...], list[str]] = {
            ("fabric", "route"): ["dev-run"],
            ("fabric", "artifact", "hash"): ["./MyApp.app"],
            ("fabric", "artifact", "verify"): ["0" * 64],
        }

        for doc_path in _DOC_PATHS:
            text = doc_path.read_text(encoding="utf-8")
            assert "simbox fabric inspect" not in text, (
                f"Removed nonexistent command 'simbox fabric inspect' still in {doc_path.name}"
            )

            for snippet in _extract_inline_fabric_commands(text):
                argv = shlex.split(snippet)
                assert argv[0] == "simbox"
                args = argv[1:]
                if args == ["fabric"]:
                    assert "fabric" in top_choices
                    continue
                if args[0] == "fabric":
                    assert args[1] in fabric_choices, (
                        f"Unknown inline fabric subcommand {args[1]!r} in {doc_path.name}: "
                        f"{snippet!r}; registered: {sorted(fabric_choices)}"
                    )
                    if args[1] == "artifact" and len(args) >= 3:
                        assert args[2] in artifact_choices, (
                            f"Unknown inline fabric artifact subcommand {args[2]!r} in "
                            f"{doc_path.name}: {snippet!r}; registered: {sorted(artifact_choices)}"
                        )
                parse_argv = list(args)
                extra = bare_positional_defaults.get(tuple(parse_argv))
                if extra is not None:
                    parse_argv.extend(extra)
                try:
                    parser.parse_args(parse_argv)
                except SystemExit as exc:
                    pytest.fail(
                        f"Inline command in {doc_path.name} failed build_parser(): {snippet!r} "
                        f"(exit={exc.code})"
                    )

    def test_parity_doc_enums_match_fabric_models(self) -> None:
        arch_text = ARCHITECTURE_PATH.read_text(encoding="utf-8")
        parity_text = PARITY_PATH.read_text(encoding="utf-8")
        roadmap_text = ROADMAP_PATH.read_text(encoding="utf-8")

        assert "non-apple-linux" not in arch_text, (
            "Stale provenance label 'non-apple-linux' must not appear in ARCHITECTURE.md"
        )
        assert "non-apple-linux" not in parity_text, (
            "Stale provenance label 'non-apple-linux' must not appear in docs/PARITY.md"
        )
        assert "non-apple-linux" not in roadmap_text, (
            "Stale provenance label 'non-apple-linux' must not appear in ROADMAP.md"
        )

        rows = _parse_backend_status_table(parity_text)
        documented_backends = [backend for backend, _ in rows]
        documented_provenances = {prov for _, prov in rows}

        expected_backends = {member.value for member in BackendKind}
        expected_provenances = {member.value for member in HardwareProvenance}

        assert len(documented_backends) == len(set(documented_backends)), (
            f"Duplicate BackendKind rows in docs/PARITY.md: {documented_backends}"
        )
        assert set(documented_backends) == expected_backends, (
            f"BackendKind mismatch in docs/PARITY.md: "
            f"missing={sorted(expected_backends - set(documented_backends))}, "
            f"extra={sorted(set(documented_backends) - expected_backends)}"
        )
        assert documented_provenances == expected_provenances, (
            f"HardwareProvenance mismatch in docs/PARITY.md: "
            f"missing={sorted(expected_provenances - documented_provenances)}, "
            f"extra={sorted(documented_provenances - expected_provenances)}"
        )

        for backend in BackendKind:
            assert f"`{backend.value}`" in parity_text
            assert f"`{backend.value}`" in roadmap_text
        for provenance in HardwareProvenance:
            assert f"`{provenance.value}`" in arch_text
            assert f"`{provenance.value}`" in parity_text
            assert f"`{provenance.value}`" in roadmap_text
        for step in DEFAULT_APPLE_HARDWARE_STEPS:
            assert f"`{step.value}`" in parity_text
            assert f"`{step.value}`" in roadmap_text

    def test_native_cli_dispatch_and_mcp_tools_match_rust_source(self) -> None:
        rust_verbs, rust_verify_flags = extract_native_dispatch_from_rust()
        assert rust_verbs == set(NATIVE_VERBS)
        assert rust_verify_flags == set(NATIVE_VERIFY_FLAGS)

        native_help = build_parser().format_help().split("Native verification", 1)[1]
        for verb in rust_verbs:
            assert re.search(rf"\b{re.escape(verb)}\b", native_help)
        assert "verify --world" in native_help
        mcp_tools = extract_mcp_tool_names_from_rust()
        assert len(mcp_tools) == len(set(mcp_tools)) == 19

        commands_md = (REPO_ROOT / "docs" / "commands.md").read_text(encoding="utf-8")
        mcp_section = re.search(
            r"^### simbox mcp\s*\n(?P<body>.*?)^### ",
            commands_md,
            re.MULTILINE | re.DOTALL,
        )
        assert mcp_section is not None, "Missing '### simbox mcp' section in docs/commands.md"
        documented_in_commands = re.findall(
            r"^- `([a-z0-9_]+)`:", mcp_section.group("body"), re.MULTILINE
        )
        assert documented_in_commands == mcp_tools, (
            f"MCP tool list in docs/commands.md drifted from mcp.rs: "
            f"documented={documented_in_commands}, rust={mcp_tools}"
        )

        for doc_path in (
            README_PATH,
            REPO_ROOT / "docs" / "getting-started.md",
        ):
            text = doc_path.read_text(encoding="utf-8")
            for tool_name in mcp_tools:
                assert f"`{tool_name}`" in text, (
                    f"MCP tool `{tool_name}` missing from {doc_path.name}"
                )

    def test_agent_setup_prompts_and_mcp_configs_are_valid_and_consistent(self) -> None:
        parser = build_parser()
        native_parser = build_native_parser()
        getting_started = REPO_ROOT / "docs" / "getting-started.md"

        prompts: dict[str, str] = {}
        for doc_path in (README_PATH, getting_started):
            text = doc_path.read_text(encoding="utf-8")
            text_blocks = _extract_fenced_blocks(text, frozenset({"text"}))
            assert text_blocks, f"Missing agent setup prompt block in {doc_path.name}"
            prompt = text_blocks[0]
            prompts[doc_path.name] = prompt

            # Validate every inline `simbox ...` command inside the copy-paste agent prompt.
            prompt_cmds = [
                snippet
                for snippet in _INLINE_CODE_RE.findall(prompt)
                if snippet.startswith("simbox ")
            ]
            assert len(prompt_cmds) >= 6, (
                f"Expected concrete simbox commands in {doc_path.name} agent prompt"
            )
            for snippet in prompt_cmds:
                argv = shlex.split(snippet)[1:]
                if argv == ["--version"]:
                    with pytest.raises(SystemExit) as exc_info:
                        parse_simbox_argv(
                            argv,
                            python_parser=parser,
                            native_parser=native_parser,
                        )
                    assert exc_info.value.code == 0
                    continue
                try:
                    parse_simbox_argv(
                        argv,
                        python_parser=parser,
                        native_parser=native_parser,
                    )
                except SystemExit as exc:
                    pytest.fail(
                        f"Invalid command in {doc_path.name} agent prompt: "
                        f"{snippet!r} (exit={exc.code})"
                    )

            # Check the manual examples independently of the agent prompt.
            json_blocks = _extract_fenced_blocks(text, frozenset({"json"}))
            shell_blocks = _extract_fenced_blocks(text, frozenset({"bash"}))
            for index, binary in enumerate(("simbox", "simbox-v2")):
                assert json.loads(json_blocks[index]) == {
                    "mcpServers": {"simbox": {"command": binary, "args": ["mcp"]}}
                }
                registration = f"codex mcp add simbox -- {binary} mcp"
                assert registration in prompt
                assert any(registration in block.splitlines() for block in shell_blocks)

        assert prompts[README_PATH.name] == prompts[getting_started.name], (
            "Agent setup prompt in README.md and docs/getting-started.md must stay in sync"
        )

    @pytest.mark.parametrize(
        "args",
        [
            ["probe"],
            ["route", "build", "--backend", "linux-x86sim"],
            ["devices", "android"],
            ["capture", "--identity", "{}", "--bundle-id", "com.example.app"],
            [
                "restore",
                "--identity",
                "{}",
                "--bundle-id",
                "com.example.app",
                "--snapshot-digest",
                "a" * 64,
            ],
            ["teardown", "--identity", "{}"],
            ["reconcile", "--identity", "{}"],
        ],
    )
    def test_driver_operation_accepts_trailing_json_once(self, args: list[str]) -> None:
        parser = build_native_parser()
        parsed = parse_simbox_argv(["driver", *args, "--json"], native_parser=parser)
        assert parsed.operation == args[0] and parsed.json is True
        for invalid in (["--json", "--json"], ["--js"]):
            with pytest.raises(SystemExit) as exc:
                parse_simbox_argv(["driver", *args, *invalid], native_parser=parser)
            assert exc.value.code == 2

    def test_native_cli_parser_enforces_required_flags_and_boundaries(self) -> None:
        parsed_chaos = parse_simbox_argv(
            [
                "chaos",
                "--upstream",
                "127.0.0.1:9000",
                "--cmd",
                "python3",
                "retry.py",
                "--count",
                "2",
                "--json",
            ]
        )
        assert parsed_chaos.command == "chaos"
        assert parsed_chaos.cmd == ["python3", "retry.py"]
        assert parsed_chaos.count == 2
        assert parsed_chaos.json is True

        parsed_equiv = parse_simbox_argv(
            [
                "equiv",
                "--from",
                "before",
                "--old",
                "python3",
                "old.py",
                "--new",
                "python3",
                "new.py",
                "--seed",
                "91",
            ]
        )
        assert parsed_equiv.old == ["python3", "old.py"]
        assert parsed_equiv.new == ["python3", "new.py"]

        parsed_ipv6 = parse_simbox_argv(["chaos", "--upstream", "[::1]:9000", "--cmd", "true"])
        assert parsed_ipv6.upstream == "[::1]:9000"

        parsed_global_json = parse_simbox_argv(["--json", "mcp"])
        assert parsed_global_json.command == "mcp"
        assert parsed_global_json.json is True

        parsed_both_json = parse_simbox_argv(["--json", "mcp", "--json"])
        assert parsed_both_json.command == "mcp"
        assert parsed_both_json.json is True

        parsed_json_help = parse_simbox_argv(["--json", "help"])
        assert parsed_json_help.command == "help"
        assert parsed_json_help.json is True

        parsed_scoped_ipv6 = parse_simbox_argv(
            ["chaos", "--upstream", "[::1%1]:9000", "--cmd", "true"]
        )
        assert parsed_scoped_ipv6.upstream == "[::1%1]:9000"

        parsed_neg_epoch = parse_simbox_argv(["snap", "dir", "--epoch-ms=-1"])
        assert parsed_neg_epoch.epoch_ms == -1

        for bad_argv in (
            ["fork", "0" * 64],  # missing --label
            ["mcp", "--bogus-flag"],
            ["mcp", "--js"],  # abbreviated --json rejected (allow_abbrev=False)
            ["mcp", "--json", "--json"],  # duplicate --json in subcommand scope
            ["--json", "--json", "mcp"],  # duplicate --json in root scope
            ["help", "--json"],  # help does not accept --json
            ["verify", "--world", "dir"],  # missing --spec
            ["snap", "dir", "--epoch", "1"],  # abbreviated long option
            ["snap", "dir", "--epoch-ms", "2", "--epoch-ms", "3"],  # duplicate scalar flag
            ["snap", "/does-not-exist", "--epoch-ms", "-1"],  # separate negative token
            ["snap", "dir", "--epoch-ms", str(1 << 63)],  # i64 overflow
            ["chaos", "--upstream", "invalid", "--cmd", "true"],  # invalid SocketAddr
            ["chaos", "--upstream", "127.0.0.1:0", "--cmd", "true"],  # zero port
            ["chaos", "--upstream", "192.0.2.1:8000", "--cmd", "true"],  # non-loopback
            ["chaos", "--upstream", "[::ffff:127.0.0.1]:9000", "--cmd", "true"],  # IPv4-mapped IPv6
            ["chaos", "--upstream", "[::1%eth0]:9000", "--cmd", "true"],  # non-numeric IPv6 scope
            ["chaos", "--upstream", "127.0.0.1:9000", "--count", "0", "--cmd", "true"],
            [
                "chaos",
                "--upstream",
                "127.0.0.1:9000",
                "--seed",
                "-1",
                "--cmd",
                "true",
            ],  # negative u64
            ["equiv", "--seed=-1", "--old", "a", "--new", "b", "--from", "."],  # negative u64
            [
                "equiv",
                "--seed",
                str(1 << 64),
                "--old",
                "a",
                "--new",
                "b",
                "--from",
                ".",
            ],  # u64 overflow
            ["shrink", "--trace", "t.json", "--cmd", "true", "--retries", "11"],
            ["help", "bogus"],  # invalid help topic
            [
                "equiv",
                "--from",
                "before",
                "--old",
                "a",
                "--new",
                "b",
                "--spec-sha256",
                "0" * 64,
            ],  # --spec-sha256 without --spec
        ):
            with pytest.raises(SystemExit):
                parse_simbox_argv(bad_argv)

    def test_readme_legal_and_deploy_invariants_preserved(self) -> None:
        readme_text = README_PATH.read_text(encoding="utf-8")
        for upstream in (
            "x86sim/x86sim",
            "steelbrain/reims-vgpu",
            "qemu.org",
            "xtool-org/xtool",
            "joshuaswarren/omarchy-apple-dev",
        ):
            assert upstream in readme_text.split("## Live Demos")[0]
        assert "MIT" in readme_text
        assert "TRADEMARK.md" in readme_text
        assert "NOTICE.md#apple-licensing-risks" in readme_text
        assert "Before you download simbox" in readme_text
        assert "https://railway.com/new/template/p0lBDz" in readme_text

"""Keep the documentation honest: commands parse, links resolve, and the reference is current."""

from __future__ import annotations

import argparse
import importlib.util
import re
import shlex
import tomllib
from pathlib import Path

import pytest
from _native_cli_helpers import build_native_parser, parse_simbox_argv

from simbox.cli import build_parser
from simbox.cli.app import COMMAND_GROUPS
from simbox.config import load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS = REPO_ROOT / "docs"
REPO_URL = "https://github.com/anshpay/simbox/blob/main/"
USER_DOCS = [
    REPO_ROOT / "README.md",
    REPO_ROOT / "examples/linux-mac/README.md",
    REPO_ROOT / "deploy/README.md",
    REPO_ROOT / "deploy/AGENT_SETUP.md",
    *sorted(DOCS.glob("*.md")),
]

_FENCE_RE = re.compile(r"^[ ]*```bash\n(.*?)^[ ]*```", re.MULTILINE | re.DOTALL)
_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def _doc_commands() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for path in USER_DOCS:
        for block in _FENCE_RE.findall(path.read_text(encoding="utf-8")):
            joined = block.replace("\\\n", " ")
            found.extend(
                (path.name, line.strip())
                for line in joined.splitlines()
                if line.strip().startswith("simbox ")
            )
    return found


def _anchors(path: Path) -> set[str]:
    text = re.sub(r"^```.*?^```", "", path.read_text(encoding="utf-8"), flags=re.M | re.S)
    headings = re.findall(r"^#+ (.+)$", text, flags=re.M)
    return {re.sub(r"[^\w\- ]", "", h.lower()).strip().replace(" ", "-") for h in headings}


@pytest.mark.parametrize(("doc", "command"), _doc_commands())
def test_documented_commands_parse(doc: str, command: str) -> None:
    argv = shlex.split(command, comments=True)[1:]
    if ">" in argv:
        argv = argv[: argv.index(">")]
    try:
        parse_simbox_argv(
            argv,
            python_parser=build_parser(),
            native_parser=build_native_parser(),
        )
    except SystemExit as exc:
        pytest.fail(f"{doc}: `{command}` is not a valid command (exit {exc.code})")


@pytest.mark.parametrize("path", [*USER_DOCS, REPO_ROOT / "CHANGELOG.md"], ids=lambda p: p.name)
def test_local_links_resolve(path: Path) -> None:
    broken: list[str] = []
    for link in _LINK_RE.findall(path.read_text(encoding="utf-8")):
        if link.startswith(REPO_URL):
            target, _, anchor = link.removeprefix(REPO_URL).partition("#")
            resolved = REPO_ROOT / target
        elif "://" in link:
            continue
        else:
            target, _, anchor = link.partition("#")
            resolved = path.parent / target if target else path
        if not resolved.exists() or (anchor and anchor not in _anchors(resolved)):
            broken.append(link)
    assert broken == []


def test_readme_links_work_on_pypi() -> None:
    """PyPI shows the README without the repository, so a relative link leads nowhere there."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    links = re.findall(r"""\]\(\s*<?([^)\s>]+)|(?:href|src)\s*=\s*["']?([^"'\s>]+)""", readme)
    links += re.findall(r"^ {0,3}(\[[^\]]+\]):\s*<?([^\s>]+)", readme, flags=re.MULTILINE)
    targets = [last or first for first, last in links]
    assert len(targets) > 20
    assert [t for t in targets if not t.startswith(("https://", "#", "mailto:"))] == []


def test_command_reference_is_current() -> None:
    script = REPO_ROOT / "scripts" / "gen_command_docs.py"
    spec = importlib.util.spec_from_file_location("gen_command_docs", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (
        module._text("Use <file> or `x86sim dev nosdk <cmd>`")
        == "Use &lt;file> or `x86sim dev nosdk <cmd>`"
    )
    assert module.render() == (DOCS / "commands.md").read_text(encoding="utf-8"), (
        "docs/commands.md is out of date; run: python scripts/gen_command_docs.py"
    )


def test_every_command_is_grouped_and_every_argument_has_help() -> None:
    root = build_parser()
    undocumented: list[str] = []

    def _walk(parser: argparse.ArgumentParser, path: str) -> None:
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                if path == "simbox":
                    grouped = [name for _, names in COMMAND_GROUPS for name in names]
                    assert sorted(grouped) == sorted(action.choices)
                undocumented.extend(
                    f"{path} {choice.dest}" for choice in action._choices_actions if not choice.help
                )
                for name, sub in action.choices.items():
                    _walk(sub, f"{path} {name}")
            elif not action.help:
                undocumented.append(f"{path}: {action.option_strings or action.dest}")

    _walk(root, "simbox")
    assert undocumented == []


def test_example_config_loads_and_covers_every_setting(tmp_path: Path) -> None:
    text = (DOCS / "configuration.md").read_text(encoding="utf-8")
    match = re.search(r"```toml\n(.*?)```", text, flags=re.S)
    assert match is not None
    path = tmp_path / "config.toml"
    path.write_text(match.group(1), encoding="utf-8")
    loaded = load_config(path).to_dict()
    loaded.pop("source_path")
    assert all(value is not None for value in loaded.values())
    documented = tomllib.loads(match.group(1))
    assert {k for section in documented.values() for k in section} == set(loaded)

"""Packages that load on first use keep every public name and stay cheap to import."""

from __future__ import annotations

import ast
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
FACADES = {
    "simbox.native": "simbox.native",
    "simbox.turbo": "simbox.turbo",
    "simbox.x86sim": "simbox.native",
    "simbox.fabric": "simbox.fabric",
    "simbox.fabric.drivers": "simbox.fabric.drivers",
}


def _python(code: str) -> object:
    done = subprocess.run(
        [sys.executable, "-c", f"import json, sys\n{code}"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
        env={"PYTHONPATH": str(SRC)},
    )
    return json.loads(done.stdout)


@pytest.mark.parametrize(("facade", "package"), FACADES.items())
def test_every_listed_name_is_public_and_real(facade: str, package: str) -> None:
    tree = ast.parse((SRC / f"{package.replace('.', '/')}/api.py").read_text(encoding="utf-8"))
    imports = [n for n in tree.body if isinstance(n, ast.ImportFrom) and n.module != "__future__"]
    module = importlib.import_module(facade)
    listed = {alias.name: node.module for node in imports for alias in node.names}
    assert module.__all__ == sorted(listed)
    parts = {home.rpartition(".")[2] for home in listed.values() if home.startswith(f"{package}.")}
    assert {*listed, *parts} <= set(dir(module))
    for name, home in listed.items():
        assert getattr(module, name) is getattr(importlib.import_module(str(home)), name)
    with pytest.raises(AttributeError, match="has no attribute 'missing'"):
        _ = module.missing


@pytest.mark.parametrize("facade", FACADES)
def test_importing_a_package_loads_none_of_its_parts(facade: str) -> None:
    code = f"import {facade}\nprint(json.dumps([m for m in sys.modules if m[:7] == 'simbox.']))"
    loaded = _python(code)
    assert isinstance(loaded, list)
    assert set(loaded) <= {"simbox.core", "simbox.core.lazy", facade.rpartition(".")[0], facade}


@pytest.mark.parametrize("facade", FACADES)
def test_dir_lists_only_names_that_exist_in_a_fresh_process(facade: str) -> None:
    code = f"import {facade} as m\nprint(json.dumps([n for n in dir(m) if not hasattr(m, n)]))"
    assert _python(code) == []


def test_submodules_are_reachable_after_a_plain_import() -> None:
    code = "import simbox.native\nprint(json.dumps(simbox.native.models.__name__))"
    assert _python(code) == "simbox.native.models"


def test_a_part_that_fails_to_load_is_reported_as_an_import_error() -> None:
    code = """
class Broken:
    def find_spec(self, name, path=None, target=None):
        if name == "simbox.native.api":
            raise AttributeError("api failed")
sys.meta_path.insert(0, Broken())
seen = []
for line in ("from simbox.native import *", "from simbox.native import install_x86sim"):
    try:
        exec(line)
    except ImportError as exc:
        seen.append(str(exc))
print(json.dumps(seen))"""
    assert _python(code) == ["simbox.native could not be loaded: api failed"] * 2

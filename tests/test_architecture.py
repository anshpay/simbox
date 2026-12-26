"""Architecture, security, packaging, and license guardrail tests."""

from __future__ import annotations

import ast
import functools
import shutil
import subprocess
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "simbox"

# Documented shared internal modules (ARCHITECTURE.md Layer 0) whose public APIs may be imported.
_ALLOWED_INTERNAL_MODULES: frozenset[str] = frozenset({"simbox._png"})

# Layer order matching ARCHITECTURE.md: imports must never flow upward (target_layer > src_layer).
_PACKAGE_LAYERS: dict[str, int] = {
    "simbox": 0,
    "simbox.errors": 0,
    "simbox.compat": 0,
    "simbox.logging_setup": 0,
    "simbox._png": 0,
    "simbox.guest": 0,
    "simbox.core": 1,
    "simbox.paths": 2,
    "simbox.config": 2,
    "simbox.profiles": 2,
    "simbox.qmp": 3,
    "simbox.ssh": 3,
    "simbox.drivers": 3,
    "simbox.engine": 3,
    "simbox.native": 4,
    "simbox.x86sim": 4,
    "simbox.iphone": 4,
    "simbox.carplay": 4,
    "simbox.optimize": 4,
    "simbox.vm": 4,
    "simbox.turbo": 4,
    "simbox.fabric": 5,
    "simbox.doctor": 6,
    "simbox.quickstart": 6,
    "simbox.deploy": 6,
    "simbox.smoke": 6,
    "simbox.benchmark": 6,
    "simbox.macos27": 6,
    "simbox.cli": 7,
    "simbox.__main__": 8,
}


@functools.lru_cache(maxsize=1)
def _load_src_asts() -> tuple[tuple[Path, str, bool, ast.AST], ...]:
    """Parse every source module under ``src/simbox`` once per test worker."""
    parsed: list[tuple[Path, str, bool, ast.AST]] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        mod = _module_name_for_path(py_file)
        is_pkg_init = py_file.name == "__init__.py"
        tree = ast.parse(src, filename=str(py_file))
        parsed.append((py_file, mod, is_pkg_init, tree))
    return tuple(parsed)


def _module_name_for_path(path: Path) -> str:
    rel = path.relative_to(REPO_ROOT / "src").with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _top_domain(module_name: str) -> str:
    parts = module_name.split(".")
    if len(parts) <= 1:
        return parts[0]
    return ".".join(parts[:2])


def _is_private_segment(name: str) -> bool:
    is_dunder = len(name) > 4 and name.startswith("__") and name.endswith("__")
    return name.startswith("_") and not is_dunder


def _resolve_import_from(
    current_mod: str,
    is_package_init: bool,
    node: ast.ImportFrom,
) -> tuple[str | None, list[str]]:
    """Resolve an ``ast.ImportFrom`` (absolute or relative) to ``(base_mod, targets)``.

    ``base_mod`` is the resolved dotted module path after ``from``, or ``None`` if a
    relative import ascends past the top-level package. ``targets`` lists the resolved
    module/member paths referenced by the import (including ``base_mod.<alias>`` for
    each non-wildcard alias so ``from . import sibling`` and ``from simbox import vm``
    resolve to concrete submodules).
    """
    if node.level == 0:
        base_mod = node.module
    else:
        pkg_parts = current_mod.split(".") if is_package_init else current_mod.split(".")[:-1]
        up = node.level - 1
        if up >= len(pkg_parts):
            return None, []
        anchor = pkg_parts[: len(pkg_parts) - up]
        base_mod = ".".join([*anchor, node.module]) if node.module else ".".join(anchor)

    if not base_mod:
        return None, []

    targets: list[str] = []
    if node.module:
        targets.append(base_mod)
    for alias in node.names:
        if alias.name != "*":
            targets.append(f"{base_mod}.{alias.name}")
    if not targets:
        targets.append(base_mod)
    return base_mod, targets


def _find_private_imports_in_tree(
    tree: ast.AST,
    current_mod: str,
    is_package_init: bool,
    display_path: str,
) -> list[str]:
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                if not (name == "simbox" or name.startswith("simbox.")):
                    continue
                if name not in _ALLOWED_INTERNAL_MODULES and any(
                    _is_private_segment(seg) for seg in name.split(".")
                ):
                    violations.append(f"{display_path}:{node.lineno} imports {name}")
        elif isinstance(node, ast.ImportFrom):
            base_mod, _targets = _resolve_import_from(current_mod, is_package_init, node)
            if base_mod is None or not (base_mod == "simbox" or base_mod.startswith("simbox.")):
                continue
            has_private_mod = base_mod not in _ALLOWED_INTERNAL_MODULES and any(
                _is_private_segment(seg) for seg in base_mod.split(".")
            )
            if has_private_mod:
                for alias in node.names:
                    violations.append(
                        f"{display_path}:{node.lineno} imports {base_mod}.{alias.name}"
                    )
                continue
            for alias in node.names:
                full_member = f"{base_mod}.{alias.name}"
                if full_member in _ALLOWED_INTERNAL_MODULES:
                    continue
                if _is_private_segment(alias.name):
                    violations.append(f"{display_path}:{node.lineno} imports {full_member}")
    return violations


def _build_import_graphs(
    entries: list[tuple[str, bool, ast.AST]],
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    mod_graph: dict[str, set[str]] = {}
    pkg_graph: dict[str, set[str]] = {}
    all_mods: set[str] = {mod for mod, _, _ in entries}

    def _record_edge(src_mod: str, src_pkg: str, target: str) -> None:
        if target != "simbox" and not target.startswith("simbox."):
            return
        if target in all_mods:
            mod_graph[src_mod].add(target)
        target_pkg = _top_domain(target)
        if target_pkg != src_pkg:
            pkg_graph[src_pkg].add(target_pkg)

    for mod, is_pkg_init, tree in entries:
        mod_graph.setdefault(mod, set())
        pkg = _top_domain(mod)
        pkg_graph.setdefault(pkg, set())

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    _record_edge(mod, pkg, alias.name)
            elif isinstance(node, ast.ImportFrom):
                base_mod, targets = _resolve_import_from(mod, is_pkg_init, node)
                if base_mod is None:
                    continue
                if node.module:
                    _record_edge(mod, pkg, base_mod)
                    for target in targets:
                        if target == base_mod:
                            continue
                        if target in all_mods or (
                            base_mod not in all_mods and base_mod != "simbox"
                        ):
                            _record_edge(mod, pkg, target)
                else:
                    # `from . import a, CONST` / `from .. import vm`:
                    # Python imports the base package before resolving submodules or members.
                    if base_mod in all_mods:
                        _record_edge(mod, pkg, base_mod)
                    for target in targets:
                        if target in all_mods or base_mod not in all_mods:
                            _record_edge(mod, pkg, target)

    return mod_graph, pkg_graph


def _find_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    visited: set[str] = set()
    in_stack: set[str] = set()
    stack: list[str] = []
    cycles: list[list[str]] = []

    def dfs(node: str) -> None:
        visited.add(node)
        in_stack.add(node)
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            if nxt == node:
                continue
            if nxt in in_stack:
                idx = stack.index(nxt)
                cycles.append([*stack[idx:], nxt])
            elif nxt not in visited:
                dfs(nxt)
        stack.pop()
        in_stack.remove(node)

    for node in sorted(graph):
        if node not in visited:
            dfs(node)
    return cycles


class TestArchitectureGuardrails:
    def test_no_shell_true_anywhere_in_src(self) -> None:
        violations: list[str] = []
        for py_file, _mod, _is_pkg_init, tree in _load_src_asts():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if (
                            kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                        ):
                            violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}")
        assert violations == [], f"shell=True forbidden in src/simbox: {violations}"

    def test_no_cross_module_private_imports_in_src(self) -> None:
        violations: list[str] = []
        for py_file, mod, is_pkg_init, tree in _load_src_asts():
            violations.extend(
                _find_private_imports_in_tree(
                    tree,
                    mod,
                    is_pkg_init,
                    str(py_file.relative_to(REPO_ROOT)),
                )
            )
        assert violations == [], f"Cross-module private imports found: {violations}"

    def test_no_circular_package_or_module_imports(self) -> None:
        entries = [(mod, is_pkg_init, tree) for _, mod, is_pkg_init, tree in _load_src_asts()]
        mod_graph, pkg_graph = _build_import_graphs(entries)
        assert _find_cycles(mod_graph) == [], f"Module import cycles: {_find_cycles(mod_graph)}"
        assert _find_cycles(pkg_graph) == [], f"Package DAG cycles: {_find_cycles(pkg_graph)}"

    def test_layered_dag_has_no_upward_imports(self) -> None:
        entries = [(mod, is_pkg_init, tree) for _, mod, is_pkg_init, tree in _load_src_asts()]
        _, pkg_graph = _build_import_graphs(entries)
        unmapped = sorted(set(pkg_graph) - set(_PACKAGE_LAYERS))
        assert unmapped == [], f"Unmapped packages missing from _PACKAGE_LAYERS: {unmapped}"
        upward: list[str] = []
        for src_pkg, targets in sorted(pkg_graph.items()):
            src_layer = _PACKAGE_LAYERS[src_pkg]
            for target_pkg in sorted(targets):
                target_layer = _PACKAGE_LAYERS[target_pkg]
                if target_layer > src_layer:
                    upward.append(f"{src_pkg} (L{src_layer}) -> {target_pkg} (L{target_layer})")
        assert upward == [], f"Upward layer imports violate ARCHITECTURE.md DAG: {upward}"

    def test_resolve_import_from_handles_relative_and_package_init(self) -> None:
        def _parse_from(src: str) -> ast.ImportFrom:
            stmt = ast.parse(src).body[0]
            assert isinstance(stmt, ast.ImportFrom)
            return stmt

        # Regular module: simbox.cli.app (package is simbox.cli)
        assert _resolve_import_from(
            "simbox.cli.app", False, _parse_from("from ._foo import bar")
        ) == (
            "simbox.cli._foo",
            ["simbox.cli._foo", "simbox.cli._foo.bar"],
        )
        assert _resolve_import_from("simbox.cli.app", False, _parse_from("from . import _foo")) == (
            "simbox.cli",
            ["simbox.cli._foo"],
        )
        assert _resolve_import_from(
            "simbox.cli.app", False, _parse_from("from ..vm import VmManager")
        ) == (
            "simbox.vm",
            ["simbox.vm", "simbox.vm.VmManager"],
        )
        assert _resolve_import_from(
            "simbox.cli.app", False, _parse_from("from .. import config")
        ) == (
            "simbox",
            ["simbox.config"],
        )
        # Package __init__.py: simbox.cli (package is simbox.cli itself)
        assert _resolve_import_from("simbox.cli", True, _parse_from("from . import app")) == (
            "simbox.cli",
            ["simbox.cli.app"],
        )
        assert _resolve_import_from("simbox.cli", True, _parse_from("from ._secret import x")) == (
            "simbox.cli._secret",
            ["simbox.cli._secret", "simbox.cli._secret.x"],
        )
        assert _resolve_import_from(
            "simbox.cli", True, _parse_from("from ..vm import VmManager")
        ) == (
            "simbox.vm",
            ["simbox.vm", "simbox.vm.VmManager"],
        )
        # Relative import escaping past top-level package returns (None, []).
        assert _resolve_import_from(
            "simbox.cli.app", False, _parse_from("from ... import oops")
        ) == (
            None,
            [],
        )
        # Wildcard import preserves base module without bogus '.*'.
        assert _resolve_import_from(
            "simbox.cli.app", False, _parse_from("from .common import *")
        ) == (
            "simbox.cli.common",
            ["simbox.cli.common"],
        )

    def test_private_import_check_catches_relative_loopholes(self) -> None:
        bad_src = (
            "from ._foo import bar\n"
            "from . import _foo\n"
            "from .common import _secret\n"
            "from ..vm import _private_vm\n"
            "from simbox._png import _private_png\n"
            "import simbox.cli._hidden\n"
            "from simbox import __, ___\n"
        )
        violations = _find_private_imports_in_tree(
            ast.parse(bad_src), "simbox.cli.app", False, "src/simbox/cli/app.py"
        )
        assert len(violations) == 8
        assert any("simbox.cli._foo.bar" in v for v in violations)
        assert any("simbox.cli._foo" in v and not v.endswith(".bar") for v in violations)
        assert any("simbox.cli.common._secret" in v for v in violations)
        assert any("simbox.vm._private_vm" in v for v in violations)
        assert any("simbox._png._private_png" in v for v in violations)
        assert any("simbox.cli._hidden" in v for v in violations)
        assert any("simbox.__" in v and not v.endswith("___") for v in violations)
        assert any("simbox.___" in v for v in violations)

        good_src = (
            "from . import common\n"
            "from .common import __all__, print_json\n"
            "from simbox._png import parse_and_validate_png_file\n"
            "from simbox import _png\n"
        )
        assert (
            _find_private_imports_in_tree(
                ast.parse(good_src), "simbox.cli.app", False, "src/simbox/cli/app.py"
            )
            == []
        )
        assert (
            _find_private_imports_in_tree(
                ast.parse("from . import _png\n"), "simbox.iphone", False, "src/simbox/iphone.py"
            )
            == []
        )

    def test_cycle_check_catches_relative_module_and_package_cycles(self) -> None:
        # 1. Sibling relative module cycle via `from . import b` and `from .a import x`.
        mod_graph, pkg_graph = _build_import_graphs(
            [
                ("simbox.pkg.a", False, ast.parse("from . import b\n")),
                ("simbox.pkg.b", False, ast.parse("from .a import x\n")),
            ]
        )
        assert _find_cycles(mod_graph) == [["simbox.pkg.a", "simbox.pkg.b", "simbox.pkg.a"]]
        assert _find_cycles(pkg_graph) == []

        # 2. Package __init__.py cycle via `from .a import x` and `from . import CONST`.
        init_mod_graph, _ = _build_import_graphs(
            [
                ("simbox.pkg", True, ast.parse("from .a import x\n")),
                ("simbox.pkg.a", False, ast.parse("from . import CONST\n")),
            ]
        )
        assert _find_cycles(init_mod_graph) == [["simbox.pkg", "simbox.pkg.a", "simbox.pkg"]]

        # 3. Cross-package relative DAG cycle via `from ..beta import y` and `from .. import alpha`.
        _, cross_pkg_graph = _build_import_graphs(
            [
                ("simbox.alpha.mod", False, ast.parse("from ..beta import y\n")),
                ("simbox.beta.mod", False, ast.parse("from .. import alpha\n")),
                ("simbox.alpha", True, ast.parse("")),
                ("simbox.beta", True, ast.parse("")),
            ]
        )
        assert _find_cycles(cross_pkg_graph) == [["simbox.alpha", "simbox.beta", "simbox.alpha"]]

        # 4. Root `simbox` (__init__.py) cycle is caught, and `from simbox import get_version`
        # records an edge to `simbox` without fabricating a phantom `simbox.get_version` package.
        root_mod_graph, root_pkg_graph = _build_import_graphs(
            [
                ("simbox", True, ast.parse("from .cli import main\n")),
                ("simbox.cli", True, ast.parse("from simbox import get_version\n")),
                ("simbox.cli.app", False, ast.parse("from simbox import get_version\n")),
            ]
        )
        assert _find_cycles(root_mod_graph) == [["simbox", "simbox.cli", "simbox"]]
        assert _find_cycles(root_pkg_graph) == [["simbox", "simbox.cli", "simbox"]]
        assert root_pkg_graph["simbox.cli"] == {"simbox"}
        assert "simbox.get_version" not in root_pkg_graph["simbox.cli"]

        # 5. Equivalent absolute (`from simbox import vm`) and relative (`from .. import vm`)
        # submodule imports record identical edges (including the base package `simbox`).
        abs_mod_graph, abs_pkg_graph = _build_import_graphs(
            [
                ("simbox", True, ast.parse("from .cli import main\n")),
                ("simbox.cli", True, ast.parse("from simbox import vm\n")),
                ("simbox.vm", False, ast.parse("")),
            ]
        )
        rel_mod_graph, rel_pkg_graph = _build_import_graphs(
            [
                ("simbox", True, ast.parse("from .cli import main\n")),
                ("simbox.cli", True, ast.parse("from .. import vm\n")),
                ("simbox.vm", False, ast.parse("")),
            ]
        )
        assert abs_mod_graph == rel_mod_graph
        assert abs_pkg_graph == rel_pkg_graph
        assert _find_cycles(rel_mod_graph) == [["simbox", "simbox.cli", "simbox"]]
        assert _find_cycles(rel_pkg_graph) == [["simbox", "simbox.cli", "simbox"]]

    def test_py_typed_marker_and_guest_scripts_compat32(self) -> None:
        assert (SRC_ROOT / "py.typed").is_file()

        guest_dir = SRC_ROOT / "guest"
        scripts = sorted(guest_dir.glob("*.sh"))
        expected = {
            "bootstrap-simulator.sh",
            "debloat-macos.sh",
            "install-driver-overlay.sh",
        }
        assert {p.name for p in scripts} >= expected

        bash = shutil.which("bash") or "/bin/bash"
        compat_probe = subprocess.run(
            [bash, "-O", "compat32", "-c", "true"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        syntax_args = (
            [bash, "-O", "compat32", "-n"] if compat_probe.returncode == 0 else [bash, "-n"]
        )
        for script in scripts:
            proc = subprocess.run(
                [*syntax_args, str(script)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            assert proc.returncode == 0, f"{script.name} failed bash syntax check: {proc.stderr}"

    def test_license_and_trademark_boundary_intact(self) -> None:
        assert (REPO_ROOT / "LICENSE").is_file()
        assert (REPO_ROOT / "NOTICE.md").is_file()
        assert (REPO_ROOT / "TRADEMARK.md").is_file()
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        assert project["license"] == "MIT"
        assert set(project["license-files"]) >= {"LICENSE", "NOTICE.md", "TRADEMARK.md"}
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "MIT" in readme and "TRADEMARK.md" in readme

#!/usr/bin/env bash
# Fast local verification runner for focused, changed, failed-only, fast, and full checks.
set -euo pipefail

usage() {
  echo "Usage: $0 [full | quick | fast | changed | failed | tests/test_NAME.py ...]"
  echo "  full (default) runs static checks and the complete suite with coverage."
  echo "  quick          runs static checks and fabric interop and warm-pool tests."
  echo "  fast           runs static checks and the complete suite without coverage."
  echo "  changed        runs static checks plus tests impacted by branch/uncommitted changes."
  echo "                 Set SIMBOX_BASE_REF=<ref> to diff a stacked PR against its base branch."
  echo "  failed         runs static checks plus only previously failed pytest tests (--lf)."
  echo "  Pass test file paths to focus on specific suites without coverage."
}

CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ! -f pyproject.toml || ! -d src/simbox || ! -d tests ]]; then
  echo "Expected a Simbox checkout containing src/simbox and tests." >&2
  exit 2
fi
export PATH="${VIRTUAL_ENV:-$PWD/.venv}/bin:$PATH"

if command -v python >/dev/null 2>&1; then
  PYTHON_BIN=python
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN=python3
else
  echo "Python 3.12+ is required on PATH or inside .venv." >&2
  exit 2
fi

run_bounded() {
  local secs=$1
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "${secs}s" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "${secs}s" "$@"
  else
    "$@"
  fi
}

run_mode="full"
if (( $# == 1 )); then
  case $1 in
    -h|--help) usage; exit 0 ;;
    full) shift ;;
    quick)
      run_mode="focused"
      set -- tests/test_fabric_interop.py tests/test_fabric_warm_pool.py
      ;;
    fast)
      run_mode="fast"
      shift
      ;;
    changed)
      run_mode="changed"
      shift
      ;;
    failed)
      run_mode="failed"
      shift
      ;;
    *)
      run_mode="focused"
      ;;
  esac
elif (( $# > 1 )); then
  run_mode="focused"
fi

if [[ "$run_mode" == "changed" ]]; then
  changed_suites=()
  while IFS= read -r -d '' suite_path; do
    changed_suites+=("$suite_path")
  done < <("$PYTHON_BIN" - <<'PY'
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

root = Path.cwd()
git_env = {**os.environ, "LC_ALL": "C"}
all_tests = sorted(
    p.relative_to(root).as_posix()
    for p in (root / "tests").glob("test_*.py")
    if p.is_file() and not p.is_symlink()
)


def emit(items: list[str]) -> None:
    for item in items:
        sys.stdout.buffer.write(item.encode("utf-8") + b"\0")
    raise SystemExit(0)


def run_git_z(args: list[str]) -> list[str] | None:
    try:
        proc = subprocess.run(
            ["git", *args],
            capture_output=True,
            check=False,
            env=git_env,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return [p.decode("utf-8", errors="surrogateescape") for p in proc.stdout.split(b"\0") if p]


changed: set[str] = set()
git_failed = False

# Include staged, unstaged (including deletions and both sides of renames), and untracked files.
for git_args in (
    ["diff", "--name-only", "--no-renames", "-z", "--diff-filter=ACMRTUXBD", "HEAD"],
    ["ls-files", "--others", "--exclude-standard", "-z"],
):
    out = run_git_z(git_args)
    if out is None:
        git_failed = True
        break
    changed.update(out)

# Also include committed branch changes since the merge-base with SIMBOX_BASE_REF, origin/main, or main.
if not git_failed:
    explicit_base = os.environ.get("SIMBOX_BASE_REF", "").strip()
    candidates = (explicit_base,) if explicit_base else ("origin/main", "main")
    base_ref = None
    for candidate in candidates:
        try:
            mb = subprocess.run(
                ["git", "merge-base", "HEAD", candidate],
                capture_output=True,
                text=True,
                check=False,
                env=git_env,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            git_failed = True
            break
        if mb.returncode == 0 and mb.stdout.strip():
            base_ref = mb.stdout.strip()
            break
    if not git_failed:
        if base_ref is None:
            git_failed = True
        else:
            branch_out = run_git_z(
                [
                    "diff",
                    "--name-only",
                    "--no-renames",
                    "-z",
                    "--diff-filter=ACMRTUXBD",
                    f"{base_ref}..HEAD",
                ]
            )
            if branch_out is None:
                git_failed = True
            else:
                changed.update(branch_out)

# Fail conservatively to the full fast suite if git discovery failed or global
# test/config infrastructure (including shared non-test helpers under tests/) changed.
if git_failed or any(
    f == "pyproject.toml"
    or (f.startswith("tests/") and f not in all_tests and f.endswith(".py"))
    for f in changed
):
    emit(["__ALL__"])

selected: set[str] = set()
module_tokens: set[str] = set()
stem_tokens: set[str] = set()
for rel in sorted(changed):
    if rel in all_tests:
        selected.add(rel)
        continue
    if rel.startswith("src/simbox/guest/"):
        selected.update(
            t
            for t in (
                "tests/test_guest_scripts.py",
                "tests/test_iphone_bridge.py",
                "tests/test_architecture.py",
            )
            if t in all_tests
        )
        continue
    if rel.startswith("src/simbox/") and rel.endswith(".py"):
        mod = rel[len("src/") : -3].replace("/", ".")
        if mod.endswith(".__init__"):
            mod = mod[: -len(".__init__")]
        module_tokens.add(mod)
        parts = mod.split(".")
        if len(parts) >= 2:
            module_tokens.add(".".join(parts[:2]))
            stem_tokens.add(parts[1])
        if len(parts) >= 3:
            stem_tokens.add(f"{parts[1]}_{parts[-1]}")
        continue
    if rel.startswith((".github/", ".do/", "deploy/")) or rel in {
        "Dockerfile",
        ".dockerignore",
        "render.yaml",
    }:
        selected.update(
            t
            for t in all_tests
            if t.startswith(("tests/test_deploy", "tests/test_remote_worker"))
            or t in {"tests/test_docs_contracts.py", "tests/test_architecture.py"}
        )
        continue
    if rel.endswith(".md") or rel.startswith("docs/") or rel == ".coderabbit.yaml":
        if "tests/test_docs_contracts.py" in all_tests:
            selected.add("tests/test_docs_contracts.py")
        continue
    # Conservative fallback for unmapped infrastructure or root config files.
    emit(["__ALL__"])

if module_tokens or stem_tokens:
    # Expand changed src/simbox modules across reverse imports inside src/simbox/
    # so changes to shared helpers (e.g. simbox.ssh.client -> simbox.iphone) select
    # dependent test suites automatically.
    src_root = root / "src" / "simbox"
    src_modules: dict[str, set[str]] = {}
    import_ref_re = re.compile(
        r"^\s*(?:from\s+(simbox(?:\.[A-Za-z0-9_]+)*)\s+import\b|import\s+(simbox(?:\.[A-Za-z0-9_]+)*))",
        re.MULTILINE,
    )
    for py_path in sorted(src_root.rglob("*.py")):
        if not py_path.is_file() or py_path.is_symlink():
            continue
        mod_name = py_path.relative_to(root / "src").with_suffix("").as_posix().replace("/", ".")
        if mod_name.endswith(".__init__"):
            mod_name = mod_name[: -len(".__init__")]
        src_text = py_path.read_text(encoding="utf-8", errors="ignore")
        refs: set[str] = set()
        for m in import_ref_re.finditer(src_text):
            target = m.group(1) or m.group(2)
            if target:
                refs.add(target)
        src_modules[mod_name] = refs

    expanded_mods = set(module_tokens)
    frontier = set(module_tokens)
    while frontier:
        next_frontier: set[str] = set()
        for mod_name, refs in src_modules.items():
            if mod_name in expanded_mods:
                continue
            if refs & frontier:
                expanded_mods.add(mod_name)
                if mod_name not in {"simbox", "simbox.cli", "simbox.cli.app"}:
                    next_frontier.add(mod_name)
                m_parts = mod_name.split(".")
                if len(m_parts) >= 2 and m_parts[1] != "cli":
                    stem_tokens.add(m_parts[1])
                if len(m_parts) >= 3:
                    stem_tokens.add(f"{m_parts[1]}_{m_parts[-1]}")
        frontier = next_frontier
    module_tokens = expanded_mods

    import_pat = (
        re.compile(
            r"\b(?:"
            + "|".join(re.escape(tok) for tok in sorted(module_tokens, key=len, reverse=True))
            + r")\b"
        )
        if module_tokens
        else None
    )
    for test_rel in all_tests:
        if test_rel in selected:
            continue
        stem = Path(test_rel).stem
        if any(stem == f"test_{tok}" or stem.startswith(f"test_{tok}_") for tok in stem_tokens):
            selected.add(test_rel)
            continue
        if import_pat is not None:
            text = (root / test_rel).read_text(encoding="utf-8", errors="ignore")
            if import_pat.search(text):
                selected.add(test_rel)

if not selected:
    for fallback in ("tests/test_architecture.py", "tests/test_docs_contracts.py"):
        if fallback in all_tests:
            selected.add(fallback)

emit(sorted(selected))
PY
)
  if (( ${#changed_suites[@]} == 0 )); then
    run_mode="fast"
  elif (( ${#changed_suites[@]} == 1 )) && [[ "${changed_suites[0]}" == "__ALL__" ]]; then
    run_mode="fast"
  else
    run_mode="focused"
    set -- "${changed_suites[@]}"
  fi
fi

failed_nodeids=()
failed_status=""
failed_error=""
if [[ "$run_mode" == "failed" ]]; then
  while IFS= read -r -d '' entry; do
    if [[ -z "$failed_status" ]]; then
      failed_status="$entry"
    elif [[ "$failed_status" == "ERROR" ]]; then
      failed_error="$entry"
    else
      failed_nodeids+=("$entry")
    fi
  done < <("$PYTHON_BIN" - <<'PY'
import json
import os
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path

root = Path.cwd().resolve()
tests_root = (root / "tests").resolve()
cached_nodes: set[str] = set()
valid_files: set[str] = set()


def emit_error(msg: str) -> None:
    sys.stdout.buffer.write(b"ERROR\0" + msg.encode("utf-8", errors="replace") + b"\0")
    raise SystemExit(0)


def resolve_cache_dir() -> Path:
    cache_dir_val = ".pytest_cache"
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            cfg = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            ini_opts = cfg.get("tool", {}).get("pytest", {}).get("ini_options", {})
            if isinstance(ini_opts, dict) and isinstance(ini_opts.get("cache_dir"), str):
                cache_dir_val = ini_opts["cache_dir"]
        except (OSError, ValueError) as exc:
            emit_error(f"Failed to parse pyproject.toml while resolving pytest cache_dir: {exc}")

    raw_addopts = os.environ.get("PYTEST_ADDOPTS", "")
    if raw_addopts.strip():
        try:
            tokens = shlex.split(raw_addopts)
        except ValueError as exc:
            emit_error(f"Failed to parse PYTEST_ADDOPTS: {exc}")
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok == "-p" and i + 1 < len(tokens) and tokens[i + 1] == "no:cacheprovider":
                emit_error("PYTEST_ADDOPTS disables cacheprovider; cannot resolve failed tests.")
            if tok == "-pno:cacheprovider":
                emit_error("PYTEST_ADDOPTS disables cacheprovider; cannot resolve failed tests.")
            override = None
            if tok in ("-o", "--override-ini") and i + 1 < len(tokens):
                override = tokens[i + 1]
                i += 1
            elif tok.startswith("-o") and len(tok) > 2:
                override = tok[2:]
            elif tok.startswith("--override-ini="):
                override = tok[len("--override-ini=") :]
            if override is not None:
                key, sep, val = override.partition("=")
                if sep and key.strip() == "cache_dir":
                    cache_dir_val = val.strip()
            i += 1

    cache_path = Path(cache_dir_val).expanduser()
    if not cache_path.is_absolute():
        cache_path = root / cache_path
    return cache_path


cache = resolve_cache_dir() / "v/cache/lastfailed"


if cache.is_file():
    try:
        data = json.loads(cache.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        emit_error(f"Failed to read pytest failure cache: {exc}")
    if isinstance(data, dict):
        for nodeid in data:
            if not isinstance(nodeid, str):
                continue
            rel = nodeid.split("::", 1)[0]
            candidate = root / rel
            if (
                rel.startswith("tests/")
                and candidate.is_file()
                and not candidate.is_symlink()
                and candidate.resolve().is_relative_to(tests_root)
            ):
                valid_files.add(rel)
                cached_nodes.add(nodeid)

matched: list[str] = []
if valid_files:
    collect_py = (
        "import json, sys, pytest\n"
        "collected = []\n"
        "class _Collector:\n"
        "    def pytest_collection_modifyitems(self, items):\n"
        "        collected.extend(item.nodeid for item in items)\n"
        "rc = pytest.main(\n"
        "    ['--collect-only', '-p', 'no:xdist', '-o', 'addopts=', '--', *sys.argv[1:]],\n"
        "    plugins=[_Collector()],\n"
        ")\n"
        "sys.stdout.write('\\n__SIMBOX_NODEIDS__=' + json.dumps(collected) + '\\n')\n"
        "raise SystemExit(int(rc))\n"
    )
    clean_env = {**os.environ, "PYTEST_ADDOPTS": ""}
    try:
        proc = subprocess.run(
            [sys.executable, "-c", collect_py, *sorted(valid_files)],
            capture_output=True,
            text=True,
            check=False,
            env=clean_env,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        emit_error(f"Pytest collection failed while resolving cached failures: {exc}")
    if proc.returncode not in (0, 5):
        detail = (proc.stderr or proc.stdout or "").strip()
        emit_error(f"Pytest collection exited {proc.returncode} while resolving cached failures:\n{detail}")
    marker = "__SIMBOX_NODEIDS__="
    collected_nodes: list[str] | None = None
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith(marker):
            try:
                parsed = json.loads(line[len(marker) :])
                if isinstance(parsed, list):
                    collected_nodes = [x for x in parsed if isinstance(x, str)]
            except ValueError:
                pass
            break
    if collected_nodes is None:
        emit_error("Pytest collection produced unexpected output while resolving cached failures.")
    for item in collected_nodes:
        # Match exact nodeid or class/file-level cached failure prefix.
        if item in cached_nodes or any(
            item.startswith(prefix + "::") for prefix in cached_nodes
        ):
            matched.append(item)

sys.stdout.buffer.write(b"OK\0")
for nodeid in matched:
    sys.stdout.buffer.write(nodeid.encode("utf-8") + b"\0")
PY
)
  if [[ "$failed_status" != "OK" ]]; then
    echo "${failed_error:-Failed to resolve cached pytest failures.}" >&2
    exit 2
  fi
fi

use_xdist=1
skip_pytest=0
if [[ "$run_mode" == "full" ]]; then
  echo "Running all tests with coverage."
  mkdir -p .pytest_cache
  export COVERAGE_FILE="$PWD/.pytest_cache/.coverage"
  set -- -v --cov=simbox --cov-report=term-missing
elif [[ "$run_mode" == "fast" ]]; then
  echo "Running all tests without coverage."
  set -- -q
elif [[ "$run_mode" == "failed" ]]; then
  if (( ${#failed_nodeids[@]} == 0 )); then
    echo "No cached pytest failures match current tests; running static checks only."
    skip_pytest=1
  else
    echo "Re-running ${#failed_nodeids[@]} previously failed pytest item(s) without coverage."
    if (( ${#failed_nodeids[@]} <= 4 )); then
      use_xdist=0
    fi
    set -- -q -- "${failed_nodeids[@]}"
  fi
else
  for suite in "$@"; do
    if [[ ! $suite =~ ^tests/test_[a-zA-Z0-9_]+\.py$ || ! -f $suite || -L $suite ]]; then
      echo "Expected a test file in tests/, got $suite" >&2
      usage >&2
      exit 2
    fi
  done
  # Skip xdist worker startup overhead for 1-2 small focused test files.
  if (( $# <= 2 )); then
    use_xdist=0
    for suite in "$@"; do
      case "$suite" in
        tests/test_iphone_bridge.py|tests/test_guest_scripts.py|tests/test_fabric_driver_android.py|tests/test_fabric_driver_tart.py|tests/test_fabric_warm_pool.py)
          use_xdist=1
          ;;
      esac
    done
  fi
  echo "Running focused tests without coverage: $*"
  set -- -q -- "$@"
fi

# Run independent static checks in parallel with reliable exit-code propagation.
static_pids=()
run_bounded 60 "$PYTHON_BIN" scripts/check-invariants.py </dev/null &
static_pids+=($!)
run_bounded 60 ruff check . </dev/null &
static_pids+=($!)
run_bounded 60 ruff format --check . </dev/null &
static_pids+=($!)
(
  run_bounded 60 shellcheck scripts/check-local.sh src/simbox/guest/*.sh .github/scripts/deploy-smoke.sh
  bash -n scripts/check-local.sh
  if bash -O compat32 -n /dev/null 2>/dev/null; then
    for f in src/simbox/guest/*.sh; do bash -O compat32 -n "$f" || exit 1; done
  else
    for f in src/simbox/guest/*.sh; do bash -n "$f" || exit 1; done
  fi
) </dev/null &
static_pids+=($!)
run_bounded 180 mypy src/simbox </dev/null &
static_pids+=($!)

static_rc=0
for pid in "${static_pids[@]}"; do
  if ! wait "$pid"; then
    static_rc=1
  fi
done
if (( static_rc != 0 )); then
  exit "$static_rc"
fi

if (( skip_pytest == 1 )); then
  exit 0
fi

# Keep large hosts from paying for dozens of imports and coverage databases.
# timeout runs pytest in a separate process group. Reading the terminal there
# would suspend the test run with SIGTTIN, so give this batch job closed input.
if (( use_xdist == 1 )); then
  run_bounded 600 "$PYTHON_BIN" -m pytest -n auto --maxprocesses=8 --dist=worksteal -rs --tb=short "$@" </dev/null
else
  run_bounded 600 "$PYTHON_BIN" -m pytest -rs --tb=short "$@" </dev/null
fi

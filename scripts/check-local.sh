#!/usr/bin/env bash
# Run the same static checks for focused feedback and full verification.
set -euo pipefail

usage() {
  echo "Usage: $0 [full | quick | tests/test_NAME.py ...]"
  echo "  full (default) runs the complete suite with coverage."
  echo "  quick runs the fabric interop and warm-pool tests without coverage."
  echo "  Pass test files to focus on other changes without coverage."
}

CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ! -f pyproject.toml || ! -d src/simbox || ! -d tests ]]; then
  echo "Expected a Simbox checkout containing src/simbox and tests." >&2
  exit 2
fi
export PATH="${VIRTUAL_ENV:-$PWD/.venv}/bin:$PATH"

if (( $# == 1 )); then
  case $1 in
    -h|--help) usage; exit 0 ;;
    full) shift ;;
    quick) set -- tests/test_fabric_interop.py tests/test_fabric_warm_pool.py ;;
  esac
fi

if (( $# == 0 )); then
  echo "Running all tests with coverage."
  mkdir -p .pytest_cache
  export COVERAGE_FILE="$PWD/.pytest_cache/.coverage"
  set -- -v --cov=simbox --cov-report=term-missing
else
  for suite in "$@"; do
    if [[ ! $suite =~ ^tests/test_[a-zA-Z0-9_]+\.py$ || ! -f $suite || -L $suite ]]; then
      echo "Expected a test file in tests/, got $suite" >&2
      usage >&2
      exit 2
    fi
  done
  echo "Running focused tests without coverage: $*"
  set -- -q -- "$@"
fi

timeout 60s ruff check .
timeout 60s ruff format --check .
timeout 60s shellcheck scripts/check-local.sh src/simbox/guest/*.sh
bash -n scripts/check-local.sh
for f in src/simbox/guest/*.sh; do bash -O compat32 -n "$f"; done
timeout 180s mypy src/simbox

# Keep large hosts from paying for dozens of imports and coverage databases.
# timeout runs pytest in a separate process group. Reading the terminal there
# would suspend the test run with SIGTTIN, so give this batch job closed input.
timeout 600s python -m pytest -n auto --maxprocesses=8 --dist=worksteal -rs --tb=short "$@" </dev/null

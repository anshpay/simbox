#!/usr/bin/env bash
# Test the installed programs outside the source tree on each native runner.
set -euo pipefail

target=${1:?Rust target required}
host=$(rustc -vV | awk '/^host:/ {print $2}')
# Static musl builds run on the glibc host of the same architecture.
[[ "${host/%-musl/-gnu}" == "${target/%-musl/-gnu}" ]]
if [[ "$target" == *-musl ]]; then export TARGET_CC=musl-gcc; fi
version=$(python -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
python_version=$(python -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')
root=$PWD
out="$root/target/native"
mkdir -p "$out"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
compat=false
if python -c 'import tomllib, sys; sys.exit("python-compat" not in tomllib.load(open("crates/simbox-cli/Cargo.toml", "rb")).get("features", {}))'; then
  compat=true
fi
# During bootstrap only the Python version stays at 0.1.x.
if [[ "$python_version" != 0.1.* ]]; then
  test "$python_version" = "$version"
  test "$compat" = true
fi

cargo build --release --locked -p simbox-cli --bin simbox --target "$target"
cp "target/$target/release/simbox" "$out/simbox-$target"
cp -R Cargo.toml Cargo.lock crates src README.md LICENSE NOTICE.md TRADEMARK.md "$stage/"
# Keep Python metadata and extras identical. Maturin supplies the console script.
python - "$stage" "$version" <<'PYTHON'
import sys
import tomllib
from pathlib import Path

import tomli_w

project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
del project["scripts"]["simbox"]
if not project["scripts"]:
    del project["scripts"]
project["version"] = sys.argv[2]
config = tomllib.loads(Path(".github/packaging/pyproject.toml").read_text())
config["project"] = project
(Path(sys.argv[1]) / "pyproject.toml").write_text(tomli_w.dumps(config))
PYTHON
(
  cd "$stage"
  if [[ "$compat" == true ]]; then
    set -- --no-default-features --features python-compat
  else
    set --
  fi
  # A static executable has no libc floor, so one wheel serves glibc and musl hosts.
  if [[ "$target" == *-musl ]]; then set -- "$@" --compatibility manylinux2014 musllinux_1_1; fi
  maturin build --release --locked --target "$target" --out "$out" "$@"
)
python -m venv "$stage/venv"
bin="$stage/venv/bin"
mkdir "$stage/empty"
cd "$stage/empty"
export HOME="$stage/empty" SIMBOX_HOME="$stage/empty/state"

check_legacy() {
  test "$("$bin/simbox" --version)" = "simbox $1"
  "$bin/simbox" --help >/dev/null
  "$bin/simbox" acceptance --help >/dev/null
  "$bin/simbox" completion bash | bash -n
}
if [[ "$compat" == true ]]; then
  echo 'simbox==0.1.7 --hash=sha256:a2459bd484bbc263681313fa55b44ce4b4a06e48c12aefcdd8aff5d7791379d9' > baseline.txt
  "$bin/python" -m pip download --no-deps --only-binary=:all: --require-hashes -r baseline.txt
  "$bin/python" -m pip install --no-index --no-deps simbox-0.1.7-*.whl
  check_legacy 0.1.7
fi
"$bin/python" -m pip install --no-index --no-deps "$out"/*.whl
for exe in "$out/simbox-$target" "$bin/simbox"; do
  if [[ "$target" == *-musl ]]; then
    dynamic=$(readelf -d "$exe")
    [[ "$dynamic" != *NEEDED* ]]
  fi
  test "$("$exe" --version)" = "simbox $version"
  "$exe" --help | grep -i simbox
done
"$bin/python" -I -m simbox acceptance --help >/dev/null
"$bin/python" -I -m simbox completion bash | bash -n
if [[ "$compat" == true ]]; then
  check_legacy "$version"
  "$bin/simbox" --help | grep -F 'Native verification'
  "$bin/simbox" driver probe --help >/dev/null
  "$bin/simbox" help dev pod | grep -F 'simbox dev pod'
  if "$bin/simbox" help dev pod install 2>help-error; then exit 1; fi
  grep -F 'unknown help topic' help-error
  "$bin/simbox" help status | grep -F 'simbox status'
  "$bin/simbox" help --help | grep -F 'recover-staging'
  "$bin/simbox" --help | grep -F '2 for usage or execution errors'
  "$bin/simbox" verify --help | grep -F -- '--world'
  for verb in snap fork recover-staging chaos diff equiv verify bisect shrink init-spec mcp driver play; do
    "$bin/simbox" "$verb" --help >/dev/null
  done
  for exe in "$out/simbox-$target" "$bin/simbox"; do
    (
      work=$(mktemp -d "$stage/e2e.XXXXXX")
      cd "$work"
      export HOME="$work" SIMBOX_HOME="$work/state"
      bash "$root/crates/simbox-cli/tests/release-e2e.sh" "$exe"
    )
  done
  "$bin/python" -m pip install --no-index --no-deps simbox-0.1.7-*.whl
  check_legacy 0.1.7
fi

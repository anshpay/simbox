#!/usr/bin/env bash
# Run outside the checkout with a new tool environment on each native runner.
set -euo pipefail
root=$PWD
dist=$(cd "${1:?distribution directory required}" && pwd)
version=$(python -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')
mode=${2:?expected local or pypi}
case $mode in
  local) set -- --no-index --find-links "$dist" ;;
  pypi)
    test "v$version" = "$GITHUB_REF_NAME"
    set -- --default-index https://pypi.org/simple
    ;;
  *) exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
export UV_TOOL_DIR="$PWD/tools" UV_TOOL_BIN_DIR="$PWD/bin" SIMBOX_HOME="$PWD/state"
python_bin=$(command -v python)
if [[ "$mode" == "local" ]]; then
  uv tool install --no-config --no-cache --no-build --python "$python_bin" "$@" "simbox==$version"
else
  # PyPI Simple index CDN edges can briefly lag behind the JSON API.
  # Retry bounded transient resolution/network failures without masking hard errors.
  install_log="$work/uv-install.log"
  attempt=1
  max_attempts=6
  while :; do
    status=0
    uv tool install --no-config --no-cache --no-build --refresh-package simbox \
      --python "$python_bin" "$@" "simbox==$version" 2>"$install_log" || status=$?
    cat "$install_log" >&2
    if (( status == 0 )); then
      break
    fi
    if (( attempt >= max_attempts )); then
      echo "uv tool install failed after $max_attempts attempts" >&2
      exit "$status"
    fi
    if ! grep -Eiq \
      'no version of simbox|no solution found|failed to fetch|failed to download|http status (404|5[0-9][0-9])|timed out|connection|temporarily unavailable' \
      "$install_log"; then
      echo "uv tool install failed with non-transient error; not retrying" >&2
      exit "$status"
    fi
    rm -rf "$UV_TOOL_DIR" "$UV_TOOL_BIN_DIR"
    echo "Retrying PyPI install (attempt $((attempt + 1))/$max_attempts) in 10s..." >&2
    sleep 10
    attempt=$((attempt + 1))
  done
fi
exe="$UV_TOOL_BIN_DIR/simbox"

# The universal wheel also provides a simbox command. Require the executable
# from the platform wheel that passed the native build and smoke tests.
arch=$(uname -m)
case "$(uname -s)-$arch" in
  Linux-x86_64|Linux-aarch64) platform=manylinux ;;
  Darwin-arm64|Darwin-x86_64) platform=macosx ;;
  *) exit 2 ;;
esac
shopt -s nullglob
matched=
# x86-64 Linux has a glibc and a static wheel. uv picks one from the host's glibc version.
for wheel in "$dist/simbox-$version-py3-none-$platform"*_"$arch.whl"; do
  if unzip -p "$wheel" "simbox-$version.data/scripts/simbox" | cmp -s - "$exe"; then
    matched=$wheel
    break
  fi
done
test -n "$matched"
echo "Verified ${matched##*/}"
test "$("$exe" --version)" = "simbox $version"
"$exe" acceptance --help >/dev/null
"$exe" verify --spec simbox.toml --help >/dev/null
"$exe" completion bash | bash -n
bash "$root/crates/simbox-cli/tests/release-e2e.sh" "$exe"

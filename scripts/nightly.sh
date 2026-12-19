#!/usr/bin/env bash
# Build from committed files only. This command never publishes.
set -euo pipefail
export LC_ALL=C
sha=${1:-}
[[ $# == 1 && $sha =~ ^[0-9a-f]{40}$ && $sha == "$(git rev-parse HEAD)" ]] ||
  { echo 'Expected the full reviewed HEAD SHA' >&2; exit 2; }

root=${SIMBOX_HOME:-$HOME/.local/share/simbox}/nightly
mkdir -p -- "$root"
work=$(mktemp -d "$root/.stage.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/src" "$work/out"
git archive "$sha" | tar -x -C "$work/src"
SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$sha")
export SOURCE_DATE_EPOCH
version=$(python - "$work/src/pyproject.toml" "$sha" <<'PY'
import os, pathlib, sys, tomllib

path = pathlib.Path(sys.argv[1])
text = path.read_text()
base = tomllib.loads(text)["project"]["version"]
major, minor, patch = map(int, base.split("."))
version = f"{major}.{minor}.{patch + 1}.dev{os.environ['SOURCE_DATE_EPOCH']}+g{sys.argv[2]}"
line = f'version = "{base}"'
if text.splitlines().count(line) != 1:
    raise SystemExit("Expected one static project version")
path.write_text(text.replace(line, f'version = "{version}"', 1))
print(version)
PY
)
python -m build --no-isolation --wheel -o "$work/out" "$work/src" >&2
wheel="simbox-$version-py3-none-any.whl"
(
  cd "$work/out"
  sha256sum "$wheel" > SHA256SUMS
  python -m venv ../check
  ../check/bin/python -m pip install --no-index --no-deps "./$wheel" >&2
  [[ $(../check/bin/simbox --version) == "simbox $version" ]]
  cat > NOTES.md <<NOTES
Experimental testing build $version from $sha. Back up state before use.
New archive formats may be unreadable by older builds. Downgrading the CLI
does not revert data. Keep a separate SIMBOX_HOME for each trial.

Download both assets into an empty directory. With Python 3.12+ run

    sha256sum -c SHA256SUMS &&
    python -m venv trial &&
    trial/bin/python -m pip install --no-index --no-deps ./$wheel &&
    trial/bin/simbox --version

To roll back, return to your previous environment and state backup, or
repeat these steps with the previous nightly's assets in a fresh directory.
NOTES
)
dest=$root/nightly-$sha
if ! mv -T --no-clobber "$work/out" "$dest"; then exit 1; fi
if [[ -d $work/out ]]; then
  diff -qr -- "$work/out" "$dest" >&2
fi
printf '%s\n' "$dest"

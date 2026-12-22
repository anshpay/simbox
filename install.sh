#!/bin/sh
# Install the native engine as simbox-v2, beside any uv-installed simbox:
#   curl -fsSL https://raw.githubusercontent.com/anshpay/simbox/main/install.sh | sh
# SIMBOX_VERSION (default: latest), SIMBOX_INSTALL_DIR (default: ~/.local/bin) and
# SIMBOX_BASE_URL (default: the GitHub release) override the defaults.
set -eu

die() {
  echo "simbox install: $*" >&2
  exit 1
}

fetch() {
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --max-time 300 -o "$2" -- "$1"
}

main() {
  command -v curl >/dev/null 2>&1 || die "curl is required"
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64 | Linux-amd64) target=x86_64-unknown-linux-musl ;;
    Linux-aarch64 | Linux-arm64) target=aarch64-unknown-linux-musl ;;
    Darwin-arm64) target=aarch64-apple-darwin ;;
    Darwin-x86_64) target=x86_64-apple-darwin ;;
    *) die "no native build for $(uname -s) $(uname -m)" ;;
  esac

  version=${SIMBOX_VERSION:-latest}
  version=${version#v}
  case "$version" in
    latest) path=latest/download ;;
    "" | *[!0-9A-Za-z.-]* | [!0-9]*) die "invalid SIMBOX_VERSION: $version" ;;
    *) path=download/v$version ;;
  esac
  base=${SIMBOX_BASE_URL:-https://github.com/anshpay/simbox/releases/$path}
  case "$base" in https://*) ;; *) die "SIMBOX_BASE_URL must use https" ;; esac

  dir=${SIMBOX_INSTALL_DIR:-${HOME:?set HOME or SIMBOX_INSTALL_DIR}/.local/bin}
  mkdir -p "$dir"
  [ ! -d "$dir/simbox-v2" ] || die "destination is a directory"
  # Stage in the destination so that the final rename is atomic.
  tmp=$(mktemp -d "$dir/.simbox.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM

  file=simbox-$target
  fetch "$base/SHA256SUMS.txt" "$tmp/SHA256SUMS.txt" || die "cannot download $base/SHA256SUMS.txt"
  want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/SHA256SUMS.txt")
  [ "${#want}" -eq 64 ] || die "release $version has no checksum for $file"
  fetch "$base/$file" "$tmp/$file" || die "cannot download $base/$file"
  if command -v sha256sum >/dev/null 2>&1; then
    got=$(sha256sum "$tmp/$file")
  else
    got=$(shasum -a 256 "$tmp/$file")
  fi
  [ "${got%% *}" = "$want" ] || die "SHA-256 mismatch for $file"

  chmod 755 "$tmp/$file"
  installed_version=$("$tmp/$file" --version) || die "$file does not run on this host"
  mv -f "$tmp/$file" "$dir/simbox-v2"
  echo "Installed $installed_version to $dir/simbox-v2"
  case ":$PATH:" in *":$dir:"*) ;; *) echo "Add $dir to PATH" ;; esac
}

main

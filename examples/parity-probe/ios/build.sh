#!/usr/bin/env bash
# Build an unsigned app on Linux using Swift and an installed Darwin SDK bundle.
set -euo pipefail
umask 077
export LC_ALL=C
bundle=${DARWIN_SDK:-"$HOME/.config/swiftpm/swift-sdks/darwin.artifactbundle"}
root="${SIMBOX_HOME:-"$HOME/.local/share/simbox"}/parity-probe"
# A relative path means the folder this was started from, so settle both before leaving it.
[[ "$bundle" == /* ]] || bundle="$PWD/$bundle"
[[ "$root" == /* ]] || root="$PWD/$root"
cd -- "$(dirname -- "$0")"
case ${1:-} in
  phone) platform=iPhoneOS; target=arm64-apple-ios17.0 ;;
  # x86Sim runs the arm64 simulator system, on Intel and AMD computers too.
  simulator) platform=iPhoneSimulator; target=arm64-apple-ios17.0-simulator ;;
  *) echo "Usage: $0 phone|simulator" >&2; exit 1 ;;
esac
sdk="$bundle/Developer/Platforms/$platform.platform/Developer/SDKs/$platform.sdk"
resources="$bundle/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift"
linker="$bundle/toolset/bin/ld64.lld"
if ! command -v swiftc >/dev/null; then
  echo "Put the Swift toolchain's bin directory on PATH." >&2
  exit 1
fi
if [[ ! -d "$sdk" || ! -d "$resources" || ! -x "$linker" ]]; then
  echo "Set DARWIN_SDK to the installed darwin.artifactbundle with $platform and ld64.lld." >&2
  exit 1
fi
for command in sha256sum timeout; do
  if ! command -v "$command" >/dev/null; then
    echo "Install $command first." >&2
    exit 1
  fi
done

mkdir -p "$root"
work=$(mktemp -d "$root/$platform.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work/tmp"
mkdir "$TMPDIR"
app="$work/ParityProbe.app"
mkdir "$app"
sed "s/PLATFORM/$platform/" Info.plist >"$app/Info.plist"
sha256sum -- Info.plist Probe.swift Recording.swift build.sh | sha256sum | cut -d' ' -f1 >"$app/build.txt"
timeout 240 swiftc -j 1 -whole-module-optimization -num-threads 1 -parse-as-library \
  -target "$target" -sdk "$sdk" -resource-dir "$resources" -module-cache-path "$TMPDIR/modules" \
  -use-ld=lld -Xclang-linker "--ld-path=$linker" -Xlinker --threads=1 \
  Probe.swift Recording.swift -o "$app/ParityProbe"
rm -rf -- "$TMPDIR"
trap - EXIT
printf '%s\n' "$app"

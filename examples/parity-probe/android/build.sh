#!/usr/bin/env bash
# Builds the Android parity app without Gradle and signs it with one lasting local test key.
set -euo pipefail
umask 077
export LC_ALL=C
sdk=${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK folder}
root="${SIMBOX_HOME:-"$HOME/.local/share/simbox"}/parity-probe"
# A relative path means the folder this was started from, so settle both before leaving it.
[[ "$sdk" == /* ]] || sdk="$PWD/$sdk"
[[ "$root" == /* ]] || root="$PWD/$root"
cd -- "$(dirname -- "$0")"
tools="$sdk/build-tools/35.0.0"
jar="$sdk/platforms/android-35/android.jar"
key="$root/debug.p12"
sources=(AndroidManifest.xml Probe.java Recording.java build.sh)

for file in "$jar" "$tools"/{aapt2,apksigner,core-lambda-stubs.jar,d8,zipalign}; do
  if [[ ! -f "$file" ]]; then
    echo "Missing from the Android SDK: $file" >&2
    echo "Install platforms;android-35 and build-tools;35.0.0 first." >&2
    exit 1
  fi
done
for command in javac keytool zip sha256sum timeout; do
  if ! command -v "$command" >/dev/null; then
    echo "Install $command first." >&2
    exit 1
  fi
done

mkdir -p "$root"
work=$(mktemp -d "$root/build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work"
mkdir "$work/assets" "$work/classes"

# A test key only, so its password is not a secret. Keeping the key lets a rebuilt app
# install over the old one. ln never replaces a key that another build has just made.
export PARITY_KEY_PASS=simbox-parity
if [[ ! -e "$key" && ! -L "$key" ]]; then
  timeout 30 keytool -genkeypair -alias parity -keyalg RSA -keysize 2048 -validity 10000 \
    -dname CN=SimboxParityTest -storetype PKCS12 -keystore "$work/debug.p12" \
    -storepass:env PARITY_KEY_PASS
  ln -- "$work/debug.p12" "$key" 2>/dev/null || [[ -f "$key" ]]
fi
if [[ -L "$key" || ! -f "$key" || ! -O "$key" ]]; then
  echo "The test key is not a normal file that you own: $key" >&2
  exit 1
fi

# The same source files always give the same build id, so two devices can be shown to have
# run the same app.
sha256sum -- "${sources[@]}" | sha256sum | cut -d' ' -f1 >"$work/assets/build.txt"

# Checked against Android's own library, so a call that Android lacks fails here.
timeout 60 javac -encoding UTF-8 -source 8 -target 8 -Xlint:-options \
  -bootclasspath "$tools/core-lambda-stubs.jar:$jar" \
  -d "$work/classes" Probe.java Recording.java
timeout 60 "$tools/d8" --min-api 26 --lib "$jar" --output "$work" \
  "$work"/classes/org/example/simboxparity/*.class
# --debug-mode lets adb read this app's own files, which is how the recording is fetched.
timeout 30 "$tools/aapt2" link --debug-mode -I "$jar" --manifest AndroidManifest.xml \
  -A "$work/assets" -o "$work/app.zip"
timeout 10 zip -qj "$work/app.zip" "$work/classes.dex"
timeout 10 "$tools/zipalign" -f 4 "$work/app.zip" "$work/aligned.apk"
timeout 30 "$tools/apksigner" sign --ks "$key" --ks-pass env:PARITY_KEY_PASS \
  --out "$work/ParityProbe.apk" "$work/aligned.apk"
timeout 30 "$tools/apksigner" verify "$work/ParityProbe.apk"
mv -f -- "$work/ParityProbe.apk" "$root/ParityProbe.apk"
printf '%s\n' "$root/ParityProbe.apk"

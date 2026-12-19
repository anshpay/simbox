#!/usr/bin/env bash
# Local debug APK only. The disposable key is never reused for distribution.
set -euo pipefail
umask 077
export LC_ALL=C
cd -- "$(dirname -- "$0")"
fixture=false
isolated=false
for arg in "$@"; do
  case "$arg" in
    --fixture) fixture=true ;;
    --isolated) isolated=true ;;
    *) printf 'Usage: %s [--fixture] [--isolated]\n' "$0" >&2; exit 2 ;;
  esac
done
sdk=${ANDROID_HOME:?Set ANDROID_HOME to the local Android SDK}
tools="$sdk/build-tools/35.0.0"
jar="$sdk/platforms/android-35/android.jar"
root=${SIMBOX_HOME:-"$HOME/.local/share/simbox"}
mkdir -p "$root"
work=$(mktemp -d "$root/probe.XXXXXXXX")
mkdir "$work/assets" "$work/classes"
export TMPDIR="$work"
trap 'rm -f "$work/debug.p12"' EXIT
if "$fixture"; then
  printf '%040d' 0 > "$work/assets/revision"
else
  timeout 10 git ls-files --error-unmatch -- Probe.java AndroidManifest.xml build.sh >/dev/null
  timeout 10 git diff --quiet HEAD -- .
  revision=$(timeout 10 git rev-parse --verify HEAD)
  printf '%s' "$revision" > "$work/assets/revision"
fi
timeout 60 javac -encoding UTF-8 --release 8 -classpath "$jar" -d "$work/classes" Probe.java
timeout 60 "$tools/d8" --min-api 26 --lib "$jar" --output "$work" "$work"/classes/org/example/simboxprobe/*.class
package=org.example.simboxprobe
rename=()
if "$isolated"; then
  suffix=$(timeout 5 openssl rand -hex 12)
  package+=".p$suffix"
  rename=(--rename-manifest-package "$package")
fi
timeout 30 "$tools/aapt2" link "${rename[@]}" -I "$jar" --manifest AndroidManifest.xml -A "$work/assets" -o "$work/app.zip"
timeout 10 zip -qj "$work/app.zip" "$work/classes.dex"
timeout 10 "$tools/zipalign" -f 4 "$work/app.zip" "$work/aligned.apk"
if ! "$isolated"; then
  printf '%s\n' 'Use a fresh test AVD for this APK. Each build uses a new signing key.' >&2
fi
pass=$(timeout 5 openssl rand -hex 24)
export pass
timeout 30 keytool -genkeypair -alias probe -keyalg RSA -keysize 2048 -validity 30 \
  -dname CN=SimboxProbe -storetype PKCS12 -keystore "$work/debug.p12" -storepass:env pass
timeout 30 "$tools/apksigner" sign --ks "$work/debug.p12" --ks-pass env:pass \
  --out "$work/SimboxProbe.apk" "$work/aligned.apk"
unset pass
timeout 30 "$tools/apksigner" verify "$work/SimboxProbe.apk"
badging=$(timeout 30 "$tools/aapt2" dump badging "$work/SimboxProbe.apk")
if ! grep -Fq "package: name='$package'" <<<"$badging" ||
   ! grep -Fq "launchable-activity: name='org.example.simboxprobe.Probe'" <<<"$badging"; then
  echo 'Unexpected probe package or launcher activity' >&2
  exit 1
fi
printf 'Package: %s\n' "$package" >&2
printf '%s\n' "$work/SimboxProbe.apk"

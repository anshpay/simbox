#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C
cd -- "$(dirname -- "$0")"
variant=${1:-fixed}
case "$variant" in
  old) version_code=100; version_name=1.0.0 ;;
  stable) version_code=200; version_name=1.1.0 ;;
  broken) version_code=300; version_name=1.2.0 ;;
  fixed) version_code=400; version_name=1.3.0 ;;
  *) echo "variant must be old, stable, broken, or fixed" >&2; exit 2;;
esac
rename=()
suffix=${SIMBOX_EXPENSES_SUFFIX:-}
manifest=AndroidManifest.xml
output_dir=offline-expenses
if (( $# > 1 )); then
  if [[ $# != 2 || $2 != --handoff-debug || -z $1 ]]; then
    echo "usage: build.sh VARIANT [--handoff-debug]" >&2
    exit 2
  fi
  if [[ -n "$suffix" ]]; then
    echo "unset SIMBOX_EXPENSES_SUFFIX for the fixed handoff package" >&2
    exit 2
  fi
  manifest=handoff/AndroidManifest.xml
  output_dir=offline-expenses-handoff-debug
  suffix=cw1219
fi
if [[ -n "$suffix" ]]; then
  [[ "$suffix" =~ ^[a-z][a-z0-9_]{0,31}$ ]] || { echo "invalid SIMBOX_EXPENSES_SUFFIX" >&2; exit 2; }
  rename=(--rename-manifest-package "org.simbox.offlineexpenses.$suffix")
fi
sdk=${ANDROID_HOME:?Set ANDROID_HOME}
tools="$sdk/build-tools/35.0.0"; jar="$sdk/platforms/android-35/android.jar"
for tool in javac keytool zip; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }; done
home=${SIMBOX_HOME:-"$HOME/.local/share/simbox"}; out="$home/$output_dir"; mkdir -p "$out/signing"
work=$(mktemp -d "$out/build.XXXXXX"); trap 'rm -rf "$work"' EXIT; mkdir -p "$work/classes" "$work/assets" "$work/res/xml"; cp -R res/xml/. "$work/res/xml"
printf '%s\n' "variant=$variant" "pending=coffee,4.50,EUR" "pending=lunch,12.00,EUR" > "$work/assets/fixture.txt"
javac -encoding UTF-8 --release 8 -classpath "$jar" -d "$work/classes" Expenses.java ExpenseState.java v2/ExpenseClient.java
"$tools/d8" --min-api 26 --lib "$jar" --output "$work" "$work"/classes/org/simbox/offlineexpenses/*.class
"$tools/aapt2" compile --dir "$work/res" -o "$work/res.zip"
"$tools/aapt2" link "${rename[@]}" --version-code "$version_code" --version-name "$version_name" -I "$jar" -R "$work/res.zip" --manifest "$manifest" -A "$work/assets" -o "$work/app.zip"
(cd "$work" && zip -q app.zip classes.dex)
"$tools/zipalign" -f 4 "$work/app.zip" "$work/aligned.apk"
ks="$out/signing/test.p12"; passfile="$out/signing/password"
exec {lock_fd}>"$out/signing/.lock"
flock -w 30 "$lock_fd" || { echo "timed out waiting for signing lock" >&2; exit 1; }
if [[ ! -s "$ks" ]]; then
  ( set -C; umask 077; printf '%s-%s\n' "simbox-offline-expenses" "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" > "$passfile" ) 2>/dev/null || true
  [[ -s "$passfile" ]] || { echo "could not create password" >&2; exit 1; }
  timeout 60 keytool -genkeypair -alias offline-expenses -keyalg RSA -keysize 2048 -validity 3650 -dname CN=SimboxOfflineExpenses -storetype PKCS12 -keystore "$ks" -storepass:file "$passfile" >/dev/null 2>&1
fi
pass=$(cat "$passfile"); export pass
timeout 60 "$tools/apksigner" sign --ks "$ks" --ks-pass env:pass --out "$out/OfflineExpenses-$variant.apk" "$work/aligned.apk" >/dev/null
unset pass
timeout 60 "$tools/apksigner" verify "$out/OfflineExpenses-$variant.apk"
printf '%s\n' "$out/OfflineExpenses-$variant.apk"

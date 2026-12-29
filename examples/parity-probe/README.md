# Compare a real phone with a simulator

One small test app runs on a real phone and on a simulator. It records the same checks on both.
[The comparison tool](parity.py) then prints a card that says, for each item, whether the two
matched, differed or were not tested.

**Status:** the Android app has made recordings on one real phone (Android 17) and one emulator
(Android 15), and the comparison works on them. Tilting and walking have not been compared yet.
The iPhone app has made a recording on one real iPhone (iOS 27.2.1) and runs on the iPhone simulator
under x86Sim. The two have not been compared yet, and the app has not been tried on an iPad.

You can [verify one save](#verify-one-save-offline) or [check Android and iOS saves together](#check-android-and-ios-together) offline. The comparison tool pairs a phone with a simulator on the same platform. To verify which revision appears on screen, use [SimboxProbe](../physical-ios/README.md).

## What it checks

- **Must match exactly:** the system version, processor, screen and sensor list, saving a file,
  upper and lower case and accented file names, a database round trip, and the order of events when
  you leave the app and come back.
- **Can only come close:** the sensors while the device lies still.
- **Not tested:** everything else on the card, such as the camera, Bluetooth and notifications.
  Tilt and walk recordings can be saved, but they are not compared yet.

The sensor limits are first guesses. Real recordings will be needed to set them properly.
For `compare`, both sides must run the same build of the app on the same platform. For a fair result,
use the same system version too: some versions order events differently.
An Android emulator on an Intel or AMD computer always differs from a phone in processor type.

## Android

The build has only been tested on Linux. It needs a Java development kit (JDK), not just Java, and
GNU coreutils.

You need Python 3.12+, `adb`, Java, `zip` and an Android SDK with `platforms;android-35` and
`build-tools;35.0.0`. The phone needs Android 8 or later, USB debugging on and its screen unlocked.
If it has several users, switch to the main one.

```bash
export ANDROID_HOME=~/Android/Sdk
export PATH="$PATH:$ANDROID_HOME/platform-tools"
bash examples/parity-probe/android/build.sh
adb devices
python3 examples/parity-probe/parity.py install --serial PHONE
python3 examples/parity-probe/parity.py run phone.jsonl --serial PHONE
python3 examples/parity-probe/parity.py install --serial EMULATOR
python3 examples/parity-probe/parity.py run emulator.jsonl --serial EMULATOR
python3 examples/parity-probe/parity.py compare phone.jsonl emulator.jsonl
```

Replace `PHONE` and `EMULATOR` with the names that `adb devices` shows. Put the phone flat on a
table before `run`, and leave it alone for about 25 seconds. To record a tilt or a walk, use the
buttons in the app, tap **5. Save**, then use `save` instead of `run`.

Xiaomi phones may also need "Install via USB" and "USB debugging (Security settings)" turned on.

`compare` returns 0 if nothing it tested differed, 1 if something did and 2 if it could not
compare. Add `--json` for output that other programs can read. Not tested never counts as matched.

An Android device with an Intel or AMD processor is always recorded as a simulator.

## Verify one save offline

Use `verify-save` to check a local recording without connecting to a device. You need the
expected platform, device type, source fingerprint from the trusted build and the random ID
chosen **before launch** for this run. Keep those inputs separately from the recording.

For an automatic Android run, add `--json` to `run`. On success it prints the `run_id` it
sent to the app and the SHA-256 of the recording. With a new private directory in
`RUN_DIR`, an installed probe on the selected emulator and its original APK in `APK`, run the following commands from the repository root.

```bash
set -eu
umask 077
probe=examples/parity-probe/parity.py
build=$(unzip -p "$APK" assets/build.txt)
python3 "$probe" run "$RUN_DIR/auto.jsonl" --serial "$SERIAL" --json >"$RUN_DIR/run.json"
run_id=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["run_id"])' <"$RUN_DIR/run.json")
digest=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["sha256"])' <"$RUN_DIR/run.json")
```

Keep the receipt independently of the file you will check. For iOS, have the trusted
collector hash the original bytes when it saves the recording. Use the 64 lowercase
hex digits from that collection, never a new hash of the file under test.

The next command runs entirely offline. For an iOS recording, use `--platform ios`, the
app bundle's `build.txt` and the fresh 32-digit lowercase hex ID your launcher supplied to
the app with `--auto`. Use `--source phone` for a real device.

```bash
python3 "$probe" verify-save "$RUN_DIR/auto.jsonl" --platform android --source simulator \
  --build "$build" --run-id "$run_id" --sha256 "$digest" --json
```

| Exit | Verdict | Meaning |
| --- | --- | --- |
| 0 | `passed` | The complete recording matches the launch and all four storage checks and any requested digest check passed. |
| 1 | `failed` | The run, build, platform, device type or requested digest differs, or the app reported a failed check. |
| 2 | `inconclusive` | No check failed, but the run ID is absent, an ID is malformed, or required evidence is missing, unreadable or invalid. |

Omit `--json` for a short verdict. With `--sha256`, JSON shows the combined verdict and
separate `save` and `digest` results. The save result includes the observed `sha256`
when available. A digest mismatch fails even if a damaged file cannot be parsed.
An empty or malformed digest, an unreadable file or a file over 16 MiB leaves the
digest check inconclusive. A matching digest cannot override a failed or missing
save check. Only exit 0 passes.

Omit `--sha256` for the original save-only verdict. This skips checking the bytes
against collection. Keep the receipts private. A matching hash cannot authenticate
the collector or protect against replacement of both the file and the trusted hash.

The app checks storage at **Start over**. **Save** writes those observations. A pass says
nothing about sensors, UI actions or who operated the app. It assumes a trusted launcher,
build and collection path. Anyone able to rewrite the evidence can forge an ID. Never
reuse an ID or copy it from the file under test. Manual `save --json` returns the digest
and a null `run_id` because the app chooses its own ID after **Start over**. A changed ID
alone cannot establish freshness. Without independent run context, omit `--run-id`.
Then the save check is inconclusive, but a digest mismatch still makes the command
fail with exit 1.

## Check Android and iOS together

Give each recording its own expected source (`phone` or `simulator`), build fingerprint
and fresh ID chosen by the launcher before that run. The platform builds can differ.
Use a private directory and keep the recordings separate from the output. Set
`ANDROID_SHA256` and `IOS_SHA256` from the respective trusted collection records.
Pass both digests in Android, iOS order, or omit `--sha256` to skip both checks.

```bash
umask 077
python3 examples/parity-probe/parity.py save-report \
  --android "$RUN_DIR/android.jsonl" simulator "$ANDROID_BUILD" "$ANDROID_RUN_ID" \
  --ios "$RUN_DIR/ios.jsonl" simulator "$IOS_BUILD" "$IOS_RUN_ID" \
  --sha256 "$ANDROID_SHA256" "$IOS_SHA256" --json >"$RUN_DIR/saves.json"
```

Check the exit code even when the report was written. Two passes give 0, any failure
gives 1, and incomplete evidence without a failure gives 2. Both platforms are checked
even if one file is missing. Omit `--json` for a short summary.

Read `platforms.android` and `platforms.ios` for the individual verdicts. If either
recording could not be matched to its launch, `first_difference` compares the save
reasons. Otherwise it compares check outcomes in order — file round trip, case names,
accent names, then database round trip. Each outcome is `passed`, `failed` or `missing`.
For name checks, both `same file` and `separate files` count as a pass. If the save
outcomes agree, the report compares digest verdicts and reasons when requested.
Each file is checked against its own hash. A shared failure still fails the report.
If all outcomes agree, `first_difference` is null.

Use [`verify-save`](#verify-one-save-offline) with that platform's inputs and
`--sha256` value to recheck just one side.
To repeat a launch, choose a new ID and output path.

This checks the app's storage results. It cannot establish a shared revision, worker
identity, interaction or cleanup. Use `compare` to compare a phone and simulator on
the same platform and build.

## iPhone and iPad

The app builds on Linux with a Swift toolchain, GNU coreutils and an installed Darwin SDK bundle.
Review [Apple licensing risks](../../NOTICE.md#apple-licensing-risks) first.

```bash
bash examples/parity-probe/ios/build.sh phone
bash examples/parity-probe/ios/build.sh simulator
```

The phone app is unsigned, so a real iPhone or iPad will not run it yet. Signing, installing and
fetching the recording are not part of this example yet. `compare` reads the same [file format](FORMAT.md).

## What is recorded

The product name, system version, processor type, screen size, sensor list, check results and
sensor readings. The apps make no network requests and read no serial number
or account.

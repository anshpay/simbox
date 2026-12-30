# Compare a real phone with a simulator

One small test app runs on a real phone and on a simulator. It records the same checks on both.
[The comparison tool](parity.py) then prints a card that says, for each item, whether the two
matched, differed or were not tested.

**Status:** the Android app has made recordings on one real phone (Android 17) and one emulator
(Android 15), and the comparison works on them. Tilting and walking have not been compared yet.
The iPhone app has made a recording on one real iPhone (iOS 27.2.1) and runs on the iPhone simulator
under x86Sim. The two have not been compared yet, and the app has not been tried on an iPad.

You can [verify one save](#verify-one-save-offline) or [check Android and iOS saves together](#check-android-and-ios-together) offline. To include both motion sensors, [launch a manual run](#launch-a-manual-run) and [check the readings](#check-a-hold-still-recording). The comparison tool pairs a phone with a simulator on the same platform. To verify which revision appears on screen, use [SimboxProbe](../physical-ios/README.md).

Use a [Simbox checkout](https://github.com/anshpay/simbox) or unpacked source
distribution from the same revision as the probe apps. Run these commands from its
root with Python 3.12+. The wheel omits the standalone `examples/parity-probe/parity.py`.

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

You need Python 3.12+, `adb`, Java, `zip`, `unzip` and an Android SDK with `platforms;android-35` and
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

For a [manual run](#launch-a-manual-run), use the [manual checks](#check-a-hold-still-recording) below.
For an automatic Android run, add `--json` to `run`. On success it prints the `run_id` it
sent to the app and the SHA-256 of the recording. With a new private directory in
`RUN_DIR`, an installed probe on the selected emulator and its original APK in `APK`, run the following commands from the repository root.
Use a separate Bash session for this automatic example. The shell exits on error.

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
reuse an ID or copy it from the file under test. Android `save --json` returns the digest
and a null `run_id` because it only fetches an existing file. A changed ID
alone cannot establish freshness. Without independent run context, omit `--run-id`.
Then the save check is inconclusive, but a digest mismatch still makes the command
fail with exit 1.

### Launch a manual run

Use a freshly launched probe on each disposable target. Generate a different ID for
each launch and keep it with the trusted build fingerprint outside the app. Supply
exactly one manual ID, 32 lowercase hex digits, without the automatic option.

In Bash, set `RUN_DIR` and `TRUSTED` to two new paths under your home directory.
Create these private directories once per run or pair. Keep trusted inputs separate
from recordings. If any step fails, stop and start again with new paths.

```bash
mkdir -m 700 "$RUN_DIR" "$TRUSTED"
```

For Android, set `SERIAL` to the emulator serial and `APK` to the path printed by
`examples/parity-probe/android/build.sh` for the installed build. Pass the ID as
the string extra `manual`.

```bash
(
  set -euC
  umask 077
  unzip -p "$APK" assets/build.txt >"$TRUSTED/android.build"
  ANDROID_RUN_ID=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
  printf '%s\n' "$ANDROID_RUN_ID" >"$TRUSTED/android.id"
  adb -s "$SERIAL" shell am start --user 0 -S -W -n org.example.simboxparity/.Probe \
    --es manual "$ANDROID_RUN_ID"
)
```

On a Mac, set `UDID` to the simulator ID and `IOS_APP` to the trusted `.app` bundle
you installed. Pass `--manual` and the ID as separate launch arguments.

```bash
(
  set -euC
  umask 077
  cat "$IOS_APP/build.txt" >"$TRUSTED/ios.build"
  IOS_RUN_ID=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
  printf '%s\n' "$IOS_RUN_ID" >"$TRUSTED/ios.id"
  xcrun simctl launch --terminate-running-process "$UDID" org.example.simboxparity --manual "$IOS_RUN_ID"
)
```

Tap **Start over** once, tap **2. Hold still**, wait for the countdown and ten
seconds of recording to finish, then tap **5. Save**. Nothing advances automatically.
Only the first reset uses the supplied ID. A save before that reset or after
another reset has a different ID. If the app restarts, start a new run with a new ID.
Without a manual launch, each reset generates its own ID.

Fetch Android `files/recording.jsonl` and keep the successful collection receipt.
Its `run_id` is null. The ID saved before launch is the one to check.

```bash
(
  set -euC
  umask 077
  python3 examples/parity-probe/parity.py save "$RUN_DIR/android.jsonl" --serial "$SERIAL" \
    --json >"$TRUSTED/android.json"
)
```

For iOS, have your trusted collector copy `Documents/recording.jsonl` from the app's
data container to `$RUN_DIR/ios.jsonl` and write the original bytes' SHA-256 at
collection (64 lowercase hex digits only) to `$TRUSTED/ios.sha256`.

### Check a hold-still recording

A save can pass even if a sensor was unavailable or the step ended early.
For a manual run, set `RUN_DIR` and `TRUSTED` to the directories you kept.
Run the Bash block for your platform offline. Never take expected values from the
recording under test. For a real device, change `--source simulator` to `--source phone`.
Keep the inputs and JSON results private.

**Android emulator**

```bash
ANDROID_BUILD=$(cat "$TRUSTED/android.build")
ANDROID_RUN_ID=$(cat "$TRUSTED/android.id")
ANDROID_SHA256=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["sha256"])' <"$TRUSTED/android.json")
android=("$RUN_DIR/android.jsonl" --platform android --source simulator
         --build "$ANDROID_BUILD" --run-id "$ANDROID_RUN_ID" --sha256 "$ANDROID_SHA256")
python3 examples/parity-probe/parity.py verify-save "${android[@]}" --json
python3 examples/parity-probe/parity.py verify-still "${android[@]}" --json
```

**iOS Simulator**

```bash
IOS_BUILD=$(cat "$TRUSTED/ios.build")
IOS_RUN_ID=$(cat "$TRUSTED/ios.id")
IOS_SHA256=$(cat "$TRUSTED/ios.sha256")
ios=("$RUN_DIR/ios.jsonl" --platform ios --source simulator
     --build "$IOS_BUILD" --run-id "$IOS_RUN_ID" --sha256 "$IOS_SHA256")
python3 examples/parity-probe/parity.py verify-save "${ios[@]}" --json
python3 examples/parity-probe/parity.py verify-still "${ios[@]}" --json
```

The platform variables also work for [paired verification](#check-hold-still-results-on-both-platforms).
For an automatic run, replace `verify-save` with `verify-still` in the
[automatic command](#verify-one-save-offline) and keep its `auto.jsonl` and inputs.

For `verify-still`, exit 0 requires a verified save, both tracks within the provisional
limits below and a matching digest if supplied. A failed check gives exit 1. Missing
or unusable evidence gives exit 2 unless another check failed. Omit `--json` for a short verdict.
JSON keeps `save`, `sensors` and any requested `digest` separate. If the recording
cannot be matched to this launch, source, platform and build, `sensors` is empty.
An absent step, an unavailable sensor or too few readings is inconclusive.
Usable readings outside the limits fail, even if the other track is missing.

Each track needs at least 50 distinct timestamps in order spanning at least five
seconds. The reader converts Apple acceleration to m/s². It reports the magnitude
of the mean vector (`average`), the root mean square distance from it (`noise`)
and the number of distinct timestamp intervals per second (`rate`).

| Sensor | Mean magnitude | Maximum noise |
| --- | --- | --- |
| Accelerometer | Within 5% of 9.80665 m/s² | 0.1 m/s² |
| Gyroscope | At most 0.1 rad/s | 0.025 rad/s |

All limits are inclusive. A frozen sensor can pass. The readings cannot prove
physical stillness, ten seconds of uninterrupted sampling or a button tap.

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

This checks the app's storage results. It cannot establish a shared revision, worker
identity, interaction or cleanup. Use `compare` to compare a phone and simulator on
the same platform and build.

### Recheck a failed or incomplete report offline

Both `save-report` and `still-report` list the affected platforms under **Recheck
offline**. In JSON, `recheck.issues` gives the checkpoint and reason that determined
each affected platform’s verdict. Look here even when `first_difference` is null.
For example, both saves can fail the same file check. Passing reports omit `recheck`.

Follow `recheck.instruction` with the original files and trusted inputs. For a
recording-only report, use [`verify-save`](#verify-one-save-offline) or
[`verify-still`](#check-a-hold-still-recording) once per listed platform. Replace
the uppercase placeholders with that side’s values, including its hash kept at
collection if you requested `--sha256`. Never copy expected values from the recording.

With `--receipts`, repeat the **paired report** with the same job inputs and
original receipt hashes. A single-recording check skips worker identity,
interaction and cleanup. Use a fresh output path if saving the new report.
These commands read local evidence and never repeat a launch or device action.
For a new launch, choose a new ID and output path.

### Require automatic worker receipts

Two files can pass even when a worker failed cleanup. For a scheduled pair, assign a
random 32-digit lowercase hex `PAIR_ID` before dispatch and pin `REVISION` to the full
40-digit lowercase hex Simbox commit. Keep both, each trusted build fingerprint,
source and fresh launch ID with the job. The two launch IDs are separate from the pair ID.

Have each trusted worker retain the SHA-256 of the recording at collection and
write a [worker receipt](FORMAT.md#automatic-worker-receipt). The short output from
`run --json` supplies the Android launch ID and recording hash only. Your harness
must supply the other fields, including the interaction and cleanup it observed.
Keep each **receipt's own SHA-256** with the job before transfer, including any final
newline in the hash. Never derive these trusted inputs from the files under review.

Use the following command in place of the recording-only `--sha256` check.
Supply receipt paths and hashes in Android, iOS order. Keep all files private in
trusted directories. Use regular files and a fresh output path.

```bash
umask 077
python3 examples/parity-probe/parity.py save-report \
  --android "$RUN_DIR/android.jsonl" simulator "$ANDROID_BUILD" "$ANDROID_RUN_ID" \
  --ios "$RUN_DIR/ios.jsonl" simulator "$IOS_BUILD" "$IOS_RUN_ID" \
  --receipts "$PAIR_ID" "$REVISION" "$RUN_DIR/android.json" "$RUN_DIR/ios.json" \
  --receipt-sha256 "$ANDROID_RECEIPT_SHA256" "$IOS_RECEIPT_SHA256" \
  --json >"$RUN_DIR/checked.json"
```

For a lost worker, leave its file absent and supply `-` for an unavailable receipt
hash. Missing or malformed hashes leave that side's claims inconclusive. Omitting
`--receipt-sha256` leaves **both** untrusted. A hash or identity mismatch fails.
Only a matching receipt can supply interaction, recording hash or cleanup.
The report checks both recordings independently, even when neither receipt matches.

Omit `--json` to read the checkpoints in the terminal. The format 2 report keeps
each platform's `save`, any matching `receipt` and five ordered `checkpoints`.

| Checkpoint | What the report checks |
| --- | --- |
| `identity` | Exact receipt bytes against the job hash, then pair ID, revision, platform and launch ID. |
| `interaction` | What the worker reported about the automatic interaction. |
| `save` | The recording against the launch, source, build and storage checks. |
| `digest` | Recording bytes against the receipt's SHA-256, even for malformed recordings within 16 MiB. |
| `cleanup` | What the worker reported about cleanup. |

`counts` covers two platforms and `checkpoint_counts` covers ten checks.
`first_difference` compares statuses, then reasons when statuses agree. When both
saves reach storage it compares file, case, accent and database outcomes in order.
A shared file failure can still expose `save.database_round_trip` as the first
difference. A null difference can mean two identical failures.

Any failure gives exit 1, including reported cleanup failure with a missing recording
or null recording hash. Missing evidence and unsupported interaction give exit 2
unless a check failed. Only two complete passes give exit 0. Review every checkpoint
before retrying. To recheck the same evidence, restore the original files and use
the same trusted job inputs. For a new run, first reconcile any uncertain cleanup,
then use a new pair ID, launch IDs, directory and hashes.

This offline check cannot authenticate workers, prove execution or physical storage,
or establish that a device is safe to reuse. Replacing both the receipt and the
job's trusted hash can defeat the check.

### Check hold-still results on both platforms

Use `still-report` with the same inputs as `save-report` to require both runs to
pass [the hold-still check](#check-a-hold-still-recording).

```bash
umask 077
python3 examples/parity-probe/parity.py still-report \
  --android "$RUN_DIR/android.jsonl" simulator "$ANDROID_BUILD" "$ANDROID_RUN_ID" \
  --ios "$RUN_DIR/ios.jsonl" simulator "$IOS_BUILD" "$IOS_RUN_ID" \
  --sha256 "$ANDROID_SHA256" "$IOS_SHA256" --json >"$RUN_DIR/still.json"
```

Omit `--sha256` to skip both digest checks or replace it with the
[worker receipt options](#require-automatic-worker-receipts) above.
The format 3 JSON shows each platform's `save`, `sensors` and ordered `checkpoints`.
The accelerometer and gyroscope follow the save and any digest check, before
reported cleanup. `first_difference` compares outcomes and reasons in that order.
For example, two tracks with too few timestamps share a reason even when their
counts differ. A track that ends too soon has a different reason. Each sensor’s
`detail` gives the count or duration when it explains an inconclusive result.
Check the digest before attributing local measurements to a worker.

Two passes give exit 0. Any failure gives exit 1, even when both sides fail
identically. Incomplete evidence alone gives exit 2. Omit `--json` to read the
checkpoints in the terminal. Follow the [offline recheck instructions](#recheck-a-failed-or-incomplete-report-offline)
to keep any requested digest or worker checks.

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

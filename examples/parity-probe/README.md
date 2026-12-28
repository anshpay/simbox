# Compare a real phone with a simulator

One small test app runs on a real phone and on a simulator. It records the same checks on both.
[The comparison tool](parity.py) then prints a card that says, for each item, whether the two
matched, differed or were not tested.

**Status:** the Android app has made recordings on one real phone (Android 17) and one emulator
(Android 15), and the comparison works on them. Tilting and walking have not been compared yet.
The iPhone app has made a recording on one real iPhone (iOS 27.2.1) and runs on the iPhone simulator
under x86Sim. The two have not been compared yet, and the app has not been tried on an iPad.

For the planned Android and iOS save check, see [Coming soon](../../ROADMAP.md#coming-soon). The current comparison tool pairs a phone with a simulator on the same platform. To verify which revision appears on screen, use [SimboxProbe](../physical-ios/README.md).

## What it checks

- **Must match exactly:** the system version, processor, screen and sensor list, saving a file,
  upper and lower case and accented file names, a database round trip, and the order of events when
  you leave the app and come back.
- **Can only come close:** the sensors while the device lies still.
- **Not tested:** everything else on the card, such as the camera, Bluetooth and notifications.
  Tilt and walk recordings can be saved, but they are not compared yet.

The sensor limits are first guesses. Real recordings will be needed to set them properly.
Both sides must run the same build of the app and the same kind of system. For a fair result,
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

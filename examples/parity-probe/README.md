# Compare a real phone with a simulator

One small test app runs on a real phone and on a simulator. It records the same checks on both.
[The comparison tool](parity.py) then prints a card that says, for each item, whether the two
matched, differed or were not tested.

**Status:** the Android app has made recordings on one real phone (Android 17) and one emulator
(Android 15), and the comparison works on them. Tilting and walking have not been recorded yet.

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
A simulator on an Intel or AMD computer always differs from a phone in processor type.

## Android

The build has only been tested on Linux. It needs a Java development kit (JDK), not just Java, and
GNU coreutils.

You need Java, `zip` and an Android SDK with `platforms;android-35` and
`build-tools;35.0.0`. The app needs Android 8 or later.

```bash
export ANDROID_HOME=~/Android/Sdk
bash examples/parity-probe/android/build.sh
```

This prints where the app was saved. The commands that install it and fetch its recording come
next.

## Compare two recordings

You need Python 3.12+. [The format](FORMAT.md) says what a recording holds.

```bash
python3 examples/parity-probe/parity.py compare phone.jsonl simulator.jsonl
```

`compare` returns 0 if nothing it tested differed, 1 if something did and 2 if it could not
compare. Add `--json` for output that other programs can read. Not tested never counts as matched.

An Android device with an Intel or AMD processor is always recorded as a simulator.

## What is recorded

The product name, system version, processor type, screen size, sensor list, check results and
sensor readings. The app makes no network requests and reads no serial number
or account.

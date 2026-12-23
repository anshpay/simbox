# Compare a real phone with a simulator

One small test app runs on a real phone and on a simulator. It records the same checks on both.
[The comparison tool](parity.py) then prints a card that says, for each item, whether the two
matched, differed or were not tested.

**Status:** the comparison is tested with made-up recordings. The apps that make real ones come next.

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

## Compare two recordings

You need Python 3.12+. [The format](FORMAT.md) says what a recording holds.

```bash
python3 examples/parity-probe/parity.py compare phone.jsonl simulator.jsonl
```

`compare` returns 0 if nothing it tested differed, 1 if something did and 2 if it could not
compare. Add `--json` for output that other programs can read. Not tested never counts as matched.

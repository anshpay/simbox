# Recording format 1

The Android and Apple apps write this format and [parity.py](parity.py) reads it. A recording is a
text file with one JSON object per line, and every line ends with a newline, the last one too. It
uses only ASCII, with other characters as `\uXXXX`.

```json
{"type":"start","format":1,"platform":"android","source":"phone","build":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","recording":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","model":"Example Phone"}
{"type":"fact","name":"os_version","value":"16 (API 36)"}
{"type":"lifecycle","event":"pause"}
{"type":"motion","step":"tilt","accelerometer":"m/s2","gyroscope":null}
{"type":"sample","sensor":"accelerometer","t":0,"v":[0.12,-0.03,9.81]}
{"type":"sample","sensor":"accelerometer","t":20000000,"v":[0.13,-0.03,9.8]}
{"type":"motion_end","samples":2}
{"type":"end","records":8}
```

Records come in this order: one `start`, any `fact` records, any `lifecycle` records, any motion
steps, one `end`. Every field is required, once, and no others are allowed.

| Record | Fields |
| --- | --- |
| `start` | `platform` is `android` or `ios`. `source` is `phone` for any real device, or `simulator`. `build` is the SHA-256 that the app's `build.sh` makes from its source files, as 64 lowercase hexadecimal digits. `compare` requires the same build on both devices. `save-report` and `still-report` check each platform against its own expected build. `recording` is a fresh random ID of 32 lowercase hexadecimal digits without dashes. For a [manual launch](README.md#launch-a-manual-run), only the first explicit reset uses the launcher’s ID. |
| `fact` | One check and its result, at most once each. The names are listed in `FACTS` in `parity.py`, and `CHECKS` there lists the only good results of the four file and database checks. A check that did not work starts with `failed: `. |
| `lifecycle` | One system event, in the order it arrived. Android: `pause`, `stop`, `save`, `restart`, `start`, `resume`. Apple: `resign`, `background`, `foreground`, `active`. |
| `motion` | Starts a step: `still`, `tilt` or `walk`, at most once each. Each sensor has its unit, or `null` if the device does not have it, and then the step has no readings from it. |
| `sample` | One reading inside a step, described below. |
| `motion_end` | Ends the step. `samples` is how many readings it had. |
| `end` | `records` is the number of lines in the file, including this one. A file without it was cut short. |

## Sensor readings

- `t` is whole nanoseconds, never negative, since the earliest reading in that step.
  Every step with samples has at least one reading at zero. Either sensor can supply it.
  Lines are in the order the app received them, so `t` can go backwards between the two sensors.
- `v` is x, y, z, exactly as the system gave them, with gravity included. Android values are the
  shortest text that gives back the same 32-bit number. Apple values are 64-bit.
- Units are `m/s2` on Android and `g` on Apple for the accelerometer, and `rad/s` for the gyroscope.
- The accelerometer signs are opposite. A device lying face up reads about +9.81 `m/s2` on z on
  Android and about -1 `g` on z on Apple. The file does not convert them, so a player must not mix
  the two.

## Limits

A file is at most 16 MiB and a line 4,096 bytes. A step has at most 50,000 readings, a recording 50
lifecycle events and a text value 1 to 200 printable characters. A sensor value is between
-1,000,000 and 1,000,000. The reader refuses anything else and does not guess.

A change to these rules needs a new `format` number.

## Automatic worker receipt

For [paired save reports](README.md#require-automatic-worker-receipts), each worker
supplies one ASCII JSON object of at most 4096 bytes. Include exactly these fields
once each. This synthetic example shows a worker that lost the recording and
reported failed cleanup.

```json
{
  "format": 1,
  "run_id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
  "revision": "ffffffffffffffffffffffffffffffffffffffff",
  "platform": "android",
  "recording": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "sha256": null,
  "interaction": "inconclusive",
  "cleanup": "failed"
}
```

Use integer format 1, the scheduled pair ID for `run_id`, the exact Simbox commit
for `revision`, `android` or `ios` for `platform`, and the app's preselected launch
ID for `recording`. IDs have 32 lowercase hex digits and the commit has 40.
`sha256` is the original recording's 64 lowercase hex digits or `null` if unavailable.
Report `interaction` and `cleanup` independently as `passed`, `failed` or
`inconclusive`. Only `interaction` can also be `unsupported`. A null hash leaves
the digest inconclusive even if a recording appears afterward.

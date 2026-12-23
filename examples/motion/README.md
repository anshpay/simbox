# Recorded movement

`simbox play` sends a recording to a running Android emulator's motion sensors:

```sh
simbox play examples/motion/made-up-tilt.jsonl tilt
```

[made-up-tilt.jsonl](made-up-tilt.jsonl) was calculated, not recorded. A phone lying face up is
tilted up to 45 degrees and lowered again over three seconds, with 50 readings a second from each
sensor. Use it to try the command, not as evidence of how a real phone moves. Playback has been tested
against a stand-in emulator only.

A recording is a text file with one JSON object per line, as in the example. Android recordings
hold m/s² and rad/s. The accelerometer reads about +9.81 on z when the phone lies face up. Simbox
refuses a file that is damaged, cut short or in other units, and a movement longer than ten minutes.

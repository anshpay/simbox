# Recorded movement

`simbox play` sends a recording to the motion sensors of a running virtual phone. This one is for an
Android emulator:

```sh
simbox play examples/motion/made-up-tilt.jsonl tilt
```

[made-up-tilt.jsonl](made-up-tilt.jsonl) was calculated, not recorded. A phone lying face up is
tilted up to 45 degrees and lowered again over three seconds, with 50 readings a second from each
sensor. Use it to try the command, not as evidence of how a real phone moves. On an iPhone
simulator a made-up tilt has been played, and an app read its turning speed too low.

A recording is a text file with one JSON object per line, as in the example. Android recordings
hold m/s² and rad/s, and the accelerometer reads about +9.81 on z when the phone lies face up. iPhone
recordings hold g and rad/s, and it reads about -1 on z. Each plays only on its own kind of phone. Simbox
refuses a file that is damaged, cut short or in other units, and a movement longer than ten minutes.

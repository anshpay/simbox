# Simulators

This guide covers everyday simulator use. You should already have finished
[Getting started](getting-started.md).

## Add another device

```bash
simbox setup ipad
simbox start ipad
```

| You type | You get | Extra download |
| --- | --- | --- |
| `iphone` | iPhone 18 Pro | |
| `promax` | iPhone 18 Pro Max | none, shares the iPhone runtime |
| `ipad` | iPad Pro 13-inch (M5) | none, shares the iPhone runtime |
| `duo` | iPhone Duo (foldable) | its own iOS runtime, about 8 GB |
| `watch` | Apple Watch Ultra 4 | watchOS, about 4 GB |
| `tv` | Apple TV 4K | tvOS, about 4 GB |
| `vision` | Apple Vision Pro | visionOS, about 8 GB |

Apple Vision Pro support is wired up but was not part of the project's live testing.

`simbox native presets` lists every built-in device, and `simbox native models` lists every model
the engine knows.

## Choose which simulator a command uses

With one simulator, you never need to name it. With several, name one:

```bash
simbox screenshot ipad -o home.png
```

Use the simulator's name or its specific preset. An alias such as `ipad` selects the default
iPad Pro model. For an iPad mini, use its name or `ipad-mini`. To set a default, see
[Configuration](configuration.md).

## Create a simulator with your own name

Bare `simbox setup` prepares one iPhone. Run setup for each additional kind, or choose a name and preset.

```bash
simbox native create work-phone --preset iphone-18-pro-max
simbox start work-phone
```

## Install and open an app

To build an app from source, use [`simbox run`](building-apps.md). For an app that is already
built for the simulator:

```bash
simbox native install iphone ./MyApp.app
simbox native launch iphone com.example.myapp
simbox native open-url iphone https://example.com
```

## Tap, type, and swipe

Take a snapshot to see what is on screen. Each element gets a short reference such as `@e3`:

```bash
simbox native snapshot iphone --text
simbox native tap iphone @e3
simbox native type iphone "Hello" --submit
simbox native swipe iphone up
```

## Device features

```bash
# Face ID
simbox native biometric iphone enroll
simbox native biometric iphone match

# Rotate an iPhone or iPad
simbox native rotate ipad left

# Fold an iPhone Duo
simbox native fold duo --posture half

# Pair an Apple Watch, turn its Digital Crown, and double tap
simbox native pair watch iphone
simbox native crown watch 6
simbox native gesture watch doubletap

# Press a Siri Remote button
simbox native button tv select
```

## Automated tests

`simbox turbo` has commands made for scripts. They exit with an error when a check fails.

```bash
simbox turbo env iphone --appearance dark --locale en_US
simbox turbo wait-for iphone "button:Continue" --timeout 10
simbox turbo expect iphone "button:Continue"
simbox turbo compare iphone --baseline home.png
simbox turbo record start iphone --out demo.mp4
simbox turbo record stop iphone
```

Add `--json` to almost any command to get output a program can read.

## Pause a simulator instead of stopping it

Freezing pauses the simulator processes and keeps them in memory. Before sending input,
wait for the same simulator to reach Home and report a responsive, healthy state.

```bash
simbox turbo freeze iphone
simbox turbo thaw iphone --wait-ready 10
```

The timeout covers polling after resume. Simbox checks the recorded UUID against live inventory
before thawing. If it cannot confirm readiness afterward, it exits with an error. Check
`simbox status` before continuing. The processes may already be running.

Plain `simbox turbo thaw iphone` only resumes processes. With `--json`, `wake_ms` measures that
operation. Adding `--wait-ready` also reports `ready_ms` from the initial identity check through
healthy inventory. Neither timing measures the first successful tap.

## View a simulator in a browser

```bash
simbox turbo serve start --listen 127.0.0.1:8080
simbox turbo serve status
simbox turbo serve stop
```

## Delete things

Replace `ipad` with the device you want to remove. For runtime cleanup, replace `RUNTIME_ID`
in both commands with the ID of an unused runtime from the list. Review the dry run first.

```bash
simbox native delete ipad --stop

# See how much space a runtime uses, then remove it
simbox native runtime list all
simbox native runtime delete RUNTIME_ID --all --dry-run
simbox native runtime delete RUNTIME_ID --all --yes
```

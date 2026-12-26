# Simulators

Run iPhone, iPad, Apple Watch, Apple TV, and foldable iPhone Duo simulators on Linux — and let your AI coding agent inspect, tap, type, screenshot, and test them automatically.

Finish [Getting started](getting-started.md) first if you haven't set up a simulator yet.

Simbox runs simulators on one fixed version of the x86Sim engine. See [Simulator engine version](configuration.md#simulator-engine-version).

CarPlay is a separate external display. Session commands, profiles, and the current engine gap are in [CarPlay sessions](carplay.md).

## Add another device

```bash
simbox setup ipad
simbox start ipad
```

| Alias | Device | Extra download |
| --- | --- | --- |
| `iphone` | iPhone 18 Pro | — |
| `promax` | iPhone 18 Pro Max | None (shares the iPhone runtime) |
| `ipad` | iPad Pro 13-inch (M5) | None (shares the iPhone runtime) |
| `duo` | iPhone Duo (foldable) | Dedicated iOS runtime (~8 GB) |
| `watch` | Apple Watch Ultra 4 | watchOS (~4 GB) |
| `tv` | Apple TV 4K | tvOS (~4 GB) |
| `vision` | Apple Vision Pro | visionOS (~8 GB; wired up, not live-tested) |

List every built-in preset or engine model:

```bash
simbox native presets
simbox native models
```

## Pick a simulator or name your own

If you only have one simulator, you can leave the name out. With multiple simulators, pass its name or preset:

```bash
simbox screenshot ipad -o home.png
```

Create a simulator with your own custom name:

```bash
simbox native create work-phone --preset iphone-18-pro-max
simbox start work-phone
```

To set a default device so you don't have to type it every time, see [Configuration](configuration.md).

## Install and open an app

To build an app from source, use [`simbox run`](building-apps.md). To install a prebuilt simulator `.app` directly:

```bash
simbox native install iphone ./MyApp.app
simbox native launch iphone com.example.myapp
simbox native open-url iphone https://example.com
```

## Drive the UI (great for AI agents)

Agents don't have to guess pixel coordinates. Take a text accessibility snapshot first — Simbox gives every visible button, label, and input a short ref like `@e3`:

```bash
simbox native snapshot iphone --text
simbox native tap iphone @e3
simbox native type iphone "Hello" --submit
simbox native swipe iphone up
```

Add `--json` to almost any command so your agent or script gets clean structured output.

## Hardware controls

Test device-specific behaviors directly from the CLI:

```bash
# Face ID
simbox native biometric iphone enroll
simbox native biometric iphone match

# Rotate an iPhone or iPad
simbox native rotate ipad left

# Fold or unfold an iPhone Duo
simbox native fold duo --posture half

# Pair an Apple Watch, spin its Digital Crown, and double tap
simbox native pair watch iphone
simbox native crown watch 6
simbox native gesture watch doubletap

# Press a Siri Remote button
simbox native button tv select
```

## Automated checks & agent test loops

`simbox turbo` gives agents and CI scripts reliable assertions that exit non-zero when a check fails:

```bash
simbox turbo env iphone --appearance dark --locale en_US
simbox turbo wait-for iphone "button:Continue" --timeout 10
simbox turbo expect iphone "button:Continue"
simbox turbo compare iphone --baseline home.png
simbox turbo record start iphone --out demo.mp4
simbox turbo record stop iphone
```

Need to connect an existing agent or UI-flow runner? Simbox also includes built-in adapters under `simbox interop` for `agent-device`, `simlock`, `Maestro`, and `xtool`.

## Pause at 0% CPU (freeze & thaw)

Instead of shutting down and waiting for a fresh boot between agent edits, freeze the simulator in memory. It uses 0% CPU while paused and wakes in under a second:

```bash
simbox turbo freeze iphone
simbox turbo thaw iphone
```

## View a simulator in a browser

Stream a simulator locally in any web browser:

```bash
simbox turbo serve start --listen 127.0.0.1:8080
simbox turbo serve status
simbox turbo serve stop
```

## Clean up devices and runtimes

Delete a simulator you no longer need:

```bash
simbox native delete ipad --stop
```

Free disk space by checking installed runtimes and removing unused ones (always check `--dry-run` first, and replace `RUNTIME_ID` with an ID from the list):

```bash
simbox native runtime list all
simbox native runtime delete RUNTIME_ID --all --dry-run
simbox native runtime delete RUNTIME_ID --all --yes
```

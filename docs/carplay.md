# CarPlay simulator sessions

Simbox can show and drive the iPhone screen. This page covers the CarPlay display: a second, external simulator screen, usually 800×480.

Callers talk to sessions, profiles, and a backend protocol. Engines plug in behind that protocol. Linux x86Sim can attach the proven iOS 27 TVOut path when the host supplies the CarPlay framebuffer, shim, private cache copy, and device data. Otherwise enable names the missing condition and writes no frame. The Mac adapter can enable and capture when a real Simulator is present.

## What works

- `simbox carplay backends` lists `linux-x86sim` and `mac-sim` and whether each can attach a display.
- `simbox carplay profiles` lists display sizes and app profiles. Charge a Smile (`com.vibecoding.cas`) is the first app.
- `simbox carplay start` creates an isolated session with its own id, lease token, loopback port, and workdir under `$SIMBOX_HOME/carplay`. Start returns the token.
- Status, enable, screenshot, tap, and stop require that token. A missing or wrong token fails and does not change the session.
- `simbox carplay list` and `GET /v1/sessions` omit lease tokens.
- Several sessions can run at once, up to 32, but each device has one live lease. Linux uses `SIMBOX_CARPLAY_DEVICE` as the device, and `mac-sim` uses the UDID. A second `start` for the same device fails and names the session that holds it.
- Stop or lease expiry detaches the display, removes the workdir, and frees the port. See [Stop and expiry](#stop-and-expiry).
- `simbox carplay serve` exposes the same operations as loopback JSON HTTP.
- On Darwin with `xcrun`, `mac-sim` can turn the CarPlay/TVOut display on and capture a PNG into the session workdir.
- Extra display sizes and apps load from `$SIMBOX_HOME/carplay/displays/*.toml` and `$SIMBOX_HOME/carplay/apps/*.toml`.

Built-in display profiles:

| Id | Size | Scale |
| --- | --- | --- |
| `default` | 800×480 | 2 |
| `ios27` | 720×480 | 2 |
| `compact` | 748×456 | 2 |
| `portrait` | 768×1024 | 2 |
| `wide` | 1920×720 | 3 |

On iOS 27, Linux TVOut uses 720×480 at scale 2 (360×240 points). Scale 3 makes the layout 240×160 points and the dashboard apps overlap. The phone display keeps its own scale.

## What is stubbed

- **Linux x86Sim.** Stock `simfb` still creates integrated displays only. The backend applies the proven path only when these host inputs exist: `SIMBOX_CARPLAY_SIMFB` (TVOut framebuffer that creates display 2 and sets preferred scale 2), `SIMBOX_CARPLAY_SHIM` (loaded through `X86SIM_A64_DYLD_INSERT_LIBRARIES` after `libsimshim` and `libsimaudio`), `SIMBOX_CARPLAY_CACHE` (a private shared-cache copy; the installed cache is not patched), `SIMBOX_CARPLAY_DEVICE`, `SIMBOX_CARPLAY_DATA`, `SIMBOX_CARPLAY_RING`, and `SIMBOX_CARPLAY_POWER_DIR`. A captured frame is accepted only from display 2, at 720×480, different from the phone screen, and with CarPlay content. A phone screenshot, black frame, empty buffer, or flat synthetic PNG fails. This development host has no x86Sim runtime, so enable still fails and names the missing condition. `simbox carplay tap` sends CarPlay HID to the device `simhid.sock`: the first tap creates the CarPlay touch service with dynamic-service operation 7, target 1, and the digitizer flag set, then sends digitizer down/up with target 1.
- **Mac iOS Simulator.** `mac-sim` enumerates connected screens with `simctl io enumerate`. If CarPlay is not connected, it tries `simctl io <udid> screenConfig --display=<id> power on`, then Simulator's I/O → External Displays → CarPlay through `osascript` (Accessibility required), which is the same menu path `serve-carplay` uses. Capture uses `simctl io screenshot` and writes a validated PNG. `simctl` has no public `enable-carplay` verb. Xcode 27 Device Hub has no Simulator I/O menu; Apple's current CarPlay Simulator docs describe a physical iPhone. This Linux host cannot produce a live CarPlay PNG.
- **MCP.** `simbox carplay mcp` serves CarPlay tools on stdio. Status, enable, screenshot, tap, review, and stop require the lease token.
- **Review.** `simbox carplay review SESSION --lease TOKEN` reports whether the stored frame is display 2, 720×480, different from the phone, and not black, empty, or flat. A Linux screenshot stores `phone.png` when the phone ring is present, using the ring header stride. Review uses that file when it exists.

## How the pieces fit

```
CLI / HTTP
    │
SessionManager  leases, ports, workdirs, TTL cleanup
    │
CarPlayBackend  probe, target, list_displays, enable, detach, capture, tap
    ├── linux-x86sim
    ├── mac-sim
    └── your backend, after register_backend()
```

Profiles sit beside the session manager. A session stores profile ids, so a new size or app does not need a code change.

## CLI

```bash
simbox carplay backends --json
simbox carplay profiles --json
simbox carplay start --app charge-a-smile --display default --json
simbox carplay status SESSION --lease TOKEN --json
simbox carplay enable SESSION --lease TOKEN --json
simbox carplay screenshot SESSION -o carplay.png --lease TOKEN
simbox carplay tap SESSION 400 240 --lease TOKEN
simbox carplay stop SESSION --lease TOKEN
simbox carplay serve --host 127.0.0.1 --port 8765
```

`enable` is the attach step. `start` only reserves isolation. On a Linux host that cannot apply the proven conditions, `enable` fails and names the missing condition.

### Stop and expiry

Detach undoes only what the session's own `enable` changed. A session that never ran `enable` leaves the device alone.

- **Linux.** Detach stops the named device, unmounts the two binds in the holder namespace, and removes the display-2 trigger and the `extended_display.plist` it created. The device stays stopped. Start it again to use the phone without CarPlay.
- **Mac.** Detach turns the display off with `simctl io <udid> screenConfig --display=<id> power off`. A display that was already connected before `enable` stays on. If the display remains connected, close the CarPlay window in Simulator and stop the session again.

Expired sessions are cleaned up by the next CarPlay command, not by a background timer. If detach fails, the session keeps its device until a later command succeeds.

## HTTP for agents

Start the server, then call JSON endpoints. Bind address must be loopback.

```bash
simbox carplay serve --port 8765
curl -s http://127.0.0.1:8765/v1/health
curl -s http://127.0.0.1:8765/v1/backends
curl -s http://127.0.0.1:8765/v1/profiles
curl -s -X POST http://127.0.0.1:8765/v1/sessions \
  -H 'Content-Type: application/json' \
  -d '{"backend":"auto","app":"charge-a-smile","display":"default"}'
```

Every route that reads or changes an existing session requires `X-Simbox-Lease`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/health` | Liveness |
| `GET` | `/v1/backends` | Backend capabilities |
| `GET` | `/v1/profiles` | Display and app profiles |
| `GET` `POST` | `/v1/sessions` | List or start |
| `GET` `DELETE` | `/v1/sessions/{id}` | Status or stop |
| `POST` | `/v1/sessions/{id}/enable` | Attach CarPlay |
| `POST` | `/v1/sessions/{id}/screenshot` | Capture into the session workdir |
| `POST` | `/v1/sessions/{id}/tap` | Tap `{"x": ..., "y": ...}` |

A failed attach returns HTTP 400 and `"ok": false`. The server never returns a fabricated frame.

## Add a backend

1. Implement `simbox.carplay.protocol.CarPlayBackend`.
2. `probe()` must report `can_attach_display=False` until the engine can attach a real CarPlay display.
3. `enable()` and `capture()` must raise `CarPlayError` when attach or capture is impossible. Do not write a fake PNG.
4. `target()` names the device that a session controls, so two leases cannot share it. `detach()` undoes `enable()` and must raise if the display may still be attached.
5. Call `simbox.carplay.backends.register_backend(YourBackend())` from your adapter module, then select it with `--backend your-name`.
6. Keep host commands on argv lists with timeouts. Store runtime files under the session workdir.

A Linux engine backend should stay unavailable for attach until x86Sim (or another engine) can create an external CarPlay framebuffer, export that framebuffer, and accept CarPlay HID.

## Add an app or display size

Write a TOML file. No Python change is required.

`$SIMBOX_HOME/carplay/apps/my-app.toml`:

```toml
id = "my-app"
bundle_id = "com.example.myapp"
name = "My App"
scene_delegate = "MyApp.CarPlaySceneDelegate"
launch_args = ["-uiTesting"]
```

`$SIMBOX_HOME/carplay/displays/dash.toml`:

```toml
id = "dash"
width = 1280
height = 480
scale = 2
name = "Dash"
```

Then pass `--app my-app` or `--display dash`.

## Not yet possible

- A live CarPlay PNG from the Linux host that prepared this change. That host had no x86Sim runtime.
- A cold start through `simbox carplay start` on the live `carplay-exp-272` simulator.
- A public `simctl` verb whose only job is “enable CarPlay”.
- Xcode 27 Device Hub CarPlay for a simulated iPhone.
- Shipping Apple simulator binaries, entitlements, shared caches, or CarPlay frameworks. Those stay on the host that already has them.

Linux enable stops only the named device when it is running, bind-mounts `SIMBOX_CARPLAY_SIMFB` over `SIMBOX_CARPLAY_SIMFB_TARGET` and the private cache copy over `SIMBOX_CARPLAY_INSTALLED_CACHE` with `nsenter` into `SIMBOX_CARPLAY_HOLDER_PID`, then starts that device from the holder namespace. Guest commands use `x86sim --phone DEVICE spawn ...`. Exit 0 is success for silent commands such as `launchctl setenv` and `launchctl kickstart`. The shim is checked with `launchctl getenv`, and a running job is checked with `launchctl print`. `PurpleTVOut` and `simfb-power-tvout` do not prove scale 2. An unrelated source file is not proof of the bound library. Scale 2 requires the bound `SIMBOX_CARPLAY_SIMFB` to match sha256 `5c11f65764cd5b4cf88761963f70fe1a3d115237e812150f88a7026fe93b6406`, or a `360x240@2x` mode line written after this enable. An older log line is not enough. After start, if `launchctl print` says `com.apple.carkitd` or `com.apple.CarPlayApp` is not loaded, enable bootstraps `SIMBOX_CARPLAY_RUNTIME/System/Library/LaunchDaemons/<job>.plist` with spawn, then kickstarts. It does not unload carkitd. The mapped library watches `/Volumes/SystemRoot/tmp/xdg-runtime-box-7/simfb-power-tvout`, which is host `/tmp/xdg-runtime-box-7/simfb-power-tvout`. `SIMBOX_CARPLAY_POWER_DIR` must be `/tmp/xdg-runtime-box-7` unless the library is rebuilt.

CarKit can report `0x0` for the PurpleTVOut CarPlay display. Charge a Smile then crashed with SIGTRAP while converting that size. `src/simbox/carplay/shim/screenfix.c` hooks `CRDisplayScaleInfo` and `CARScreenInfo`. A zero pixel size becomes 720×480. A zero physical size becomes 150×100 mm. Non-zero sizes stay unchanged. The library is optional: set `SIMBOX_CARPLAY_SCREEN_FIX` to the built dylib, and enable appends it to `X86SIM_A64_DYLD_INSERT_LIBRARIES`.

Build `screenfix.c` for the arm64 iOS Simulator, linking `libobjc` and `libSystem`:

```bash
clang -target arm64-apple-ios17.0-simulator -dynamiclib \
  src/simbox/carplay/shim/screenfix.c -o libscreenfix.dylib -lobjc -lSystem
```

This Linux host has clang 18 targeting `x86_64-pc-linux-gnu` and no Apple iOS Simulator SDK, so it cannot cross-compile that Mach-O. Use the command above on a host that has the SDK.

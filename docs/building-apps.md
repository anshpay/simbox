# Building apps

Build, run, test, mock APIs, and debug Apple apps from Linux — or route builds and XCTest suites to a private company Mac.

If you want a local Linux simulator first, finish [Getting started](getting-started.md). If you want Linux as a controller only (keeping Xcode and tests on a Mac), jump straight to [Run private iOS QA from a Linux controller](#run-private-ios-qa-from-a-linux-controller).

## Why this shines with AI agents

Your coding agent can run the full edit → build → test → debug cycle without waiting on you:

- **Fast rebuilds:** Warm incremental SwiftUI rebuilds finish in ~1.2 seconds (`simbox run` or `simbox dev build`).
- **Real test & failure loops:** Agents can run `XCTest` suites (`simbox dev test . --device iphone --xctest`), inject fake HTTP 500s without a proxy (`simbox turbo net mock-add`), read live app logs (`simbox turbo logs`), and inspect UI text trees (`simbox native snapshot iphone --text`).
- **Structured output:** Add `--json` to commands so agents inspect exact errors and pass/fail results.

## Install the build tools

```bash
simbox setup --dev
```

This installs Swift, [xtool](https://github.com/xtool-org/xtool), and a slim iOS SDK extracted from your `Xcode.xip`. If your Xcode file isn't in the current folder or `~/Downloads`, pass `--xcode /path/to/Xcode.xip`.

Check what is installed — and see exact install commands for optional React Native, Flutter, or Rust extras:

```bash
simbox dev status
```

## Create and run an app

```bash
simbox new MyApp
cd MyApp
simbox run
```

`simbox run` builds your app, starts the simulator if needed, installs the app, and launches it. Run it again after edits to rebuild only changed files. Pass `--device ipad` (or another name) to pick a different simulator.

## Use an existing project

`simbox run` works directly on SwiftUI, React Native, and Expo folders. For an existing `.xcodeproj`, convert it first:

```bash
simbox dev convert MyApp.xcodeproj
```

**React Native & Expo live reload:**

```bash
simbox dev metro .
simbox dev reload
simbox dev metro . --stop
```

## Build a Flutter app for x86Sim

With a stock Flutter SDK, build and install the debug simulator bundle.

```bash
simbox dev flutter build . --simulator
simbox native install iphone build/ios-linux-sim/Runner.app
```

Stock Flutter uses the debug JIT engine on Linux and Mac simulators. Without `--simulator`, you get an unsigned device IPA at `build/ios-linux/Runner.ipa`. Unpacking it won't turn it into a simulator app.

### Compile Dart ahead of time for x86Sim

**Experimental since 0.3.0.** Flutter supports `--release`, `--profile` and `--engine-dir` for x86Sim.

Both `--simulator --release` and `--simulator --profile` also require a custom Flutter engine. Even the [official release and profile
archives](https://github.com/flutter/flutter/blob/stable/engine/src/flutter/ci/builders/mac_ios_engine.json)
use a debug JIT engine for their simulator slices. If you have only a stock
Flutter SDK, use the debug command above.

1. Use an x86Sim version with the [simulator Flutter builder](https://github.com/x86sim/x86sim/blob/80e1a9cea72e442dba0dbb2b0d568c026f8f1b3b/tools/launcher/core/src/dev/build/flutter.rs).
   Point `FLUTTER` at the matching SDK's `bin/flutter`, especially for FVM projects.
2. Obtain a trusted, matching **arm64 iOS Simulator** engine build. An engine builder
   with Xcode can use the [Flutter engine build instructions](https://github.com/flutter/flutter/blob/main/docs/engine/contributing/Compiling-the-engine.md)
   with GN options `--ios --simulator --simulator-cpu=arm64 --runtime-mode=release`
   or `--runtime-mode=profile`. Keep `args.gn` and the thin `Flutter.framework/Flutter`
   together in the GN output directory. Simbox does not download an engine.
3. For release, run `simbox dev setup flutter` to build the Linux-hosted iOS
   snapshot compiler. For profile, supply a matching profile-mode compiler
   as `gen_snapshot_arm64` in the engine directory. A compiler there takes
   precedence over the SDK's mode-specific compiler. Use the same Dart and
   engine revisions throughout.

```bash
simbox dev flutter build . --simulator --release --engine-dir /opt/flutter/out/ios_release_sim_arm64
simbox native install iphone build/ios-linux-sim/Runner.app
simbox dev flutter build . --simulator --profile --engine-dir /opt/flutter/out/ios_profile_sim_arm64
```

You can also set `SIMBOX_FLUTTER_ENGINE` to the GN output directory. Each build
reuses the same output path. Simbox runs Flutter's simulator asset pipeline with
the requested Dart mode, compiles the kernel to assembly and links App.framework
against the simulator SDK. x86Sim builds the native Runner and plugins in its
usual Debug configuration and signs the bundle. A failure stops the command
without falling back to JIT or a device IPA.

The custom engine workflow is outside [Flutter's supported simulator modes](https://docs.flutter.dev/testing/build-modes).
It requires compatible tools and has no live performance validation. Use a
physical iPhone for representative performance measurements.

## Build and run a .NET MAUI app

Simbox 0.3.0 introduced `simbox dev maui`.

Run these commands from a trusted MAUI app folder with a single `.csproj`. You need a project with an explicit iOS target, such as `net10.0-ios`, and
`<UseMaui>true</UseMaui>` in its project file. Install the build tools above
and use an [x86Sim release with .NET support](https://github.com/x86sim/x86sim/blob/80e1a9cea72e442dba0dbb2b0d568c026f8f1b3b/docs/BUILDING-APPS.md).

```bash
simbox dev maui setup
simbox dev maui build . --release
simbox dev maui run . --device iphone --start
simbox dev maui test . --device iphone
```

**Setup.** Simbox downloads x86Sim's private .NET SDK and iOS workload, then installs
`maui-ios` in that SDK. It leaves your system SDK alone. Use a project version
compatible with the managed SDK and the installed Apple SDK. Read the
[licensing notice](../NOTICE.md) before using Apple software.

**Project selection.** Build, run and test also accept a path like `src/MyApp/MyApp.csproj`. For a
multi-target project Simbox selects its single literal iOS framework for
MSBuild restore and build without editing the project. It leaves referenced
projects unchanged. Frameworks computed from imported props need an explicit
target in the app project. Use a dedicated app folder so x86Sim can identify it.

**Build output.** x86Sim builds with NativeAOT for `iossimulator-arm64` under
`bin/<configuration>/<framework>/iossimulator-arm64/`. Check dependencies for
trimming and NativeAOT compatibility.

**Launch check.** `run` rebuilds, installs and launches the app. `test` checks that the app stays running after launch. Run your .NET unit
tests separately. From Rider or Visual Studio you can use the same CLI commands
in a Linux terminal. This workflow provides no managed debugger or Hot Reload.

## Test, log, profile, and mock APIs

```bash
# Check that the app launches, or run your XCTest / Swift Testing suites
simbox dev test . --device iphone
simbox dev test . --device iphone --xctest

# Stream app logs or record a speedscope CPU profile
simbox turbo logs iphone com.example.myapp
simbox turbo profile iphone com.example.myapp --secs 10 --format speedscope --out profile.json

# Mock a failing API endpoint without setting up a proxy
simbox turbo net mock-add iphone https://api.example.com/v1 --status 500
simbox turbo net mock-clear iphone
```

## Run private iOS QA from a Linux controller

Want to keep Xcode, Apple runtimes, test products, and signing keys strictly on a company Mac while Linux triggers jobs and collects results? Use the [Mac-only workflow](../examples/linux-mac/mac-only.toml). (Skip the [Linux + Mac comparison runner](../examples/linux-mac/README.md) if you don't want Linux running `x86sim`.)

### Pick the right artifact

- **Prebuilt simulator `.app`:** Installing and launching a compatible simulator `.app` works on a Mac simulator (`mac-native`) or `linux-x86sim` (note: running Apple simulator runtimes on Linux still falls outside Apple's standard grant; see below). XCTest also needs the matching test products. Newer [x86Sim releases](https://github.com/x86sim/x86sim/blob/fbbcafdfb34eb3a899e56f26e0f2039524281429/README.md#quick-start) can handle input, install, and launch without `SimulatorHID` or `CoreSimulatorBridge`.
- **Signed device `.ipa`:** `physical-ios` passes the original `.ipa` unchanged to `xcrun devicectl device install app` on a paired Mac. Xcode must accept the signature and provisioning profile for that phone. See [Backend capabilities](PARITY.md) for driver limits.

### Licensing note for internal testing

Prebuilding, keeping CI private, and avoiding Apple logins on Linux do not change the hardware terms in the [Xcode and Apple SDKs Agreement](https://www.apple.com/legal/sla/docs/xcode.pdf). Review [Apple licensing risks](../NOTICE.md#apple-licensing-risks) and the [Apple Developer Program License Agreement](https://developer.apple.com/support/terms/apple-developer-program-license-agreement/) (§5.4 certificate revocation, §11.2 termination) with your team or Apple Developer Support.

### Step-by-step setup

1. Install the same Simbox version on both Linux and your Mac, and set `SIMBOX_CONSOLE_URL` on both to your trusted HTTPS [self-hosted console](../deploy/README.md).
2. On Linux (with `SIMBOX_AUTH_TOKEN` set privately), create a one-time join code:

   ```bash
   simbox mesh code --node-id team-mac
   ```

3. On the Mac, set `SIMBOX_JOIN_CODE` privately and point `APP_REPO` at a clean Git checkout with matching `xcodebuild build-for-testing` products under Git-ignored `.simbox/Products/`. Only enable `--allow-remote-exec` for trusted operators and repos — commands run with the Mac user's permissions:

   ```bash
   git -C "$APP_REPO" rev-parse HEAD
   simbox join "$SIMBOX_CONSOLE_URL" --backend mac-native --node-id team-mac \
     --allow-remote-exec --exec-root "$APP_REPO"
   ```

4. On Linux, set `APP_REV` to the Mac's commit SHA, update `examples/linux-mac/mac-only.toml` with your `.xctestrun` filename and simulator, and run the pinned job:

   ```bash
   simbox workflow run regression --spec examples/linux-mac/mac-only.toml \
     --node team-mac --source-rev "$APP_REV" --json
   ```

The revision check covers the Git checkout on the Mac — verify ignored build products separately against your own records. Remote execution returns command stdout and stderr in the receipt (and `--json` prints them), so keep the returned logs and receipt private.

## Export a signed iPhone app on a Mac

This route is experimental. Read [Before signing or submitting](../NOTICE.md#before-signing-or-submitting) first.

Use an authorized Mac with Xcode, a signing identity, a manual provisioning profile, the same Simbox version at `~/.local/bin/simbox`, and a clean reviewed checkout at `~/simbox-source`. On Linux, pin the Mac's SSH host key in `~/.ssh/known_hosts` (port 22) and use key-based SSH.

Plan offline first (`MAC=user@host`, `APP_REV`=full lowercase commit SHA, plus your bundle ID, team ID, and profile UUID):

```bash
simbox physical-ios export --mac "$MAC" --project examples/physical-ios/SimboxProbe.xcodeproj \
  --scheme SimboxProbe --bundle-id "$BUNDLE" --revision "$APP_REV" \
  --team "$TEAM" --profile "$PROFILE" --method debugging --dry-run --json
```

When approved, drop `--dry-run` to run Xcode and verify the exported signature on the Mac. Linux verifies the transfer digest, bundle, build, signing metadata, and CMS integrity with OpenSSL (saved under `$SIMBOX_HOME/physical-ios`), while Apple trust and provisioning decisions remain with Apple tools and the phone. The separate `app-store-connect` method exports locally and returns the artifact without uploading or authorizing a USB test.

Next, run an offline device preflight using your exported `IPA` path and SHA-256 `DIGEST`:

```bash
simbox physical-ios run --ipa "$IPA" --sha256 "$DIGEST" --revision "$APP_REV" \
  --bundle-id "$BUNDLE" --dry-run --json
```

After an approved probe and pin, replace `--dry-run` with `--confirm-install` for one operation: `install` (version check), `run` (CoreDevice launch + stdout challenge), or `manual` (open the app on the phone within 90 seconds). Existing bundles are refused; inspect the phone after any interrupted install before retrying.

## Inspect an authorized iPhone from Linux

Connect one explicitly authorized iPhone over USB on a dedicated Linux account with an existing `usbmuxd` pairing. Install upstream `pymobiledevice3==11.77.5` in an isolated venv at `$SIMBOX_HOME/physical-ios/venv` (or pass `--python /abs/path/to/python`), and keep the parent `$SIMBOX_HOME/physical-ios` directory owner-only (`chmod 0700`). Simbox verifies the version before touching USB and never pairs or alters Developer Mode:

```bash
simbox physical-ios probe --json
```

The probe checks existing USB services and RSD advertisements only — it never installs, launches, captures screenshots, or reads app data. Add `--pin` only when authorized to save that phone's local fingerprint.

## Run on a real iPhone

> **Warning: this route is experimental and at your own risk.** It signs on Linux, which goes against our advice to use an authorized Mac. Read [Before signing or submitting](../NOTICE.md#before-signing-or-submitting) first.

Connect your iPhone over USB, sign in once, and deploy:

```bash
simbox dev auth
simbox dev device deploy .
simbox dev device deploy . --lldb   # attach the debugger
```

## Ship to TestFlight

Requires a paid Apple Developer account. Read [Apple licensing risks](../NOTICE.md#apple-licensing-risks) first: use an authorized Mac with supported Xcode for App Store and TestFlight builds.

- **Authorized Mac workflow:** Archive, sign, validate, and upload directly with Xcode / `xcodebuild` on your Mac. To export a signed archive locally on a paired Mac for review without uploading, you can also use `simbox physical-ios export --method app-store-connect` (see [Export a signed iPhone app on a Mac](#export-a-signed-iphone-app-on-a-mac)).
- **Note on `simbox dev ship`:** `simbox dev ship` delegates to the Linux `x86sim` toolchain (it runs on Linux `x86_64` only — not on macOS — and does not route to a Mac worker). Review [Apple licensing risks](../NOTICE.md#apple-licensing-risks) before using Linux packaging tools. With x86Sim v0.18.0, a store or notarized build stops with a notice about those terms until you accept the risk yourself; its message says how. Simbox never accepts it for you.

## Common questions

### Can I run a Kotlin or Compose Multiplatform iOS app?

[Kotlin/Native requires macOS to link final Apple binaries](https://kotlinlang.org/docs/native-target-support.html#hosts). Build an **arm64 iOS Simulator** `.app` (`iosSimulatorArm64`) on macOS, copy the full `.app` bundle (with embedded frameworks) to Linux, and launch it on a running simulator:

```bash
simbox native install iphone ./MyApp.app
simbox native launch iphone com.example.MyApp
```

End-to-end KMP/CMP support is not yet live-verified; share your results in [issue #39](https://github.com/anshpay/simbox/issues/39).

### Can I attach a SIM or provision an eSIM?

No. Simulated iPhones have no cellular modem, and attaching a modem to Linux does not expose cellular hardware to iOS apps.

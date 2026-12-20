# Building apps

Build, run, test, and ship Apple apps from Linux. You should already have a working simulator; see
[Getting started](getting-started.md). For a Linux controller with no local simulator, skip to
[private iOS QA](#run-private-ios-qa-from-a-linux-controller).

## Install the build tools

```bash
simbox setup --dev
```

This installs Swift, [xtool](https://github.com/xtool-org/xtool), and an iOS SDK made from your
`Xcode.xip`. If the archive is outside the current directory and `~/Downloads`, pass its
path again with `simbox setup --dev --xcode /path/to/Xcode.xip`.

React Native, Flutter, Rust, and some Xcode projects need extra tools. This command shows what you
have and the exact command for each missing piece:

```bash
simbox dev status
```

## Create and run an app

```bash
simbox new MyApp
cd MyApp
simbox run
```

`simbox run` builds the app, starts the simulator if needed, installs the app, and opens it. Run it
again after each change; only the files you changed are rebuilt.

To run on a different simulator, use `simbox run --device ipad`.

## Use an existing project

`simbox run` also accepts React Native and Expo project folders. Convert an Xcode project first:

```bash
simbox dev convert MyApp.xcodeproj
```

For React Native and Expo, start the Metro bundler to get live reloading:

```bash
simbox dev metro .
simbox dev reload
simbox dev metro . --stop
```

For Flutter on x86Sim, build and install the debug simulator app.

```bash
simbox dev flutter build . --simulator
simbox native install iphone build/ios-linux-sim/Runner.app
```

The [x86Sim Flutter builder](https://github.com/x86sim/x86sim/blob/fbbcafdfb34eb3a899e56f26e0f2039524281429/tools/launcher/core/src/dev/build/flutter.rs#L1-L14)
uses the JIT engine on the simulator. Without `--simulator`, it produces an unsigned
release `build/ios-linux/Runner.ipa` for a physical iPhone. That device engine can
show a black screen on x86Sim. Unpacking the IPA won't turn it into a simulator build.

### Compile Dart ahead of time for x86Sim

The experimental `--simulator --release` and `--simulator --profile` builds
require a custom Flutter engine. Even the [official release and profile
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

## Run private iOS QA from a Linux controller

For private CI, keep Xcode, Apple runtimes, test products and signing keys on a
company Mac. Linux can submit jobs and collect results without a local simulator.
The [Mac-only workflow](../examples/linux-mac/mac-only.toml) runs an existing XCTest
suite on the Mac. The [comparison runner](../examples/linux-mac/README.md) also
copies the app to Linux and runs x86Sim, so skip it for this setup.

### Choose the right artifact

- **Prebuilt simulator `.app`.** Building on a Mac avoids compiling against an SDK
  on Linux. Running the app on `linux-x86sim` still executes Apple's iOS Simulator
  runtime and frameworks on Linux. Simbox's Xcode extraction path also supplies
  `SimulatorHID` and `CoreSimulatorBridge`. [Newer x86Sim versions](https://github.com/x86sim/x86sim/blob/fbbcafdfb34eb3a899e56f26e0f2039524281429/README.md#quick-start)
  can handle input, install and launch without those two components.
  A bare app bundle is enough for installation and launch
  on a compatible simulator. XCTest needs the test products too.
- **Signed device `.ipa`.** The `physical-ios` driver passes the original archive to
  `xcrun devicectl device install app` on a paired Mac without modifying or re-signing
  it. Xcode must accept the archive and its signature and provisioning must cover the
  device. This driver supports install and launch. See [driver limits](PARITY.md) for
  test automation. A `mac-native` simulator needs a simulator `.app`, and x86Sim may
  convert or re-sign a device package.

### Check the terms for internal testing

Prebuilding, keeping CI private and omitting Apple credentials do not change the
hardware restrictions in the [Xcode and Apple SDKs Agreement](https://www.apple.com/legal/sla/docs/xcode.pdf).
Running extracted Apple simulator components on non-Apple Linux falls outside
the standard grant. Review [Apple licensing risks](../NOTICE.md#apple-licensing-risks)
with your legal team, including the rules for shared CI.

We know of no published Apple decision revoking membership or certificates specifically
for this private CI setup. That gives no assurance about enforcement. The
[Apple Developer Program License Agreement](https://developer.apple.com/support/terms/apple-developer-program-license-agreement/)
covers certificate revocation (§5.4) and termination (§11.2). Ask Apple Developer
Support about your team's agreements.

### Run the regression suite on the Mac

Install the same Simbox revision on both hosts. Set `SIMBOX_CONSOLE_URL` to your
trusted [self-hosted console](../deploy/README.md) over HTTPS on both. On Linux,
supply `SIMBOX_AUTH_TOKEN` privately and generate a one-time code.

```bash
simbox mesh code --node-id team-mac
```

On the Mac, set `SIMBOX_JOIN_CODE` privately to that code and `APP_REPO` to a
dedicated, clean Git checkout of your app. Prepare matching `xcodebuild build-for-testing`
products under the Git-ignored `.simbox/Products/` in that checkout. Preserve the
relative paths to test bundles and the host app. Edit the example spec on Linux
to match the actual `.xctestrun` filename and an available simulator on the Mac.

Only enable remote execution for trusted operators and projects. Commands run with
the worker user's privileges. Leave this worker running.

```bash
git -C "$APP_REPO" rev-parse HEAD
simbox join "$SIMBOX_CONSOLE_URL" --backend mac-native --node-id team-mac \
  --allow-remote-exec --exec-root "$APP_REPO"
```

On Linux, set `APP_REV` to the full expected Git commit from the Mac. From the
Simbox checkout, pin the job to that worker with `--node`.

```bash
simbox workflow run regression --spec examples/linux-mac/mac-only.toml \
  --node team-mac --source-rev "$APP_REV" --json
```

The revision check covers the Git checkout. Verify the ignored test products
separately against your build records. The command requests no output artifact.
Keep the returned logs and receipt private.

## Test

```bash
simbox dev test . --device iphone             # check that the app starts
simbox dev test . --device iphone --xctest    # run your XCTest and Swift Testing suites
```

## Find problems

```bash
simbox turbo logs iphone com.example.myapp
simbox turbo profile iphone com.example.myapp --secs 10 --format speedscope --out profile.json
```

Mock a network response without a proxy:

```bash
simbox turbo net mock-add iphone https://api.example.com/v1 --status 500
simbox turbo net mock-clear iphone
```

## Export a signed iPhone app on a Mac

Prepare a genuine, authorized Mac with Xcode, a local signing identity and the
installed manual profile for your bundle. Install the same Simbox revision as
`~/.local/bin/simbox` on the Mac. Use a dedicated, reviewed checkout at
`~/simbox-source` with the exact commit, project and shared scheme tracked.
Check ignored files and build scripts yourself. The Mac checks Git status and
HEAD before and after the build. It does not attest ignored inputs.

On Linux, independently verify the Mac SSH host key and provision the exact
entry in `~/.ssh/known_hosts` for port 22. Use noninteractive credentials.
Set `MAC` to the trusted user@host, `APP_REV` to the full lowercase Git revision,
and supply your bundle, team ID and profile UUID privately. Plan offline first.

```bash
simbox physical-ios export --mac "$MAC" --project examples/physical-ios/SimboxProbe.xcodeproj \
  --scheme SimboxProbe --bundle-id "$BUNDLE" --revision "$APP_REV" \
  --team "$TEAM" --profile "$PROFILE" --method debugging --dry-run --json
```

The plan checks syntax only. After authorization, omit `--dry-run` to run Xcode
and verify the exported signature on the Mac. Linux checks the transfer digest,
bundle, build, signing metadata and CMS integrity with OpenSSL. Apple trust and
provisioning decisions remain with Apple tools and the phone. Keep the manifest
and unchanged IPA under `$SIMBOX_HOME/physical-ios`. The Mac retains the archive.
The separate `app-store-connect` method only exports locally on the Mac and
returns the artifact to the controller. It never uploads or authorizes a USB test.

For an offline device preflight, set `IPA` and `DIGEST` from your trusted debugging
export. A dry run alone supplies no evidence that the phone accepted the build.

```bash
simbox physical-ios run --ipa "$IPA" --sha256 "$DIGEST" --revision "$APP_REV" \
  --bundle-id "$BUNDLE" --dry-run --json
```

After a separately approved probe and pin, choose **one** authorized operation
and replace `--dry-run` with `--confirm-install`. Use `install` for version readback,
`run` for CoreDevice launch and a fresh stdout challenge, or `manual` for the
probe app's shared Documents challenge. For manual mode open the app yourself
within 90 seconds. Existing bundles are refused. An interrupted install may
leave the app installed. Inspect the phone before considering another attempt.

## Inspect an authorized iPhone from Linux

Use a dedicated Linux account and an existing trusted USB pairing with local
usbmuxd. With explicit permission for one phone, connect only that phone.
Install upstream `pymobiledevice3==11.77.5` in an isolated environment at
`$SIMBOX_HOME/physical-ios/venv` or use `--python` with its absolute interpreter
path. Keep `physical-ios` owner-only (0700). Simbox checks the version before USB
access. It never asks the phone to pair or changes Developer Mode.

```bash
simbox physical-ios probe --json
```

The probe opens existing USB services and checks RSD advertisements. It never
installs, launches, reads app data, captures the screen, streams logs or runs
tests. Null and unknown mean unobserved. A service advertisement alone cannot
prove execution. A nonzero exit includes a failure class when a probe stage
fails. Check `install_ready` separately if launch services are missing.
Only add `--pin` when authorized to save the selected phone locally. A partial
probe can save a pin when identity, trust and Installation Proxy were confirmed.
Keep the local fingerprint private. Live sign-off requires a separate approved
test with the signed development export.

## Run on a real iPhone

Connect the phone by USB, then:

```bash
simbox dev auth                    # sign in with your Apple ID, once
simbox dev device deploy .
simbox dev device deploy . --lldb  # attach the debugger
```

## Ship to TestFlight

This needs a paid Apple developer account. Read [Apple licensing risks](../NOTICE.md#apple-licensing-risks) first: use an authorized Mac with
a supported Xcode for release builds. Run both commands on that authorized Mac. They use the local toolchain and do not route to a mesh worker.

```bash
simbox dev ship .             # build, sign, and validate
simbox dev ship . --upload    # also upload to TestFlight
```

## Can I run a Kotlin or Compose Multiplatform iOS app?

[Kotlin/Native requires macOS to link final Apple binaries](https://kotlinlang.org/docs/native-target-support.html#hosts).
The slim SDK and `xtool` don't change that. On x86_64 Linux you can produce an
Apple-target `.klib` without cinterop dependencies, but simbox needs a complete app.

To try a prebuilt app, use your project's Gradle and Xcode build on macOS.
Choose an **arm64 iOS Simulator** destination (`iosSimulatorArm64` in Kotlin)
and copy the entire resulting `.app` directory to Linux, including any embedded
frameworks. A device build targets a different platform even when it uses arm64.

With `iphone` running, replace the example path and
bundle ID with your app's path and `CFBundleIdentifier` from its `Info.plist`.

```bash
simbox native install iphone ./MyApp.app
simbox native launch iphone com.example.MyApp
```

We haven't verified a Kotlin or Compose Multiplatform app end to end.
If you try it, please share your versions and whether the app launches,
renders and responds to input in [#39](https://github.com/anshpay/simbox/issues/39).

## Can I attach a SIM or provision an eSIM?

No. The simulated iPhone has no cellular modem. Connecting a modem to the Linux
host doesn't expose it to iOS apps through simbox. Changing a carrier label or
signal bars in a screenshot would only change the display.

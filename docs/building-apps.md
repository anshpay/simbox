# Building apps

Build, run, test, and ship Apple apps from Linux. You should already have a working simulator; see
[Getting started](getting-started.md).

## Install the build tools

```bash
simbox setup --dev
```

This installs Swift, [xtool](https://github.com/xtool-org/xtool), and an iOS SDK made from your
`Xcode.xip`. You only do it once.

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

For Flutter, build a simulator app, then install the `.app` it produces:

```bash
simbox dev flutter build . --simulator
simbox native install iphone path/to/Runner.app
```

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

## Run on a real iPhone

Connect the phone by USB, then:

```bash
simbox dev auth                    # sign in with your Apple ID, once
simbox dev device deploy .
simbox dev device deploy . --lldb  # attach the debugger
```

## Ship to TestFlight

This needs a paid Apple developer account. Read [Apple licensing risks](../NOTICE.md#apple-licensing-risks) first: use an authorized Mac with
a supported Xcode for release builds. Rebuilding on a Mac later does not undo an earlier violation.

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

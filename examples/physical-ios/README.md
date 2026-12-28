# Verify one source revision across five backends

Use a dedicated test target and the same clean Git revision for every build.
Review [Apple licensing risks](../../NOTICE.md#apple-licensing-risks) and use
only authorized hardware, runtimes and apps. Linux simulator and VM execution
falls outside the standard Apple grants on non-Apple hardware. No backend here
can substitute for an authorized Mac for signing or distribution.

Set `SIMBOX_HOME` to a private absolute directory and `REV` to the full output
of `git rev-parse HEAD`. Keep all outputs outside the checkout.

- **Simulators and Android emulators.** The probe displays the revision as four
  rows of red and blue cells. The harness checks each bit in a screenshot.
  Use a full-screen portrait device with no overlays.
- **Physical iPhone.** Simbox checks the embedded revision in the signed IPA
  before installation. At launch, it checks the app’s response for the challenge
  token, bundle ID and build number. It takes no screenshot.

The [Offstage CI build](../../docs/PARITY.md#offstage-mac-build) checked the
executable and embedded revision without launching the app. To compare app data
and sensor recordings, use the separate [parity probe](../parity-probe/README.md).

## Build

On the authorized Mac, run from the repository root with Xcode selected.
Use the resulting simulator app under the derived data products directory.
Choose a destination compatible with the intended simulator.

```bash
xcodebuild -project examples/physical-ios/SimboxProbe.xcodeproj -scheme SimboxProbe \
  -configuration Debug -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath "$SIMBOX_HOME/probe-derived" SIMBOX_SOURCE_REVISION="$REV" build
```

For a phone, use the [debugging export](../../docs/building-apps.md#export-a-signed-iphone-app-on-a-mac)
with your own registered bundle identifier and the same revision. Complete the
authorized USB probe and pin before considering installation.

For Android, use Linux, JDK 17, Android SDK platform 35 and build tools 35.0.0.
Set `ANDROID_HOME` to that SDK and run `bash examples/physical-ios/android/build.sh`.
It prints the APK path after verifying a disposable debug signature. It requires
Git, OpenSSL, zip and GNU timeout. **Use a fresh, empty test AVD for each new APK.**
Each build uses a new disposable key for the same package. Android rejects an
update signed with another key (`INSTALL_FAILED_UPDATE_INCOMPATIBLE`). If you
see this error, select a fresh AVD. Simbox never uninstalls the earlier probe
or deletes its data. The `--fixture` option is only for testing compilation
without a committed input revision.

## Run one authorized target

Get the CAS ID with `simbox fabric artifact hash "$APP" --json` for the simulator
app or APK. Check it against the trusted build record. For the IPA use the
export manifest's raw SHA-256 instead. Set `APP`, `DIGEST`, `BACKEND`, `DEVICE`
and `BUNDLE` accordingly. An install may change state. The command can create
or boot simulators and leaves them running. Only use it after approval.

```bash
simbox acceptance --revision "$REV" --backend "$BACKEND" --device "$DEVICE" \
  --app "$APP" --digest "$DIGEST" --bundle-id "$BUNDLE" --confirm-install --json
```

| Backend | Target and options |
| --- | --- |
| linux-x86sim | Dedicated compatible iPhone simulator, simulator app with bundle ID org.example.SimboxProbe |
| mac-native | Dedicated Mac simulator, same simulator build when compatible |
| android | Dedicated AVD, APK package org.example.simboxprobe |
| linux-kvm-vm | Running registered VM and `--guest-simulator` with its booted simulator UUID |
| physical-ios | Omit `--device`. Use a fresh development IPA. Add `--manual` only for the Documents challenge. |

For guest sessions independently pin the VM key in `$SIMBOX_HOME/known_hosts`
for the registered loopback port. Never reuse host
keys across guests. The VM must already have a working Xcode simulator.
The harness does not start guests, recover or reset them. Inspect the target
after any failure before considering another attempt.

## Interpret evidence

Collect the private receipt files from trusted operators. The JSON summary
does not authenticate their origin or attest the source checkout. Check
operator identity, revision and artifact digests independently. Supply at most
one receipt per backend. Never include device identifiers or credentials.

```bash
simbox acceptance --revision "$REV" --receipt "$FIRST" --receipt "$SECOND" --json
```

Omit all receipts to see the empty matrix. The offline command returns nonzero
until all five have live app evidence. Missing, mocked and failed rows cannot
pass. The separate signing column records policy limits. Even a complete app
matrix leaves lifecycle, cloud CI and release approval as separate gates.

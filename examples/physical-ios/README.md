# Verify one source revision across six backends

Use a dedicated test target and the same clean Git revision for every build.
Review [Apple licensing risks](../../NOTICE.md#apple-licensing-risks) and use
only authorized hardware, runtimes and apps. Linux simulator and VM execution
falls outside the standard Apple grants on non-Apple hardware. No backend here
can substitute for an authorized Mac for signing or distribution.

Set `SIMBOX_HOME` to a private absolute directory and `REV` to the full output
of `git rev-parse HEAD`. Keep all outputs outside the checkout. The probe reads
the revision from the build and paints its hex digits as four rows of red and
blue cells. The harness checks each bit in the screenshot. Use a full-screen
portrait phone with no overlays. The physical phone uses an app challenge
instead of screen capture.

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
Git, OpenSSL, zip and GNU timeout.

The default package is `org.example.simboxprobe`. Use a fresh test AVD for
each default build because Android rejects updates signed with a different
key (`INSTALL_FAILED_UPDATE_INCOMPATIBLE`).

To reuse a dedicated AVD, build a separate package for each run.

```bash
APP=$(bash examples/physical-ios/android/build.sh --isolated)
BACKEND=android
REV=$(git rev-parse HEAD)
```

Copy the printed `Package:` value into `BUNDLE` for the acceptance command
below. Use the same APK when computing its digest. Each isolated build adds
a new installation and leaves previous probes and their data in place.
The launcher class remains `org.example.simboxprobe.Probe`. Use `--fixture`
only for compilation tests. It embeds a zero revision even with `--isolated`.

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
| android | Dedicated AVD, package printed by the APK build |
| linux-kvm-vm | Running registered VM and `--guest-simulator` with its booted simulator UUID |
| mac-tart-vm | Running Tart VM on bare-metal Apple Silicon, `--tart-user` and `--guest-simulator` |
| physical-ios | Omit `--device`. Use a fresh development IPA. Add `--manual` only for the Documents challenge. |

For guest sessions independently pin the VM key in `$SIMBOX_HOME/known_hosts`
for the registered loopback port or the IP reported by Tart. Never reuse host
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
until all six have live app evidence. Missing, mocked and failed rows cannot
pass. The separate signing column records policy limits. Even a complete app
matrix leaves lifecycle, cloud CI and release approval as separate gates.

Failed probe receipts keep `failure_class` and add `failure_stage`. For example,
`"failure_stage": "boot"` means boot failed before installation. Use the stage
to locate the failed operation. It does not identify the underlying cause.

- `artifact` covers staging and digest checks. `revision` checks the packaged probe.
- `preflight` covers backend eligibility and guest readiness.
- `ensure`, `boot`, `install`, `launch` and `screenshot` identify device operations
  when the backend reports them. `verification` covers incomplete simulator
  evidence without a known failing operation.
- `frame` checks the captured image against the requested revision.
- `phone` covers the physical iOS action and its evidence checks.

The matrix accepts older failed receipts without a stage. It rejects unknown
stages and stages on other statuses. Invalid command options and malformed
revision arguments still fail before a probe receipt is issued.

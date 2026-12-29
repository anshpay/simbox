# Roadmap

An app says “Saved.” Did it actually store the data? Our next milestone is to run that check on Android and iOS, show the first difference, and let a developer repeat just the failing case.

See the [release history](CHANGELOG.md) for shipped changes and the [backend matrix](docs/PARITY.md) for the evidence behind each capability.

## Currently working

- **Local verification.** The [offline expense example](examples/offline-expense/README.md) shows how a retry can charge a customer twice. Reduce and replay the failure with the CLI, then verify the fix against SQLite with the CLI or MCP.
- **[Check saves offline](examples/parity-probe/README.md#check-android-and-ios-together).** Verify each recording against its expected build, launch ID and optional SHA-256 kept at collection. The Android and iOS report shows the first difference in storage or digest checks. With [pinned worker receipts](examples/parity-probe/README.md#require-automatic-worker-receipts), it also checks the pair ID and revision and shows what each worker reported about interaction and cleanup. Live Android and iOS runs remain open.
- **[Check hold-still recordings](examples/parity-probe/README.md#check-hold-still-results-on-both-platforms).** Bind the first manual reset to a preselected launch ID. Use `verify-still` for one recording or `still-report` for both. Missing readings are inconclusive. Readings outside the provisional limits fail.
- **Android emulator recovery.** The [native Android driver](docs/PARITY.md#android-lifecycle-and-state) passed live lifecycle and state checks on v0.3.0. Live APK verification and sweeps with the Python driver [remain open](#still-to-prove).
- **Apple silicon CI.** Offstage granted Simbox [$10,000 in CI credits](https://offstage.cloud/oss). A [manual Mac build](docs/PARITY.md#offstage-mac-build) compiled SimboxProbe for iOS Simulator and checked the embedded source revision.

## Experimental

The [parity probe](examples/parity-probe/README.md) compares a phone with a simulator on the **same platform and build**. It reports each observation as matched, different or untested.

- **Android.** The probe compared recordings from one Android 17 phone and one Android 15 emulator. The OS versions differ. Repeat on matched versions before attributing a difference to emulation.
- **iPhone.** One iPhone recorded stillness, tilt, walking and leaving and returning to the app. The app also runs under x86Sim. The paired comparison is still open.
- **Motion replay.** Try the [synthetic tilt recording](examples/motion/README.md). The comparison tool still marks tilting and walking as untested on both platforms. On x86Sim 0.18, raw gyroscope readings can be about 57 times too small. We need to identify which readings are affected.

## Coming soon

The first test uses the same three controls in both [parity apps](examples/parity-probe/README.md). Start over, hold still for ten seconds, then save.

1. **Verify a fresh save on each platform.** Run the [manual launch](examples/parity-probe/README.md#launch-a-manual-run) on both live targets at the same revision. Accept the fresh recording, then substitute an old one. The same “Saved” screenshot must never make the old recording pass.
2. **Run on Apple's simulator.** Boot a disposable simulator on an Offstage Mac, launch [SimboxProbe](examples/physical-ios/README.md), verify the revision on screen and reject a wrong revision. Test state restore, then drive the parity app with XCUITest. Remove only the simulator created for the run.
3. **Drive Android with [Google ARTEMIS](https://github.com/google/artemis).** Preview the target and data sent to the model. Limit the task to one app on one reserved emulator. Refuse a second writer, stop on timeout or disconnect and confirm cleanup before reuse. Verify the recording independently of the agent's answer.
4. **Show the first difference in a PR.** Build both apps from the same revision. Check each platform’s recording separately, then compare the save results. Include the first failed check and rerun instructions in a private offline report. Missing evidence makes the result inconclusive and blocks a required check.
5. **Measure reliability and speed.** Once the acceptance checks pass, compare base and candidate on the same Mac, runtime and app fixture. Record failures, cleanup, launch time and memory use alongside [existing benchmarks](docs/benchmarks.md). Keep model latency separate from simulator timing.

Use the same run ID in the CLI, Python API, MCP, CI and offline report. Show the agent’s answer, app checks and cleanup separately. Keep screenshots and logs private by default.

## Next

- Check toolchains, build targets and worker availability before reserving a device. Show which steps a project supports in a dry run.
- Let observers follow an agent session while only one person or agent controls the device. Reject stale screen references after a restore and let the owner cancel the task.
- Replay real tilt and walk recordings on both platforms and compare the results with the original phones. Compare Apple's simulator with x86Sim separately.
- Exercise low-memory recovery on phones and emulators. Expand to authorized physical Android devices after cancellation and safe reuse work on disposable emulators.
- Turn reviewed agent actions into editable Maestro tests, import Detox results and show skipped steps. Link actions to screenshots, errors and changes in app state on a redacted timeline.
- Add a browser view for reviewing recordings side by side. Let the device owner grant and revoke control, and delete recordings. Keep private reports usable offline.
- Test device settings and accessibility changes on supported backends. Check that each setting took effect and restore the original values after the run.
- Simplify duplicated driver logic as we work on it. Preserve behavior and measure the effect on speed and reliability.

## Still to prove

These have code but not enough evidence. Record results against the exact commit tested, using the [verification matrix](docs/engineering/verification-matrix.md).

- `mac-native` on a real Mac, and saving and restoring app data on `linux-x86sim`.
- Installing and launching a signed app on a paired iPhone through `physical-ios`. Screenshots from a real iPhone are not available.
- The [guest acceptance path](examples/physical-ios/README.md) on a running VM. This comes before any new device operations.
- APK checks and `simbox sweep` on a running Android emulator.
- Starting a simulator on Railway. Only the console has been tested there. See [known issues](docs/engineering/known-issues.md).
- [Deductive proofs](docs/v2/PROOFS.md) of the kernel. The Kani checks are bounded and do not replace them.

## Later, if it can be shown honestly

- Losing a Bluetooth connection, and receiving a notification.

## Release gates

These apply to every release from 0.2.0 on. [RELEASE_PROCESS.md](docs/v2/RELEASE_PROCESS.md) has the steps, including the smaller set for 0.1.x maintenance releases. Work on one milestone at a time in small reviewed PRs to `main`. A failed gate keeps the team on that milestone.

**Nightly gate.** On Ubuntu and macOS, with a real SQLite client and HTTP service:

1. Snapshot before an upload. Fork a control and a retrying candidate, apply `drop_after_commit`, and observe that the server committed before the reply disappeared.
2. Show that `equiv` detects duplicate spending in a deliberately faulty implementation. Minimize the trace with `shrink`, then replay it and `verify` the violation. Locate the first failing revision with `bisect`.
3. Run a fixed implementation as a passing control. Save the seed and the redacted counterexample.
4. Exercise MCP and the CLI against the same world.
5. Install 0.1.7, upgrade in place, run native and legacy commands, then reinstall 0.1.7 and repeat the legacy checks.

**Production gate.** Before the tag, require the complete Nightly on the release commit, bounded kernel checks, independent review and a tested rollback. Promote the same binaries and wheels. After publishing, verify the public GitHub and PyPI digests and the container images for both architectures.

**Changes to these areas also need:**

| Area | Evidence |
| --- | --- |
| `snap`, `fork`, `chaos` | Forced full-copy fallback, interrupted staging, concurrent writers, a full disk and proxy limits. No partial world and no change to the parent after recovery. |
| `diff`, `equiv`, `verify`, `bisect`, MCP | The expense example's offline queue and schema migration, compared across SQLite, JSON, plist and HTTP, with malformed input and a stale MCP request. A failing trace and a passing fix that reproduce from a fresh install on Linux and macOS. |
| Android, `linux-x86sim` and `mac-native` drivers | Missing-tool fallback, provenance refusal, capture, restore and teardown. Live evidence for each driver advertised as live-verified, including cleanup that touches only the right device. Tier 0 again without accelerators. |
| Multi-participant worlds, QEMU replay, proofs | One participant crashed during a coordinated snapshot, and a recorded VM run replayed to its divergence. Published proof scope, assumptions and tool versions. Explicit limits for unsupported hardware and uncontrolled effects. |
| Container images | Restricted CPU-only startup on amd64 and arm64. Optional accelerators with and without their prerequisites. |

A skipped hardware test cannot qualify a driver. A bounded check cannot justify an unbounded claim.

## Not planned

- **Apple software in Simbox.** It will never ship Xcode, macOS, SDKs, IPSWs, simulator runtimes or device models, or bypass DRM.
- **Claims that Apple allows this.** Running Apple software on hardware not made by Apple is outside Apple's terms. See [NOTICE.md](NOTICE.md#apple-licensing-risks).
- **Our own simulator or VM engine.** Simbox uses x86Sim, reims-vgpu, xtool and QEMU and does not fork them.
- **Python dependencies at run time.** `src/simbox/` uses only the standard library.

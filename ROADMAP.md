# Roadmap

This is the only roadmap. It covers the Python and Rust code. [CHANGELOG.md](CHANGELOG.md) lists what has shipped, and [docs/PARITY.md](docs/PARITY.md) lists what each backend can do and how it was tested.

The goal: test an app on a simulator or emulator and know how far to trust the result, because the same app was compared with a real phone.

## Now

- **Real movement on Android.** Record a tilt and a walk on a real phone, play them into an emulator with `simbox play`, and show the comparison.
- **Real movement on iPhone.** A tilt and a walk have been recorded on a real iPhone. Play them into an iPhone simulator and show the comparison. With x86Sim 0.18, apps that read the raw gyroscope get a turning speed about 57 times too small. Find out which readings are affected and what can be done.
- **The comparison app on a real iPhone.** The app in [examples/parity-probe](examples/parity-probe) has run on one real iPhone and recorded it lying still, a tilt, a walk, and leaving the app and coming back. Still to do: the side-by-side comparison of that phone and a simulator.

## Next

- **Low memory.** Show how an app behaves when a phone runs short of memory, on the phone and on the emulator.
- **Less code.** Remove unused code, break up the longest functions, and stop keeping the same driver logic in both Python and Rust.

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

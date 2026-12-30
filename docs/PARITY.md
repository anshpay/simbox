# Backend Capability & Parity Matrix

Simbox ties together local verification, Linux simulators, macOS VMs, team Macs, Android emulators, and physical devices under one CLI and `simbox.toml`.

Every backend has different technical limits — and different Apple licensing rules. This page gives you an honest, up-to-date picture of what works in `v0.5.0`, what is still in progress on the [roadmap](../ROADMAP.md), and when to use an upstream tool directly.

> **Apple licensing reminder**
>
> Apple's licensing terms still apply. Running Apple simulators, Xcode SDK components, or macOS VMs on non-Apple Linux hardware falls outside Apple's standard grants. Use an authorized Mac and supported toolchain for release work. See [Apple licensing risks](../NOTICE.md#apple-licensing-risks).

---

## Coordinated snapshots and QEMU replay

Coordinated snapshots and replay remain Rust APIs in `simbox-world`. In v0.5.0,
independent writable forks can change during a snapshot. Participants still need
to pause. On Linux, the replay child receives `SIGKILL` if its parent dies.

### v0.4.0 Linux evidence

The results below come from x86-64 Linux on 2026-12-21 at
[`3d0e2811647df719f3c71ab044ceb27d79780b85`](https://github.com/anshpay/simbox/commit/3d0e2811647df719f3c71ab044ceb27d79780b85),
before the v0.4.0 version bump. They cover the additional Linux checks only. The
[proof record](v2/PROOFS.md) lists the bounds and unexecuted deductive checks.

### Coordinated snapshots

[`MultiWorld::snapshot`](../crates/simbox-world/src/multi.rs) publishes one generation
for 2–32 local participants. Each driver must pause every writer and prevent new opens
throughout capture, even if a participant dies. A missing pause driver yields
`Cut::InconsistentLimitation` naming the participant. Drain in-flight messages and
external services before pausing if they matter to the snapshot. Deadlines are
cooperative between filesystem operations and cannot interrupt a blocked system call.
After a lost reply, inspect the intended generation and compare the operation ID before retrying.

All 14 integration tests, eight related unit tests and one rollback control passed.
Killing the backend after staging the client preserved the previous generation and
source bytes. After restart, all three participants published together. Tests checked
SQLite WAL balances, parent isolation, independent fork writes and coordinator crashes
on both sides of the commit.

### QEMU record and replay

[`qemu_rr::Controller`](../crates/simbox-world/src/qemu_rr.rs) uses `icount` and `rr`
on a **diskless x86 PC with TCG only**. KVM, networking and passthrough are unsupported.
Only replay trusted local bundles. A match covers sampled CPU registers and QMP events
at the recorded instruction counts. Missing observations are inconclusive. Unsampled memory
and device state remain unverified, and external effects remain uncontrolled.

QEMU 11.1.90 (development build) ran the [tiny guest test](../crates/simbox-world/tests/qemu_rr.rs)
with reflink and forced copy. In each mode, two clean replays matched before an injected
register digest mismatch was detected at the second checkpoint. The default
suite passed 28 integration and nine unit tests.

A separate run changed only the second expected register digest to the firmware
digest. The original ledger matched. A fresh process loaded the saved
`Outcome::Diverged` and passed its `replay` plan to `Controller::replay` with
the same bundle. It reproduced the mismatch at zero-based step 1, instruction
13,702,141. A new recording can stop at different instruction counts.

To repeat the live test, set `SIMBOX_QEMU` to the absolute path of a trusted
`qemu-system-x86_64` with a sibling `qemu-img`. The test generates its own 64 KiB ROM.

```bash
cargo test --locked -p simbox-world --test qemu_rr -- --ignored --exact live_tiny_guest --nocapture
SIMBOX_FORCE_COPY=1 cargo test --locked -p simbox-world --test qemu_rr -- --ignored --exact live_tiny_guest --nocapture
```

## Tier 0 (Native Rust World Engine)

**Live-verified on v0.3.0** · [Tier 0 control](#tier-0-control) · 8/8

`EvidenceTier::DeterministicSim` describes the local snapshot evaluation. The oracle keeps
its own `snapshot` or `local_command` label. In 0.3.0, `verify --world` gained a separate
`kernel_receipt` and `kernel_pin`. A digest verifies integrity against an independently
trusted pin. It cannot establish hardware provenance. `EvidenceTier::FormalProof` applies
only to the documented bounded checks.

Introduced in `0.2.0`, Simbox's Rust verification engine (`snap`, `fork`, `chaos`, `diff`, `equiv`, `verify --world`, `shrink`, `bisect`, and the local tools in `simbox mcp`) works locally with zero VMs or Apple downloads:

| Distribution | Supported hosts | What's included |
| --- | --- | --- |
| **Platform wheel** (`uv tool install simbox==0.5.0`) | Linux x86-64 or ARM64 (glibc 2.17+ or musl 1.1+), macOS Apple Silicon & Intel | Native verification + `simbox mcp` AND all Python mobile commands via `simbox` |
| **Standalone binary** (GitHub Releases) | Linux x86-64 & ARM64 (static builds), macOS Apple Silicon & Intel | Native verification + MCP without Python |
| **Universal wheel / local checkout** (`uv tool install .`) | Any Python 3.12+ host | Python mobile & fabric commands only |
| **CPU & GPU container images** (GHCR) | Linux amd64 & arm64 | Python console & CLI (`simbox`) + native verification (`simbox-v2`) |

**Scope & trust boundaries:**
- The [native workflow](../crates/simbox-cli/README.md) snapshots paused local directories (including SQLite WAL sidecars) and creates isolated writable forks (copy-on-write reflink when supported, verified copy otherwise).
- HTTP fault injection applies to traffic sent through the loopback proxy (`SIMBOX_PROXY`). Confirm database commits separately.
- Commands and `simbox mcp` run trusted local argv with the caller's permissions (no OS sandbox).
- The [release e2e scenario](../crates/simbox-cli/tests/release-e2e.sh) tests a lost reply, duplicate refund, minimized replay, and idempotent retry across local files and HTTP. Live device capture and multi-device recovery remain outside this workflow.

### Tier 0 control

Run `v0.3.0-18f912d1ff0e/tier0-control` passed 8/8 checks with 0 failures and 0 skips.
Both this run and the [Android run](#android-lifecycle-and-state) used candidate
[`18f912d1ff0eb7f0ad336692501ddec9ae11803e`](https://github.com/anshpay/simbox/commit/18f912d1ff0eb7f0ad336692501ddec9ae11803e).
The binaries still reported 0.2.2 before the version bump. Zero skipped hardware tests
counted as passing gates. The run IDs identify local evidence bundles.

Two nonroot Debian 13 containers had two CPUs each, loopback only, no capabilities,
KVM, GPU, SDKs, x86sim or Xcode. The runtime used 768 MiB on btrfs with
`SIMBOX_FORCE_COPY=1`. The snapshot and three forks used `CopyStrategy::Copy`
(8 files copied, 0 reflinked). After a dropped response, retry left one ledger row.
The fix matched baseline. `diff`, `equiv` and `verify` detected the bug, and `bisect`
isolated the baseline → buggy transition.

Baseline and fixed `verify` receipts shared these SHA-256 pins.

- Oracle (compact sorted JSON) `855f4b71e3e82d41cc084296bcc82448fcd372a2d8eeadc52fc316e7b12d7303`
- Kernel (`DeterministicSim`) `9af76c6c2a080bd221a54c10cfa3ca6dc6b414a06d7ef332b4c64be2eab8da09`

### World recovery and storage evidence in 0.2.1

In `0.2.1`, `simbox-world` added explicit full-copy fallback (`WorldStore::with_full_copy()`), nonblocking staging recovery (`WorldStore::recover_staging()`) for interrupted captures/forks, EOF checks before publishing buffered clones, and proxy overflow limits. Interrupted writers leave no partial world or parent mutation after recovery, and identical concurrent SQLite captures converge on one immutable digest.

The [storage measurement test](../crates/simbox-world/README.md#reproduce-the-storage-checks) runs three rounds per policy on fresh stores with a seeded 4 MiB input (ChaCha8 seed 91), verifying distinct inodes, mutating the fork, and confirming exact parent/source bytes after sync. All rows below used the debug profile (`cargo test --workspace --locked` in CI run [50593184225](https://github.com/anshpay/simbox/actions/runs/50593184225) on `2643d2d5920e8552c129897d978aa67dd6012aa0`, unchanged in `crates/simbox-world` at `af3c70e`; and `cargo test --locked -p simbox-world --lib measure_snapshot_and_fork -- --nocapture` locally on Linux `7.3.6-17-omarchy` `x86_64`, `rustc 1.99.1`). Compare only like profiles and hosts.

| Host and filesystem | Policy | Observed snap / fork | Snap µs (rounds 0, 1, 2) | Fork µs (rounds 0, 1, 2) | Evidence |
| --- | --- | --- | --- | --- | --- |
| macOS `aarch64` APFS (`macos-latest`) | automatic | Reflink / Reflink | 119952, 104301, 100990 | 3967, 3446, 4115 | [CI job 156111382620](https://github.com/anshpay/simbox/actions/runs/50593184225/job/156111382620) |
| macOS `aarch64` APFS (`macos-latest`) | forced | Copy / Copy | 113212, 111572, 134834 | 9427, 13270, 6982 | [CI job 156111382620](https://github.com/anshpay/simbox/actions/runs/50593184225/job/156111382620) |
| macOS `x86_64` APFS (`macos-15-intel`) | automatic | Reflink / Reflink | 431344, 448978, 435825 | 6605, 7795, 6796 | [CI job 156111382708](https://github.com/anshpay/simbox/actions/runs/50593184225/job/156111382708) |
| macOS `x86_64` APFS (`macos-15-intel`) | forced | Copy / Copy | 459663, 465171, 449646 | 17668, 16411, 15940 | [CI job 156111382708](https://github.com/anshpay/simbox/actions/runs/50593184225/job/156111382708) |
| Linux `x86_64` Btrfs (local host) | automatic | Reflink / Reflink | 218110, 224167, 219697 | 2493, 2465, 2627 | Local Linux `7.3.6-17-omarchy`, `rustc 1.99.1` |
| Linux `x86_64` Btrfs (local host) | forced | Copy / Copy | 221028, 216816, 219915 | 8539, 6453, 6662 | Local Linux `7.3.6-17-omarchy`, `rustc 1.99.1` |
| Linux `x86_64` ext (`ubuntu-latest`) | automatic | Copy / Copy | 126359, 132204, 136247 | 13030, 9321, 6974 | [CI job 156111382659](https://github.com/anshpay/simbox/actions/runs/50593184225/job/156111382659) |
| Linux `x86_64` ext (`ubuntu-latest`) | forced | Copy / Copy | 127226, 119352, 134739 | 12282, 10835, 8301 | [CI job 156111382659](https://github.com/anshpay/simbox/actions/runs/50593184225/job/156111382659) |
| Linux `x86_64` tmpfs (local host) | automatic | Copy / Copy | 221302, 211006, 211068 | 2970, 2518, 2471 | Local Linux `7.3.6-17-omarchy`, `rustc 1.99.1` |
| Linux `x86_64` tmpfs (local host) | forced | Copy / Copy | 211522, 211330, 214990 | 2497, 2437, 2617 | Local Linux `7.3.6-17-omarchy`, `rustc 1.99.1` |

Recovery assumes a dedicated local store and covers process interruption (`SIGKILL` after 17 synced bytes) and disk-full failures (`/dev/full` on Linux, injected `ENOSPC` on macOS), not hardware power loss.

### Offline-expense verification in 0.2.2

In `0.2.2`, Simbox ships the runnable [offline-expense demo](../examples/offline-expense/README.md) with its [pinned spec](../specs/offline-expense/expense.simspec) (`specs/offline-expense/expense.simspec.sha256`), [minimized failing trace](../specs/offline-expense/minimal.json), passing idempotent fix, and [comparison policy](v2/COMPARISON_POLICY.md).

- Exercises `diff`, `equiv`, `verify`, `shrink`, `bisect`, and `simbox mcp` against a real SQLite v1-to-v2 schema migration and offline retry after a dropped HTTP reply.
- Contract checks (`examples/offline-expense/check.py`) verify trace minimality, exit-2 errors on malformed inputs, and stale MCP clock rejection (`stale clock value`) with clean recovery.
- `crates/simbox-cli/tests/release-e2e.sh` reproduces the entire example on fresh wheel installs outside the repo.

**Scope.** This suite covers trusted local commands, paused directories, and a single lost-reply schedule (not concurrent writers, process crashes, or remote devices). See the separate [snapshot and replay results](#coordinated-snapshots-and-qemu-replay). [Verus and Anneal](v2/PROOFS.md) remain unexecuted.

## Tier 1 (v0.3.0 Mobile World Drivers)

Simbox 0.3.0 introduced `simbox driver` and six mobile MCP tools. Use `driver probe`
or `simbox_discover` to request host probes. Tier 0 commands and MCP startup need no SDK,
KVM, elevated privileges or mobile device. Set `SIMBOX_FORCE_COPY=1` to disable cloning
and inspect `copy_stats` and `copy_strategy` for actual transfers.

| Native driver | Status | EvidenceTier | Limits |
| --- | --- | --- | --- |
| `android` | Live-verified on v0.3.0 | `LiveHardware` | App-container capture and restore require `android:debuggable="true"` and `run-as`. Quick Boot snapshots are host- and ABI-bound and non-portable. `android-host` supplies no Apple provenance. |
| `linux-x86sim` | Implemented and mock-tested; live sign-off pending | `SyntheticMock` | Requires `x86_64` Linux. `linux-emulated` never qualifies for `sign`, `archive`, `release`, `kmp-link` or `xcode-asset`. TCC privacy permissions are unsupported. On a real x86Sim simulator, only listing, `play`, and the refusals of capture and teardown have been tried. App data capture and restore are not supported there yet, and freeze is expected to refuse while it is running. The [non-Apple hardware licensing notice](../NOTICE.md#apple-licensing-risks) applies. |
| `mac-native` | Implemented and mock-tested; live sign-off pending | `SyntheticMock` | Requires genuine Apple hardware verified via `sysctl`. KVM, non-Apple VMs and inconclusive probes fail closed. `simctl privacy` updates are non-transactional and can fail after the container commits. No native `simctl` accessibility tree dump is available. |

Select devices by complete identity. Capture and teardown require a running device.
Restore requires a running Android or CoreSimulator device.
Teardown stops the device without deleting it.

### Android lifecycle and state

In v0.5.0, the Rust driver supports capture after restore. Keep the parent
checkpoints on the same emulator host. The driver checks the chain before
restore and rejects chains longer than 16 checkpoints. The v0.3.0 results
below cover the original lifecycle tests.

Run `v0.3.0-18f912d1ff0e/android` passed 26/26 checks with 0 failures and 0 skips on
the [same candidate](#tier-0-control). `EvidenceTier::LiveHardware` covers emulator
lifecycle and state only. Graphics were outside the test.

- **Host.** `Linux-7.3.6-17-omarchy-x86_64-with-glibc2.44`, btrfs, KVM 12,
  Emulator 37.3.10.0 build 16970787, ADB 37.0.3-16887417. The cold boot used a
  byte-compared copy of `x10x_phone` (Pixel 8, Google APIs x86_64 API 35 revision 9).
  The emulator selected SwiftShader and disabled file-backed Quick Boot on btrfs.
- **Mode A.** The driver refused a package mismatch and release capture. App state
  requires `run-as` and excludes hardware-backed credentials.
- **Mode B.** The driver stopped and restarted the emulator through its bound console
  with zero external `SIGSTOP` or `SIGCONT` signals. Capture took 21167.473 ms (21.167 s)
  and restore took 19659.365 ms (19.659 s). Verification covered the snapshot, RAM and
  three QCOW2 v3 overlay/base pairs. Both modes restored exact SQLite, preferences
  and file bytes and removed the stale WAL.
- **Refusal and cleanup.** Flipping bit 0 of `ram.bin` with `snapshot.pb` unchanged
  returned `InvalidArtifact`. After reversing the flip, the harness read back tagged
  data on transport 17. The lease stayed at generation 1 across rotation from 16 to 17
  and survived serial and transport mismatch refusals. Teardown returned `AllEffectsCleared`
  and left revision 4 idle. ADB was empty and the emulator process exited.

The Android oracle checked recorded outcomes with an empty seed schedule. Its SHA-256
pin is separate from the hardware receipt and payload pins.

- Oracle snapshot `e7a5f87bfcdb209e93620047dc2e2d65e15a86ca2ec5705ab1057ad79cc12af8`
- Kernel (`LiveHardware`) `5d1e3e8b8a6ff5d20d791cc2b2b2453f2aa14afb294b2819538e2cb4aa9e64c3`
- Quick Boot payload aggregate `a0168fa945fd80e46d8a41443a288ecf0dfdd00af2157999ad6061f0dd1de080`

## Offstage Mac build

On 28 December 2026, a manually triggered GitHub Actions job on an [Offstage](https://offstage.cloud/oss) Mac built [SimboxProbe](../examples/physical-ios/README.md) from [`c6ad78ec`](https://github.com/anshpay/simbox/commit/c6ad78ec554689f4bf45cbef69f59fcad4abd0ac). The runner used macOS 27.2.1, Xcode 27.2 (27B48) and the iOS 27.2 Simulator SDK.

The job checked that the app contained an executable and that `SimboxRevision` in its built `Info.plist` matched the full Git commit. It used a generic simulator destination. It did not boot a simulator, run the app, compare phone recordings or exercise the `mac-native` driver. Those [acceptance checks](../ROADMAP.md#coming-soon) remain open.

## Backend Status Overview

The following tables describe the Python execution fabric. Earlier host measurements
do not qualify the Rust drivers for 0.3.0.

| Backend ID | Engine or host toolchain | Verification evidence | Provenance class |
| --- | --- | --- | --- |
| `linux-x86sim` | x86Sim, rootless Darling and xtool on x86_64 Linux | Unit tests and [live Linux simulator measurements](benchmarks.md) | `linux-emulated` |
| `linux-kvm-vm` | reims-vgpu and QEMU KVM/TCG | Unit tests and [live macOS 26 KVM measurements](benchmarks.md) | `linux-kvm` |
| `mac-native` | macOS with Xcode, simctl and xcodebuild | Implemented and unit-tested with mocks, live Mac sign-off pending | `apple-hardware` |
| `physical-ios` | Paired iOS device with Mac devicectl or the separate Linux USB controller | Implemented and unit-tested with mocks, live device sign-off pending | `physical-device` |
| `android` | Android SDK, Emulator and ADB | Python [Maestro routing](#external-maestro-on-android) ran on an emulator. APK verification and sweeps still need live checks. The [Tier 1 Rust driver](#android-lifecycle-and-state) is live-verified on v0.3.0 for emulator lifecycle and state. | `android-host` |
| `external-interop` | simlock, agent-device, Maestro and xtool | Adapter tests and a [live Android Maestro run](#external-maestro-on-android). Check other installed tools separately. | `external-provider` |

Live measurements cover the specific host and operation tested — they do not guarantee end-to-end mesh or warm-pool latency across every commit.

---

## Capability & Parity Matrix

**At a glance:** Only `linux-x86sim` and `mac-native` run all five fabric workflows (`build`, `test`, `verify`, `sweep`, and device `state` capture/restore). `android` also supports `verify` and `sweep` (with pure-stdlib binary AXML APK package verification). Offline bundle inspection needs no device.

| Backend | What the host/guest can do | Implemented fabric operations & limits |
| --- | --- | --- |
| `linux-x86sim` | Apple 27.2 simulators (including iPhone Duo), Vulkan/CPU Metal rendering, Swift/`xtool`, and `XCTest`. Final Kotlin/Native iOS linking needs macOS. | Inventory, create, boot, freeze/thaw, stop, install, launch, screenshot, and all five workflows. No appearance/locale/Dynamic Type sweep controls or TCC permission grants. CarPlay sessions exist as a backend contract. Linux attach uses the iOS 27 TVOut path when the CarPlay framebuffer, shim, private cache copy, and device data are present; otherwise enable names the missing condition. Linux CarPlay tap uses the device `simhid.sock` after creating the CarPlay digitizer. |
| `linux-kvm-vm` | Full macOS 26/27 guest; Xcode & `simctl` depend on installed guest OS/runtimes. | VM lifecycle + QMP standby/wake. App/screenshot delegation needs a registered guest SSH bridge (`simbox iphone`). Does not run fabric `build` or `test`. |
| `mac-native` | Installed Xcode runtimes, `XCTest`, signing, archiving, and Gradle/Kotlin/Native iOS linking. | Inventory, create, boot, shutdown, install, launch, screenshot, and all five workflows (local or outbound worker). No accessibility tree capture. |
| `physical-ios` | Xcode on a paired Mac can provision and test signed builds. | Inventory, readiness, install, and launch (never powers off the phone). No driver screenshot support. |
| `android` | ADB + Android Emulator with Quick Boot, APK install, activity launch, and PNG capture. | Supports `boot`, `dev-run`, `verify`, and `sweep` (validating APK package ID against `AndroidManifest.xml`). No device `state` capture/restore yet. |
| `external-interop` | Depends on the installed peer tool. | CLI adapters for `simlock`, `agent-device`, `Maestro`, and `xtool`. No standalone `SimboxDriver` lifecycle. |

### External Maestro on Android

With `maestro` on PATH, `simbox interop maestro run flow.yaml --platform android --device Pixel_8`
uses a local Android driver with `android-host` provenance and `dev-run` capability.
Both `test` and `dev-run` policies must allow that host. The driver still cannot run
ordinary `simbox test` jobs. A dry run checks the flow and placement. Execution also
requires one running emulator matching the name or serial. Simbox passes its serial
to Maestro. For external runs, `steps_executed` counts planned top-level steps even
on failure. Simbox reports the overall outcome and leaves `step_results` empty.

On an Android 15 emulator with Maestro 2.14.0, the installed Simbox CLI at
`69471ca6` returned `steps_executed: 7` for both runs below. Maestro’s own
command records showed how far each run got.

- Only launch completed on the failed run. A System UI alert was visible when the
  Ready check failed. The cause is unknown. Maestro never reached the last five
  commands and only an older recording remained.
- On the successful run, Maestro completed all seven commands. Both `verify-save`
  and `verify-still` accepted the fresh 1,014-record save, rejected a stale recording
  with its own valid digest and rejected a wrong digest for the fresh save. The
  simulated accelerometer and gyroscope passed the stillness checks. Both temporary
  helpers were gone afterward, port mappings were unchanged and the emulator stopped.

This checks one emulator flow. Physical sensors and cross-platform parity remain unverified.

### Cross-backend acceptance & USB iPhone notes

- **SimboxProbe acceptance:** The [SimboxProbe guide](../examples/physical-ios/README.md) checks simulator screenshots, explicit SSH sessions into running KVM guests, Android APKs, and physical iPhone challenge responses. Missing hosts, incomplete probes, or mocks never count as live sign-off.
- **Linux USB iPhone controller:** The [Linux USB flow](building-apps.md#inspect-an-authorized-iphone-from-linux) inspects existing `usbmuxd` trust without pairing, can request a debugging export from an authorized Mac, and verifies the transferred IPA. It does not capture screenshots, run XCTest, or stream logs.
- **Flutter.** Stock Linux and Mac simulator builds use debug JIT. Experimental [Dart AOT builds](building-apps.md#compile-dart-ahead-of-time-for-x86sim) (`--release`, `--profile`, `--engine-dir`) require a custom simulator engine and matching snapshot compiler. Live execution remains unverified. Measure performance on a physical iPhone.
- **[.NET MAUI](building-apps.md#build-and-run-a-net-maui-app).** On Linux, `simbox dev maui` sets up the SDK and builds NativeAOT apps for `iossimulator-arm64`. The test command checks that the app stays running. Run unit tests separately.
- **Signing.** The Mac and Linux signing routes are experimental. The Linux route goes against our advice to use an authorized Mac and is at your own risk. See [Before signing or submitting](../NOTICE.md#before-signing-or-submitting).
- **Signed IPAs.** `physical-ios` sends signed IPAs unchanged to Mac `devicectl`; Mac simulators require an unpacked simulator `.app`. For Mac-only CI, see [private iOS QA](building-apps.md#run-private-ios-qa-from-a-linux-controller).

---

## Policy & Provenance Routing

- **Mandatory Apple-hardware guardrails:** `enforce_mandatory_policy` always requires Apple hardware for `sign`, `archive`, `release`, `kmp-link`, and `xcode-asset` — even if `require_apple_hardware_for = []` in `simbox.toml`. Projects can add stricter rules, never weaker ones.
- **What provenance checks mean:** Both `apple-hardware` and `physical-device` satisfy the Apple-hardware check when the backend supports the step. Routing enforces hardware provenance only — it does not confer legal compliance or supply signing credentials.
- **Local vs. remote workers:** `[nodes.*]` entries in `simbox.toml` add routing metadata for `simbox fabric nodes` and `simbox fabric route`. To execute on remote machines, enroll outbound workers with `simbox join` and pass `--console-url` to `simbox fabric plan`, `simbox fabric up`, and `simbox fabric down`.

---

## Ecosystem Boundaries — When to Use Upstream or Peer Tools Directly

Simbox is an orchestration and verification layer, not a replacement for the low-level engines it calls. If a single upstream or peer tool already fits your exact workflow with less overhead, use it directly.

### Upstream engines & toolchains

| Tool | Best for | When to use directly | Simbox's role |
| --- | --- | --- | --- |
| **[`x86Sim`](https://github.com/x86sim/x86sim)** | ARM64 binary translation, Metal-over-Vulkan, zero-VM Apple 27.2 simulators, and Hub UI. | You only want standalone simulators on one `x86_64` Linux machine via `x86Sim`'s CLI/UI. | Managed SHA-256 install, preflight checks, `simbox.toml` routing, cgroup freeze/thaw, and multi-host control. |
| **[`reims-vgpu`](https://github.com/steelbrain/reims-vgpu)** | Paravirtualized Vulkan Metal GPU, `reims-ctl`, and QEMU/Ambrosia macOS VMs. | You want direct `reims-ctl` control of a single macOS VM on Linux. | Host diagnostics, build patches, btrfs/jemalloc/CPU tuning, OpenCore overlays, QMP standby/wake, and SSH `simctl`. |
| **[`xtool`](https://github.com/xtool-org/xtool)** | Cross-platform Swift/Darwin SDK management and iOS packaging on Linux. | You build pure SwiftPM/`xtool` apps directly without VM or multi-backend orchestration. | End-to-end `simbox dev` wiring into simulators, `XCTest`, SHA-256 artifact tracking, and Mac routing. |
| **[`omarchy-apple-dev`](https://github.com/joshuaswarren/omarchy-apple-dev)** | Opinionated Arch/Omarchy Linux workstation setup scripts for Apple dev. | You run Arch/Omarchy and prefer a lightweight workstation bootstrap script. | Distro-agnostic CLI, cross-GPU portability, declarative `simbox.toml`, and multi-host workflows. |

### Peer automation tools

| Tool | Best for | When to use directly | Simbox integration |
| --- | --- | --- | --- |
| **`agent-sim`** | Lightweight AI-agent simulator UI driving. | You already have a booted simulator and want a minimal UI loop. | Simbox handles provisioning, freeze/thaw, and multi-host routing underneath. |
| **`tapflow`** | Declarative mobile UI gesture scripting. | You want standalone tap-flow scripts on an already-booted device. | Simbox provisions and snapshots the target environment. |
| **`simlock`** | Simulator locking on macOS CI runners. | You run pure-macOS CI and only need mutex locks around `simctl`. | `simbox interop simlock` (delegates to `simlock` or built-in `fcntl.flock` leases). |
| **`agent-device`** | Structured agent control (`open`, `tap`, snapshots, screenshots) across iOS & Android. | You are driving an already-available simulator/emulator from an agent session. | `simbox interop agent-device` (binds fabric node/UDID and builds safe argv). |
| **`Maestro`** | YAML mobile UI flows on iOS and Android. | You want full Maestro gesture/cloud orchestration directly. | `simbox interop maestro` (YAML validator, CLI delegation, and native subset runner). |

### What Simbox owns

1. **Native verification & MCP (`simbox mcp`)** — fast local `snap`, `fork`, `chaos`, `diff`, `equiv`, `verify`, `shrink`, and `bisect` loops built for coding agents and CI.
2. **Declarative specs (`simbox.toml`)** — version-controlled devices, sweeps, and workflows instead of fragile shell scripts.
3. **Policy & provenance routing** — clear separation between Linux backends (`linux-emulated`, `linux-kvm`) and Apple hardware (`apple-hardware`, `physical-device`).
4. **Preflight checks (`simbox doctor`, `simbox status`)** — catches kernel, KVM, Vulkan, library, disk, and toolchain problems early.
5. **VM lifecycle & standby** — automated `reims-vgpu` setup, host tuning, QMP zero-CPU standby/wake, and guest `simctl`.
6. **Evidence & remote workers** — SHA-256 artifacts, `.simtrace` bundles, `.simstate` fixtures, and outbound mesh workers (`simbox join`).

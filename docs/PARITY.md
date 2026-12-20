# Backend Capability & Parity Matrix

`simbox` is an open-source, MIT-licensed **execution fabric and orchestration control plane** that unifies heterogeneous Apple and mobile compute backends behind one declarative spec (`simbox.toml`), policy/provenance router, and CLI.

Not every backend has the same technical capabilities—or the same legal and licensing provenance. This document records an honest, side-by-side matrix of what works today, what is planned on the [roadmap](../ROADMAP.md), and when you should use upstream or peer tools directly.

> **Apple licensing & hardware provenance reminder**
>
> Apple’s licensing terms still apply. Running Apple simulators, Xcode SDK components or macOS VMs on non-Apple Linux hardware falls outside Apple’s standard grants. Use an authorized Mac and supported toolchain for release work. See [Apple licensing risks](../NOTICE.md#apple-licensing-risks).

---

## Native verification in 0.2.0

| Distribution | Hosts | Commands |
| --- | --- | --- |
| Platform wheel in an isolated Python 3.12+ environment | Linux x86-64 with a compatible manylinux tag, macOS x86-64 and arm64 | Native verification and the existing Python commands through `simbox` |
| Standalone binary | Linux x86-64, macOS x86-64 and arm64 | Native verification without Python |
| Universal wheel or setuptools source install | Python 3.12+ | Python commands only |
| CPU and GPU container images | Linux amd64 and arm64 | Python console and CLI via `simbox`, native verification via `simbox-v2` |

The [native workflow](../crates/simbox-cli/README.md) captures quiescent directories, including SQLite sidecars. Pause writers before capture. Forks use independent files, with a verified copy when cloning is unavailable. Fault injection covers HTTP traffic sent through the loopback proxy. The caller must check the actual database commit separately. Trusted commands run with the caller's host privileges.

The [release scenario](../crates/simbox-cli/tests/release-e2e.sh) exercises a lost reply, a duplicate refund, a minimized replay and an idempotent retry. These tests cover local files and HTTP. Device capture, live process memory and coordinated multi-device recovery remain outside this workflow.

### World recovery and storage evidence in 0.2.1

In 0.2.1, `simbox-world` adds explicit full-copy fallback (`WorldStore::with_full_copy()`), nonblocking staging recovery (`WorldStore::recover_staging()`) for interrupted captures and forks, EOF checks before publishing buffered clones, and bounded proxy saturation/overflow controls. Interrupted writers leave no partial world or parent mutation after recovery, and identical concurrent SQLite captures converge on one immutable digest.

The [storage measurement test](../crates/simbox-world/README.md#reproduce-the-storage-checks) runs three rounds per policy on fresh stores with a seeded 4 MiB input (ChaCha8 seed 91), verifying distinct inodes, mutating the fork, and comparing exact parent and source bytes after verification and sync. All rows below used the debug profile (`cargo test --workspace --locked` in CI run [50593184225](https://github.com/anshpay/simbox/actions/runs/50593184225) on `2643d2d5920e8552c129897d978aa67dd6012aa0`, unchanged in `crates/simbox-world` at `af3c70e`; and `cargo test --locked -p simbox-world --lib measure_snapshot_and_fork -- --nocapture` locally on Linux `7.3.6-17-omarchy` `x86_64`, `rustc 1.99.1`). Compare only like profiles and hosts.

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

Recovery assumes a dedicated local store and covers process interruption (`SIGKILL` after 17 synced bytes) and disk-full write failures (`/dev/full` on Linux, injected `ENOSPC` on macOS), not hardware power loss.

### Offline-expense verification in 0.2.2

In 0.2.2, Simbox ships the runnable [offline-expense example](../examples/offline-expense/README.md) with its [pinned spec](../specs/offline-expense/expense.simspec) (`specs/offline-expense/expense.simspec.sha256`), [minimized failing trace](../specs/offline-expense/minimal.json), passing idempotent fix, and documented [comparison policy](v2/COMPARISON_POLICY.md). The suite exercises `diff`, `equiv`, `verify`, `shrink`, `bisect`, and MCP against a real SQLite v1-to-v2 schema migration and offline queue retry after a lost HTTP response, comparing typed SQLite, JSON, plist, and HTTP observations. Contract checks (`examples/offline-expense/check.py`) verify event minimality, malformed trace and evidence rejection with structured exit-2 errors, and stale MCP clock rejection (`stale clock value`) with session recovery, and `crates/simbox-cli/tests/release-e2e.sh` reproduces the example on fresh wheel installs outside the checkout.

This suite covers trusted local commands, quiescent private directories, and a shared local SQLite database over a single lost-reply schedule; it does not cover concurrent writers, process crashes, arbitrary network traffic, or remote devices. Native Android/`x86sim`/`mac-native` world drivers (`0.3.0`), and multi-participant worlds, Verus/Anneal proof work, and QEMU `icount`/`rr` time travel (`0.4.0`) remain unshipped on the [v2 roadmap](v2/ROADMAP.md).

## Backend Status Overview

| Backend ID | Engine or host toolchain | Verification evidence | Provenance class |
| --- | --- | --- | --- |
| `linux-x86sim` | x86Sim, rootless Darling and xtool on x86_64 Linux | Unit tests and [live Linux simulator measurements](benchmarks.md) | `linux-emulated` |
| `linux-kvm-vm` | reims-vgpu and QEMU KVM/TCG | Unit tests and [live macOS 26 KVM measurements](benchmarks.md) | `linux-kvm` |
| `mac-native` | macOS with Xcode, simctl and xcodebuild | Implemented and unit-tested with mocks, live Mac sign-off pending | `apple-hardware` |
| `mac-tart-vm` | Tart on bare-metal Apple Silicon | Implemented and unit-tested with mocks, live Mac sign-off pending | `apple-hardware` |
| `physical-ios` | Paired iOS device with Mac devicectl or the separate Linux USB controller | Implemented and unit-tested with mocks, live device sign-off pending | `physical-device` |
| `android` | Android SDK, Emulator and ADB | Implemented and unit-tested with mocks, live emulator sign-off pending | `android-host` |
| `external-interop` | simlock, agent-device, Maestro and xtool | Adapter tests only. Check the installed peer tool separately. | `external-provider` |

Live results cover the measured host and operation. They do not establish end-to-end mesh or warm-pool latency, or certify every driver operation on the current commit.

---

## Capability & Parity Matrix

**Fabric workflows.** Only `linux-x86sim` and `mac-native` run all five operations (`build`, `test`, `verify`, `sweep` and device `state` capture/restore). Android also runs `verify` and `sweep`. A ready runtime, suitable tools and compatible app are still required. Offline bundle inspection needs no device.

| Backend | Host or guest toolchain capability | Implemented fabric operations and limits |
| --- | --- | --- |
| `linux-x86sim` | Apple 27.2 simulators, including iPhone Duo, Metal over Vulkan or CPU rendering, Swift/xtool and XCTest. Final Kotlin/Native iOS linking requires macOS. | Simulator inventory, creation, boot, freeze/thaw, stop, install, launch, screenshot and the five workflows above. |
| `linux-kvm-vm` | Guest Xcode and simctl depend on the installed macOS version and runtimes. KVM and TCG support different host/guest combinations. | VM lifecycle including QMP standby/wake. App and screenshot delegation requires a registered guest SSH bridge. Use `simbox iphone` for guest iOS simulators. Guest Xcode availability does not enable fabric build or test. |
| `mac-native` | Installed Xcode runtimes, XCTest, signing and archiving with the appropriate credentials. Gradle and Kotlin/Native can link iOS binaries on the Mac. | Simulator inventory, creation, boot, shutdown, install, launch, screenshot and the five workflows above. Runs locally or as an outbound worker. |
| `mac-tart-vm` | The VM image determines which Xcode tools and runtimes are available. | VM lifecycle, suspend/resume and a two-VM admission limit. Install, launch and screenshot fail closed because they require an explicit guest SSH session. The driver never substitutes the host Mac. |
| `physical-ios` | Xcode on the paired Mac can provision and test signed apps. | Inventory, readiness checks, install and launch. Lifecycle calls protect the physical device from power changes. No driver screenshot support. |
| `android` | ADB and the emulator provide Quick Boot, APK installation, activity launch and PNG capture. Gradle can run Android tests independently. | Supports `boot`, `dev-run`, `verify` and `sweep`. Device state capture and restore remain limited to Apple simulators. |
| `external-interop` | Capabilities depend on the installed tool. | CLI adapters for leases, device binding, flows and xtool. No independent `SimboxDriver` lifecycle. |

For an APK, Simbox reads the authoritative package name from the binary AXML in `AndroidManifest.xml` using only the Python standard library. Verification and sweeps reject a conflicting bundle ID before installation. Live emulator sign-off remains pending.

### Cross-backend acceptance

The [SimboxProbe guide](../examples/physical-ios/README.md) covers simulator
screenshots, explicit SSH sessions into already running KVM and Tart guests,
Android APK verification and physical iPhone challenge responses. The standalone
acceptance command leaves the general Tart driver and its capability claims
unchanged. Missing hosts, incomplete probes and mock results cannot satisfy the
live matrix. Signing, export and distribution remain separate gates.

The [Linux USB controller](building-apps.md#inspect-an-authorized-iphone-from-linux)
checks existing trust without initiating pairing. It can request a debugging
export from an authorized Mac and verify the transferred IPA. Install-only
checks the installed version. Automated and manual verification additionally
require the test app's challenge response. Neither mode supplies screenshots,
test-manager execution or log capture. Live acceptance is pending.

### Flutter and signed iOS artifacts

Stock Flutter uses the debug JIT engine on Linux and Mac iOS simulators.
The [experimental Dart AOT workflow](building-apps.md#compile-dart-ahead-of-time-for-x86sim)
requires a custom simulator engine and a matching snapshot compiler. Live
execution remains unverified. Use a physical iPhone to measure performance.
For signed device IPAs,
`physical-ios` passes the archive to the paired Mac's `devicectl` unchanged.
A Mac simulator needs an unpacked simulator `.app`. x86Sim can modify device
packages. See [private iOS QA](building-apps.md#run-private-ios-qa-from-a-linux-controller)
for a workflow that keeps Apple tooling on a Mac.

---

## Policy & Provenance Routing

- `enforce_mandatory_policy` requires Apple hardware for `sign`, `archive`, `release`, `kmp-link` and `xcode-asset`. Setting `require_apple_hardware_for = []` preserves all five requirements. Projects can add more.
- Both `apple-hardware` and `physical-device` satisfy the provenance check. The backend must also support the requested step and meet routing constraints. Routing enforces hardware provenance. It cannot confer legal compliance or supply signing credentials.
- Declared `[nodes.*]` entries contribute inventory to `simbox fabric nodes` and `simbox fabric route`. Execution needs live capabilities. Use `simbox join` to enroll outbound workers for mesh-aware commands. Topology defaults to local drivers. Pass `--console-url` to `simbox fabric plan`, `simbox fabric up` and `simbox fabric down` to include enrolled workers.

---

## Ecosystem Boundaries — When to Use Upstream or Peer Tools Directly

`simbox` is an **orchestration control plane**, not a replacement for the low-level engines or specialized automation tools in this ecosystem. We believe in crystal-clear credit and zero lock-in: if a single upstream or peer tool already solves your exact workflow with less overhead, use it directly.

### Upstream Engines & Toolchains

| Tool | What it does best | When to use it directly | What `simbox` delegates vs. owns |
| --- | --- | --- | --- |
| **[`x86Sim`](https://github.com/x86sim/x86sim)** | ARM64 binary translation, Metal-over-Vulkan runtime, zero-VM Apple 27.2 Simulators (iOS/iPadOS/watchOS/tvOS/visionOS/iPhone Duo), and its built-in Hub UI. | You only need standalone zero-VM Apple 27.2 simulators on a single `x86_64` Linux machine and prefer `x86Sim`'s native CLI/Hub UI directly. | **Delegates:** simulator execution, binary translation, Metal-over-Vulkan, runtime boot & memory efficiency. **Owns:** SHA-256 managed install, host preflight (`doctor`), `simbox.toml` routing, cgroup freeze/thaw automation, cross-backend parity, and multi-host control plane. |
| **[`reims-vgpu`](https://github.com/steelbrain/reims-vgpu)** | Paravirtualized Vulkan Metal GPU, `reims-ctl`, and Ambrosia `vmapple` / QEMU integration for macOS 26 & 27 VMs on Linux. | You want direct `reims-ctl` control over a single macOS VM on Linux without extra orchestration layers. | **Delegates:** vGPU rendering, `reims-ctl` VM execution, QEMU/KVM/TCG virtualization. **Owns:** preflight checks, source-build compatibility patches, btrfs/jemalloc/CPU-pinning optimization, OpenCore driver overlays, QMP zero-CPU standby/wake, and SSH/`simctl` automation. |
| **[`xtool`](https://github.com/xtool-org/xtool)** | Cross-platform Swift/Darwin SDK management, building, signing, and packaging iOS apps on Linux without Xcode. | You are building pure SwiftPM/xtool projects directly from the terminal without needing VM management, multi-backend routing, or simulator orchestration. | **Delegates:** slim Apple SDK extraction, Swift cross-compilation, `.app`/`.ipa` packaging. **Owns:** end-to-end `simbox dev` wiring into simulators, `XCTest` runner integration, content-addressed artifact tracking, and hybrid routing to Macs when needed. |
| **[`omarchy-apple-dev`](https://github.com/joshuaswarren/omarchy-apple-dev)** | Opinionated Arch/Omarchy Linux workstation setup scripts and workflow glue for Apple development on Linux. | You run Omarchy/Arch Linux and want a streamlined, opinionated local workstation bootstrap script. | **Delegates:** workstation conventions and inspiration for Arch/Linux Apple dev loops. **Owns:** distro-agnostic pure-stdlib Python CLI, cross-GPU portability (NVIDIA/AMD/Intel/CPU/ARM64), declarative `simbox.toml` specs, and multi-host routing. |

### Peer Automation & Simulator Tooling

| Tool | What it does best | When to use it directly | How `simbox` relates (Slices 3–4 interop) |
| --- | --- | --- | --- |
| **`agent-sim`** | Lightweight AI-agent-focused simulator interaction and UI driving. | You already have a booted simulator and only need a minimal agent UI loop. | `simbox` manages the underlying compute fabric (provisioning, preflight, freeze/thaw, cross-backend routing) and can hand off booted targets to agent runners. |
| **`tapflow`** | Declarative UI gesture and tap-flow scripting for mobile apps. | You want standalone mobile UI flow scripts on an already-provisioned simulator or device. | `simbox` provisions and snapshots the execution environment; check tapflow compatibility with the selected target. |
| **`simlock`** | Deterministic simulator locking, isolation, and concurrency guards on macOS CI hosts. | You run a pure-macOS CI runner and only need mutex/lock coordination around `xcrun simctl` devices. | Available via `simbox interop simlock` (delegates to external `simlock` or built-in `fcntl.flock` lease manager under `SIMBOX_HOME`). |
| **`agent-device`** | Structured device control (`open`, `tap`, accessibility snapshots, screenshots, recordings) for coding agents across iOS Simulators and Android Emulators. | You are driving an already-available simulator or emulator from an AI coding agent session. | Available via `simbox interop agent-device` (resolves fabric node/UDID bindings and builds allowlisted argv invocations). |
| **`Maestro`** | Declarative YAML mobile UI flow testing across iOS and Android. | You want full Maestro gesture/cloud orchestration directly from the Maestro CLI. | Available via `simbox interop maestro` (pure-stdlib YAML validator with `runScript` gate, external CLI delegation, and built-in native subset runner). |

### Summary: What `simbox` Owns

1. **Declarative Execution Spec (`simbox.toml`)** — version-controlled targets, profiles, and policies instead of ad-hoc shell scripts.
2. **Policy & Provenance Routing** — explicit separation between non-Apple Linux provenance (`linux-emulated`, `linux-kvm`) and genuine Apple hardware provenance (`apple-hardware`, `physical-device`).
3. **Host Preflight Diagnostics (`simbox doctor`)** — defensive verification across kernels, KVM, `/dev/udmabuf`, Vulkan, OpenSSL/libs, btrfs, disk guards, and Xcode toolchains.
4. **Linux macOS VM Lifecycle & QMP Standby** — automated `reims-vgpu` setup, storage/driver overlays, QMP zero-CPU standby/wake, and Bash 3.2-safe guest `simctl` automation.
5. **Artifacts and verification** — SHA-256 artifact tracking, `.simtrace` evidence, `.simstate` fixtures and visual sweeps.
6. **Outbound workers** — the browser console’s single-worker relay and a multi-node mesh with `simbox join` enrollment.

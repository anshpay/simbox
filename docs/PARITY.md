# Backend Capability & Parity Matrix

`simbox` is an open-source, MIT-licensed **execution fabric and orchestration control plane** that unifies heterogeneous Apple and mobile compute backends behind one declarative spec (`simbox.toml`), policy/provenance router, and CLI.

Not every backend has the same technical capabilities—or the same legal and licensing provenance. This document records an honest, side-by-side matrix of what works today, what is planned on the [roadmap](../ROADMAP.md), and when you should use upstream or peer tools directly.

> **Apple licensing & hardware provenance reminder**
>
> Apple’s licensing terms still apply. Running Apple simulators, Xcode SDK components or macOS VMs on non-Apple Linux hardware falls outside Apple’s standard grants. Use an authorized Mac and supported toolchain for release work. See [Apple licensing risks](../NOTICE.md#apple-licensing-risks).

---

## Backend Status Overview

| Backend ID | Engine or host toolchain | Verification evidence | Provenance class |
| --- | --- | --- | --- |
| `linux-x86sim` | x86Sim, rootless Darling and xtool on x86_64 Linux | Unit tests and [live Linux simulator measurements](benchmarks.md) | `linux-emulated` |
| `linux-kvm-vm` | reims-vgpu and QEMU KVM/TCG | Unit tests and [live macOS 26 KVM measurements](benchmarks.md) | `linux-kvm` |
| `mac-native` | macOS with Xcode, simctl and xcodebuild | Implemented and unit-tested with mocks, live Mac sign-off pending | `apple-hardware` |
| `mac-tart-vm` | Tart on bare-metal Apple Silicon | Implemented and unit-tested with mocks, live Mac sign-off pending | `apple-hardware` |
| `physical-ios` | Paired iOS device with Mac devicectl or the separate Linux USB controller | Implemented and unit-tested with mocks, live device sign-off pending | `physical-device` |
| `android` | Android SDK, Emulator and ADB | Unit tests and [Android 15 emulator measurements](benchmarks.md#candidate-verification) | `android-host` |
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

For an APK, Simbox reads the authoritative package name from the binary AXML in `AndroidManifest.xml` using only the Python standard library. Verification and sweeps reject a conflicting bundle ID before installation. The live Android 15 sweep used a device adapter for launch and screenshots. Direct driver coverage across multiple emulators remains open.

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

Flutter uses the debug JIT engine on both Linux and Mac iOS simulators.
Use a physical iPhone for release or profile builds. For signed device IPAs,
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

# Backend Capability & Parity Matrix

`simbox` is an open-source, MIT-licensed **execution fabric and orchestration control plane** that unifies heterogeneous Apple and mobile compute backends behind one declarative spec (`simbox.toml`), policy/provenance router, and CLI.

Not every backend has the same technical capabilities—or the same legal and licensing provenance. This document records an honest, side-by-side matrix of what works today, what is planned on the [roadmap](../ROADMAP.md), and when you should use upstream or peer tools directly.

> **Apple licensing & hardware provenance reminder**
>
> Using `simbox` does **not** grant rights to Apple software or waive Apple Software License Agreements. Running Apple simulators, Xcode SDK components, or macOS VMs on non-Apple Linux hardware falls outside Apple's standard macOS and Xcode license grants. Use authorized Apple hardware (`mac-native`, `mac-tart-vm`, `physical-ios`) for code signing, release archiving, TestFlight/App Store submissions, and any workflow requiring Apple-hardware provenance. See [NOTICE.md#apple-licensing-risks](../NOTICE.md#apple-licensing-risks).

---

## Backend Status Overview

| Backend ID (`BackendKind`) | Engine / Runtime | Status | Provenance Class (`HardwareProvenance`) |
| --- | --- | --- | --- |
| `linux-x86sim` | [`x86Sim`](https://github.com/x86sim/x86sim) + rootless Darling + [`xtool`](https://github.com/xtool-org/xtool) | **Available today** (Slice 1 local driver) | `linux-emulated` |
| `linux-kvm-vm` | [`reims-vgpu`](https://github.com/steelbrain/reims-vgpu) + QEMU KVM/TCG + Ambrosia `vmapple` | **Available today** (Slice 1 VM lifecycle driver; guest iOS sims via `simbox iphone`) | `linux-kvm` |
| `mac-native` | Real macOS host (`xcrun simctl`, `xcodebuild`, `xtool`) | **Slice 1** (local macOS driver) · **Slice 2** (outbound mesh via `simbox join`) | `apple-hardware` |
| `mac-tart-vm` | Ephemeral Apple Silicon macOS VMs via Tart on bare-metal Apple Silicon Macs | **Available today** (Slice 4A driver with 2-VM SLA admission) | `apple-hardware` |
| `physical-ios` | USB / Wi-Fi tethered physical iOS devices on team Macs via `xcrun devicectl` | **Available today** (Slice 4A non-destructive driver) | `physical-device` |
| `android` | Android Emulator (KVM / HVF + SwiftShader fallback) + ADB | **Available today** (Slice 4A driver with Quick Boot) | `android-host` |
| `external-interop` | External automation bridges (`simlock`, `agent-device`, `Maestro`, `xtool 2.0`) | **Available today** (Slice 3 interop adapters via `simbox interop`) | `external-provider` |

*Provenance note:* `HardwareProvenance` defines six canonical values (`apple-hardware`, `linux-emulated`, `linux-kvm`, `physical-device`, `android-host`, `external-provider`). Both `apple-hardware` and `physical-device` satisfy Apple-hardware policy checks in `PolicyRouter`.

---

## Capability & Parity Matrix

### Available & Slice 1 Backends

> **Host toolchain vs. Slice 1 driver scope:** The rows below distinguish what the underlying host/guest toolchain supports from what the Slice 1 `SimboxDriver` adapters automate directly through `simbox up` / `simbox down`. In Slice 1, `linux-kvm-vm` manages macOS VM lifecycle (and delegates `install_app` / `launch_app` / `screenshot` only when a guest SSH bridge is registered via `simbox vm register`), while full guest iOS simulator orchestration uses `simbox iphone`. `mac-native` runs locally on macOS in Slice 1, remote outbound workers arrive in Slice 2 (`simbox join`), and declared `[nodes.*]` entries in `simbox.toml` require live probing before execution.

| Capability | `linux-x86sim` (Slice 1 local driver) | `linux-kvm-vm` (Slice 1 VM driver · `simbox iphone`) | `mac-native` (Slice 1 local · Slice 2 mesh) |
| --- | --- | --- | --- |
| **Host OS / Arch** | Linux `x86_64` (requires Darling userns or setuid; `aarch64` Linux routes to `linux-kvm-vm`) | Linux `x86_64` (`macos26-x64` KVM; `macos27-arm64` 4-vCPU MTTCG) & Linux `aarch64` (native ARM64 KVM) | macOS on Apple Silicon (`arm64`) or Intel Mac (`x86_64`) |
| **Hardware Provenance** | **Non-Apple Linux** (`linux-emulated`). Outside Apple's standard Xcode/SDK hardware grant. | **Non-Apple Linux** (`linux-kvm`). Outside Apple's standard macOS SLA. | **Genuine Apple hardware** (`apple-hardware`). Authorized Mac running macOS. |
| **Slice 1 `SimboxDriver` Operations** | `probe_capabilities`, `list_devices`, `ensure_device`, `boot_device` (auto-thaw), `stop_device`, `freeze_device`, `install_app`, `launch_app`, `screenshot` | **macOS VM lifecycle** (`probe_capabilities`, `list_devices`, `ensure_device`, `boot_device`, `stop_device` / QMP standby). Driver `install_app` / `launch_app` / `screenshot` require a registered guest SSH bridge (`simbox vm register`); full guest iOS simulator orchestration uses `simbox iphone`. | **Local macOS host** (`probe_capabilities`, `list_devices`, `list_runtimes`, `ensure_device`, `boot_device`, `stop_device`, `install_app`, `launch_app`, `screenshot`, `run_xctest`). Remote scheduling arrives in Slice 2 (`simbox join`). |
| **iOS / iPadOS / watchOS / tvOS / visionOS / iPhone Duo** | **Yes (Apple 27.2)** — unmodified ARM64 iOS, iPadOS, watchOS, tvOS, visionOS, and dual-display foldable **iPhone Duo** (`V68.usdz` 3D hinge) via `x86Sim` | **Host/guest toolchain: Yes** — `macos26-x64` runs Xcode 26 simulators and `macos27-arm64` runs Xcode 27.2 simulators including iPhone Duo (`DeviceHub.app` / multi-display `simctl`) via **`simbox iphone`** over SSH | **Yes (native Xcode)** — all Simulator runtimes installed on the host Mac via `xcrun simctl` (including Xcode 27.2 / iPhone Duo where installed) |
| **XCTest** | **Host toolchain: Yes** — ARM64 iOS 27.2 `XCTest` via `simbox dev test --xctest` (`x86Sim` + `xtool` slim SDK) | **Host/guest toolchain: Yes** — full `xcodebuild test` / `simctl` inside the macOS guest over SSH (not yet dispatched directly by `simbox up` in Slice 1) | **Yes** — native `xcodebuild test` (`run_xctest`) and `xcrun simctl` directly on macOS |
| **KMP iOS Linking** | **No (build)** / **Unverified (run)** — Kotlin/Native requires macOS to link final Apple binaries; prebuilt `iosSimulatorArm64` `.app` bundles may be installed manually | **Host/guest toolchain: Yes** — full macOS + Xcode guest can run Gradle + Kotlin/Native iOS linking over SSH; policy-blocked from `apple-hardware`-only `kmp-link` routes by default | **Yes** — first-class native Gradle + Kotlin/Native + Xcode linking (satisfies `apple-hardware` `kmp-link` policy) |
| **Code Signing & App Store Archiving** | **Not recommended / policy-blocked by default** — `xtool` supports signing mechanics, but App Store / TestFlight submissions require authorized Apple hardware & Xcode ([licensing risks](../NOTICE.md#apple-licensing-risks)) | **Not recommended / policy-blocked by default** — non-Apple host violates Apple macOS/Xcode hardware terms; do not use for release signing | **Yes** — authorized Mac + Xcode signing, notarization, TestFlight & App Store archiving |
| **Instant Wake / Freeze** | **Yes** — Linux cgroup v2 zero-CPU `simbox turbo freeze` / `thaw` (~`<300 ms` wake) + warm KSM pools | **Yes** — QMP RAM standby (`~46.9 ms` pause, `0.00% CPU`) and sub-second `simbox vm wake` (`~316 ms` median to live SSH on `macos26-x64`) | **Partial** — fast warm `simctl` simulator reuse and booted pools; no Linux cgroup freeze or QEMU RAM pause |
| **GPU / CPU Fallback** | Hardware Metal-over-Vulkan (NVIDIA `VK_EXT_external_memory_host`, AMD `RADV` + `/dev/udmabuf`, Intel `ANV`) + bundled CPU `lavapipe` (`--gpu cpu`) | `reims-vgpu` paravirtualized Vulkan Metal GPU + headless QEMU (`--headless`, QMP `screendump`) without `/dev/dri` | Native Apple Metal GPU (hardware-accelerated on every Mac) |
| **Cloud / PaaS Deployability** | Full bare-metal / GPU Linux VMs & Docker/Compose with userns; restricted PaaS containers (`dev-only`) pair an outbound Linux worker via `simbox serve` | Requires `/dev/kvm` (bare-metal or nested-KVM Linux cloud VMs) or headless TCG fallback; not supported on unprivileged PaaS containers | Self-hosted on team-owned Macs (Mac mini / Mac Studio / CI Mac fleet) via outbound worker mesh (`simbox join` in Slice 2) — no inbound ports required |
| **Known Limitations** | Requires `x86_64` Linux; requires user-supplied `Xcode.xip` for `SimulatorHID`/`CoreSimulatorBridge`; no cellular/eSIM modem; KMP final linking unavailable; ARM64 binary translation overhead vs native Apple Silicon | High disk & RAM footprint (`macos27-arm64` MTTCG on `x86_64` capped at 4 vCPUs for stability); initial `dyld_sim` cache build takes 2–4 min; Slice 1 driver targets VM lifecycle while guest iOS simulator orchestration uses `simbox iphone`; non-Apple host licensing restrictions | Requires macOS hardware you own or lease under Apple-compliant terms; Slice 1 runs locally on the Mac, while remote outbound mesh scheduling lands in Slice 2 (`simbox join`) |

---

### Mobile Mesh & Interop Backends (Slices 3–4A)

| Capability | `mac-tart-vm` (Available · Slice 4A) | `physical-ios` (Available · Slice 4A) | `android` (Available · Slice 4A) | `external-interop` (Available · Slice 3) |
| --- | --- | --- | --- | --- |
| **Host OS / Arch** | Apple Silicon macOS (`arm64`) running Tart / Apple Virtualization.framework | macOS host (`arm64` / `x86_64`) with USB / Wi-Fi paired iOS device | Linux (`x86_64` / `aarch64` KVM) or macOS (`arm64` HVF) | Linux or macOS host where the peer tool is installed |
| **Hardware Provenance** | **Genuine Apple hardware** (`apple-hardware`, subject to macOS SLA §2B(iii) limit of 2 VMs per Mac) | **Genuine Apple hardware** (`physical-device`, tethered physical iOS device) | Android host (`android-host`) | External provider (`external-provider`) |
| **iOS / iPadOS / watchOS / tvOS / visionOS / iPhone Duo** | All Simulator runtimes supported by the VM's Xcode image | Physical iPhone / iPad (exact hardware + OS installed on device) | Android phones, tablets, foldables, Wear OS, Android TV | Depends on target adapter (`agent-device`, `simlock`, `Maestro`) |
| **XCTest** | **Yes** (clean-room ephemeral `xcodebuild test`) | **Yes** (real-device `xcodebuild test` / XCUITest) | Instrumented tests (`adb`, Gradle `connectedCheck`) | Delegates test/flow execution to target runner |
| **KMP iOS Linking** | **Yes** (clean macOS VM) | Links on host Mac, executes on device | Android / JVM targets only | N/A (delegated to build driver) |
| **Code Signing & App Store Archiving** | **Yes** (ephemeral authorized Mac VM) | Requires valid provisioning profile & signing identity on host Mac | Android APK / AAB signing | Delegated to authorized build backend |
| **Instant Wake / Freeze** | Tart APFS clone + suspend/resume snapshots | Always-on physical hardware (screen wake / unlock) | Android Emulator Quick Boot snapshots | Depends on wrapped backend |
| **GPU / CPU Fallback** | Apple ParavirtualizedGraphics (Metal) | Real Apple Silicon GPU / Neural Engine / cellular radio | Host Vulkan/OpenGL GPU + SwiftShader CPU fallback | Inherited from underlying device/simulator |
| **Cloud / PaaS Deployability** | Self-hosted Apple Silicon Mac fleets (e.g., team Mac Studios or Apple-compliant Mac cloud) | Self-hosted device lab attached to team Macs | Bare-metal / KVM Linux CI, macOS runners, Kubernetes device pools | Runs alongside any local or outbound worker node |
| **Known Limitations** | Limited to 2 concurrent macOS VMs per physical Mac under Apple SLA; requires Apple Silicon host | Hardware procurement, USB cabling, battery/thermal management, provisioning profiles | Separate toolchain (Android SDK, AVD images, ADB) | Requires peer CLI installed and version-compatible |

---

## Policy & Provenance Routing

`simbox` uses the `BackendKind` and `HardwareProvenance` metadata in this matrix inside `simbox/fabric/router.py` so teams never accidentally run release-critical or licensing-sensitive jobs on the wrong backend:

- **Default safety boundary (`StepKind`):** Steps `sign`, `archive`, `release`, `kmp-link`, and `xcode-asset` require genuine Apple-hardware provenance (`apple-hardware` or `physical-device` — i.e., `mac-native`, and later `mac-tart-vm` / `physical-ios`) unless explicitly overridden by the user in `simbox.toml`.
- **Declared `[nodes.*]` vs. live probing:** Local built-in drivers (`linux-x86sim`, `linux-kvm-vm`, `mac-native`) are probed live on the host. Declared `[nodes.<name>]` entries in `simbox.toml` contribute inventory metadata for `simbox fabric nodes` and `simbox fabric route` evaluation, and require live probing (or Slice 2 outbound `simbox join` workers) before execution.
- **Fail-closed diagnostics:** If no eligible backend satisfies both the requested platform/capabilities and the policy provenance rule, `simbox fabric route`, `simbox up --dry-run`, and `simbox up` fail cleanly with an actionable explanation instead of silently falling back to a `linux-emulated` or `linux-kvm` backend.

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
| **`tapflow`** | Declarative UI gesture and tap-flow scripting for mobile apps. | You want standalone mobile UI flow scripts on an already-provisioned simulator or device. | `simbox` provisions and snapshots the execution environment; tap/UI flows run cleanly on top of any `simbox`-managed target. |
| **`simlock`** | Deterministic simulator locking, isolation, and concurrency guards on macOS CI hosts. | You run a pure-macOS CI runner and only need mutex/lock coordination around `xcrun simctl` devices. | Available via `simbox interop simlock` (delegates to external `simlock` or built-in `fcntl.flock` lease manager under `SIMBOX_HOME`). |
| **`agent-device`** | Structured device control (`open`, `tap`, accessibility snapshots, screenshots, recordings) for coding agents across iOS Simulators and Android Emulators. | You are driving an already-available simulator or emulator from an AI coding agent session. | Available via `simbox interop agent-device` (resolves fabric node/UDID bindings and builds allowlisted argv invocations). |
| **`Maestro`** | Declarative YAML mobile UI flow testing across iOS and Android. | You want full Maestro gesture/cloud orchestration directly from the Maestro CLI. | Available via `simbox interop maestro` (pure-stdlib YAML validator with `runScript` gate, external CLI delegation, and built-in native subset runner). |

### Summary: What `simbox` Owns

1. **Declarative Execution Spec (`simbox.toml`)** — version-controlled targets, profiles, and policies instead of ad-hoc shell scripts.
2. **Policy & Provenance Routing** — explicit separation between non-Apple Linux provenance (`linux-emulated`, `linux-kvm`) and genuine Apple hardware provenance (`apple-hardware`, `physical-device`).
3. **Host Preflight Diagnostics (`simbox doctor`)** — defensive verification across kernels, KVM, `/dev/udmabuf`, Vulkan, OpenSSL/libs, btrfs, disk guards, and Xcode toolchains.
4. **Linux macOS VM Lifecycle & QMP Standby** — automated `reims-vgpu` setup, storage/driver overlays, QMP zero-CPU standby/wake, and Bash 3.2-safe guest `simctl` automation.
5. **Content-Addressed Artifact Graph & Portable Bundles** — SHA-256 build/runtime tracking today, expanding to `.simtrace` differential verification bundles (Slice 2) and `.simstate` fixtures + visual/foldable sweeps (Slice 3).
6. **Self-Hosted Multi-Cloud & Outbound Worker Mesh** — clean-room `simbox serve` gateway with outbound-only workers today, expanding to multi-node `simbox join` across Linux GPUs and team Macs (Slices 2–4).

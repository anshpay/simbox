# Benchmarks

Measure your own machine anytime with `simbox native benchmark <device>` (simulators) or `simbox vm standby-bench <vm>` (macOS VMs).

> **Scope note:** The tables below measure engine and host operations directly. End-to-end warm-pool commands (such as `simbox fabric pool warm iphone18 --backend linux-x86sim`) also include CLI startup, inventory checks, locking, and state updates. For native `v0.2.1` world `snap`/`fork` storage timings across APFS, Btrfs, ext4, and tmpfs, see [World recovery and storage evidence in 0.2.1](PARITY.md#world-recovery-and-storage-evidence-in-021).

The two benchmark tables below were **live-verified** on an everyday `x86_64` Linux laptop (**AMD Ryzen 7 5800H · 15 GiB RAM · integrated Radeon Vega `RADV RENOIR` + `/dev/udmabuf` · Linux 7.2**). The hardware support matrix further down summarizes supported host configurations beyond that test laptop:

- **Linux simulator speeds & RAM:** Measured on upstream [`x86Sim`](https://github.com/x86sim/x86sim) while orchestrated through `simbox native` and `simbox turbo`.
- **Orchestration & VM speeds:** Measured across Simbox's QMP zero-CPU standby (`46.9 ms` pause, `0.00% CPU`), sub-second VM wake to live SSH (`316 ms` median on `reims-vgpu` KVM), `simbox dev` SwiftUI/XCTest loops, and RFC 2083 validated screenshot/accessibility captures.

The [first Offstage Mac build](PARITY.md#offstage-mac-build) checked compilation and the app revision. We’ll [measure launch time and memory on Apple silicon](../ROADMAP.md#coming-soon) after the simulator passes the live checks.

## Boot, wake, and memory across platforms

| Platform / Device | Engine | Warm Boot / Wake | RAM / Idle CPU | Verified Capabilities |
| --- | --- | ---: | ---: | --- |
| **macOS 26.4 CLI** (`plutil`, `otool`, `codesign`, `clang`) | Darling (via `simbox`) | **66 ms** | Minimal | Rootless Linux-native macOS CLI tools |
| **macOS 26.7.3 (Tahoe) KVM** | `reims-vgpu` KVM + `simbox vm` | **316 ms** wake (`16.2s` cold) | **0.00% CPU** standby | 46.9 ms pause, 60 fps Metal, live `simctl` |
| **Apple TV 4K (4th gen)** (`tvOS 27.2`) | `x86Sim` (via `simbox native`) | **10.24 s** | 1.70 GiB | 4K `3840×2160` PNGs, Siri Remote |
| **iPad Pro 13-inch (M5)** (`iPadOS 27.2`) | `x86Sim` (via `simbox native`) | **11.28 s** | 2.09 GiB | Retina PNG, `pointer`, `trackpad`, `rotate` |
| **Apple Watch Ultra 4** (`watchOS 27.2`) | `x86Sim` (via `simbox native`) | **14.39 s** | 1.36 GiB | **101 ms** PNG, iPhone pairing, Crown, `doubletap` |
| **iPhone 18 Pro** (`iOS 27.2`, AOT) | `x86Sim` (via `simbox native`) | **26.21 s** | 2.57 GiB | **280–394 ms** 3× PNG, 0.87s RN launch, Face ID |
| **iPhone 18 Pro Max** (`iOS 27.2`, AOT) | `x86Sim` (via `simbox native`) | **30.46 s** | 2.84 GiB | **232 ms** PNG, Face ID enroll+match, AX snapshot |
| **iPhone Duo** (foldable, `iOS 27.2`) | `x86Sim` (via `simbox native`) | **42.29 s** | 4.89 GiB | 3D hinge, dual `1398×2034` + `2853×2007` PNGs |

## Live SwiftUI & XCTest agent loop (`iphone18`, iOS 27.2)

Measured end-to-end on Linux without a Mac (`xtool` + `x86Sim` via `simbox dev`):

| Step | Command | Result | Elapsed |
| --- | --- | --- | ---: |
| Scaffold SwiftUI app | `simbox dev new SmokeApp` | SwiftUI project | **0.27 s** |
| **Incremental rebuild** | `simbox dev build` (warm) | `Build complete!` | **1.16 s** |
| Cold SwiftUI build | `simbox dev build SmokeApp --device iphone18` | `SmokeApp.app` | **56.34 s** |
| **ARM64 iOS 27.2 `XCTest`** | `simbox dev test SmokeApp --device iphone18 --xctest` | `1 passed, 0 failed` (`0.011s` in-sim) | **8.30 s** |
| **3× Retina screenshot** | `simbox native screenshot iphone18 --out /tmp/iphone18.png` | `1206×2622` Dynamic Island + SwiftUI | **0.28 s** |
| **Accessibility snapshot** | `simbox turbo snapshot iphone18 --text` | Live SwiftUI tree (`@e6`, `@e7`) | **0.46 s** |
| Slim 9-platform SDK | `xtool sdk install --slim` | All 9 Apple SDKs (`ready_sim: true`) | **3.1 GiB** |

## GPU & host hardware support

Supported host configurations and automatic tuning across Linux GPUs and architectures (configuration matrix — not measurements from the AMD test laptop above):

| Host Hardware | Simulators (`simbox native`) | macOS VMs (`simbox vm`) | Automatic Tuning |
| --- | --- | --- | --- |
| **NVIDIA GPU** (`x86_64`) | Zero-copy `VK_EXT_external_memory_host` (no `/dev/udmabuf` needed) | `reims-vgpu` Vulkan Metal + KVM | Persistent 4 GiB NVIDIA shader cache |
| **AMD GPU (`RADV`)** (`x86_64`) | Zero-copy `VK_EXT_external_memory_dma_buf` via `/dev/udmabuf` | `reims-vgpu` Vulkan Metal + KVM | Mesa 4 GiB shader cache + `kvm_amd.avic` probe |
| **Intel GPU (`ANV`)** (`x86_64`) | Vulkan Metal acceleration (`Iris Xe`, `Arc`, `UHD`) | `reims-vgpu` Vulkan Metal + KVM | Mesa 4 GiB shader cache + APICv / EPT probe |
| **Headless / CI CPU** (`x86_64`) | Bundled `lavapipe` software Vulkan (`--gpu cpu`) | Headless QEMU (`--headless`, QMP `screendump`) | Runs without `/dev/dri` or `/dev/fuse` |
| **ARM64 Linux** (`aarch64`) | Needs `x86_64`; use the VM backend on ARM64 | **Native ARM64 KVM** `macos27-arm64` + Metal | Auto-detects native `aarch64` KVM |

## Charts

![Boot time by platform](assets/boot-collapse.png)
![Boot time, wake time, and memory by platform](assets/benchmark-matrix.png)
![Memory use of a simulator compared with a VM](assets/memory-footprint.png)

## Deep-dive data

- [Multi-platform speed matrix](MULTI_PLATFORM_NATIVE_SPEED.md) — full methodology, engine versions, cold boots, and untested platforms.
- [ARM64 research notes](RESEARCH_ARM64_NATIVE_SPEED_MOONSHOT.md) — historical engineering notes (not a user guide).

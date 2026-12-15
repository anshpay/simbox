# Benchmarks

Measure your own machine with `simbox native benchmark <device>` or
`simbox vm standby-bench <vm>`.

These are engine and host measurements. End-to-end warm-pool CLI timings (for example, `simbox fabric pool warm iphone18 --backend linux-x86sim`) also include CLI startup, inventory checks, locking and state updates. The tables do not measure that full path.

The results below were **live-verified** on an ordinary `x86_64` Linux laptop (**AMD Ryzen 7 5800H · 15 GiB RAM · integrated Radeon Vega `RADV RENOIR` + `/dev/udmabuf` · Linux 7.2**):

- **Upstream [`x86Sim`](https://github.com/x86sim/x86sim) engine metrics:** All Linux zero-VM simulator boot times, RAM footprints, and Metal-on-Vulkan rendering performance below belong to upstream **`x86Sim`** (measured while orchestrated via `simbox native` / `simbox turbo`).
- **Simbox orchestration & VM lifecycle metrics:** QMP zero-CPU standby (`46.9 ms` pause, `0.00% CPU`), sub-second VM wake to live SSH (`316 ms` median on `reims-vgpu` KVM), `simbox dev` SwiftUI/XCTest harness timings, and RFC 2083 validated screenshot/AX capture latency are measured across `simbox`'s orchestration layer.

## Multi-Platform Boot, Wake & Memory

| Platform / Device | Engine / Orchestration | Warm Boot / Wake | RAM / Idle CPU | Verified Capabilities |
| --- | --- | ---: | ---: | --- |
| **macOS 26.4 CLI** (`plutil`, `otool`, `codesign`, `clang`) | Darling (via `simbox`) | **66 ms** | Minimal | Rootless Linux-native macOS CLI userland |
| **macOS 26.7.3 (Tahoe) KVM** | `reims-vgpu` KVM + `simbox vm` QMP | **316 ms** wake (`16.2s` cold) | **0.00% CPU** standby | 46.9 ms QMP pause, 60 fps Metal, live `simctl` |
| **Apple TV 4K (4th gen)** (`tvOS 27.2`) | `x86Sim` engine (via `simbox native`) | **10.24 s** | 1.70 GiB | 4K `3840×2160` Liquid Glass PNGs, Siri Remote |
| **iPad Pro 13-inch (M5)** (`iPadOS 27.2`) | `x86Sim` engine (via `simbox native`) | **11.28 s** | 2.09 GiB | Portrait/landscape Retina PNG, `pointer`, `trackpad`, `rotate` |
| **Apple Watch Ultra 4** (`watchOS 27.2`) | `x86Sim` engine (via `simbox native`) | **14.39 s** | 1.36 GiB | **101 ms** Retina PNG, iPhone pairing, Crown, `doubletap` |
| **iPhone 18 Pro** (`iOS 27.2`, AOT) | `x86Sim` engine (via `simbox native`) | **26.21 s** | 2.57 GiB | **280–394 ms** 3× Retina PNG, 0.87s RN launch, Face ID |
| **iPhone 18 Pro Max** (`iOS 27.2`, AOT) | `x86Sim` engine (via `simbox native`) | **30.46 s** | 2.84 GiB | **232 ms** Retina PNG, Face ID enroll+match, AX snapshot |
| **iPhone Duo** (foldable, `iOS 27.2`) | `x86Sim` engine (via `simbox native`) | **42.29 s** | 4.89 GiB | `V68.usdz` 3D hinge, dual `1398×2034` + `2853×2007` PNGs |

## Live End-to-End Mac-Free SwiftUI & XCTest Loop (`iphone18`, iOS 27.2 — `xtool` + `x86Sim` via `simbox dev`)

| Step | Command | Result | Elapsed |
| --- | --- | --- | ---: |
| Scaffold SwiftUI app | `simbox dev new SmokeApp` | SwiftUI project | **0.27 s** |
| **Incremental Swift rebuild** | `simbox dev build` (warm) | `Build complete!` | **1.16 s** |
| Cold SwiftUI build | `simbox dev build SmokeApp --device iphone18` | `SmokeApp.app` | **56.34 s** |
| **ARM64 iOS 27.2 `XCTest`** | `simbox dev test SmokeApp --device iphone18 --xctest` | `1 passed, 0 failed` (`0.011s` in-sim) | **8.30 s** |
| **3× Retina PNG screenshot** | `simbox native screenshot iphone18 --out /tmp/iphone18.png` | `1206×2622` Dynamic Island + SwiftUI | **0.28 s** |
| **Accessibility (AX) snapshot** | `simbox turbo snapshot iphone18 --text` | Live SwiftUI tree (`@e6`, `@e7`) | **0.46 s** |
| Slim 9-platform Xcode 27.2 SDK | `xtool sdk install --slim` | All 9 Apple SDKs (`ready_sim: true`) | **3.1 GiB** |

## Hardware support

| Host Hardware | Simulator Backend (`simbox native`) | macOS VM Backend (`simbox vm`) | Automatic Host Tuning |
| --- | --- | --- | --- |
| **NVIDIA GPU** (`x86_64`) | Zero-copy `VK_EXT_external_memory_host` (no `/dev/udmabuf` needed) | `reims-vgpu` Vulkan Metal + KVM | Persistent 4 GiB NVIDIA shader cache |
| **AMD GPU (`RADV`)** (`x86_64`) | Zero-copy `VK_EXT_external_memory_dma_buf` via `/dev/udmabuf` | `reims-vgpu` Vulkan Metal + KVM | Mesa 4 GiB shader cache + `kvm_amd.avic` probe |
| **Intel GPU (`ANV`)** (`x86_64`) | Vulkan Metal acceleration (`Iris Xe`, `Arc`, `UHD`) | `reims-vgpu` Vulkan Metal + KVM | Mesa 4 GiB shader cache + APICv / EPT probe |
| **Headless / CI CPU** (`x86_64`) | Bundled `lavapipe` software Vulkan (`--gpu cpu`) | Headless QEMU (`--headless`, QMP `screendump`) | Works without `/dev/dri` or `/dev/fuse` |
| **ARM64 Linux** (`aarch64`) | Requires `x86_64`. Use the VM backend on ARM64. | **Native ARM64 KVM** `macos27-arm64` + Metal | Detects native `aarch64` KVM automatically |

## Charts

![Boot time by platform](assets/boot-collapse.png)
![Boot time, wake time, and memory by platform](assets/benchmark-matrix.png)
![Memory use of a simulator compared with a VM](assets/memory-footprint.png)

## More detail

- [Multi-platform speed matrix](MULTI_PLATFORM_NATIVE_SPEED.md): full methodology, engine
  versions, cold boot times, and which platforms were not tested live.
- [ARM64 research notes](RESEARCH_ARM64_NATIVE_SPEED_MOONSHOT.md): engineering background. A dated
  research document, not a user guide.

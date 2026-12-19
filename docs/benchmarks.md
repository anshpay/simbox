# Benchmarks

Measure your own machine with `simbox native benchmark <device>` or
`simbox vm standby-bench <vm>`.

These are engine and host measurements. End-to-end warm-pool CLI timings (for example, `simbox fabric pool warm iphone18 --backend linux-x86sim`) also include CLI startup, inventory checks, locking and state updates. The tables do not measure that full path.

The Linux host measurements were **live-verified** on an ordinary `x86_64` Linux laptop (**AMD Ryzen 7 5800H · 15 GiB RAM · integrated Radeon Vega `RADV RENOIR` + `/dev/udmabuf` · Linux 7.2**):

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

## Candidate verification

On 17 December 2026, the 0.2.0 candidate at [15b13b7](https://github.com/anshpay/simbox/commit/15b13b77dff167836e049f49872f6b38325452e5)
ran on a shared Linux x86_64 host with a Ryzen 7 PRO 5850U, 14.9 GiB RAM and AMD RADV Renoir.

- **Android 15.** Simbox installed an APK from its content store on a disposable emulator.
  A device adapter launched the app and captured two matching 1080 × 2340 screenshots.
  The sweep produced offline HTML reports and a trace that passed inspection.
  A separate x86_64 app build reached first display in a median 1.451 seconds across five
  relaunches. The original ARM build installed but crashed on launch. The test stopped at sign-in.
- **iPhone 18 Pro on x86sim 0.12.6.** One new iOS 27.2 simulator reached Home in 160.73 seconds
  with a populated translation cache. Five reboots took 31.70 to 37.06 seconds, median 34.44.
  This leaves first boot with an empty cache unmeasured.
- **SIGSTOP fallback.** Across five thaws, median internal process resume took 40.35 ms and median
  command time was 285 ms. One immediate inventory reported Home and responsiveness alongside
  a hung state and a missing input listener. That cycle had no delayed sample. These measurements
  establish neither time to usable input nor cgroup freezer performance.

### Mac-native simulator report

Thanks to vibhuti (@vibhuti-bafna07) for sharing the completed Simbox 0.2.0 Mac-native simulator workflow results on Apple M5 hardware.

Two supplied images show the same `COMPLETE` summary for Simbox 0.2.0 at `15b13b7`.
We count it once as supplied evidence without an independently verified receipt. The short ID resolves to the candidate linked above. The Mac run date
is unknown. The 17 December 2026 date above applies to Linux only.

The summary identifies an Apple M5 with 16 GiB RAM, macOS 27.2 and Xcode 27.3.
It lists an iPhone 18 Pro simulator running iOS 27.3 (24C64), `apple-hardware`
provenance and a SwiftUI app with 500 synthetic positions. Timings include tool overhead.

| Operation | Samples | Reported median |
| --- | ---: | ---: |
| New simulator boot to ready | 1 | 28.30 s |
| Fresh Debug build | 1 | 25.22 s |
| Unchanged build | 5 | 2.73 s |
| App installation | 1 | 10.50 s |
| First launch to `onAppear` | 1 | 5.72 s |
| Relaunch to `onAppear` | 5 | 777.3 ms |
| PNG capture | 6 | 430.7 ms |
| State capture | 1 | 165.3 ms |
| State restore | 1 | 224.5 ms |
| XCTest | 1 | 7.83 s |
| Reboot to ready | 5 | 2.50 s |

The summary reports 100.0% changed pixels at 1206 × 2622 after switching to dark mode.
That figure alone cannot establish visual correctness. The images include no test assertions,
restored data comparison or command trace identifying which steps used the Simbox driver.

#### Checklist for independent verification

- [ ] Record UTC time, clean full Git SHA, imported Simbox path, app and harness revisions,
  fixture seed, host specs, `sw_vers`, `xcodebuild -version` and `xcrun simctl list runtimes`.
  Obtain the original harness and fixture before comparing timings.
- [ ] Use an isolated `SIMBOX_HOME` and a disposable simulator matching the reported model
  and runtime. Record the selected backend, provenance, exact commands, exit codes and
  per-sample times. Define readiness and separate first boot from five shutdown/reboot cycles.
- [ ] Build Debug from scratch and repeat unchanged five times. Compare stored and installed
  app digests, record first appearance and repeat five terminate/relaunch cycles.
- [ ] Retain light and dark PNGs and their diff. Capture known app data, mutate it, restore
  it and check the original values. Save XCTest counts, failures and result bundle.
- [ ] Share a redacted summary with artifact hashes and
  have an independent reviewer verify the receipts against the same candidate.

The [roadmap](../ROADMAP.md#remaining-work) still requires live Darwin verification.
These images provide no independent sign-off for `mac-native` and cover neither Tart
nor signed installation and launch on a paired iPhone. The [0.2.0 gates](../CHANGELOG.md)
and [release checks](engineering/verification-matrix.md) remain open.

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

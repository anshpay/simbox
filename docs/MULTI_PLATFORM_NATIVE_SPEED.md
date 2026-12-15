# Multi-Platform Near-Native Speed Matrix (`simbox`)

`simbox` brings near-native Apple platform simulation and macOS VM execution to open-source Linux hosts across **iOS 27.2, iPadOS 27.2, watchOS 27.2, tvOS 27.2, visionOS 27.2, iPhone Duo (foldable dual-display), macOS 26 (Tahoe), and macOS 27 (Golden Gate)**.

---

## 1. Live-Verified Multi-Platform Benchmark Matrix

Measured empirically on an `x86_64` Linux host (AMD Ryzen 7 5800H, integrated AMD Radeon Vega `RADV RENOIR` + `/dev/udmabuf`, 15 GiB RAM, Linux 7.2, `x86sim v0.12.6`, `reims-vgpu` QEMU 11.1.90):

| Platform / Device | Preset (`--preset`) | Runtime / Guest | Boot / Wake Time | RAM / VRAM | Screenshot / Key Verification |
| --- | --- | --- | --- | --- | --- |
| **iPhone 18 Pro** (`iPhone19,2`) | `iphone-18-pro` | iOS 27.2 (`24B8117`, AOT) | **26.21s** warm | 2.57 GiB / 26.9 MiB (`udmabuf`) | **393.85 ms** Retina PNG, 0.87s RN launch, 0.14s Safari URL |
| **iPhone 18 Pro Max** (`iPhone19,3`) | `iphone-18-pro-max` | iOS 27.2 (`24B8117`, AOT) | **30.46s** warm | 2.84 GiB / 35.9 MiB (`udmabuf`) | **232.12 ms** Retina PNG, Face ID enroll+match, AX snapshot, Safari |
| **iPhone Duo** (`iPhone19,4`) | `iphone-duo` | iOS 27.2 (`24B91016s`, pre-AOT) | **42.29s** warm (176.88s cold) | 4.89 GiB / 43.9 MiB (`udmabuf`) | `V68.usdz` ready, **both** `1398×2034` cover & `2853×2007` unfolded inner Retina PNGs + `fold` (`0°`/`90°`/`180°`) |
| **iPad Pro 13-inch (M5)** (`iPad17,4`) | `ipad-pro-13` | iPadOS 27.2 (`24B8117`, AOT) | **11.28s** warm | 2.09 GiB / 40.8 MiB (`udmabuf`) | Portrait & landscape Retina PNGs, `pointer`, `trackpad`, `rotate`, `orientation` |
| **Apple Watch Ultra 4 (49mm)** (`Watch8,1`) | `watch-ultra-4` | watchOS 27.2 (`24S118`) | **14.39s** warm (134.31s cold) | 1.36 GiB / 55.3 MiB (`udmabuf`) | **100.93 ms** Retina PNG (Numerals Duo face), iPhone pairing, Digital Crown, `doubletap`/`wristflick`, Action button |
| **Apple TV 4K (4th gen)** (`AppleTV18,1`) | `apple-tv-4k` | tvOS 27.2 (`24K150`) | **10.24s** warm (50.63s cold) | 1.70 GiB / 70.1 MiB (`udmabuf`) | 4K `3840×2160` Liquid Glass PNGs, Siri Remote (`menu`/`select`/`tv`/`playpause`) |
| **Apple Vision Pro** (`RealityDevice14,1`) | `vision-pro` / `vision-pro-1080p` | visionOS 27.2 (`24N120`) | Not live-tested on benchmark host (preset & controls wired) | Vulkan (`auto` / `cpu`) | Pointer, Digital Crown, Optic ID (`biometric --kind optic`) wired in CLI (not live-measured) |
| **macOS 26.7.3 (Tahoe) KVM** | `macos26-x64` + Mac display presets | macOS 26.7.3 (`25G342`) + Xcode 26.6 | **16.22s** cold to SSH; **316.31 ms** median wake (`191.38 ms` best) | 8.2 GiB RSS in standby (**0.00% CPU**) | 46.89 ms median QMP standby, vCPU pinning (`0,2,4,6` + I/O `8,10,12,14`), live `simctl` |
| **macOS 26.4 CLI Userland (Darling)** | Zero-VM Linux-native | Darwin 25.4.0 (`x86_64`) | **1.16s** cold / **66 ms** warm | Minimal | `sw_vers`, `plutil`, `otool`, `codesign`, `afconvert`, `agvtool`, `bsdtar`, `clang` directly on Linux |

> **Shared runtime benefit:** `iPhone 18 Pro`, `iPhone 18 Pro Max`, `iPad Pro 13-inch (M5)`, `iPad Pro 11-inch (M5)`, `iPad Air`, and `iPad mini` all share the single `24B8117` runtime and its shared AOT image — zero extra runtime disk space per additional iPhone/iPad device.

### 1.1 Live-Verified Mac-Free SwiftUI & XCTest Loop (`simbox dev`)

Measured end-to-end on the same `x86_64` Linux host using the slim `3.1 GiB` 9-platform Xcode 27.2 Swift SDK (`xtool sdk install --slim`, Swift `6.4.3`, Swift LLDB `21.0.0`, zero macOS VM running):

| Step | Command | Result | Elapsed |
| --- | --- | --- | ---: |
| Scaffold SwiftUI app | `simbox dev new SmokeApp` | SwiftUI project (`rc=0`) | **0.27 s** |
| Cold SwiftUI build | `simbox dev build SmokeApp --device iphone18` | `SmokeApp.app` | **56.34 s** |
| **Incremental Swift rebuild** | `simbox dev build` (warm) | `Build complete!` | **1.16 s** |
| **ARM64 iOS 27.2 `XCTest`** | `simbox dev test SmokeApp --device iphone18 --xctest` | `1 passed, 0 failed` (`0.011s` in-sim) | **8.30 s** |
| **3× Retina PNG screenshot** | `simbox native screenshot iphone18` | `1206×2622` Dynamic Island + SF Symbols Globe + SwiftUI | **0.28 s** |
| **Accessibility (AX) snapshot** | `simbox turbo snapshot iphone18 --text` | Live SwiftUI AX tree (`@e6`, `@e7`) | **0.46 s** |
| Warm install + launch | `simbox dev run SmokeApp --device iphone18 --no-build` | Live PID on iOS 27.2 | **41.90 s** |

---

## 2. Open-Source Hardware Portability Matrix

`simbox` never hardcodes a single vendor GPU or CPU architecture:

| Host Hardware | Simulator Backend (`simbox native`) | macOS VM Backend (`simbox vm`) | Automatic Optimizations (`doctor` / `vm optimize`) |
| --- | --- | --- | --- |
| **NVIDIA GPU** (`x86_64` Linux) | Zero-copy `VK_EXT_external_memory_host` (no `/dev/udmabuf` required) | `reims-vgpu` Vulkan Metal + KVM | Detects PCI vendor `0x10de`, sets `__GL_SHADER_DISK_CACHE_SIZE=4294967296` |
| **AMD GPU (`RADV`)** (`x86_64` Linux) | Zero-copy `VK_EXT_external_memory_dma_buf` via `/dev/udmabuf` (copy fallback if absent) | `reims-vgpu` Vulkan Metal + KVM | Detects PCI vendor `0x1002`, sets `MESA_SHADER_CACHE_MAX_SIZE=4G`, probes `kvm_amd.avic` |
| **Intel GPU (`ANV`)** (`x86_64` Linux) | Vulkan Metal acceleration (`Iris Xe`, `Arc`, `UHD`) | `reims-vgpu` Vulkan Metal + KVM | Detects PCI vendor `0x8086`, sets `MESA_SHADER_CACHE_MAX_SIZE=4G`, probes `kvm_intel.enable_apicv` & `ept` |
| **Headless / CI CPU** (`x86_64` Linux) | Bundled `lavapipe` software Vulkan (`--gpu cpu`) | Headless QEMU (`--headless`, QMP `screendump`) | Works without `/dev/dri` or `/dev/fuse` (`APPIMAGE_EXTRACT_AND_RUN=1`) |
| **ARM64 Linux (`aarch64`)** | Cleanly reports `x86sim` is `x86_64`-only and routes to `macos27-arm64` | **Native KVM** `macos27-arm64` (`vmapple-arm64` + hardware Metal) | `doctor` detects `aarch64` + native ARM64 KVM (`arm64_kvm=native`) |

---

## 3. macOS Native-Speed Engineering Findings (Track 2)

### 3.1 Instant-On macOS KVM (`macos26-x64`) & Modern Mac Presets
- **13 built-in Mac display presets (`simbox profiles presets`):** `compact` (`1280x800`), `macbook-air-13` (`1470x956`), `macbook-air-15` (`1710x1107`), `macbook-pro-14` (`1512x982`), `macbook-pro-16` (`1728x1117`), `mac-mini` (`1920x1080`), `imac-24` (`2240x1260`), `mac-studio` (`2560x1440`), `studio-display` (`2560x1440`), `pro-display-xdr` (`3008x1692`), `fhd`, `qhd`, `4k` — usable directly via `simbox vm create <name> --profile macos26-x64 --resolution macbook-pro-14`.
- **Zero-CPU QMP RAM Standby + Sub-Second Wake:** `simbox vm standby <name>` pauses vCPUs in ~46 ms (`0.00%` host CPU measured via `/proc/<pid>/stat`); `simbox vm wake <name> --wait-ssh --pin` resumes and verifies live SSH readiness in **191–414 ms** (median **316.3 ms**). Benchmark anytime with `simbox vm standby-bench <name> --wait-ssh`.
- **Host & guest tuning:** `simbox doctor` probes Intel APICv/EPT, AMD AVIC, THP/shmem, `zram` swap compression, and `aarch64` native KVM; `simbox vm optimize` tunes multi-vendor GPU shader caches (Mesa + NVIDIA), btrfs `compression=none`, CPUID flags, `jemalloc`, and `REIMS_NO_LEGACY_HDA=1`.

### 3.2 Empirical Evaluation of QEMU `vmapple-arm64` Inline PAC (`pauth-impdef`)
We inspected upstream `reims-vgpu`'s QEMU 11.1.90 (`vendor/qemu/target/arm/cpu.c`, `cpu64.c`, `tcg/pauth_helper.c`, `hw/vmapple/vmapple.c`) directly:
1. **`pauth-impdef` is already active by default:** `vmapple` uses `ARM_CPU_TYPE_NAME("max")` (`vmapple.c:807`) with `backcompat_pauth_default_use_qarma5 = false` (`cpu.c:2545`), so QEMU already runs the fast `qemu_xxhash64_4`-based `pauth-impdef` (`ID_AA64ISAR1.API`) instead of slow QARMA5.
2. **Why blind inline PAC stripping in `translate-a64.c` is unsafe for macOS 27 (`arm64e`):** XNU 27 relies on consistent PAC keys across secondary CPUs (`cpu-on-copies-pauth-keys`), validates `aut*`/`braa`/`retaa` authentication + FPAC faults, and executes boot-time PAC integrity checks + `pacga`. Stripping PAC unconditionally breaks `arm64e` boot invariants without matching upstream QEMU compatibility.
3. **Recommended safe ARM64 macOS 27 speedups:**
   - **Native KVM on `aarch64` Linux** (already wired by `reims-ctl` + `vmapple.c` PSCI/SMCCC forwarding).
   - **QMP RAM standby/wake (`simbox vm standby` / `simbox vm wake`)** to wake a booted `macos27-arm64` guest in <1s at `0%` idle CPU instead of a 3.5-minute TCG cold boot.
   - **4 vCPUs + 2 GiB TCG TB cache (`tb-size=2048`) + `jemalloc` + `--native` (`-march=native`)** via `simbox engine install --from-source --native`.
   - **Linux-native Darling macOS 26.4 CLI (`simbox native dev-status`):** runs `plutil`, `otool`, `codesign`, `afconvert`, `agvtool`, `bsdtar`, `clang`, `sw_vers` directly on Linux in **66 ms warm** with zero VM.

---

## 4. CLI Quick Reference

### Multi-Platform Native Simulators (`simbox native`)
```bash
# Discover built-in presets across all Apple platforms
simbox native presets
simbox native presets --platform ipados
simbox native presets --platform watchos

# Accurate per-platform disk-guarded runtime management
simbox native runtime list watchos
simbox native runtime fetch 24S118          # watchOS 27.2 (~13-14 GiB peak guard)
simbox native runtime fetch 24K150          # tvOS 27.2 (~13-14 GiB peak guard)
simbox native runtime fetch 24B91016s       # iPhone Duo (~38 GiB peak guard)

# iPhone 18 Pro Max & iPhone Duo (foldable dual-display)
simbox native create iphone18max --preset iphone-18-pro-max --gpu auto
simbox native duo-status
simbox native create iphoneduo --preset iphone-duo --gpu auto
simbox native fold iphoneduo --posture half
simbox native screenshot iphoneduo --out /tmp/duo.png --dual

# iPadOS 27.2 pointer, trackpad & rotation
simbox native create ipad13 --preset ipad-pro-13 --gpu auto
simbox native pointer ipad13 at --nx 0.5 --ny 0.5
simbox native pointer ipad13 click
simbox native trackpad ipad13 on
simbox native rotate ipad13 left
simbox native orientation ipad13

# watchOS 27.2 pairing, Digital Crown & hand gestures
simbox native create watchu4 --preset watch-ultra-4 --gpu auto
simbox native pair watchu4 iphone18max
simbox native pairs
simbox native crown watchu4 6 --steps 3
simbox native gesture watchu4 doubletap
simbox native button watchu4 action

# tvOS 27.2 Siri Remote
simbox native create appletv4k --preset apple-tv-4k --gpu auto
simbox native button appletv4k tv
simbox native button appletv4k select

# Reclaim unused runtimes after testing
simbox native runtime delete 24S118 --dry-run
simbox native runtime delete 24S118 --all --yes

# Fast AX snapshot, UI input, biometrics, fidelity & live browser viewer
simbox native snapshot ipad13 --compact --json
simbox native tap ipad13 @e1
simbox native type ipad13 "Hello" --submit
simbox native biometric iphone18max match --kind face
simbox native fidelity iphone18max fast
simbox native serve start --phone iphone18max
```

### Latest Macs & Instant-On macOS VMs (`simbox profiles`, `simbox vm`)
```bash
# List modern Mac Retina/desktop display presets
simbox profiles presets

# Create a macOS 26 KVM VM with MacBook Pro 14-inch Liquid Retina XDR logical layout
simbox vm create macos26 --profile macos26-x64 --resolution macbook-pro-14

# Prerequisite for standby/wake & --wait-ssh below:
# Start the VM (`simbox vm start macos26`), complete macOS install, and enable guest SSH
# (see macos-vms.md for guest SSH setup). Once macos26 is running and SSH-ready:
simbox vm standby macos26
simbox vm wake macos26 --wait-ssh --pin
simbox vm standby-bench macos26 --wait-ssh --settle 2.0

# Inspect Linux-native Darling macOS 26.4 CLI availability
simbox native dev-status
```

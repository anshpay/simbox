# Roadmap — Simbox: Open Execution Fabric for Mobile & Apple Compute

> **Native release status** — [v0.5.0](CHANGELOG.md#050---2026-12-24) adds motion replay for Android emulators and iPhone and iPad simulators, and pins x86Sim to v0.18.0. v0.4.2 added static Linux x86-64 and ARM64 builds. v0.4.0 introduced coordinated snapshots and QEMU TCG record/replay to the Rust library. [Linux checks](docs/PARITY.md#coordinated-snapshots-and-qemu-replay) covered crash recovery and a replayable mismatch on a diskless x86 PC. All nine bounded Kani harnesses passed. [Deductive verification](docs/v2/PROOFS.md) remains open because neither Verus nor Anneal ran. The [v2 roadmap](docs/v2/ROADMAP.md) lists the remaining Nightly and Production requirements.
>
> [Mobile evidence](docs/PARITY.md#tier-1-v030-mobile-world-drivers) remains at v0.3.0 for Tier 0 and Android lifecycle and state. Live sign-off is pending for `linux-x86sim` and `mac-native`. The sections below track the Python execution fabric.

`simbox` is evolving from a single-machine Linux orchestrator into a **clean-room, MIT-licensed execution fabric and control plane** that unifies Linux zero-VM simulators ([`x86Sim`](https://github.com/x86sim/x86sim)), instant-wake Linux macOS VMs ([`reims-vgpu`](https://github.com/steelbrain/reims-vgpu) + QEMU), team-owned Macs (`mac-native`, `mac-tart-vm`, `physical-ios`), and Android hosts behind one declarative spec (`simbox.toml`) and policy/provenance router.

> **Upstream-first philosophy:** `simbox` never forks or reimplements low-level engines like `x86Sim`, `reims-vgpu`, `xtool`, or `QEMU`. It orchestrates them out-of-process with pure-stdlib Python 3.12+ (zero third-party runtime dependencies), strict DAG boundaries, defensive host verification, and honest Apple licensing/provenance guardrails ([NOTICE.md](NOTICE.md#apple-licensing-risks)).

---

## Architecture Overview

```mermaid
flowchart TD
    WF["Workflows & CLI — simbox up · down · fabric · dev · vm · verify · sweep · serve"]
    CORE["Simbox Fabric Control Plane — simbox.toml · Policy Router · Artifact Graph · Topology"]
    DRV["Pluggable SimboxDriver Layer"]

    D1["linux-x86sim (x86Sim Zero-VM + xtool)"]
    D2["linux-kvm-vm (reims-vgpu + QEMU KVM/TCG)"]
    D3["mac-native (Team Mac xcrun simctl + xcodebuild)"]
    D4["mac-tart-vm · physical-ios · android"]

    WF --> INTEROP["external-interop adapters"]
    WF --> CORE
    CORE --> DRV
    DRV --> D1
    DRV --> D2
    DRV --> D3
    DRV --> D4
```

*Note: Cleanly layered inside `src/simbox/` with strictly downward imports enforced by `tests/test_architecture.py` (see [ARCHITECTURE.md](ARCHITECTURE.md)).*

---

## Slice 1 — Core Spec, Policy Router & First-Class Drivers *(Implemented)*

The core spec drives inventory, routing and local topology. See the [backend matrix](docs/PARITY.md) for operation and verification status.

- **Declarative Spec (`simbox.toml`)** (`simbox/fabric/spec.py`)
  - Pure-stdlib `tomllib` parser and strict `schema_version = 1` validator for `[project]`, `[policy]`, `[devices.*]`, `[nodes.*]`, `[sweeps.*]`, and `[workflows.*]`.
  - Zero silent coercion, atomic config/state writes, and structured `SimboxError` diagnostics with actionable hints.
- **`SimboxDriver` Protocol & Typed Models** (`simbox/fabric/protocol.py`, `simbox/fabric/models.py`)
  - Uniform structural driver contract (`probe_capabilities`, `list_devices`, `ensure_device`, `boot_device`, `stop_device`, `install_app`, `launch_app`, `screenshot`), `BackendKind` (`linux-x86sim`, `linux-kvm-vm`, `mac-native`, `mac-tart-vm`, `physical-ios`, `android`, `external-interop`), and `HardwareProvenance` (`apple-hardware`, `linux-emulated`, `linux-kvm`, `physical-device`, `android-host`, `external-provider`).
- **Policy & Capability Router** (`simbox/fabric/router.py`)
  - Matches requested platform, runtime, arch, GPU, labels, and policy rules (always requiring Apple-hardware provenance — `apple-hardware` or `physical-device` — for `sign`, `archive`, `release`, `kmp-link`, and `xcode-asset`) against available drivers.
  - Fail-closed explanations when no eligible backend satisfies policy.
- **Content-Addressed Artifact Graph** (`simbox/fabric/artifacts.py`)
  - SHA-256 content-addressed local store under `SIMBOX_HOME` for app bundles, screenshots, and provenance metadata with atomic staging and rollback safety.
- **Topology & First-Class Drivers** (`simbox/fabric/topology.py`, `simbox/fabric/drivers/`)
  - `linux-x86sim` (`linux-emulated`) — wraps `simbox.native` + `simbox.turbo` (`x86Sim` zero-VM Apple 27.2 simulators + cgroup freeze/thaw; Linux Swift/`xtool` dev loop via `simbox dev`).
  - `linux-kvm-vm` (`linux-kvm`) — manages macOS VM lifecycle (`VmManager` + `reims-vgpu` + QEMU KVM/TCG + QMP standby/wake; driver app/screenshot ops require a registered guest SSH bridge, while full guest iOS simulator orchestration uses `simbox iphone`).
  - `mac-native` (`apple-hardware`) — local macOS host driver via `xcrun simctl` and `xcodebuild` with outbound worker enrollment via `simbox join`.
  - Declared `[nodes.*]` entries in `simbox.toml` serve as inventory metadata for `simbox fabric nodes` and `simbox fabric route` evaluation and require live probing before execution.
- **Declarative CLI (`simbox/cli/fabric.py`)**
  - `simbox fabric init`, `simbox fabric validate`, `simbox fabric nodes`, `simbox fabric route`, `simbox fabric artifact hash`, `simbox fabric artifact list`, `simbox fabric artifact verify`, `simbox fabric status`, `simbox up` (including `simbox up --dry-run`), and `simbox down` (including `simbox down --dry-run`) — PEP 562 lazy-loaded with `--json` support.
- **Documentation & Positioning Reset**
  - Prominent upstream attribution for `x86Sim`, `reims-vgpu`, `xtool`, and `omarchy-apple-dev` in [README.md](README.md).
  - Full backend capability matrix and ecosystem boundaries in [docs/PARITY.md](docs/PARITY.md).
  - Updated layered DAG in [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Slice 2 — Outbound Multi-Node Mesh, Hybrid Build/Test & Differential Verification *(Implemented)*

Connect Linux GPU/KVM workstations and team-owned Macs into a single self-hosted mesh without opening inbound firewall ports.

- **Outbound Multi-Node Hardware Mesh (`simbox join`)**
  - The multi-node broker and worker coexist with the browser console’s single-worker relay.
  - Workers connect outbound over HTTPS, advertise capabilities and hardware provenance, and pull leased jobs without exposing SSH or daemon ports publicly.
- **Hybrid Build & Test Router (`simbox build` / `simbox test`)**
  - Runs on eligible `linux-x86sim` and `mac-native` nodes. Remote execution requires worker opt-in and a configured workspace. Hardware policy alone cannot make a backend execute a step.
  - Uses SHA-256 identifiers for content-addressed artifacts.
- **Cross-Backend Differential Verification (`simbox verify`)**
  - Compares app launches and screenshots across eligible nodes for the selected platform, including Android emulators.
- **Portable `.simtrace` Failure Bundles (`simbox replay`)**
  - Can record execution evidence and screenshots in a portable `.simtrace` bundle for inspection and replay.

---

## Slice 3 — Visual/Foldable Sweeps, Portable State & Ecosystem Interop *(Implemented)*

Visual sweeps run on `linux-x86sim`, `mac-native` and `android`. Available UI axes depend on the runtime and driver.

- **Visual, Foldable, Liquid-Glass & Accessibility Matrix Runner (`simbox sweep`)**
  - Fans out declarative UI captures and accessibility audits across device families (iPhone, iPad, Watch, TV, Vision) and foldable **iPhone Duo** postures (`folded`, `unfolded`, `both`), light/dark/Liquid-Glass appearances, Dynamic Type scales, and locales (`simbox/fabric/sweep.py`).
  - Produces structured visual diff reports, atomic visual/a11y baseline updates, launch/memory budget checks, optional `.simtrace` bundles, and a11y regressions where the backend supplies the required evidence.
- **Portable `.simstate` Fixtures (`simbox state`)**
  - Captures and restores app container fixtures on `linux-x86sim` and `mac-native`. The CLI also packs, verifies, diffs and extracts `.simstate` bundles.
- **Ecosystem Interop Adapters (`simbox interop`)**
  - First-class adapter hooks for peer tools so teams can mix and match without lock-in (`simbox/fabric/interop.py`):
    - `simlock` (external delegation + built-in `fcntl.flock` lease manager under `SIMBOX_HOME`)
    - `agent-device` (session target binding and allowlisted argv builder on top of `simbox`-provisioned targets)
    - `Maestro` (pure-stdlib bounded YAML flow validator with `runScript` gate + built-in native subset runner and external CLI delegation)
    - `xtool 2.0` (v2+ semver & XCTest platform probing, safe workspace inspection, and policy-enforced `simbox interop xtool run`)

---

## Slice 4A — Mobile Mesh Drivers & Fabric Speed Optimizations *(Implemented)*

The additional drivers cover device lifecycle and selected app operations. Live Darwin and Android sign-off remains open.

- **Mobile Mesh Drivers**
  - `android` — KVM/HVF Android Emulator + ADB driver (`simbox/fabric/drivers/android.py`) with stable AVD identity, Quick Boot snapshots, binary `exec-out screencap -p`, and host GPU / SwiftShader fallback.
  - `physical-ios` — USB and Wi-Fi tethered real iOS devices hosted on team Macs via `xcrun devicectl` (`simbox/fabric/drivers/physical_ios.py`) with non-destructive lifecycle guards and explicit physical-device placement.
  - `mac-tart-vm` — Ephemeral Apple Silicon macOS VMs on team-owned bare-metal Apple Silicon Macs via Tart (`simbox/fabric/drivers/mac_tart_vm.py`) with a two-VM admission limit shared across processes on the host.
- **Fabric Speed Optimizations**
  - Consolidated parallel, deadline-aware capability probing in `DriverRegistry.probe_all` (`simbox/fabric/protocol.py`).
  - Authenticated RFC 9110 ETag conditional `GET`/`HEAD /api/worker/frame` streaming with `304 Not Modified` for low-bandwidth browser consoles (`simbox/deploy/server.py`, `simbox/deploy/ui.py`).
  - Cross-process warm pool scheduling (`simbox/fabric/warm_pool.py`, `simbox fabric pool status`) coordinating cgroup freeze/thaw (`linux-x86sim`), QMP standby/wake (`linux-kvm-vm`), pre-booted simulator pools (`mac-native`), Quick Boot (`android`), and Tart suspend (`mac-tart-vm`) while protecting leased slots.

---

## Slice 4B — Cloud deployment *(Implemented)*

- The GHCR publishing workflow builds and smoke-tests both console images natively on `linux/amd64` and `linux/arm64` before assembling multi-architecture manifests. Restricted CPU-only startup remains supported. KVM detection checks `KVM_GET_API_VERSION`.
- Choose the [restricted Coolify Compose template](deploy/coolify/README.md), [single-writer Helm chart with optional outbound workers](deploy/helm/simbox/README.md) or [standalone Kubernetes manifests](deploy/kubernetes/README.md).
- The [Railway trial](deploy/railway/README.md) checks for engine-confirmed Darling nonroot support. Local simulator boot on Railway remains unverified.

---

## Phase 4 workflows and reliability *(Implemented)*

- List named `[workflows.*]` entries with `simbox workflow list` and run command steps with `simbox workflow run`. The `simbox.fabric.sharding` Python API partitions tests deterministically across eligible local and mesh nodes.
- Use `simbox fabric plan`, `simbox fabric up` and `simbox fabric down` with `--console-url` for worker placement and recovery tied to the enrolled worker.
- Android verification and sweeps use the APK’s binary manifest for package identity. Export a self-contained offline report with `simbox sweep --html-report`.
- Attach bounded, redacted crash and network diagnostics to `.simtrace` bundles. Package synthetic Keychain and environment fixtures in `.simstate` archives.
- Immediate refreeze retries late process stops within a fixed deadline. Warm-pool admission, boot verification and lease commit have separate checks. The guest watchdog preserves parent captures, and upstream compatibility checks distinguish version drift from feature support.

### Remaining work

Verify the Darwin and Android drivers on live hosts. The acceptance harness can use an explicit Tart guest session. General driver app operations remain unavailable. Physical iOS screenshot capture remains unavailable.

---

## Non-Goals & Guardrails

- **No bundled Apple binaries or DRM bypasses:** `simbox` will never distribute Xcode, macOS, SDKs, IPSWs, simulator runtimes, or device models (`*.usdz`).
- **No false licensing claims:** `simbox` will never claim that running Apple software on non-Apple Linux hardware satisfies Apple's Software License Agreements. Provenance policies exist to make boundaries explicit and enforceable.
- **Zero runtime third-party Python dependencies:** `src/simbox/` remains pure Python 3.12+ stdlib so installation stays fast, auditable, and portable.

---

## Related Documents

- [README.md](README.md) — Project overview, upstream credits, quickstart, and benchmarks.
- [docs/PARITY.md](docs/PARITY.md) — Detailed backend capability matrix and ecosystem boundaries.
- [ARCHITECTURE.md](ARCHITECTURE.md) — Layered package breakdown and automated DAG invariants.
- [NOTICE.md](NOTICE.md#apple-licensing-risks) — Apple licensing risks, trademarks, and third-party notices.

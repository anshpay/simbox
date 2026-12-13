# Roadmap — Simbox: Open Execution Fabric for Mobile & Apple Compute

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
    D4["Planned Drivers (mac-tart-vm · physical-ios · android · external-interop)"]

    WF --> CORE
    CORE --> DRV
    DRV --> D1
    DRV --> D2
    DRV --> D3
    DRV --> D4
```

*Note: Cleanly layered inside `src/simbox/` with strictly downward imports enforced by `tests/test_architecture.py` (see [ARCHITECTURE.md](ARCHITECTURE.md)).*

---

## Slice 1 — Core Spec, Policy Router & First-Class Drivers *(In Progress / Current PR)*

Establish the foundational execution fabric cleanly inside `simbox/fabric/` while resetting upstream attribution and publishing an honest backend parity matrix.

- **Declarative Spec (`simbox.toml`)** (`simbox/fabric/spec.py`)
  - Pure-stdlib `tomllib` parser and strict `schema_version = 1` validator for `[project]`, `[policy]`, `[devices.*]`, `[nodes.*]`, `[sweeps.*]`, and `[workflows.*]`.
  - Zero silent coercion, atomic config/state writes, and structured `SimboxError` diagnostics with actionable hints.
- **`SimboxDriver` Protocol & Typed Models** (`simbox/fabric/protocol.py`, `simbox/fabric/models.py`)
  - Uniform structural driver contract (`probe_capabilities`, `list_devices`, `ensure_device`, `boot_device`, `stop_device`, `install_app`, `launch_app`, `screenshot`), `BackendKind` (`linux-x86sim`, `linux-kvm-vm`, `mac-native`, `mac-tart-vm`, `physical-ios`, `android`, `external-interop`), and `HardwareProvenance` (`apple-hardware`, `linux-emulated`, `linux-kvm`, `physical-device`, `android-host`, `external-provider`).
- **Policy & Capability Router** (`simbox/fabric/router.py`)
  - Matches requested platform, runtime, arch, GPU, labels, and policy rules (by default requiring Apple-hardware provenance — `apple-hardware` or `physical-device` — for `sign`, `archive`, `release`, `kmp-link`, and `xcode-asset`) against available drivers.
  - Fail-closed explanations when no eligible backend satisfies policy.
- **Content-Addressed Artifact Graph** (`simbox/fabric/artifacts.py`)
  - SHA-256 content-addressed local store under `SIMBOX_HOME` for app bundles, screenshots, and provenance metadata with atomic staging and rollback safety.
- **Topology & First-Class Drivers** (`simbox/fabric/topology.py`, `simbox/fabric/drivers/`)
  - `linux-x86sim` (`linux-emulated`) — wraps `simbox.native` + `simbox.turbo` (`x86Sim` zero-VM Apple 27.2 simulators + cgroup freeze/thaw; Linux Swift/`xtool` dev loop via `simbox dev`).
  - `linux-kvm-vm` (`linux-kvm`) — manages macOS VM lifecycle in Slice 1 (`VmManager` + `reims-vgpu` + QEMU KVM/TCG + QMP standby/wake; driver app/screenshot ops require a registered guest SSH bridge, while full guest iOS simulator orchestration uses `simbox iphone`).
  - `mac-native` (`apple-hardware`) — local macOS host driver via `xcrun simctl` and `xcodebuild` (remote outbound Mac workers arrive in Slice 2 via `simbox join`).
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
  - Generalizes `simbox/deploy/relay.py` and `worker.py` from a single worker to a multi-node fleet of heterogeneous workers (Linux `x86Sim`, Linux KVM, and team-owned `mac-native` hosts).
  - Workers authenticate over outbound HTTPS/TLS, advertise live hardware capabilities and provenance class, and pull leased jobs without exposing SSH or daemon ports publicly.
- **Hybrid Build & Test Router (`simbox build` / `simbox test`)**
  - Routes fast inner-loop builds and simulator tests to local or low-latency nodes while automatically dispatching `apple-hardware`-gated jobs (code signing, release `xcodebuild` archives, KMP final iOS linking, TestFlight prep) to enrolled team Macs.
  - Transfers content-addressed build artifacts over the artifact graph without redundant uploads.
- **Cross-Backend Differential Verification (`simbox verify`)**
  - Runs the same test suite or app launch flow across multiple backends (for example, `linux-x86sim` vs. `mac-native` or `linux-kvm-vm`) and diffs exit status, accessibility trees, logs, and RFC 2083 screenshots to expose runtime/translator divergence early.
- **Portable `.simtrace` Failure Bundles (`simbox replay`)**
  - Packages failing runs into a single deterministic, portable `.simtrace` archive containing backend provenance, `simbox.toml` snapshot, structured logs, accessibility snapshots, and verified screenshots for offline triage and replay.

---

## Slice 3 — Visual/Foldable Sweeps, Portable State & Ecosystem Interop *(Implemented)*

Turn the fabric into a high-leverage verification and automation platform for modern Apple UIs and AI coding agents.

- **Visual, Foldable, Liquid-Glass & Accessibility Matrix Runner (`simbox sweep`)**
  - Fans out declarative UI captures and accessibility audits across device families (iPhone, iPad, Watch, TV, Vision) and foldable **iPhone Duo** postures (`folded`, `unfolded`, `both`), light/dark/Liquid-Glass appearances, Dynamic Type scales, and locales (`simbox/fabric/sweep.py`).
  - Produces structured visual diff reports, atomic visual/a11y baseline updates, launch/memory budget checks, optional `.simtrace` bundles, and a11y regressions without flaky host coupling.
- **Portable `.simstate` Fixtures (`simbox state`)**
  - Captures, packs, stream-verifies, diffs, extracts, and restores reproducible app container state, `UserDefaults`, and TCC permissions as deterministic, secret-redacted, tamper-evident `.simstate` bundles across `linux-x86sim` and `mac-native` (`simbox/fabric/simstate.py`).
- **Ecosystem Interop Adapters (`simbox interop`)**
  - First-class adapter hooks for peer tools so teams can mix and match without lock-in (`simbox/fabric/interop.py`):
    - `simlock` (external delegation + built-in `fcntl.flock` lease manager under `SIMBOX_HOME`)
    - `agent-device` (session target binding and allowlisted argv builder on top of `simbox`-provisioned targets)
    - `Maestro` (pure-stdlib bounded YAML flow validator with `runScript` gate + built-in native subset runner and external CLI delegation)
    - `xtool 2.0` (v2+ semver & XCTest platform probing, safe workspace inspection, and policy-enforced `simbox interop xtool run`)

---

## Slice 4A — Full Mobile Mesh Drivers & Fabric Speed Optimizations *(Implemented)*

Expand the fabric to cover the complete mobile device matrix and speed up discovery, streaming, and slot reuse.

- **Full Mobile Mesh Drivers**
  - `android` — KVM/HVF Android Emulator + ADB driver (`simbox/fabric/drivers/android.py`) with stable AVD identity, Quick Boot snapshots, binary `exec-out screencap -p`, and host GPU / SwiftShader fallback.
  - `physical-ios` — USB and Wi-Fi tethered real iOS devices hosted on team Macs via `xcrun devicectl` (`simbox/fabric/drivers/physical_ios.py`) with non-destructive lifecycle guards and explicit physical-device placement.
  - `mac-tart-vm` — Ephemeral Apple Silicon macOS VMs on team-owned bare-metal Apple Silicon Macs via Tart (`simbox/fabric/drivers/mac_tart_vm.py`) with cross-process 2-VM-per-host SLA admission control.
- **Fabric Speed Optimizations**
  - Consolidated parallel, deadline-aware capability probing in `DriverRegistry.probe_all` (`simbox/fabric/protocol.py`).
  - Authenticated RFC 9110 ETag conditional `GET`/`HEAD /api/worker/frame` streaming with `304 Not Modified` for low-bandwidth browser consoles (`simbox/deploy/server.py`, `simbox/deploy/ui.py`).
  - Cross-process warm pool scheduling (`simbox/fabric/warm_pool.py`, `simbox fabric pool status`) coordinating cgroup freeze/thaw (`linux-x86sim`), QMP standby/wake (`linux-kvm-vm`), pre-booted simulator pools (`mac-native`), Quick Boot (`android`), and Tart suspend (`mac-tart-vm`) while protecting leased slots.

---

## Slice 4B — Run-Everywhere Deployment *(Planned)*

Scale cleanly from a single developer laptop to Kubernetes and cloud clusters.

- **Run-Everywhere Deployment**
  - Official **Helm chart & Kubernetes manifests** for self-hosted control planes and GPU/KVM node pools.
  - **Multi-arch OCI images** (`linux/amd64` and `linux/arm64`) with restricted CPU-only console compatibility preserved on every release.
  - First-class templates and CI recipes for **Railway, Render, Fly.io, DigitalOcean, RunPod, Coolify, and GitHub Actions**.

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

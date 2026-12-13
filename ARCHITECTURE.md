# Architecture

`simbox` is a pure-stdlib Python 3.12+ execution fabric and orchestration control plane uniting zero-VM Linux-native Apple 27.2 Simulators (`x86sim` + rootless Darling), instant-on macOS 26/27 VMs (`reims-vgpu` + QEMU/KVM/TCG), and team-owned Macs (`mac-native`) under a declarative `simbox.toml` spec, policy/provenance router, single CLI, and strict one-way dependency DAG.

## Layered Dependency DAG

Every internal import flows strictly downward from higher layers to lower layers. Circular imports and cross-module `_private` imports inside `src/simbox/` are forbidden and enforced by automated architecture tests.

```mermaid
flowchart TD
    MAIN["simbox.__main__"] --> CLI["simbox.cli (PEP 562 lazy CLI)"]

    CLI --> BENCH["simbox.benchmark"]
    CLI --> MACOS27["simbox.macos27"]
    CLI --> DOCTOR["simbox.doctor"]
    CLI --> DEPLOY["simbox.deploy"]
    CLI --> SMOKE["simbox.smoke"]
    CLI --> FABRIC["simbox.fabric (spec · router · drivers)"]
    CLI --> TURBO["simbox.turbo"]
    CLI --> VM["simbox.vm"]
    CLI --> OPT["simbox.optimize"]
    CLI --> IPHONE["simbox.iphone"]
    CLI --> NATIVE["simbox.native (facade: x86sim)"]
    CLI --> ENGINE["simbox.engine"]
    CLI --> DRIVERS["simbox.drivers"]
    CLI --> CONFIG["simbox.config"]

    BENCH --> VM
    BENCH --> SSH["simbox.ssh"]
    MACOS27 --> VM
    SMOKE --> IPHONE
    DOCTOR --> ENGINE
    DOCTOR --> NATIVE
    DOCTOR --> PROFILES["simbox.profiles"]
    DEPLOY --> FABRIC
    DEPLOY --> TURBO
    DEPLOY --> NATIVE
    FABRIC --> TURBO
    FABRIC --> VM
    FABRIC --> IPHONE
    FABRIC --> NATIVE
    FABRIC --> PROFILES
    FABRIC --> PATHS["simbox.paths"]
    TURBO --> NATIVE
    VM --> OPT
    VM --> SSH
    VM --> QMP["simbox.qmp"]
    VM --> PROFILES
    OPT --> IPHONE
    OPT --> SSH
    OPT --> QMP
    OPT --> PROFILES
    OPT --> GUEST["simbox.guest (package data)"]
    IPHONE --> SSH
    IPHONE --> PNG["simbox._png"]
    CLI --> COMPAT["simbox.compat"]
    NATIVE --> SSH
    NATIVE --> PNG
    DRIVERS --> GUEST

    SSH --> PATHS
    QMP --> PATHS
    CONFIG --> PATHS
    PATHS --> CORE["simbox.core"]
    CORE --> ERRORS["simbox.errors"]
```

## Package Breakdown

### Layer 0 — Leaf Primitives
- `simbox/__init__.py` — Single-sourced `__version__` via `importlib.metadata` (with `_FALLBACK_VERSION` source fallback).
- `simbox/errors.py` — Structured `SimboxError` exception hierarchy and `ExitCode` constants.
- `simbox/compat.py` — Verified upstream compatibility baselines for `x86sim` and `reims-vgpu` with drift warnings.
- `simbox/logging_setup.py` — Centralized `logging` configuration (`-v`/`--verbose`, `--debug`, `-q`/`--quiet`, `NO_COLOR`).
- `simbox/_png.py` — RFC 2083 PNG structural and content validator (including Adam7 interlace and `tRNS`/alpha handling).
- `simbox/guest/` — Packaged macOS Bash 3.2 guest scripts (`bootstrap-simulator.sh`, `debloat-macos.sh`, `install-driver-overlay.sh`), accessed via `importlib.resources`.

### Layer 1 — Shared Core Infrastructure (`simbox/core/`)
- `validate.py` — Control-char checks, VM/snapshot/segment/port/timeout validators, strict JSON loading, ELF binary verification.
- `fs.py` — Atomic text/bytes/JSON writers, `fsync_dir`, Linux `renameat2(RENAME_EXCHANGE)`, `dir_fd`-anchored staging/backup/rollback, `fcntl.flock` locks, bounded regular-file reads, disk-space guards.
- `net.py` — Strict HTTPS URL & redirect validator (`HTTPRedirectHandler`), bounded streaming downloads, GitHub Releases API client.
- `archive.py` — Hardened `tarfile` extraction (`filter="data"`, backslash/symlink/cap enforcement) and SHA-256 checksum parsing/verification.
- `subproc.py` — Safe argv subprocess execution, `LC_ALL=C` helper, bounded non-blocking `selectors` stream draining.
- `host.py` — Pure Linux host probes (`/proc/mounts` fstype, btrfs `NOCOMP` ioctl, `/proc/cpuinfo` flags, software Vulkan GPU detection).

### Layer 2 — Paths, Configuration & Profiles
- `simbox/paths.py` — `SimboxPaths` (`SIMBOX_HOME`), XDG directory resolution, `vms.toml` registry lookup, and engine/QEMU/`x86sim` binary discovery.
- `simbox/config.py` — Optional `$XDG_CONFIG_HOME/simbox/config.toml` loader implementing `CLI flags > env vars > config.toml > defaults`.
- `simbox/profiles.py` — Built-in VM profiles (`macos26-x64`, `macos27-arm64`, etc.), resource recommendations, and 13 Mac display presets.

### Layer 3 — Protocols, Drivers & Engine Management
- `simbox/qmp.py` — Short-lived single-client QEMU Machine Protocol (QMP) client, FNV-1a socket discovery, HID input, screendump, standby/resume, and JIT stats.
- `simbox/ssh/` — OpenSSH configuration validation (`config.py`), `ControlMaster` lifecycle and locking (`mux.py`), and streaming SSH/SCP client with Bash 3.2 timeout watchdogs (`client.py`).
- `simbox/drivers.py` — `reims-vgpu` hybrid driver inspection, OpenCore plist generation, and atomic overlay staging using `simbox.guest/install-driver-overlay.sh`.
- `simbox/engine/` — `reims-vgpu` data models (`models.py`), status probing (`status.py`), `ldd`/`ldconfig` library checks (`libs.py`), prebuilt archive installer (`prebuilt.py`), source build patches (`patches.py`), and source builder (`source_build.py`).

### Layer 4 — Execution Backends
- `simbox/native/` (compatibility facade: `simbox/x86sim.py`) — Zero-VM Apple 27.2 Simulator backend:
  - `models.py`, `presets.py`, `installer.py`, `parsers.py`, `xcode.py`, `client.py`.
- `simbox/iphone.py` — macOS guest `simctl` bridge (`IphoneBridge`), multi-display `iPhone Duo` support, app bundle tar streaming, and unwedge recovery.
- `simbox/optimize/` — Discrete host & guest VM optimization pipeline:
  - `lock.py`, `storage.py`, `pinning.py`, `toml_config.py`, `jemalloc.py`, `guest.py`, `orchestrator.py`.
- `simbox/vm.py` — `VmManager` lifecycle, `state.json` persistence, snapshots, EACS recovery, QMP standby/wake, and standby benchmarking.
- `simbox/turbo/` — Zero-CPU freeze/thaw (`freeze.py`), Mach-O AOT fingerprinting (`macho.py`), host hardware tuning (`host_tune.py`), and modular `NativeTurboClient` (`pool.py`, `dev.py`, `automation.py`, `runtime.py`, `client.py`).

### Layer 4.5 — Execution Fabric (`simbox/fabric/`)
- `models.py` — Typed capability descriptors, provenance classes (`apple-hardware` vs. `non-apple-linux`), declarative target specs, routing plans, and execution receipts.
- `spec.py` — Declarative `simbox.toml` parser and schema validator using stdlib `tomllib` with strict type validation and zero silent coercion.
- `artifacts.py` — SHA-256 content-addressed artifact graph and atomic local store anchored under `SIMBOX_HOME`.
- `cas_transfer.py` — Streaming tar.gz CAS archive packaging, bounded `tar.next()` verification, symlink/mode-preserving import, and `.app` install materialization.
- `protocol.py` — `SimboxDriver`, `SweepCapableDriver`, and `StateCapableDriver` structural protocols defining uniform backend lifecycle (`probe`, `prepare`, `boot`, `install`, `run`, `screenshot`, `teardown`), UI axis configuration (`configure_ui`, `capture_accessibility_tree`), portable app-state capture/restore (`capture_app_state`, `restore_app_state`), and consolidated parallel deadline-aware probing (`DriverRegistry.probe_all`).
- `darwin_host.py` — Public Darwin hardware provenance and memory verifier (`DarwinHardwareCheck`, `probe_darwin_hardware_provenance`, `probe_darwin_memory_gb`) shared across `mac-native`, `physical-ios`, and `mac-tart-vm`, distinguishing bare-metal Apple Silicon, bare-metal Intel Macs, and Apple Silicon `VirtualMac` VMs while failing closed on incomplete evidence.
- `warm_pool.py` — Cross-process warm pool scheduler (`WarmPoolSlot`, `WarmPoolSnapshot`, `WarmPoolActionResult`, `warm_pool_device`, `cool_pool_device`, `acquire_warm_slot`, `release_warm_slot`, `reconcile_warm_pool`) backed by `fcntl.flock` and atomic `0o600` state under `SIMBOX_HOME/fabric/warm_pool.json` coordinating cgroup freeze/thaw, QMP standby/wake, Quick Boot, and Tart suspend while refusing to cool leased devices.
- `topology.py` — Local and declared host/backend topology discovery and capability aggregation.
- `router.py` — Policy & capability router matching target requirements and Apple-hardware provenance rules against available drivers with fail-closed diagnostics.
- `runner.py` — Policy-enforced hybrid local/remote build/test/sign step router and executor (`FabricStepRequest`, `ExecutionReceipt`, `run_fabric_step`, unbypassable Apple-hardware provenance).
- `visual_diff.py` — Pure-stdlib RFC 2083 16-bit RGBA PNG pixel decoder (all 15 color-type/bit-depth pairs, Adam7, `tRNS`), visual comparison engine, and magenta-over-baseline diff PNG encoder.
- `simtrace.py` — Portable, deterministic, secret-redacted, tamper-evident `.simtrace` tar.gz bundle writer, streaming verifier, and atomic extractor (`create_simtrace`, `load_simtrace`, `extract_simtrace`).
- `verify.py` — Cross-backend differential verification (`run_differential_verify`), authoritative per-node cleanup ledger, honest divergence classification, and safe declarative `replay_simtrace`.
- `sweep.py` — Visual, foldable (`folded`/`unfolded`/`both`), Liquid-Glass, Dynamic Type, locale, and accessibility matrix sweep runner (`SweepPlan`, `expand_sweep_matrix`, `audit_accessibility_tree`, `run_visual_sweep`) with atomic baselines, launch/memory budgets, and `.simtrace` export.
- `simstate.py` — Portable, deterministic, secret-redacted, tamper-evident `.simstate` app-container fixture manager (`create_simstate`, `load_simstate`, `extract_simstate`, `diff_simstates`, `capture_device_state`, `restore_device_state`).
- `interop.py` — Ecosystem interop adapters for `simlock` (external delegation + built-in `fcntl.flock` lease manager), `agent-device` (session binding & safe allowlisted argv builder), `Maestro` (pure-stdlib YAML flow validator + native subset runner), and `xtool 2.0` (v2+ probe, workspace inspection, and policy-enforced execution).
- `mesh_protocol.py` — Wire schemas, validators, and security boundaries for the outbound multi-node mesh (`MeshJobRequest`, `MeshJobResult`, `MeshNodeRecord`, feature flags, console origin TLS enforcement, RFC 2083 PNG decoding).
- `drivers/` — Pluggable driver adapters (`linux_x86sim.py`, `linux_kvm_vm.py`, `mac_native.py`, `android.py`, `physical_ios.py`, `mac_tart_vm.py`, `remote_mesh.py`) bridging Layer 4 execution backends (`simbox.native`, `simbox.turbo`, `simbox.vm`, `simbox.iphone`), native macOS `xcrun simctl`/`xcodebuild`, Android Emulator + ADB (`Quick Boot`, SwiftShader fallback), tethered physical iOS (`xcrun devicectl`), Apple Silicon Tart VMs (2-VM SLA admission), and remote outbound mesh workers (`RemoteMeshClient`, `RemoteMeshDriver`, `build_remote_mesh_executors`, `collect_remote_mesh_manifests`) into `SimboxDriver`.

### Layer 5 — Diagnostics, Verification & Workflows
- `simbox/doctor.py` — Multi-backend host readiness checks (kernel, `/dev/kvm`, `/dev/udmabuf`, Vulkan, disk, libs, engine, MGLRU, KVM tuning, VM storage, ARM64 TCG, native iOS).
- `simbox/deploy/` — Clean-room cloud deployment gateway (`models.py`, `probe.py`, `onboarding.py`, `ui.py`, `server.py`) powering `simbox serve` (capability probing, fail-closed Bearer/HttpOnly session auth, SSRF-hardened BYO onboarding, loopback simulator proxy, and authenticated conditional `GET`/`HEAD /api/worker/frame` ETag streaming with RFC 9110 `304 Not Modified`).
- `simbox/deploy/relay.py` holds the authenticated console’s single-worker registration and bounded, in-memory request queue. `worker.py` polls outbound and dispatches validated simulator commands through onboarding and the native client. No worker listener is required.
- `simbox/deploy/mesh.py` (`MeshBroker`) and `simbox/deploy/mesh_worker.py` (`MeshWorkerConfig`, `run_mesh_worker`) implement the multi-node outbound heterogeneous mesh broker (digest-only `0o600` persistence, one-time join codes, job leasing) and outbound worker daemon powering `simbox join`.
- `simbox/smoke.py` — End-to-end iOS Simulator smoke test with RFC 2083 non-blank screenshot verification.
- `simbox/benchmark.py` — VM boot, SSH, and `simctl` latency benchmark suite.
- `simbox/macos27.py` — ARM64 macOS 27 `finish-eacs` first-boot monitor and orchestrator.

### Layer 6 — CLI (`simbox/cli/`)
- `simbox/cli/__init__.py` — PEP 562 lazy exports (`main`, `build_parser`, and lazy domain symbols so `simbox --help` stays fast).
- `app.py` — Root parser assembly, top-level dispatch, config/logging wiring, and structured error/exit-code handling.
- `common.py` — Shared parent parsers (`--json`, `-v`/`--verbose`, `--debug`, `-q`/`--quiet`, SSH options, path/int validators).
- `formatting.py` — Human-readable report formatters across all domains.
- `completion.py` — Zero-dependency `bash`/`zsh`/`fish` completion script generator introspecting the `argparse` parser tree.
- Per-namespace command modules: `fabric.py` (`simbox fabric`, `simbox up`, `simbox down`), `mesh.py` (`simbox join`, `simbox mesh`), `workflow.py` (`simbox build`, `simbox test`, `simbox verify`, `simbox replay`), `sweep.py` (`simbox sweep`), `state.py` (`simbox state`), `interop.py` (`simbox interop`), `vm.py`, `iphone.py`, `native.py`, `turbo.py`, `dev.py`, `engine.py`, `doctor.py`, `drivers.py`, `profiles.py`, `serve.py`.

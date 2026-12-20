# Simbox v0.3.0 Mobile World Drivers Specification

> **Status:** Design blueprint — **MERGE HOLD until `v0.2.0` is live** (per [ROADMAP.md](ROADMAP.md)).
> **Scope:** Implementation-ready Rust architecture and interface contract for Tier 1 mobile world drivers (`android`, `linux-x86sim`, `mac-native`) inside `crates/simbox-world`.
> **Rule:** Mobile driver implementation code remains closed until `v0.2.0` tags and passes Production verification.

---

## 1. Crate Boundaries, Module Layout & Parallel Ownership

### 1.1 Dependency DAG & Lint Contract

Mobile drivers live strictly inside `crates/simbox-world` and obey the existing unidirectional crate graph ([ARCHITECTURE.md](ARCHITECTURE.md)):

```text
simbox-kernel → simbox-world (drivers::{mod, android, x86sim, mac_native}) → simbox-verify → simbox-cli
```

- `simbox-kernel` remains 100% pure (zero filesystem, subprocess, wall clock, randomness, or transport). All routing, provenance, manifest, and lease-fencing decisions flow from `simbox-kernel`.
- `simbox-world` keeps `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]`, Rust Edition 2024, and zero Python dependency.
- No driver module may import another driver module (`android`, `x86sim`, `mac_native` import only `crate::drivers::*`, `crate::{cow, world, clock}`, and `simbox_kernel::*`).
- **Workspace dependency delta for `v0.3.0`:**
  - Add `thiserror = "2"` to `crates/simbox-world/Cargo.toml` (already in workspace via `simbox-kernel` and `simbox-verify`).
  - Keep subprocess execution on `std::process::Command` with bounded pipe readers and process-group teardown (no `shell=True`, no `sh -c`, no extra runtime crates).
  - For Android APK binary AXML inspection (`android.rs`), use a single audited inflate crate (`flate2` or pure-Rust deflate) with strict ZIP central-directory (8 MiB), manifest (4 MiB), and compression-ratio (200×) caps — matching `src/simbox/fabric/apk_manifest.py`.

### 1.2 Exact File Layout & Zero-Overlap Parallelization Plan

Once `v0.2.0` is live, work executes in three stages so **three engineers implement the three drivers in parallel with zero file overlap**:

| Stage | PR | Exact Files Touched | Owner / Parallelism |
| --- | --- | --- | --- |
| **Stage 1: Trait & Harness Foundation** | `v0.3.0-drivers-core` | `crates/simbox-world/Cargo.toml`, `crates/simbox-world/src/lib.rs`, `crates/simbox-world/src/drivers/mod.rs` (defines trait, types, shared container staging, bounded subprocess runner, `ToolRunner`, empty feature-gated or stub module declarations) | Single owner — merges first |
| **Stage 2A: Android Driver** | `v0.3.0-driver-android` | `crates/simbox-world/src/drivers/android.rs`, `crates/simbox-world/tests/driver_android.rs` | Engineer A (parallel) |
| **Stage 2B: Linux `x86sim` Driver** | `v0.3.0-driver-x86sim` | `crates/simbox-world/src/drivers/x86sim.rs`, `crates/simbox-world/tests/driver_x86sim.rs` | Engineer B (parallel) |
| **Stage 2C: `mac-native` Driver** | `v0.3.0-driver-mac-native` | `crates/simbox-world/src/drivers/mac_native.rs`, `crates/simbox-world/tests/driver_mac_native.rs` | Engineer C (parallel) |
| **Stage 3: Wiring, CLI/MCP & Parity** | `v0.3.0-drivers-wire` | `crates/simbox-verify/src/session.rs`, `crates/simbox-cli/src/{lib.rs,mcp.rs}`, `docs/PARITY.md` | Single owner — merges after 2A/2B/2C |

> **Zero-overlap guarantee:** Stage 1 commits empty placeholder structs (`AndroidDriver`, `X86SimDriver`, `MacNativeDriver`) inside `android.rs`, `x86sim.rs`, and `mac_native.rs` (returning `DriverErrorCode::CapabilityUnsupported`) and wires `pub mod drivers;` in `crates/simbox-world/src/lib.rs` and `DriverRegistry::default_local()` in `drivers/mod.rs`. Stage 2A, 2B, and 2C each edit **only** their own driver `.rs` file and their own integration test file.

---

## 2. Exact Rust `WorldDriver` Trait & Shared Contract (`drivers/mod.rs`)

### 2.1 Core Types, Error Codes & Provenance Wrapper

```rust
// crates/simbox-world/src/drivers/mod.rs
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use simbox_kernel::{
    SafeSegment, Sha256Digest,
    lease::Observation,
    provenance::{
        BackendKind, HardwareProvenance, NodeCapabilities, PolicyConfig, RouteError, StepKind,
        route_step,
    },
};
use thiserror::Error;

use crate::{WorldSnapshot, WorldStore, cow::CloneMethod};

pub mod android;
pub mod mac_native;
pub mod x86sim;

/// Stable machine-readable error codes emitted in CLI `--json` and MCP responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverErrorCode {
    MissingTool,
    UnsupportedHost,
    ProvenanceRefused,
    PolicyDenied,
    CapabilityUnsupported,
    DeviceNotFound,
    IdentityMismatch,
    IdentityAmbiguous,
    LeaseFenced,
    UnconfirmedEffect,
    QuiescenceFailed,
    ContainerViolation,
    InvalidArtifact,
    Timeout,
    CommandFailed,
    IoError,
    InvalidInput,
}

#[derive(Debug, Error)]
#[error("{code:?}: {message}")]
pub struct DriverError {
    pub code: DriverErrorCode,
    pub message: String,
    pub hint: Option<String>,
    /// True when an external side effect may have occurred and reconciliation is required
    /// before any retry or automatic cleanup.
    pub ownership_unconfirmed: bool,
    #[source]
    pub source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

pub type DriverResult<T> = Result<T, DriverError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverReadiness {
    Ready,
    Degraded,
    Offline,
    Unsupported,
}

/// Serializable mirror of `crate::cow::CloneMethod` (keeps `cow.rs` untouched in Stage 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyStrategy {
    Reflink,
    Copy,
}

impl From<CloneMethod> for CopyStrategy {
    fn from(value: CloneMethod) -> Self {
        match value {
            CloneMethod::Reflink => Self::Reflink,
            CloneMethod::Copy => Self::Copy,
        }
    }
}

/// Honest declaration of what consistency a driver's capture actually achieved.
/// Never claim a live unquiesced directory copy is transactionally consistent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsistencyBoundary {
    /// App terminated/frozen before container files (including SQLite + WAL) were captured.
    QuiescentAppContainer,
    /// Full emulator/simulator quiesced snapshot (e.g. Android AVD Quick Boot snapshot).
    QuiescentDeviceSnapshot,
    /// Capture refused because the driver could not establish quiescence.
    UnquiescedRefused,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicensingNotice {
    pub notice_id: String,
    pub summary: String,
    pub reference_doc: String,
}

/// Note: `NodeCapabilities` does not derive `Clone`; keep `CapabilityReport` non-Clone
/// so `simbox-kernel` needs zero edits for `v0.3.0`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityReport {
    /// Exact kernel routing record passed to `simbox_kernel::provenance::route_step`.
    pub node: NodeCapabilities,
    pub readiness: DriverReadiness,
    pub host_os: String,
    pub host_arch: String,
    pub gpu_available: bool,
    pub gpu_name: Option<String>,
    pub kvm_available: bool,
    pub engine_version: Option<String>,
    pub supported_platforms: Vec<String>,
    pub supported_runtimes: Vec<String>,
    pub capture_boundaries: Vec<ConsistencyBoundary>,
    pub limitations: Vec<String>,
    pub warnings: Vec<String>,
    pub licensing_notice: Option<LicensingNotice>,
}
```

### 2.2 Identity-Bound Selectors & Lifecycle Payloads

Mutable display names alone MUST NEVER authorize destructive teardown, freeze, or rollback. Every mutating lifecycle call operates on a canonical `DeviceIdentity` bound at boot or resolved affirmatively under lock:

```rust
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeviceIdentity {
    Android {
        avd_name: SafeSegment,
        serial: String,                 // e.g. "emulator-5554"
        transport_id: Option<String>,   // ADB transport_id to defeat port reuse
    },
    X86Sim {
        device_name: SafeSegment,
        uuid: String,                   // canonical RFC 4122 UUID
        device_dir: PathBuf,            // canonicalized absolute path under x86sim data dir
    },
    CoreSimulator {
        device_name: SafeSegment,
        udid: String,                   // canonical CoreSimulator UUID
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSelector {
    pub name: SafeSegment,
    /// Required for identity-safe teardown, freeze, and rollback.
    pub expected_identity: Option<DeviceIdentity>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleTransition {
    Noop,
    AlreadyRunning,
    AlreadyStopped,
    Booted,
    Thawed,
    Stopped,
    Frozen,
    Deleted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRecord {
    pub identity: DeviceIdentity,
    pub state: String,                  // "running" | "frozen" | "stopped" | "offline" | "unauthorized"
    pub runtime: Option<String>,
    pub ownership_unconfirmed: bool,
}

#[derive(Clone, Debug)]
pub struct BootRequest {
    pub selector: DeviceSelector,
    pub preset: Option<String>,
    pub quick_boot: bool,
    pub gpu_mode: Option<String>,
    pub timeout: Duration,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootOutcome {
    pub identity: DeviceIdentity,
    pub transition: LifecycleTransition,
    /// False if interrupted mid-boot or identity could not be affirmatively confirmed.
    /// Callers MUST NOT auto-stop a device with `ownership_confirmed == false`.
    pub ownership_confirmed: bool,
    pub duration_ms: u64,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CaptureRequest {
    pub selector: DeviceSelector,
    pub bundle_id: String,
    pub epoch_ms: i64,
    /// Optional Android AVD snapshot tag (non-portable whole-device checkpoint mode).
    pub device_snapshot_tag: Option<String>,
    pub quiesce_timeout: Duration,
    pub timeout: Duration,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureOutcome {
    pub snapshot_digest: Sha256Digest,
    pub epoch_ms: i64,
    pub manifest_entries: usize,
    /// Full in-memory snapshot handle (omitted from wire JSON because `WorldSnapshot` is non-serde).
    #[serde(skip)]
    pub snapshot: Option<WorldSnapshot>,
    pub identity: DeviceIdentity,
    pub consistency: ConsistencyBoundary,
    pub files_captured: usize,
    pub total_bytes: u64,
    pub excluded_paths: Vec<String>,
    pub limitations: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RestoreRequest {
    pub selector: DeviceSelector,
    pub bundle_id: String,
    pub snapshot_digest: Sha256Digest,
    pub strict_permissions: bool,
    pub quiesce_timeout: Duration,
    pub timeout: Duration,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsReport {
    pub requested: BTreeMap<String, String>,
    pub applied: BTreeMap<String, String>,
    pub unsupported: BTreeMap<String, String>,
    pub failed: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreOutcome {
    pub identity: DeviceIdentity,
    pub files_restored: usize,
    pub total_bytes: u64,
    pub copy_strategy: Option<CopyStrategy>,
    pub defaults_written: bool,
    pub permissions: PermissionsReport,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeardownMode {
    /// Shut down emulator/simulator cleanly.
    Stop,
    /// Zero-CPU suspend (cgroup v2 / pidfd freeze on x86sim; Quick Boot stop on Android).
    Freeze,
    /// Shut down and delete a disposable Simbox-owned clone (requires confirmed ownership).
    DestroyDisposable,
}

#[derive(Clone, Debug)]
pub struct TeardownRequest {
    pub selector: DeviceSelector,
    pub mode: TeardownMode,
    /// Must be true for any destructive stop/destroy initiated by automatic cleanup.
    pub require_confirmed_identity: bool,
    pub timeout: Duration,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeardownOutcome {
    pub transition: LifecycleTransition,
    pub identity: Option<DeviceIdentity>,
    /// Directly feeds `simbox_kernel::lease::Evidence { observation, .. }` for
    /// `LeaseFencingTable::finish_cool` and `LeaseFencingTable::reconcile`.
    /// Serialized as `"running_and_unfrozen" | "all_effects_cleared" | "unknown"` via
    /// a private `observation_serde` module in `drivers/mod.rs` (zero `simbox-kernel` edits).
    #[serde(with = "observation_serde")]
    pub observation: Observation,
    pub ownership_unconfirmed: bool,
    pub warnings: Vec<String>,
}
```

### 2.3 The `WorldDriver` Trait & Injectable `ToolRunner`

```rust
/// Synchronous, object-safe Tier 1 mobile driver interface.
/// Construction MUST be O(1) with ZERO subprocesses or filesystem mutations.
/// All probing is strictly lazy and bounded by caller-supplied deadlines.
pub trait WorldDriver: Send + Sync {
    fn backend(&self) -> BackendKind;
    fn node_id(&self) -> &SafeSegment;

    /// Lazy host & tool probe. Never panics; missing tools return `DriverReadiness::Offline`
    /// or `Unsupported` with `node.ready == false`.
    fn probe(&self, deadline: Instant) -> CapabilityReport;

    /// Live inventory observation for preflight, reconciliation, and lease fencing.
    fn list_devices(&self, deadline: Instant) -> DriverResult<Vec<DeviceRecord>>;

    /// Boot or thaw a target device and return its affirmatively verified identity.
    fn boot(&self, req: &BootRequest) -> DriverResult<BootOutcome>;

    /// Install an app artifact (`.apk` for Android, unpacked `.app` for iOS simulators).
    /// Must validate artifact integrity/package ID before dispatching to host tools.
    fn install_app(
        &self,
        selector: &DeviceSelector,
        artifact_path: &Path,
        expected_bundle_id: Option<&str>,
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity>;

    /// Quiesce the target app/device and capture its state into `WorldStore`.
    fn capture(&self, store: &WorldStore, req: &CaptureRequest) -> DriverResult<CaptureOutcome>;

    /// Restore a verified `WorldStore` snapshot into the target app/device transactionally.
    fn restore(&self, store: &WorldStore, req: &RestoreRequest) -> DriverResult<RestoreOutcome>;

    /// Identity-safe stop, freeze, or disposable destroy, returning kernel `Observation`.
    fn teardown(&self, req: &TeardownRequest) -> DriverResult<TeardownOutcome>;

    /// Fresh inventory observation bound to a specific lease slot/revision for
    /// `LeaseFencingTable::acquire`, `finish_cool`, and `reconcile`.
    fn observe_lease_state(
        &self,
        selector: &DeviceSelector,
        deadline: Instant,
    ) -> DriverResult<Observation>;
}

/// Hermetic subprocess abstraction shared by all three drivers for deterministic
/// unit and fake-binary testing without touching real host binaries or PATH.
#[derive(Clone, Debug)]
pub struct CommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env_overrides: BTreeMap<String, String>, // Always merged with LC_ALL=C
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct CommandOutput {
    pub status_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

pub trait ToolRunner: Send + Sync {
    fn which(&self, name: &str) -> Option<PathBuf>;
    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput>;
}

/// Ordered registry of local Tier 1 mobile drivers.
/// `default_local()` performs ZERO probing; callers trigger `probe_all` or `route` on demand.
pub struct DriverRegistry {
    drivers: Vec<Box<dyn WorldDriver>>,
}

impl DriverRegistry {
    pub fn default_local() -> Self {
        Self {
            drivers: vec![
                Box::new(mac_native::MacNativeDriver::new_default()),
                Box::new(x86sim::X86SimDriver::new_default()),
                Box::new(android::AndroidDriver::new_default()),
            ],
        }
    }

    pub fn from_drivers(drivers: Vec<Box<dyn WorldDriver>>) -> Self {
        Self { drivers }
    }

    pub fn probe_all(&self, deadline: Instant) -> Vec<CapabilityReport> {
        self.drivers.iter().map(|d| d.probe(deadline)).collect()
    }

    /// Probes registered drivers under `deadline` and delegates admission strictly
    /// to `simbox_kernel::provenance::route_step`.
    pub fn route(
        &self,
        step: StepKind,
        policy: &PolicyConfig,
        deadline: Instant,
    ) -> DriverResult<(&dyn WorldDriver, CapabilityReport)> {
        let mut reports = self.probe_all(deadline);
        let owned_nodes: Vec<NodeCapabilities> = reports
            .iter()
            .map(|r| NodeCapabilities {
                id: r.node.id.clone(),
                backend: r.node.backend,
                provenance: r.node.provenance,
                ready: r.node.ready,
                supported_steps: r.node.supported_steps.clone(),
            })
            .collect();
        let selected_id = match route_step(step, policy, &owned_nodes) {
            Ok(node) => node.id.clone(),
            Err(RouteError::Denied) => {
                return Err(DriverError {
                    code: DriverErrorCode::PolicyDenied,
                    message: format!("policy forbids step {step:?}"),
                    hint: Some("Remove the step from policy.deny to permit execution.".into()),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
            Err(RouteError::Unavailable) => {
                let any_step_ready = owned_nodes
                    .iter()
                    .any(|n| n.ready && n.supported_steps.contains(&step));
                let code = if any_step_ready
                    || step.requires_apple()
                    || policy.require_apple_hardware_for.contains(&step)
                {
                    DriverErrorCode::ProvenanceRefused
                } else {
                    DriverErrorCode::CapabilityUnsupported
                };
                return Err(DriverError {
                    code,
                    message: format!("no ready node satisfies provenance and capability for {step:?}"),
                    hint: Some(
                        "Verify tool installation and genuine Apple hardware provenance for restricted steps."
                            .into(),
                    ),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
        };
        let idx = reports
            .iter()
            .position(|r| r.node.id == selected_id)
            .ok_or_else(|| DriverError {
                code: DriverErrorCode::CapabilityUnsupported,
                message: "routed node disappeared from registry".into(),
                hint: None,
                ownership_unconfirmed: false,
                source: None,
            })?;
        Ok((self.drivers[idx].as_ref(), reports.swap_remove(idx)))
    }
}
```

### 2.4 Shared Container-to-`WorldStore` Canonical Staging Contract

`simbox-kernel`'s `SafeRelPath` (`crates/simbox-kernel/src/types.rs`) enforces Kani-proved ASCII path segments (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, no consecutive `..`, no spaces, no symlinks, no special files). Apple app containers contain `"Library/Application Support"` (a space) and apps may occasionally create hidden or spaced filenames. **Do NOT relax `simbox-kernel::SafeRelPath`.** Instead, `drivers/mod.rs` owns one shared staging codec used by all three drivers:

1. **Allowlisted roots & canonical mapping:**
   | Platform container subdir | `WorldStore` snapshot path prefix |
   | --- | --- |
   | `Documents` (iOS) | `state/documents/...` |
   | `Library/Application Support` (iOS) | `state/application_support/...` |
   | `Library/Preferences` (iOS) | `state/preferences/...` |
   | `databases` (Android debuggable) | `state/databases/...` |
   | `shared_prefs` (Android debuggable) | `state/shared_prefs/...` |
   | `files` (Android debuggable) | `state/files/...` |
2. **Direct `SafeRelPath` preservation:** Every regular file whose relative components satisfy `SafeSegment` (all ordinary SQLite `.db`/`.sqlite`/`-wal`/`-shm`, `.json`, `.plist`) is staged directly under `state/<mapped_root>/...`. This preserves direct inspectability by `simbox diff`, `simbox equiv`, `simbox verify`, and `CrashPlan` WAL-prefix generation, AND allows zero-copy APFS `fclonefileat` / Linux `FICLONE` cloning into `WorldStore`.
3. **Escaped filenames:** Any regular file inside an allowlisted root whose filename fails `SafeSegment` (e.g., spaces or leading `.`) is stored at `state/escaped/<sha256>.blob` with its exact validated relative path recorded in `driver_manifest.json` (`format = "simbox.driver-capture.v1"`). Paths containing `..`, NUL, control characters, symlinks, FIFOs, sockets, or devices are **always rejected** (`DriverErrorCode::ContainerViolation`).
4. **Keychain exclusion:** `drivers/mod.rs` implements the exact `is_keychain_artifact()` filter from `src/simbox/fabric/protocol.py` (excluding `keychain`, `keychains`, `*.keychain`, `*.keychain-db`, `keychain*.db`, and their `-wal`/`-shm`/`-journal` sidecars) before staging so credentials never enter snapshots.
5. **Hard caps:** Maximum `4,096` files, `64 MiB` total container payload, `4 MiB` preferences plist/JSON cap (matching `MAX_SIMSTATE_FILES`, `MAX_SIMSTATE_DATA_BYTES`, `MAX_SIMSTATE_JSON_BYTES`).
6. **Tamper-evident manifest binding:** `driver_manifest.json` (recording `backend`, `provenance`, `bundle_id`, `consistency`, `defaults`, `escaped_files`, `excluded_paths`, `limitations`) is written into the staging root before `WorldStore::snap_with_metadata()`, binding it cryptographically into `simworld.v1`'s `manifest.json` digest.

---

## 3. Capability, Provenance & Licensing Contract

### 3.1 1:1 Mapping to `simbox-kernel::provenance`

Every driver's `CapabilityReport.node` populates `simbox_kernel::provenance::NodeCapabilities` and routes exclusively through `simbox_kernel::provenance::route_step`:

| Driver | `BackendKind` | Required `HardwareProvenance` | `supported_steps` when `Ready` | Mandatory Apple-hardware steps? |
| --- | --- | --- | --- | --- |
| `AndroidDriver` | `BackendKind::Android` (`"android"`) | `HardwareProvenance::AndroidHost` (`"android-host"`) | `Preflight`, `Boot`, `DevRun`, `Verify`, `Sweep` | **Never** (refused by kernel) |
| `X86SimDriver` | `BackendKind::LinuxX86Sim` (`"linux-x86sim"`) | `HardwareProvenance::LinuxEmulated` (`"linux-emulated"`) | `Preflight`, `Boot`, `DevRun`, `Build`, `Test`, `XcTest`, `Verify`, `Sweep` | **Never** (refused by kernel) |
| `MacNativeDriver` | `BackendKind::MacNative` (`"mac-native"`) | `HardwareProvenance::AppleHardware` (`"apple-hardware"`) | Full Xcode + CoreSimulator: all 13 `StepKind`s; `simctl`-only (no `xcodebuild`): `Preflight`, `Boot`, `DevRun`, `Verify`, `Sweep`; `xcodebuild`-only (no runtimes): `Preflight`, `Build`, `Test`, `XcTest`, `KmpLink`, `XcodeAsset`, `Sign`, `Archive`, `Release` | **Only** when `DarwinHardwareCheck` affirmatively verifies genuine Apple hardware |

### 3.2 Explicit Provenance Refusal Rules (Fail-Closed)

1. **Mandatory Apple-hardware floor (unweakened by config):** `StepKind::Sign`, `StepKind::Archive`, `StepKind::Release`, `StepKind::KmpLink`, and `StepKind::XcodeAsset` ALWAYS require `HardwareProvenance::AppleHardware | HardwareProvenance::PhysicalDevice`. Setting `PolicyConfig { require_apple_hardware_for: vec![], .. }` preserves all five mandatory steps (already Kani-verified in `simbox_kernel::provenance::proofs::overrides_preserve_provenance`).
2. **Policy tightening & denial:** Operators may add extra steps to `PolicyConfig.require_apple_hardware_for` or forbid steps via `PolicyConfig.deny`. `route_step` returns `RouteError::Denied` -> `DriverErrorCode::PolicyDenied` and `RouteError::Unavailable` -> `DriverErrorCode::ProvenanceRefused` (when a candidate exists for the step but fails provenance) or `DriverErrorCode::CapabilityUnsupported`.
3. **Darwin genuine-hardware verification (`mac_native.rs`):** Mirrors `src/simbox/fabric/darwin_host.py` verbatim using `sysctl -n` (`LC_ALL=C`, 5s timeout, 256 KiB cap):
   - Non-Darwin OS: immediately returns `DriverReadiness::Unsupported`, `provenance = ExternalProvider`, `ready = false`, **zero subprocesses**.
   - Missing `sysctl` or failure/truncation of any of `kern.hv_vmm_present`, `hw.model`, `machdep.cpu.brand_string`: fail closed (`ExternalProvider`, `ready = false`).
   - Hypervisor/CPU denylist checked BEFORE accepting:
     - `common kvm`, `qemu`, `kvm`, `bochs`, `reims` -> `provenance = LinuxKvm`, `ready = false`, `DriverErrorCode::ProvenanceRefused`.
     - `vmware`, `virtualbox`, `vbox`, `parallels`, `\bxen`, `hyper-v`, `hyperv`, `bhyve`, and non-Apple CPU vendors (`amd`, `ryzen`, `epyc`, `athlon`, `threadripper`, `cyrix`, `\bvia\b`, `centaur`, `hygon`, `zhaoxin`, `virtual cpu`) -> `provenance = ExternalProvider`, `ready = false`, `DriverErrorCode::ProvenanceRefused`.
   - `kern.hv_vmm_present == "0"` (bare metal):
     - `hw.model` MUST match `^(?:Mac(?:Book(?:Air|Pro)?|mini|Pro|Studio)?|iMac(?:Pro)?|Xserve)(?:[0-9]+,[0-9]+)?$`.
     - `arm64`/`aarch64` requires `"apple"` in `cpu_brand` (and not `"intel"`).
     - `x86_64` requires `"intel"` in `cpu_brand` (and not `"apple"`).
   - `kern.hv_vmm_present == "1"` (virtualized):
     - Accepted ONLY if `hw.model` matches `^VirtualMac(?:[0-9]+,[0-9]+)?$`, arch is `arm64`/`aarch64`, and `"apple"` (not `"intel"`) is in `cpu_brand` (verified Apple Virtualization.framework / Tart Apple Silicon VM).
   - Any other combination fails closed (`ExternalProvider`, `ready = false`, `supported_steps = []`). Because `route_step` also checks `node.provenance == node.backend.provenance()`, a spoofed or non-genuine `MacNative` node is **double-fenced** at both driver probe and kernel routing.
4. **Provenance honesty in receipts:** `VerificationReceipt.evidence_tier` (`simbox_kernel::EvidenceTier`) records `LiveHardware` ONLY for real host driver runs, `SyntheticMock` for fake-binary/mock runs, and `DeterministicSim` for Turmoil/Tier 0 runs. Never upgrade mock or skipped-hardware runs to `LiveHardware`.

### 3.3 MIT License & Apple Licensing / Trademark Boundaries

- **Code & legal files:** `LICENSE`, `NOTICE.md`, and `TRADEMARK.md` remain binding. Zero Apple binaries, IPSWs, `Xcode.xip`, SDKs, `SimulatorHID`, `CoreSimulatorBridge`, `*.usdz`, signing keys, or account tokens may ever be committed, bundled, or auto-downloaded by Tier 0 or CI.
- **Runtime surfacing:** `CapabilityReport.licensing_notice` MUST be populated whenever `linux-x86sim` or `mac-native` is probed or selected (and emitted by `simbox_discover` / CLI status output):
  - `linux-x86sim`: `notice_id = "apple-non-apple-hardware"`, warning that running Apple Simulator runtimes/SDK components on non-Apple Linux hardware falls outside Apple's standard grants (`NOTICE.md#apple-licensing-risks`), and directing signing/release work to an authorized Mac.
  - `mac-native`: `notice_id = "apple-hardware-sla"`, noting that genuine Apple hardware verification enforces hardware provenance only — it does not confer legal compliance or supply signing credentials (`NOTICE.md#apple-licensing-risks`).
  - `android`: `notice_id = None` (standard Android SDK / Apache-2.0 tooling terms apply to user-installed SDKs).

---

## 4. Per-Driver Engineering Specifications

### 4.1 `android` (`crates/simbox-world/src/drivers/android.rs`)

#### Host & Tool Probing
- **Platforms:** Linux (`x86_64`, `aarch64`) and macOS (`arm64`, `x86_64`).
- **Lazy discovery:** Inspect `ANDROID_HOME`, `ANDROID_SDK_ROOT`, and `PATH` for `adb` and `emulator` (optional `avdmanager`). Missing `adb` or `emulator` -> `DriverReadiness::Unsupported`, `node.ready = false`, `DriverErrorCode::MissingTool` on mutating calls.
- **CPU acceleration & GPU fallback:**
  - Linux: check `/dev/kvm` read/write accessibility and `emulator -accel-check`.
  - macOS: check Hypervisor.framework via `emulator -accel-check`.
  - GPU: probe host Vulkan/GPU; when unavailable (CI/headless), automatically select `-gpu swiftshader_indirect` and add labels `["cpu-only", "swiftshader"]`.
- **Inventory validation:** Run `emulator -list-avds` and scan `system-images/` (bounded scan limit, ABI compatibility check against host arch). Reject AVDs missing verified boot files or targeting incompatible ABIs from `supported_runtimes`.

#### Boot, Quick Boot & APK Verification
- **Pre-boot attachment snapshot:** Before spawning `emulator`, run `adb devices -l` and record all pre-existing unresolved `emulator-<port>` serials along with their `transport_id`. If an AVD already matches a healthy running serial (`adb -s <serial> emu avd name` == `avd_name`), confirm `getprop sys.boot_completed == 1` and return `AlreadyRunning` with `ownership_confirmed = false` (caller did not start it, so teardown will not kill a pre-existing operator emulator unless explicitly targeted).
- **Headless launch:** Spawn `emulator -avd <name> -no-window -no-audio -no-boot-anim -gpu <mode>` (append `-no-snapshot-load` when `quick_boot == false`) in its own process group (`setsid`/new session) with private `0o600` log file under `SIMBOX_HOME/android/logs/<name>.log`.
- **Boot readiness:** Poll until a newly attached `emulator-<port>` (distinct from pre-existing unrelated attachments) resolves `emu avd name` == `avd_name` AND `adb -s <serial> shell getprop sys.boot_completed` returns `1`. Bind `DeviceIdentity::Android { avd_name, serial, transport_id }`.
- **APK installation:** Validate regular non-symlink `.apk`, parse binary `AndroidManifest.xml` AXML in-memory (bounded 8 MiB ZIP dir, 4 MiB XML, 200× ratio cap) to verify package ID against `expected_bundle_id` before executing `adb -s <serial> install -r <abs_apk_path>` (never pass `--` before `<abs_apk_path>`, because `adb` forwards `--` to `pm` before `-S`). Fail if stdout/stderr lacks `Success` or contains `Failure [`.

#### State Capture, Restore & Explicit Limits
- **Honest Android state limit:** Stock/Google Play Android emulators do **not** allow unprivileged host-filesystem access to `/data/data/<pkg>`, nor do they permit `run-as` on non-debuggable (`android:debuggable="false"`) APKs. The driver MUST NEVER silently fall back to an empty capture or claim cross-platform `.simstate` parity for non-debuggable apps.
- **Mode A — Debuggable app-container capture (default when `device_snapshot_tag` is `None`):**
  1. Quiesce the app via `adb -s <serial> shell am force-stop <pkg>` (ensures SQLite WAL handles close cleanly inside the app process).
  2. Probe `adb -s <serial> shell run-as <pkg> id`. If `run-as` fails ("Package '...' is not debuggable" or permission denied), fail closed with `DriverErrorCode::CapabilityUnsupported` and hint: *"Rebuild with debuggable=true or use device_snapshot_tag for AVD Quick Boot snapshots."*
  3. Stream `adb -s <serial> exec-out run-as <pkg> tar -cf - databases shared_prefs files` under `MAX_SIMSTATE_DATA_BYTES` (64 MiB) and `MAX_SIMSTATE_FILES` (4,096) caps, validating every tar header (rejecting `..`, absolute paths, symlinks, hardlinks, devices/FIFOs, and Keychain-like/unrelated paths) into the canonical `WorldStore` staging tree (`state/databases`, `state/shared_prefs`, `state/files`), then publish via `WorldStore::snap_with_metadata(..., ConsistencyBoundary::QuiescentAppContainer)`.
  4. **Restore:** `am force-stop <pkg>`, read verified files from `WorldStore`, stream a clean tar into `adb -s <serial> shell run-as <pkg> sh -c '...'`? **NO shell interpolation:** stage verified tar via `adb -s <serial> push` to `/data/local/tmp/simbox-<hex>.tar` (`0o600`), invoke fixed argv `["adb", "-s", serial, "shell", "run-as", pkg, "tar", "-xf", remote_tmp]`, remove `remote_tmp` in cleanup, and verify exit status. (All `pkg` tokens strictly validated against `^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`.)
- **Mode B — AVD Quick Boot snapshot (`device_snapshot_tag: Some(tag)`):**
  1. Validate `tag` as `SafeSegment`, `am force-stop <pkg>`, then run `adb -s <serial> emu avd snapshot save <tag>`.
  2. Record snapshot metadata & tag digest in `WorldStore` (`ConsistencyBoundary::QuiescentDeviceSnapshot`) with explicit limitation: *"AVD Quick Boot snapshots are host/ABI/image-bound and non-portable."*
  3. Restore via `adb -s <serial> emu avd snapshot load <tag>` and re-verify `sys.boot_completed == 1`.

#### Teardown & Identity-Safe Cleanup
1. Resolve live `adb devices -l` -> `(serial, transport_id)`.
2. If `expected_identity` is supplied and the matched running serial (or `transport_id`) does not match, **refuse** with `DriverErrorCode::IdentityMismatch` and `Observation::Unknown` (never kill a replacement emulator).
3. If unresolved `emulator-*` entries exist and `avd_name` is absent from resolved entries, return `DriverErrorCode::UnconfirmedEffect` with `Observation::Unknown` (cannot confirm stopped).
4. **Bound emulator console shutdown:** Open TCP `127.0.0.1:<port>` directly, authenticate with `~/.emulator_console_auth_token`, send `avd name` on that exact socket and verify it equals `avd_name` before sending `kill`. This eliminates the TOCTOU window where another AVD rebinds the same console port between `adb` probe and `emu kill`.
5. Poll `adb devices -l` until `(serial, transport_id)` disappears within `timeout`; only then return `LifecycleTransition::Stopped` and `Observation::AllEffectsCleared`.
6. On interrupted boot (timeout or signal), terminate the spawned process group (`SIGTERM`, 2s grace, then `SIGKILL`) and reap. If termination fails or serial ownership is uncertain, mark `ownership_unconfirmed = true` and `Observation::Unknown`.

---

### 4.2 `linux-x86sim` (`crates/simbox-world/src/drivers/x86sim.rs`)

#### Host & Tool Probing
- **Platforms:** `linux` + `x86_64` ONLY. Any other OS or architecture (including `aarch64` Linux and macOS) returns `DriverReadiness::Unsupported`, `node.ready = false`, **zero subprocesses**.
- **Lazy discovery:** Locate `x86sim` under `SIMBOX_HOME` or `PATH` without auto-downloading anything. Missing binary -> `DriverReadiness::Offline`, `DriverErrorCode::MissingTool`.
- **Readiness & runtime inventory:** Probe `x86sim` readiness (`no_aot`), check `missing_assets` and `boot_blockers`, parse `runtimes --json` for `downloaded == true` runtimes, and probe Vulkan GPU vs CPU `lavapipe` rendering (`gpu_available = false`, label `"cpu-only"` when only `lavapipe` is usable). `node.ready == true` ONLY when `boot_blockers` is empty AND at least one runtime is downloaded.

#### Rootless Darling, Cgroup v2 Freeze/Thaw & UUID Binding
- **Lock ordering invariant (strict):** Whenever both locks are needed, acquire the **lease/pool lock first** and the **freeze-journal lock second** (never reversed; matches `ARCHITECTURE.md`).
- **Rootless freeze strategy:**
  1. Prefer delegated user **cgroup v2** (`<user_cgroup>/simbox-x86sim-<uuid>/cgroup.freeze`, writing `1` to freeze and `0` to thaw) when the current UID has write access under `/sys/fs/cgroup` — zero root required.
  2. When delegated cgroup v2 is unavailable (e.g., restricted container), fall back to **`pidfd` + `(pid, starttime_ticks)` identity-verified `SIGSTOP` / `SIGCONT`** across the verified simulator process tree. Before sending any signal, re-verify `/proc/<pid>/stat` `starttime` and process UUID/device-dir metadata so PID reuse can never signal an unrelated process.
- **Freeze & thaw intent journal:** Persist atomic `0o600` freeze records and `.thawing`/`.thawed` write-ahead intents under `SIMBOX_HOME/x86sim/freeze/` (locked with `flock`).
  - Before booting or thawing, check live inventory and freeze records under lock.
  - Refuse non-exclusive fallback start if a conflicting freeze record or refusal guard exists for a different UUID (`DriverErrorCode::IdentityMismatch`).
  - Record canonical `DeviceIdentity::X86Sim { device_name, uuid, device_dir }` where `device_dir` is canonicalized and verified to reside inside `<x86sim_data_dir>/devices/<device_name>`.

#### State Capture & Restore
1. **Path containment:** Walk `<x86sim_data_dir>/devices/<device_name>/app-state/<bundle_id>` component-by-component with `O_NOFOLLOW | O_DIRECTORY`, rejecting symlinks, non-directories, or escapes outside `x86sim_data_dir`.
2. **Quiescence:** Before reading container files, either freeze the running simulator (`cgroup.freeze = 1` or verified `SIGSTOP` on the bound UUID) or verify the device is stopped. Record `ConsistencyBoundary::QuiescentAppContainer`. If the simulator is running and cannot be quiesced/frozen, fail closed with `DriverErrorCode::QuiescenceFailed` (never silently copy live mutating SQLite WAL files).
3. **Preferences & files:**
   - Scan `Library/Preferences` case-insensitively for `<bundle_id>.plist`; fail closed on case-colliding duplicates (`DriverErrorCode::ContainerViolation`). Parse and losslessly encode `UserDefaults` into `driver_manifest.json` (preserving an explicit empty `{}` plist distinctly from an absent plist).
   - Stage allowlisted subdirs (`Documents`, `Library/Application Support`, `Library/Preferences`) excluding Keychain artifacts through the §2.4 codec into a private sibling staging directory and commit into `WorldStore::snap_with_metadata()` (using `FICLONE` on btrfs/XFS or checked copy fallback).
   - If the device was frozen solely for capture, thaw it back in `finally`/drop cleanup (or leave frozen if already frozen prior to capture).
4. **Restore:**
   - Pre-validate `WorldStore::image(snapshot_digest)` and serialize `Library/Preferences/<bundle_id>.plist` BEFORE touching the live container.
   - If `strict_permissions == true` and the snapshot/request specifies TCC permissions, fail closed BEFORE mutation with `DriverErrorCode::CapabilityUnsupported` (x86sim does not enforce Apple TCC databases). Otherwise record them in `PermissionsReport.unsupported` with a warning.
   - Stage restored subdirs in a sibling temp dir inside `app-state/<bundle_id>.simbox-stage-<hex>` (using `FICLONE` when same filesystem, else copy), verify hashes, and atomically swap via Linux `renameat2(RENAME_EXCHANGE)` (falling back to backup-rename + rollback on failure, preserving backups on rollback error per `COMMON_ISSUES.md` §5).

#### Teardown & Identity-Safe Cleanup
- Always resolve by canonical `uuid` when present; reject duplicate or conflicting sibling inventory claims with `DriverErrorCode::IdentityAmbiguous` and `Observation::Unknown`.
- Never treat a mutable display name as a verified rollback selector when `require_confirmed_identity == true`.
- If the device is frozen, clean up ONLY the verified UUID's cgroup/PIDs after verifying `(pid, starttime_ticks)` and UUID ownership, then verify absence in both live `x86sim` inventory AND a complete (non-truncated) scan of the freeze journal before returning `Observation::AllEffectsCleared`.
- If a boot was interrupted without transition evidence, persist `ownership_unconfirmed = true` and return `Observation::Unknown` so `LeaseFencingTable` stays in `Recovering` until explicit reconciliation confirms all effects cleared.

---

### 4.3 `mac-native` (`crates/simbox-world/src/drivers/mac_native.rs`)

#### Host & Tool Probing
- **Platforms:** `macos` (`arm64`, `x86_64`) ONLY. Non-Darwin hosts return `DriverReadiness::Unsupported`, `node.ready = false`, **zero subprocesses**.
- **Provenance gate:** Run `DarwinHardwareCheck` (§3.2) first. If genuine Apple hardware is not verified, return `ready = false`, `supported_steps = []`, and refuse all mutating operations with `DriverErrorCode::ProvenanceRefused`.
- **Toolchain discovery:** Probe `xcrun`, `xcodebuild -version`, and `xcrun simctl list runtimes --json` (`LC_ALL=C`, bounded output cap). Distinguish:
  - Missing `xcrun`: `DriverReadiness::Offline`, `supported_steps = []`.
  - `xcrun` + available runtimes, no `xcodebuild`: `DriverReadiness::Degraded`, simctl steps only.
  - `xcrun` + `xcodebuild`, no available runtimes: `DriverReadiness::Degraded`, non-simctl Xcode steps only.
  - `xcrun` + `xcodebuild` + available runtimes + verified Apple hardware: `DriverReadiness::Ready`, full step set.

#### Boot, App Lifecycle & Screenshots
- **Canonical UDID resolution:** Always resolve `DeviceSelector` via `xcrun simctl list devices --json` to a single canonical CoreSimulator UDID (`^[0-9A-Fa-f]{8}-...`). Fail closed on ambiguous display names (`DriverErrorCode::IdentityAmbiguous`) or UDID mismatch (`DriverErrorCode::IdentityMismatch`).
- **Boot & settle:** Run `xcrun simctl boot <udid>` (treating `"Unable to boot device in current state: Booted"` as `AlreadyRunning`), followed **unconditionally** by `xcrun simctl bootstatus <udid> -b` so BackBoard/DataMigration/SpringBoard settle before capture, install, or launch (per `COMMON_ISSUES.md` §8).
- **App install:** Require unpacked `.app` bundle (reject raw `.ipa`, resolve symlinks safely while verifying containment), run `xcrun simctl install <udid> <resolved_app>`.
- **Screenshots (when invoked by verify/sweep):** Capture to a unique temp file `/private/tmp/simbox-shot-<hex>.png` (NEVER `-`, avoiding the Xcode 27.2 literal `-` bug in `COMMON_ISSUES.md` §8), validate RFC 2083 PNG, and publish atomically.

#### State Capture & Restore (APFS `fclonefileat` + Container Swap)
1. **Quiescence:** Terminate the target app cleanly via `xcrun simctl terminate <udid> <bundle_id>` (treating `"found nothing to terminate"` / `"not running"` as already stopped). Record `ConsistencyBoundary::QuiescentAppContainer`.
2. **Container resolution:** Run `xcrun simctl get_app_container <udid> <bundle_id> data`. Validate returned path (no NUL/control chars, rewrite `/var` -> `/private/var` and `/tmp` -> `/private/tmp` so `O_NOFOLLOW` traversal matches `crates/simbox-world/src/cow.rs`).
3. **Capture with APFS clone:**
   - Read `Library/Preferences/<bundle_id>.plist` case-insensitively (failing closed on case-colliding duplicates) and encode `UserDefaults` into `driver_manifest.json`.
   - Stage allowlisted subdirs (`Documents`, `Library/Application Support`, `Library/Preferences`) excluding Keychain artifacts through §2.4 into `SIMBOX_HOME`, then call `WorldStore::snap_with_metadata()`. On APFS (same volume), `crates/simbox-world/src/cow.rs` automatically uses `fclonefileat` (`CloneMethod::Reflink`) for near-instant, zero-extra-block capture; across volumes it falls back transparently to checked copy (`CloneMethod::Copy`).
4. **Restore:**
   - Pre-validate `WorldStore::image(snapshot_digest)` and pre-serialize `Library/Preferences/<bundle_id>.plist` BEFORE invoking `simctl` or mutating the container.
   - Terminate the app via `xcrun simctl terminate <udid> <bundle_id>`, resolve `get_app_container ... data`, stage restored subdirs on the container's filesystem (APFS `fclonefileat` where same volume, else checked copy), and atomically replace allowlisted subdirs with full rollback on error.
   - Apply TCC permissions via `xcrun simctl privacy <udid> <grant|revoke|reset> <service> <bundle_id>` **after** container commit, reporting per-service outcomes in `PermissionsReport` (`applied` / `failed`). Explicitly document in `RestoreOutcome.warnings` that `simctl privacy` updates are non-transactional; return `Err(CommandFailed)` when `strict_permissions == true` and any service fails.
5. **Optional full-simulator clone (disposable fork):** When full CoreSimulator isolation is requested, `xcrun simctl clone <udid> <disposable_name>` produces a new CoreSimulator UDID using APFS CoW internally. The newly returned UDID MUST be bound into `DeviceIdentity::CoreSimulator` and recorded in the lease journal before returning.

#### Teardown & Identity-Safe Cleanup
- Always address the simulator by canonical `udid`.
- `TeardownMode::Stop`: run `xcrun simctl shutdown <udid>` (treating `"current state: shutdown"` as `AlreadyStopped`), verify state == `Shutdown` via `xcrun simctl list devices --json`, and return `Observation::AllEffectsCleared`.
- `TeardownMode::DestroyDisposable`: allowed **only** when `ownership_confirmed == true` and `expected_identity` matches the leased disposable UDID. Execute `xcrun simctl shutdown <udid>` followed by `xcrun simctl delete <udid>`, then verify the UDID no longer appears in `xcrun simctl list devices --json` before emitting `Observation::AllEffectsCleared`. Never delete a pre-existing operator simulator.

---

## 5. Missing-Tool Fallback & Tier 0 Accelerator-Free Guarantees

### 5.1 Core Invariants (`cloud-compatibility`)

1. **Zero eager probing:** Constructing `DriverRegistry` or running any Tier 0 command (`snap`, `fork`, `chaos`, `diff`, `equiv`, `verify`, `bisect`, `shrink`, `init-spec`) MUST NEVER spawn `adb`, `emulator`, `x86sim`, `xcrun`, `xcodebuild`, or `sysctl`. Tier 0 startup stays `< 5 ms`.
2. **Zero privileged or proprietary prerequisites:** Tier 0, both Docker images (CPU and GPU), and the Python fallback MUST start and pass `cloud-compatibility` with:
   - No root / `CAP_SYS_ADMIN` / `CAP_NET_ADMIN`
   - No Docker daemon / Docker-in-Docker
   - No `/dev/kvm`, FUSE, network namespaces, or delegated cgroups
   - No Android SDK, `x86sim`, Xcode, or Apple downloads
3. **Graceful degradation matrix:**

| Host Environment | `android` `probe()` | `linux-x86sim` `probe()` | `mac-native` `probe()` | Tier 0 Verbs |
| --- | --- | --- | --- | --- |
| Restricted CPU-only Linux container (`cloud-compatibility`) | `Unsupported` (`MissingTool`) | `Offline` (`MissingTool`) | `Unsupported` (0 subprocesses) | **Full pass** (copy fallback) |
| Linux `x86_64`, no KVM/GPU, Android SDK installed | `Degraded` (`swiftshader`, `ready=false` if accel required) | `Ready`/`Degraded` (`lavapipe` if runtimes present) | `Unsupported` (0 subprocesses) | **Full pass** |
| Linux `aarch64` (CPU or GPU) | `Ready` (if `arm64-v8a` image + accel) / `Unsupported` | `Unsupported` (0 subprocesses) | `Unsupported` (0 subprocesses) | **Full pass** |
| macOS Apple Silicon without Xcode | `Unsupported` (unless Android SDK installed) | `Unsupported` (0 subprocesses) | `Offline` (`MissingTool: xcrun`) | **Full pass** (APFS `clonefile`) |
| macOS running under QEMU/KVM or Hackintosh | Host-dependent | `Unsupported` (0 subprocesses) | `Unsupported` (`ProvenanceRefused`, `ready=false`) | **Full pass** |

### 5.2 Structured Error Mapping (CLI `--json` & MCP)

Every `DriverError` translates cleanly — never as a raw panic or Rust `io::Error` dump:

- **CLI exit codes** (matching `crates/simbox-cli/src/lib.rs`):
  - `0`: success
  - `1`: verification difference or uncertain recovery boundary (`UnconfirmedEffect`, `LeaseFenced` requiring reconciliation)
  - `2`: operational/config/policy/tool error (`MissingTool`, `UnsupportedHost`, `ProvenanceRefused`, `PolicyDenied`, `IdentityMismatch`, `Timeout`, etc.)
- **CLI `--json` error schema:**
  ```json
  {
    "ok": false,
    "type": "driver",
    "code": "provenance_refused",
    "error": "step 'sign' requires genuine Apple hardware; node 'local-x86sim' has provenance 'linux-emulated'",
    "hint": "Route sign/archive/release steps to a verified mac-native node.",
    "ownership_unconfirmed": false
  }
  ```
- **MCP `tools/call` response:** Returns `isError: true` with the exact same JSON object inside `structuredContent` and `content[0].text` (never breaks stdio JSON-RPC framing or logs to stdout).

---

## 6. `v0.3.0` Nightly & Production Verification Test Matrix

### 6.1 Test Tiers & Mandatory Coverage

| Layer | Where It Runs | Tooling / Isolation | Mandatory Assertions |
| --- | --- | --- | --- |
| **L1: Unit & Kernel Contract Tests** | Every PR (Linux + macOS) | Pure Rust (`cargo test -p simbox-kernel -p simbox-world`), zero external binaries | `route_step` provenance matrix (all 3 drivers × all 13 `StepKind`s + `PolicyConfig` empty/tightened/denied); `DarwinHardwareCheck` parser (bare-metal Apple Silicon, bare-metal Intel, `VirtualMac`, KVM/QEMU/reims/VMware/AMD/missing `sysctl`); binary AXML package parser (valid, malformed, zip-bomb, mismatched package); `SafeRelPath` container codec + Keychain exclusion; `DriverErrorCode` JSON round-trip; `LeaseFencingTable` transitions with `Observation::Unknown` vs `AllEffectsCleared`. |
| **L2: Hermetic Fake-Binary Integration Tests** | Every PR (Linux + macOS + `cloud-compatibility`) | `tests/driver_{android,x86sim,mac_native}.rs` using `ToolRunner` + temp stub scripts in isolated `SIMBOX_HOME` (zero host `HOME`/`PATH`/`XDG_*` leakage per `COMMON_ISSUES.md` §10) | **Missing-tool fallback** (`adb`/`emulator`/`x86sim`/`xcrun` absent -> `Offline`/`Unsupported`, Tier 0 unaffected); **Provenance refusal** (`mac-native` on simulated KVM/Hackintosh -> `ProvenanceRefused`); **Capture → `WorldStore` → Fork → Restore** round-trip on real files (including `Library/Application Support`, SQLite + WAL, preferences plist, Keychain exclusion, symlink rejection, rollback on failure); **Identity-safe teardown** (serial/transport_id mismatch, console port rebinding, UUID conflict, UDID mismatch, interrupted boot -> `ownership_unconfirmed = true` + `Observation::Unknown`). |
| **L3: `v0.3.0` Nightly Gate** | Every `main` push + daily Nightly (Ubuntu + macOS) | Full `v0.2.0`–`v0.2.2` Nightly suite **plus** driver Nightly checks | L1 + L2 across Linux `x86_64`, macOS `arm64`, macOS `x86_64`; Tier 0 end-to-end expense scenario re-run with **zero accelerators** (`SIMBOX_FORCE_COPY=1`, no KVM, no Android SDK, no `x86sim`, no Xcode tools on `PATH`); mixed wheel install + Python `0.1.7` upgrade/rollback smoke; `cloud-compatibility` CPU & GPU image boot checks. |
| **L4: `v0.3.0` Production Gate (Live Host Evidence)** | Before tagging `v0.3.0` | Real hardware/hosts per advertised driver, pinned to the exact candidate `main` SHA | Complete L3 green on candidate SHA **plus** live evidence bundles for **every** advertised driver (see §6.2) **plus** independent reviewer sign-off per `docs/engineering/handoffs/README.md`. |

### 6.2 Live Host Evidence Protocol (Production Gate)

**Non-negotiable rule ([ROADMAP.md](ROADMAP.md)):** *"A skipped hardware test cannot qualify a driver. A bounded check cannot justify an unbounded claim."*

Each advertised `v0.3.0` driver requires a recorded live evidence bundle pinned to the candidate `main` commit SHA:

| Driver | Required Live Host | Mandatory Live Sequence | Required Evidence Fields |
| --- | --- | --- | --- |
| **`android`** | Real Linux or macOS host with Android SDK, Emulator, ADB, and a debuggable test APK | 1. `probe()` -> `Ready` (`android-host`)<br>2. `boot()` -> verified `(serial, transport_id)`<br>3. `install_app()` with AXML package verification (plus negative mismatched-package refusal)<br>4. `capture()` (debuggable container + Quick Boot tag) into `WorldStore`<br>5. Mutate state -> `restore()` -> verify SQLite/prefs restored<br>6. `teardown()` via bound console kill -> verify `adb devices -l` clear (`AllEffectsCleared`) + negative serial-mismatch refusal | Commit SHA, OS/arch/FS, AVD image/API, `EvidenceTier::LiveHardware` receipt pin, capture/restore/teardown timings, non-debuggable refusal control, documented limits. |
| **`linux-x86sim`** | Real `x86_64` Linux host with `x86sim` + downloaded Apple runtime | 1. `probe()` -> `Ready` (`linux-emulated`, licensing notice present)<br>2. `boot()` -> verified canonical UUID & `device_dir`<br>3. `freeze` -> `thaw` (cgroup v2 + `pidfd`/`SIGSTOP` fallback check)<br>4. `capture()` quiescent container -> `WorldStore` -> mutate -> `restore()` -> verify SQLite + plist defaults<br>5. Negative provenance refusal (`Sign`/`Release` -> `ProvenanceRefused`)<br>6. Identity-safe `teardown()` -> verify live inventory + freeze journal clear (`AllEffectsCleared`) | Commit SHA, kernel version, FS (`FICLONE` vs copy), GPU/lavapipe mode, `EvidenceTier::LiveHardware` receipt pin, freeze/thaw & capture/restore timings, documented limits (e.g., TCC unsupported). |
| **`mac-native`** | Real bare-metal Apple Silicon or Intel Mac (or verified Apple Silicon `VirtualMac`) with Xcode + CoreSimulator runtime | 1. `probe()` -> `Ready` (`apple-hardware`, `DarwinHardwareCheck` passed)<br>2. `boot()` + `bootstatus -b` -> canonical UDID<br>3. `install_app()` (`.app`) -> `capture()` -> verify APFS `CloneMethod::Reflink` -> mutate -> `restore()` (including plist + `simctl privacy` report)<br>4. Disposable `simctl clone` fork + identity-safe `DestroyDisposable` teardown -> verify UDID absent (`AllEffectsCleared`) and pre-existing simulators untouched | Commit SHA, `hw.model`, macOS/Xcode versions, APFS `Reflink` vs forced `Copy` timings, `EvidenceTier::LiveHardware` receipt pin, non-transactional TCC note, pre-existing simulator preservation proof. |
| **Tier 0 Control** | Restricted CPU-only Linux host/container (zero KVM, zero SDKs, zero `x86sim`, zero Xcode) | Run `simbox_discover`, `snap`, `fork`, `chaos`, `diff`, `equiv`, `verify`, `bisect` | Proves Tier 0 remains 100% functional without any Tier 1 tool or accelerator. |

### 6.3 Honest `docs/PARITY.md` Update Checklist (Before Tagging `v0.3.0`)

Before `v0.3.0` is tagged, the Stage 3 integration PR MUST update `docs/PARITY.md` with strictly verified claims:

- [ ] Separate **Tier 0 (Native Rust World Engine)** from **Tier 1 (`v0.3.0` Mobile World Drivers)** with explicit `EvidenceTier` labels.
- [ ] Mark a driver `Live-verified on v0.3.0` **only** if §6.2 live evidence exists for the exact release candidate SHA; otherwise keep it marked `Implemented and mock-tested; live sign-off pending` (and do not advertise it as Production-qualified in the `v0.3.0` release notes).
- [ ] Explicitly document per-driver limits in `docs/PARITY.md`:
  - `android`: app-container capture/restore requires `android:debuggable="true"` (`run-as`); Quick Boot snapshots are host/ABI-bound and non-portable; no Apple provenance.
  - `linux-x86sim`: `x86_64` Linux only; `linux-emulated` provenance (never satisfies `sign`/`archive`/`release`/`kmp-link`/`xcode-asset`); TCC privacy permissions unsupported; non-Apple hardware licensing notice applies.
  - `mac-native`: genuine Apple hardware verified via `sysctl` (fails closed on KVM/non-Apple VMs); `simctl privacy` updates are non-transactional; no native `simctl` accessibility tree dump.
- [ ] Confirm zero skipped-hardware tests were counted as passing gates and link the published live evidence run IDs and commit SHA.

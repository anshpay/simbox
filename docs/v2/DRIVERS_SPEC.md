# Simbox v0.3.0 Mobile World Drivers Specification

> **Status** — Active `v0.3.0` design following `v0.2.2` Production. See the [roadmap](../../ROADMAP.md).
> **Scope:** Implementation-ready Rust architecture and interface contract for Tier 1 mobile world drivers (`android`, `linux-x86sim`, `mac-native`) inside `crates/simbox-world`.
> The requirements below govern integration. Implementation notes identify gaps in the reviewed branches.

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
- **Workspace dependency delta for `v0.3.0` (owned exclusively by Stage 1):**
  - Add `thiserror = "2"` and an audited inflate crate (`flate2`) for Android APK binary AXML inspection (`android.rs`, bounded to 8 MiB ZIP central directory, 4 MiB manifest, and 200× compression-ratio cap — matching `src/simbox/fabric/apk_manifest.py`) to `crates/simbox-world/Cargo.toml`, and commit the resulting `Cargo.lock` in Stage 1 so all parallel Stage 2A/2B/2C lanes build cleanly under `--locked`.
  - Keep subprocess execution on `std::process::Command` with bounded pipe readers and process-group teardown (no `shell=True`, no `sh -c`, no extra runtime crates).

### 1.2 Exact File Layout & Zero-Overlap Parallelization Plan

The three stages let engineers implement the drivers in parallel without editing shared files concurrently.

| Stage | PR | Exact Files Touched | Owner / Parallelism |
| --- | --- | --- | --- |
| **Stage 1: Trait, Core Plumbing & Compiling Stubs** | `v0.3.0-drivers-core` | `Cargo.lock`, `crates/simbox-world/Cargo.toml`, `crates/simbox-world/src/lib.rs`, `crates/simbox-world/src/cow.rs`, `crates/simbox-world/src/world.rs`, `crates/simbox-world/src/drivers/mod.rs`, `crates/simbox-world/src/drivers/android.rs` (stub), `crates/simbox-world/src/drivers/x86sim.rs` (stub), `crates/simbox-world/src/drivers/mac_native.rs` (stub), `crates/simbox-world/tests/drivers_core.rs` | Single owner — merges first |
| **Stage 2A: Android Driver** | `v0.3.0-driver-android` | `crates/simbox-world/src/drivers/android.rs`, `crates/simbox-world/tests/driver_android.rs` | Engineer A (parallel) |
| **Stage 2B: Linux `x86sim` Driver** | `v0.3.0-driver-x86sim` | `crates/simbox-world/src/drivers/x86sim.rs`, `crates/simbox-world/tests/driver_x86sim.rs` | Engineer B (parallel) |
| **Stage 2C: `mac-native` Driver** | `v0.3.0-driver-mac-native` | `crates/simbox-world/src/drivers/mac_native.rs`, `crates/simbox-world/tests/driver_mac_native.rs` | Engineer C (parallel) |
| **Stage 3: Wiring, CLI/MCP & Parity** | `v0.3.0-drivers-wire` | `crates/simbox-verify/src/session.rs`, `crates/simbox-cli/src/{lib.rs,mcp.rs}`, `docs/PARITY.md` | Single owner — merges after 2A/2B/2C |

> **Stage 1 Exit Gate (mandatory before splitting into Stage 2A/2B/2C):**
> 1. Stage 1 commits ALL driver crate dependencies and `Cargo.lock`, plus compiling placeholder structs (`AndroidDriver`, `X86SimDriver`, `MacNativeDriver`) inside `drivers/{android,x86sim,mac_native}.rs` returning `DriverErrorCode::CapabilityUnsupported`. Stage 2A, 2B, and 2C NEVER edit `Cargo.toml`, `Cargo.lock`, `lib.rs`, or `drivers/mod.rs`.
> 2. Stage 1 wires explicit `CopyMode` (`Auto` | `ForceCopy`) and observed `CopyStats` (`reflink_files`, `copy_files`) through `crates/simbox-world/src/cow.rs` and `crates/simbox-world/src/world.rs` (fixing `world.rs:454`, which on `origin/main` currently discards the `CloneMethod` tuple element and ignores `SIMBOX_FORCE_COPY`).
> 3. `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked` MUST pass on Linux and macOS, including `crates/simbox-world/tests/drivers_core.rs` executing at least one full end-to-end mock-driver capture → `WorldStore::snap_with_metadata` → `WorldStore::fork_world` → restore round-trip (exercising `DriverRegistry`, `LeaseCoordinator`, the §2.4 container codec, and `CopyMode::ForceCopy`) before any Stage 2 lane branches.

---

## 2. Exact Rust `WorldDriver` Trait & Shared Contract (`drivers/mod.rs`)

### 2.1 Core Types, Error Codes & Provenance Wrapper

```rust
// crates/simbox-world/src/drivers/mod.rs
#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use simbox_kernel::{
    MonotonicGen, RunId, SafeSegment, Sha256Digest,
    lease::{
        Cooling, Evidence, Journal, LeaseError, LeaseFencingTable, LeaseGrant, LeaseOpError,
        Observation, Released, SlotState,
    },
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
    /// No ready driver in the registry provides the requested step (e.g. empty inventory,
    /// missing SDK/toolchain, or degraded host) — distinct from `ProvenanceRefused`.
    MissingCapability,
    UnsupportedHost,
    /// A ready driver (or a non-genuine Darwin host) failed hardware provenance rules.
    ProvenanceRefused,
    PolicyDenied,
    /// A specific driver structurally does not support the requested operation (e.g.,
    /// `run-as` on a non-debuggable Android APK, or TCC permissions on `linux-x86sim`).
    CapabilityUnsupported,
    DeviceNotFound,
    IdentityMismatch,
    IdentityAmbiguous,
    LeaseBusy,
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

/// Explicit copy policy threaded into `WorldStore::open_with_copy_mode` and `cow::clone_into`
/// (Stage 1). CLI/test harnesses map `SIMBOX_FORCE_COPY=1` to `CopyMode::ForceCopy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyMode {
    #[default]
    Auto,
    ForceCopy,
}

/// Serializable observed copy strategy aggregated from `cow::clone_into` (`world.rs:454`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyStrategy {
    Reflink,
    Copy,
    Mixed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyStats {
    pub reflink_files: usize,
    pub copy_files: usize,
}

impl CopyStats {
    pub fn record(&mut self, method: CloneMethod) {
        match method {
            CloneMethod::Reflink => self.reflink_files += 1,
            CloneMethod::Copy => self.copy_files += 1,
        }
    }

    pub fn strategy(&self) -> Option<CopyStrategy> {
        match (self.reflink_files, self.copy_files) {
            (0, 0) => None,
            (_, 0) => Some(CopyStrategy::Reflink),
            (0, _) => Some(CopyStrategy::Copy),
            (_, _) => Some(CopyStrategy::Mixed),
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
    /// True iff hardware provenance passed verification (always `false` on a Darwin host
    /// that failed `DarwinHardwareCheck`, distinguishing provenance failure from missing tools).
    pub provenance_verified: bool,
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
    /// Observed file copy breakdown reported by `WorldStore` (`world.rs:454`) + container staging.
    pub copy_stats: CopyStats,
    pub copy_strategy: Option<CopyStrategy>,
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
    pub copy_stats: CopyStats,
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

    /// Restore a verified container. Report any subsequent permission failures separately (§4.3).
    fn restore(&self, store: &WorldStore, req: &RestoreRequest) -> DriverResult<RestoreOutcome>;

    /// Refuse a teardown that `teardown` would refuse too, without changing the
    /// device. A leased teardown asks before it gives up its active lease, so
    /// `teardown` must still check again.
    fn check_teardown(&self, _req: &TeardownRequest) -> DriverResult<()> { Ok(()) }

    /// Identity-safe stop, freeze, or disposable destroy, returning kernel `Observation`.
    fn teardown(&self, req: &TeardownRequest) -> DriverResult<TeardownOutcome>;

    /// Fresh inventory observation bound to an exact `(slot, revision)` pinned BEFORE
    /// probing by `LeaseCoordinator` (matching `simbox-kernel/src/lease.rs:142-156`).
    /// The driver MUST stamp the returned `Evidence` with that exact `(slot, revision)`
    /// without altering it; stale revisions are rejected by `LeaseFencingTable::confirm`.
    fn observe_lease_state(
        &self,
        selector: &DeviceSelector,
        slot: &SafeSegment,
        revision: MonotonicGen,
        deadline: Instant,
    ) -> DriverResult<Evidence>;
}

/// Hermetic subprocess abstraction shared by all three drivers for deterministic
/// unit and fake-binary testing without touching real host binaries or PATH.
/// Supports bounded binary `stdin` (e.g., streaming verified tar archives into
/// Android `adb exec-in run-as <pkg> tar -xf -` without temp files or PTYs).
#[derive(Clone, Debug)]
pub struct CommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env_overrides: BTreeMap<String, String>, // Always merged with LC_ALL=C
    /// Optional raw binary payload streamed to child stdin and closed on EOF.
    /// Rejected before spawn (`DriverErrorCode::InvalidInput`) if `len() > max_stdin_bytes`.
    pub stdin: Option<Vec<u8>>,
    pub max_stdin_bytes: usize,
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
    /// Executes `spec` with `stdin` piped concurrently alongside bounded stdout/stderr
    /// readers (preventing pipe-buffer deadlocks) and escalates `SIGTERM -> SIGKILL`
    /// on the child process group if `spec.timeout` expires.
    /// Reject a successful exit with unwritten input after a broken pipe.
    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput>;
}

// Persistent emulator processes have a separate lifecycle (§4.1).
// ToolRunner::run returns only completed commands.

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

    /// Rejects duplicate `driver.node_id()` at construction time so two drivers can
    /// never collide on node identity.
    pub fn from_drivers(drivers: Vec<Box<dyn WorldDriver>>) -> DriverResult<Self> {
        let mut seen = BTreeSet::new();
        for driver in &drivers {
            if !seen.insert(driver.node_id().clone()) {
                return Err(DriverError {
                    code: DriverErrorCode::IdentityAmbiguous,
                    message: format!("duplicate driver node_id '{}'", driver.node_id()),
                    hint: Some("Assign a unique SafeSegment node_id to each registered driver.".into()),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
        }
        Ok(Self { drivers })
    }

    pub fn probe_all(&self, deadline: Instant) -> Vec<CapabilityReport> {
        self.drivers.iter().map(|d| d.probe(deadline)).collect()
    }

    /// Probes registered drivers under `deadline`, verifies 1:1 driver/report identity
    /// and unique node IDs, delegates admission strictly to `simbox_kernel::provenance::route_step`,
    /// and retains the exact admitted slice index (NEVER re-looking-up by first matching ID).
    pub fn route(
        &self,
        step: StepKind,
        policy: &PolicyConfig,
        deadline: Instant,
    ) -> DriverResult<(&dyn WorldDriver, CapabilityReport)> {
        let mut reports = self.probe_all(deadline);
        if reports.len() != self.drivers.len() {
            return Err(DriverError {
                code: DriverErrorCode::IdentityMismatch,
                message: "probed report count does not match registered drivers".into(),
                hint: None,
                ownership_unconfirmed: false,
                source: None,
            });
        }
        let mut seen_ids = BTreeSet::new();
        let mut owned_nodes = Vec::with_capacity(reports.len());
        for (driver, report) in self.drivers.iter().zip(reports.iter()) {
            if report.node.id != *driver.node_id() || report.node.backend != driver.backend() {
                return Err(DriverError {
                    code: DriverErrorCode::IdentityMismatch,
                    message: format!(
                        "driver '{}' ({:?}) returned mismatched report '{}' ({:?})",
                        driver.node_id(),
                        driver.backend(),
                        report.node.id,
                        report.node.backend
                    ),
                    hint: Some("Each driver must report its own canonical node_id and backend.".into()),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
            if !seen_ids.insert(report.node.id.clone()) {
                return Err(DriverError {
                    code: DriverErrorCode::IdentityAmbiguous,
                    message: format!("duplicate probed node_id '{}'", report.node.id),
                    hint: Some("Ensure every registered driver has a unique node_id.".into()),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
            owned_nodes.push(NodeCapabilities {
                id: report.node.id.clone(),
                backend: report.node.backend,
                provenance: report.node.provenance,
                ready: report.node.ready,
                supported_steps: report.node.supported_steps.clone(),
            });
        }

        let selected_idx = match route_step(step, policy, &owned_nodes) {
            Ok(admitted) => owned_nodes
                .iter()
                .position(|candidate| std::ptr::eq(candidate, admitted))
                .ok_or_else(|| DriverError {
                    code: DriverErrorCode::IdentityMismatch,
                    message: "admitted node reference is not in candidate slice".into(),
                    hint: None,
                    ownership_unconfirmed: false,
                    source: None,
                })?,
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
                let restricted =
                    step.requires_apple() || policy.require_apple_hardware_for.contains(&step);
                let any_ready_for_step = owned_nodes
                    .iter()
                    .any(|n| n.ready && n.supported_steps.contains(&step));
                let any_apple_provenance_failed = reports.iter().any(|r| {
                    r.node.backend == BackendKind::MacNative
                        && r.host_os == "darwin"
                        && !r.provenance_verified
                });
                let (code, message, hint) = if any_ready_for_step
                    || (restricted && any_apple_provenance_failed)
                {
                    (
                        DriverErrorCode::ProvenanceRefused,
                        format!("ready or Darwin candidate refused by hardware provenance for {step:?}"),
                        "Route restricted Apple steps to a verified genuine Apple hardware node.",
                    )
                } else {
                    (
                        DriverErrorCode::MissingCapability,
                        format!("no ready node is available with capability for {step:?}"),
                        "Install the required host toolchain/runtime or enroll a node supporting this step.",
                    )
                };
                return Err(DriverError {
                    code,
                    message,
                    hint: Some(hint.into()),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
        };
        Ok((
            self.drivers[selected_idx].as_ref(),
            reports.swap_remove(selected_idx),
        ))
    }
}

/// Bound phase only. See “Boot reservation” below for devices without an identity.
/// Immutable binding of one `LeaseFencingTable` slot to its exact driver and canonical
/// device identity. Prevents a grant for slot A from ever dispatching against device B
/// or crediting device B's teardown observation to slot A.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotBinding {
    pub node_id: SafeSegment,
    pub backend: BackendKind,
    pub device: DeviceIdentity,
}

/// Single authoritative owner mediating `simbox_kernel::lease::LeaseFencingTable`
/// (`crates/simbox-kernel/src/lease.rs:142-156, 266-303`) and `WorldDriver`.
///
/// Protocol invariants:
/// 1. Bind `(node_id, backend, DeviceIdentity)` to the slot; reject any driver or
///    selector mismatch BEFORE probing, transitioning, or dispatching.
/// 2. Pin `(slot, revision)` under the exclusive slot lock BEFORE any unlocked driver probe.
/// 3. Pass that exact pinned `(slot, revision)` into `observe_lease_state` -> `Evidence`
///    and verify returned identity/slot/revision equality before committing `acquire` /
///    `finish_cool` / `reconcile`; any concurrent re-grant fails closed (`LeaseFenced`).
/// 4. Keep `&LeaseGrant` borrowed through fenced mutation dispatch (`run_leased`) so
///    `table.check(grant)` (`lease.rs:294-304`) is never detached from the operation it guards.
pub struct LeaseCoordinator<J: Journal> {
    binding: SlotBinding,
    table: Mutex<LeaseFencingTable<J>>,
}

/// Mirrors `simbox_kernel::lease::LeaseOpError` (`crates/simbox-kernel/src/lease.rs:71-93`):
/// retains ownership of the live move-only grant on known pre-commit refusals and recoverable
/// errors so callers never strand a slot in `Leased` or `Cooling`. On `Uncertain`, no grant is
/// returned and the caller must recover via `LeaseCoordinator::recover` -> `reconcile_recovering`.
#[derive(Debug)]
pub enum TeardownLeaseError {
    /// Refused BEFORE committing `Release` (binding mismatch, invalid request, or
    /// `LeaseOpError::Retained` on `release`). Caller keeps `LeaseGrant` and may retry directly.
    RetainedActive {
        grant: LeaseGrant,
        error: DriverError,
    },
    /// Committed `Release` (`SlotState::Released`), then `begin_cool` returned `Retained`.
    RetainedReleased {
        grant: LeaseGrant<Released>,
        error: DriverError,
    },
    /// Committed `BeginCool` (`SlotState::Cooling`), then `driver.teardown` or `finish_cool`
    /// failed recoverably (`ownership_unconfirmed == false`). Caller keeps `LeaseGrant<Cooling>`
    /// to retry `finish_cooling_teardown` without restarting.
    RetainedCooling {
        grant: LeaseGrant<Cooling>,
        error: DriverError,
    },
    /// Uncertain journal append or unconfirmed external teardown side effect.
    /// Caller MUST reopen via `LeaseCoordinator::recover` (`LeaseFencingTable::open` commits
    /// `Event::Crash` -> `SlotState::Recovering`, `lease.rs:217-219`) and call `reconcile_recovering`.
    Uncertain(DriverError),
}

impl<J: Journal> LeaseCoordinator<J> {
    pub fn new(binding: SlotBinding, table: LeaseFencingTable<J>) -> Self {
        Self {
            binding,
            table: Mutex::new(table),
        }
    }

    pub fn binding(&self) -> &SlotBinding {
        &self.binding
    }

    fn verify_binding(
        &self,
        driver: &dyn WorldDriver,
        selector: &DeviceSelector,
    ) -> DriverResult<()> {
        if driver.node_id() != &self.binding.node_id || driver.backend() != self.binding.backend {
            return Err(DriverError {
                code: DriverErrorCode::IdentityMismatch,
                message: format!(
                    "driver '{}' ({:?}) does not match slot binding '{}' ({:?})",
                    driver.node_id(),
                    driver.backend(),
                    self.binding.node_id,
                    self.binding.backend
                ),
                hint: Some("Dispatch lease operations only through the bound driver handle.".into()),
                ownership_unconfirmed: false,
                source: None,
            });
        }
        let name = match &self.binding.device {
            DeviceIdentity::Android { avd_name, .. } => avd_name,
            DeviceIdentity::CoreSimulator { device_name, .. }
            | DeviceIdentity::X86Sim { device_name, .. } => device_name,
        };
        if !self.binding.device.valid_for(driver.backend())
            || &selector.name != name
            || selector.expected_identity.as_ref() != Some(&self.binding.device)
        {
            return Err(DriverError {
                code: DriverErrorCode::IdentityMismatch,
                message: "selector device identity does not match leased slot binding".into(),
                hint: Some(
                    "Set selector.expected_identity to the exact canonical DeviceIdentity bound to this slot."
                        .into(),
                ),
                ownership_unconfirmed: false,
                source: None,
            });
        }
        Ok(())
    }

    pub fn acquire_leased(
        &self,
        driver: &dyn WorldDriver,
        selector: &DeviceSelector,
        owner: RunId,
        deadline: Instant,
    ) -> DriverResult<LeaseGrant> {
        self.verify_binding(driver, selector)?;
        let (slot, revision) = {
            let guard = self.lock_table()?;
            let snap = guard.snapshot().map_err(|e| map_lease_err(&e))?;
            (snap.slot.clone(), snap.revision)
        };
        // Unlocked host probe pinned to the exact pre-probe (slot, revision).
        let evidence = driver.observe_lease_state(selector, &slot, revision, deadline)?;
        if evidence.slot != slot || evidence.revision != revision {
            return Err(map_lease_err(&LeaseError::Unconfirmed));
        }
        let mut guard = self.lock_table()?;
        guard
            .acquire(owner, &evidence)
            .map_err(|e| map_lease_err(&e))
    }

    /// Only coordinator-owned typed methods may call this helper.
    fn run_leased<T>(
        &self,
        driver: &dyn WorldDriver,
        grant: &LeaseGrant,
        selector: &DeviceSelector,
        op: impl FnOnce(&dyn WorldDriver) -> DriverResult<T>,
    ) -> DriverResult<T> {
        self.verify_binding(driver, selector)?;
        {
            let guard = self.lock_table()?;
            Self::verify_active_slot(&guard, grant)?;
            guard.check(grant).map_err(|e| map_lease_err(&e))?;
        }
        op(driver)
    }

    pub fn restore_leased(
        &mut self,
        driver: &dyn WorldDriver,
        grant: &LeaseGrant,
        store: &WorldStore,
        req: &RestoreRequest,
    ) -> DriverResult<RestoreOutcome> {
        // Only a verified in-place Android Quick Boot load can change
        // the bound transport. See §4.1 for continuity and outcome checks.
        let outcome = self.run_leased(driver, grant, &req.selector, |bound| {
            bound.restore(store, req)
        })?;
        self.confirm_restore_identity(store, req, &outcome.identity)?;
        Ok(outcome)
    }

    /// Verifies slot↔(driver, device) binding and asks `WorldDriver::check_teardown` BEFORE
    /// transitioning `Active -> Released -> Cooling`.
    /// Retains and returns the live move-only grant inside `TeardownLeaseError` on pre-commit
    /// refusals (`RetainedActive`/`RetainedReleased`) and recoverable cooling failures
    /// (`RetainedCooling`), matching `crates/simbox-kernel/src/lease.rs:71-93`.
    /// On uncertain teardown/journal side effects, returns `TeardownLeaseError::Uncertain`;
    /// the caller unsticks `Cooling` by calling `LeaseCoordinator::recover` -> `reconcile_recovering`.
    pub fn cool_and_teardown(
        &self,
        driver: &dyn WorldDriver,
        grant: LeaseGrant,
        req: &TeardownRequest,
    ) -> Result<TeardownOutcome, TeardownLeaseError> {
        let started = Instant::now();
        if let Err(error) = self.verify_binding(driver, &req.selector) {
            return Err(TeardownLeaseError::RetainedActive { grant, error });
        }
        if !req.require_confirmed_identity {
            return Err(TeardownLeaseError::RetainedActive {
                grant,
                error: DriverError {
                    code: DriverErrorCode::InvalidInput,
                    message: "leased teardown requires require_confirmed_identity == true".into(),
                    hint: Some("Enable require_confirmed_identity before cooling a leased slot.".into()),
                    ownership_unconfirmed: false,
                    source: None,
                },
            });
        }
        if let Err(error) = driver.check_teardown(req) {
            return Err(TeardownLeaseError::RetainedActive { grant, error });
        }
        let cooling_grant = {
            let mut guard = match self.lock_table() {
                Ok(g) => g,
                Err(error) => return Err(TeardownLeaseError::Uncertain(error)),
            };
            // The request with the time left since `started`, or `Timeout`.
            if let Err(error) = with_time_left(req, started) {
                return Err(TeardownLeaseError::RetainedActive { grant, error });
            }
            let released = match guard.release(grant) {
                Ok(r) => r,
                Err(LeaseOpError::Retained { grant, error }) => {
                    return Err(TeardownLeaseError::RetainedActive {
                        grant,
                        error: map_lease_err(&error),
                    });
                }
                Err(LeaseOpError::Uncertain(error)) => {
                    return Err(TeardownLeaseError::Uncertain(map_lease_err(&error)));
                }
            };
            match guard.begin_cool(released) {
                Ok(c) => c,
                Err(LeaseOpError::Retained { grant, error }) => {
                    return Err(TeardownLeaseError::RetainedReleased {
                        grant,
                        error: map_lease_err(&error),
                    });
                }
                Err(LeaseOpError::Uncertain(error)) => {
                    return Err(TeardownLeaseError::Uncertain(map_lease_err(&error)));
                }
            }
        };
        self.finish_cooling(driver, cooling_grant, req, started)
    }

    /// Retries `Released -> Cooling` for a retained `LeaseGrant<Released>` returned by
    /// `TeardownLeaseError::RetainedReleased` and completes teardown via
    /// `finish_cooling_teardown`. Verifies slot↔(driver, device) binding and
    /// `require_confirmed_identity == true` before committing `BeginCool`.
    /// Retains `LeaseGrant<Released>` on pre-commit refusals and `LeaseGrant<Cooling>`
    /// on recoverable cooling failures so teardown is never skipped.
    #[allow(
        clippy::result_large_err,
        reason = "The public error returns the move-only grant inline for retry"
    )]
    pub fn cool_released_and_teardown(
        &self,
        driver: &dyn WorldDriver,
        released_grant: LeaseGrant<Released>,
        req: &TeardownRequest,
    ) -> Result<TeardownOutcome, TeardownLeaseError> {
        let started = Instant::now();
        if let Err(error) = self.verify_binding(driver, &req.selector) {
            return Err(TeardownLeaseError::RetainedReleased {
                grant: released_grant,
                error,
            });
        }
        if !req.require_confirmed_identity {
            return Err(TeardownLeaseError::RetainedReleased {
                grant: released_grant,
                error: DriverError {
                    code: DriverErrorCode::InvalidInput,
                    message: "leased teardown requires require_confirmed_identity == true".into(),
                    hint: Some(
                        "Enable require_confirmed_identity before cooling a released slot.".into(),
                    ),
                    ownership_unconfirmed: false,
                    source: None,
                },
            });
        }
        if let Err(error) = driver.check_teardown(req) {
            return Err(TeardownLeaseError::RetainedReleased { grant: released_grant, error });
        }
        let cooling_grant = {
            let mut guard = match self.lock_table() {
                Ok(g) => g,
                Err(error) => return Err(TeardownLeaseError::Uncertain(error)),
            };
            if let Err(error) = with_time_left(req, started) {
                return Err(TeardownLeaseError::RetainedReleased { grant: released_grant, error });
            }
            match guard.begin_cool(released_grant) {
                Ok(c) => c,
                Err(LeaseOpError::Retained { grant, error }) => {
                    return Err(TeardownLeaseError::RetainedReleased {
                        grant,
                        error: map_lease_err(&error),
                    });
                }
                Err(LeaseOpError::Uncertain(error)) => {
                    return Err(TeardownLeaseError::Uncertain(map_lease_err(&error)));
                }
            }
        };
        self.finish_cooling(driver, cooling_grant, req, started)
    }

    /// Completes teardown for a retained `LeaseGrant<Cooling>`: verifies slot↔(driver, device)
    /// binding, `require_confirmed_identity == true`, and that the locked snapshot matches
    /// `(cooling_grant.slot(), cooling_grant.generation(), SlotState::Cooling(cooling_grant.owner()))`
    /// BEFORE invoking `driver.teardown(req)`. Pins `(slot, revision)`, verifies
    /// `outcome.identity == Some(&self.binding.device)`, and commits `finish_cool` under lock.
    /// Retains `LeaseGrant<Cooling>` on pre-dispatch refusals and recoverable failures.
    pub fn finish_cooling_teardown(
        &self,
        driver: &dyn WorldDriver,
        cooling_grant: LeaseGrant<Cooling>,
        req: &TeardownRequest,
    ) -> Result<TeardownOutcome, TeardownLeaseError> {
        self.finish_cooling(driver, cooling_grant, req, Instant::now())
    }

    /// `finish_cooling_teardown` for a request that was handed over at `started`.
    fn finish_cooling(
        &self,
        driver: &dyn WorldDriver,
        cooling_grant: LeaseGrant<Cooling>,
        req: &TeardownRequest,
        started: Instant,
    ) -> Result<TeardownOutcome, TeardownLeaseError> {
        if let Err(error) = self.verify_binding(driver, &req.selector) {
            return Err(TeardownLeaseError::RetainedCooling {
                grant: cooling_grant,
                error,
            });
        }
        if !req.require_confirmed_identity {
            return Err(TeardownLeaseError::RetainedCooling {
                grant: cooling_grant,
                error: DriverError {
                    code: DriverErrorCode::InvalidInput,
                    message: "leased teardown requires require_confirmed_identity == true".into(),
                    hint: Some(
                        "Enable require_confirmed_identity before completing cooling teardown."
                            .into(),
                    ),
                    ownership_unconfirmed: false,
                    source: None,
                },
            });
        }
        let (slot, revision) = {
            let guard = match self.lock_table() {
                Ok(g) => g,
                Err(error) => return Err(TeardownLeaseError::Uncertain(error)),
            };
            let snap = match guard.snapshot() {
                Ok(snap) => snap,
                Err(error) => return Err(TeardownLeaseError::Uncertain(map_lease_err(&error))),
            };
            let grant_matches_cooling = snap.slot == *cooling_grant.slot()
                && snap.generation == cooling_grant.generation()
                && matches!(&snap.state, SlotState::Cooling(owner) if owner == cooling_grant.owner());
            if !grant_matches_cooling {
                return Err(TeardownLeaseError::RetainedCooling {
                    grant: cooling_grant,
                    error: map_lease_err(&LeaseError::Fenced),
                });
            }
            (snap.slot.clone(), snap.revision)
        };
        // Waiting for the lease and writing its journal count against the time limit too.
        let outcome = match with_time_left(req, started).and_then(|req| driver.teardown(&req)) {
            Ok(outcome) => outcome,
            Err(error) if error.ownership_unconfirmed => {
                return Err(TeardownLeaseError::Uncertain(error));
            }
            Err(error) => {
                return Err(TeardownLeaseError::RetainedCooling {
                    grant: cooling_grant,
                    error,
                });
            }
        };
        if outcome.identity.as_ref() != Some(&self.binding.device) {
            return Err(TeardownLeaseError::Uncertain(DriverError {
                code: DriverErrorCode::IdentityMismatch,
                message: "teardown outcome identity does not match leased slot binding".into(),
                hint: Some(
                    "Do not credit a foreign device teardown to this slot; reopen via recover() and reconcile."
                        .into(),
                ),
                ownership_unconfirmed: true,
                source: None,
            }));
        }
        let evidence = Evidence {
            slot,
            revision,
            observation: outcome.observation,
        };
        let mut guard = match self.lock_table() {
            Ok(g) => g,
            Err(error) => return Err(TeardownLeaseError::Uncertain(error)),
        };
        match guard.finish_cool(cooling_grant, &evidence) {
            Ok(()) => Ok(outcome),
            Err(LeaseOpError::Retained { grant, error }) => {
                Err(TeardownLeaseError::RetainedCooling {
                    grant,
                    error: map_lease_err(&error),
                })
            }
            Err(LeaseOpError::Uncertain(error)) => {
                Err(TeardownLeaseError::Uncertain(map_lease_err(&error)))
            }
        }
    }

    /// Reopens the underlying journal through `LeaseFencingTable::open(slot, journal)`
    /// (`crates/simbox-kernel/src/lease.rs:200-221`), which records `Event::Crash` for any
    /// `SlotState::Leased` or `SlotState::Cooling` slot and transitions it to `SlotState::Recovering`
    /// so `reconcile_recovering` can confirm `Observation::AllEffectsCleared` and restore `Idle`.
    pub fn recover(self, slot: SafeSegment) -> DriverResult<Self> {
        let table = self.table.into_inner().map_err(|_| DriverError {
            code: DriverErrorCode::UnconfirmedEffect,
            message: "lease coordinator mutex poisoned during recovery".into(),
            hint: Some("Reopen the lease journal directly with LeaseFencingTable::open.".into()),
            ownership_unconfirmed: true,
            source: None,
        })?;
        let journal = table.into_journal();
        let reopened = LeaseFencingTable::open(slot, journal).map_err(|e| map_lease_err(&e))?;
        Ok(Self {
            binding: self.binding,
            table: Mutex::new(reopened),
        })
    }

    /// Reconciles `SlotState::Recovering` by verifying slot binding and pinning
    /// `(slot, revision)` before scanning.
    pub fn reconcile_recovering(
        &self,
        driver: &dyn WorldDriver,
        selector: &DeviceSelector,
        deadline: Instant,
    ) -> DriverResult<()> {
        self.verify_binding(driver, selector)?;
        let (slot, revision) = {
            let guard = self.lock_table()?;
            let snap = guard.snapshot().map_err(|e| map_lease_err(&e))?;
            (snap.slot.clone(), snap.revision)
        };
        let evidence = driver.observe_lease_state(selector, &slot, revision, deadline)?;
        if evidence.slot != slot || evidence.revision != revision {
            return Err(map_lease_err(&LeaseError::Unconfirmed));
        }
        let mut guard = self.lock_table()?;
        guard.reconcile(&evidence).map_err(|e| map_lease_err(&e))
    }

    fn lock_table(&self) -> DriverResult<std::sync::MutexGuard<'_, LeaseFencingTable<J>>> {
        self.table.lock().map_err(|_| DriverError {
            code: DriverErrorCode::LeaseFenced,
            message: "lease coordinator mutex poisoned".into(),
            hint: Some("Reopen the lease journal and reconcile before retrying.".into()),
            ownership_unconfirmed: true,
            source: None,
        })
    }
}

fn map_lease_err(err: &LeaseError) -> DriverError {
    let ownership_unconfirmed = matches!(err, LeaseError::Uncertain);
    DriverError {
        code: if ownership_unconfirmed {
            DriverErrorCode::UnconfirmedEffect
        } else {
            DriverErrorCode::LeaseFenced
        },
        message: err.to_string(),
        hint: Some("Reload the lease journal and reconcile slot state before retrying.".into()),
        ownership_unconfirmed,
        source: None,
    }
}
```

**Boot reservation.** For a new device without an `expected_identity`, the coordinator uses two phases.

1. Under the slot lock, `acquire_boot_reservation` durably reserves an idle slot for one owner keyed by `(node_id, backend, canonical pre-boot selector)` (Android AVD name in §4.1). Pin the slot and revision. Block competing reservations and acquisitions for that key or slot. The reservation authorizes only the matching typed boot request. The kernel issues no `LeaseGrant` yet.
2. On confirmed boot, require one complete `DeviceIdentity` matching the reserved driver and selector. Under the same lock, recheck owner, key, slot and revision, reject conflicting bindings and atomically replace the reservation with a `SlotBinding` and grant using fresh pinned `RunningAndUnfrozen` evidence. Preserve `ownership_confirmed = false` for `AlreadyRunning`. Never release the reservation between boot and binding.

On failure, cancellation or ambiguous binding, keep the reservation exclusive during cleanup. Before a grant exists, roll back only proven boot effects (such as the spawned process group), never dispatch teardown by name. Require fresh `AllEffectsCleared` evidence before reuse. Persist uncertain reservations across restart until reconciled. After grant issuance, use the normal release, cooling and teardown path below.

**Leased dispatch.** For already identified targets, `acquire_leased` requires the full binding. Every non-boot dispatch requires a bound `DeviceIdentity` and `verify_binding`. `DeviceIdentity::valid_for` checks backend-specific identity syntax. Stage 1 (`c9ae51e`) exposes the generic `run_leased` callback publicly. Integration must restrict it to the coordinator as shown above. Expose typed boot, install, capture and restore methods only. Each derives the selector from the exact immutable request it dispatches (for install, pass the same selector reference). Reject a foreign name, backend, node, canonical identity or active grant slot with `IdentityMismatch` before invoking the driver. A stale generation still returns `LeaseFenced`. Only a verified Android Quick Boot restore can update the bound transport (§4.1). Never accept an independent selector or caller closure. Teardown uses the grant transitions below.

**Android lease contention and reconciliation.** If another writer holds the local Android journal lock, return `LeaseBusy` (`lease_busy`, CLI exit 2) before dispatch. Both `ownership_unconfirmed` and `requires_reconciliation` are false for that caller. Retry once the writer finishes. After verifying the binding, reconciliation of an `Idle` or `Released` Android slot succeeds without changing the journal or probing the device. A `Recovering` slot still requires fresh evidence.

**Teardown recovery.** Retry `RetainedActive` with `cool_and_teardown`, `RetainedReleased` with `cool_released_and_teardown` and `RetainedCooling` with `finish_cooling_teardown`. Pass the returned grant back to the same coordinator. A recoverable teardown failure leaves the slot unavailable in `Cooling` until retry succeeds. On `Uncertain`, stop dispatching, reopen the same journal with `recover` and call `reconcile_recovering` with fresh evidence. A crashed cooling slot remains unavailable until `AllEffectsCleared` permits `Idle`. Recovery can run in process.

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

2. **Direct `SafeRelPath` preservation:** After mapping the enrolled root, stage directly only if the complete mapped path passes `SafeRelPath` and every remaining component satisfies `SafeSegment` (all ordinary SQLite `.db`/`.sqlite`/`-wal`/`-shm`, `.json`, `.plist`). This preserves direct inspectability by `simbox diff`, `simbox equiv`, `simbox verify`, and `CrashPlan` WAL-prefix generation, AND allows zero-copy APFS `fclonefileat` / Linux `FICLONE` cloning into `WorldStore`.
3. **Escaped paths.** For an otherwise valid file, if any component below the mapped root fails `SafeSegment` or the mapped path fails `SafeRelPath`, use `state/escaped/<sha256>.blob`. Hash the original UTF-8 container-relative path (including the root), and map the blob path back to that exact string in `driver_manifest.json` (`escaped_paths`). This covers `Documents/My Folder/file.db` even though `file.db` is safe. Reject traversal, absolute paths, backslashes, control characters, symlinks and special files before encoding. Validate and re-encode the original path on restore.
4. **Keychain exclusion:** `drivers/mod.rs` implements the exact `is_keychain_artifact()` filter from `src/simbox/fabric/protocol.py` (excluding `keychain`, `keychains`, `*.keychain`, `*.keychain-db`, `keychain*.db`, and their `-wal`/`-shm`/`-journal` sidecars) before staging so credentials never enter snapshots.
5. **Hard caps:** Maximum `4,096` files, `64 MiB` total container payload, `4 MiB` preferences plist/JSON cap (matching `MAX_SIMSTATE_FILES`, `MAX_SIMSTATE_DATA_BYTES`, `MAX_SIMSTATE_JSON_BYTES`).
6. **Tamper-evident manifest & `WorldStore::snap_with_metadata` string-map encoding:**
   `WorldStore::snap_with_metadata(&self, path, epoch_ms, metadata: BTreeMap<String, String>)` (`crates/simbox-world/src/world.rs:265-271`) accepts a flat `BTreeMap<String, String>` (capped at 1,024 entries / 1 MiB total key+value bytes). Drivers pass the following exact flat ASCII keys into `snap_with_metadata`, while writing the rich structured `DriverCaptureManifest` (including plist defaults, escaped path map, excluded paths, Quick Boot `qb_image_sha256` / `qb_payload_sha256`, and limitations) as `driver_manifest.json` inside the staged root so both are cryptographically bound into `simworld.v1`'s `manifest.json` digest:
   | `metadata` key (`BTreeMap<String, String>`) | Exact value encoding |
   | --- | --- |
   | `"simbox.driver.schema"` | `"simbox.driver-capture.v1"` |
   | `"simbox.driver.backend"` | `"android"` \| `"linux-x86sim"` \| `"mac-native"` |
   | `"simbox.driver.provenance"` | `"android-host"` \| `"linux-emulated"` \| `"apple-hardware"` |
   | `"simbox.driver.bundle_id"` | Validated bundle/package identifier |
   | `"simbox.driver.consistency"` | `"quiescent_app_container"` \| `"quiescent_device_snapshot"` |
   | `"simbox.driver.identity_kind"` | `"android"` \| `"x86sim"` \| `"core_simulator"` |
   | `"simbox.driver.manifest_path"` | `"driver_manifest.json"` |
   | `"simbox.driver.android.qb_tag"` *(Mode B only)* | Immutable Quick Boot tag (`SafeSegment`) |
   | `"simbox.driver.android.qb_image_sha256"` *(Mode B only)* | Lowercase 64-hex SHA-256 of AVD system-image fingerprint |
   | `"simbox.driver.android.qb_payload_sha256"` *(Mode B only)* | Lowercase 64-hex SHA-256 over canonical sorted digests of `snapshot.pb` + all RAM/disk checkpoint payload files |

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
2. **Policy tightening, denial & distinct missing-capability vs provenance refusal:** Operators may add extra steps to `PolicyConfig.require_apple_hardware_for` or forbid steps via `PolicyConfig.deny`. `DriverRegistry::route` validates 1:1 driver/report identity and rejects duplicate node IDs (`IdentityAmbiguous` / `IdentityMismatch`), retains the exact admitted candidate index via `std::ptr::eq`, and maps `route_step` failures distinctly:
   - `RouteError::Denied` -> `DriverErrorCode::PolicyDenied`.
   - `RouteError::Unavailable` with at least one ready node supporting `step` OR a Darwin `mac-native` host with `provenance_verified == false` on a restricted step -> `DriverErrorCode::ProvenanceRefused`.
   - `RouteError::Unavailable` with an empty registry or zero ready nodes supporting `step` (missing tools/runtimes/degraded host) -> `DriverErrorCode::MissingCapability` (never collapsed into `ProvenanceRefused`).
   - Direct driver invocation for an operation that driver structurally never implements -> `DriverErrorCode::CapabilityUnsupported`.
3. **Darwin genuine-hardware verification (`mac_native.rs`):** Mirrors `src/simbox/fabric/darwin_host.py` verbatim using `sysctl -n` (`LC_ALL=C`, 5s timeout, 256 KiB cap):
   - Non-Darwin OS: immediately returns `DriverReadiness::Unsupported`, `provenance = ExternalProvider`, `provenance_verified = false`, `ready = false`, **zero subprocesses**.
   - Missing `sysctl` or failure/truncation of any of `kern.hv_vmm_present`, `hw.model`, `machdep.cpu.brand_string`: fail closed (`ExternalProvider`, `provenance_verified = false`, `ready = false`).
   - Hypervisor/CPU denylist checked BEFORE accepting:
     - `common kvm`, `qemu`, `kvm`, `bochs`, `reims` -> `provenance = LinuxKvm`, `provenance_verified = false`, `ready = false`, `DriverErrorCode::ProvenanceRefused`.
     - `vmware`, `virtualbox`, `vbox`, `parallels`, `\bxen`, `hyper-v`, `hyperv`, `bhyve`, and non-Apple CPU vendors (`amd`, `ryzen`, `epyc`, `athlon`, `threadripper`, `cyrix`, `\bvia\b`, `centaur`, `hygon`, `zhaoxin`, `virtual cpu`) -> `provenance = ExternalProvider`, `provenance_verified = false`, `ready = false`, `DriverErrorCode::ProvenanceRefused`.
   - `kern.hv_vmm_present == "0"` (bare metal):
     - `hw.model` MUST match `^(?:Mac(?:Book(?:Air|Pro)?|mini|Pro|Studio)?|iMac(?:Pro)?|Xserve)(?:[0-9]+,[0-9]+)?$`.
     - `arm64`/`aarch64` requires `"apple"` in `cpu_brand` (and not `"intel"`).
     - `x86_64` requires `"intel"` in `cpu_brand` (and not `"apple"`).
   - `kern.hv_vmm_present == "1"` (virtualized):
     - Accepted ONLY if `hw.model` matches `^VirtualMac(?:[0-9]+,[0-9]+)?$`, arch is `arm64`/`aarch64`, and `"apple"` (not `"intel"`) is in `cpu_brand` (verified Apple Virtualization.framework VM).
   - Any other combination fails closed (`ExternalProvider`, `provenance_verified = false`, `ready = false`, `supported_steps = []`). Because `route_step` also checks `node.provenance == node.backend.provenance()`, a spoofed or non-genuine `MacNative` node is **double-fenced** at both driver probe and kernel routing.
4. **Two distinct receipt contracts (never conflate):**
   - **`simbox_verify::oracle::VerificationReceipt`** (`crates/simbox-verify/src/oracle.rs:16-26, 192-201`): evaluates a pinned `.simspec` against a snapshot or local command run and keeps its existing `evidence_tier: &'static str` strictly as `"snapshot"` or `"local_command"`.
   - **`simbox_kernel::receipt::VerificationReceipt`** (`crates/simbox-kernel/src/receipt.rs:10-17`): separate tamper-evident attestation envelope carrying `evidence_tier: simbox_kernel::EvidenceTier` (`LiveHardware` ONLY for real host driver runs, `SyntheticMock` for fake-binary/mock tests, `DeterministicSim` for Turmoil/Tier 0 runs, `FormalProof` for bounded proofs) and verified via `pin()` / `verify(trusted_pin, required)`. Stage 3 emits the `oracle::VerificationReceipt` alongside the separate kernel evidence pin without overloading either schema. Never upgrade mock or skipped-hardware runs to `LiveHardware`.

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
- **Lazy discovery:** Inspect `ANDROID_HOME`, `ANDROID_SDK_ROOT`, and `PATH` for `adb` and `emulator` (optional `avdmanager`). Missing `adb` or `emulator` -> `DriverReadiness::Unsupported`, `node.ready = false`, `DriverErrorCode::MissingTool` on mutating calls. The exception is an emulator that is already running: `adb` alone is enough to use it, so without `emulator`, acceleration or AVD boot files the node is `Degraded` and `ready` for `Verify` only. That covers playback, capture, restore and teardown. Starting an emulator still needs everything.
- **Local `adb` server only:** The console is always reached on this computer, so refuse with `CapabilityUnsupported` when `ADB_SERVER_SOCKET` or `ANDROID_ADB_SERVER_ADDRESS` names another one. `probe()` then reports `ready = false` with the reason.
- **Recovery:** `reconcile` needs only `adb`, even when no emulator runs. An emulator counts as gone only when `adb devices -l` does not list it, nothing listed is unresolved and `127.0.0.1:<port>` refuses a connection. Otherwise report `Observation::Unknown`.
- **CPU acceleration & GPU fallback:**
  - Linux: check `/dev/kvm` read/write accessibility and `emulator -accel-check`.
  - macOS: check Hypervisor.framework via `emulator -accel-check`.
  - GPU: probe host Vulkan/GPU; when unavailable (CI/headless), automatically select `-gpu swiftshader_indirect` and add labels `["cpu-only", "swiftshader"]`.
- **Inventory validation:** Run `emulator -list-avds` and scan `system-images/` (bounded scan limit, ABI compatibility check against host arch). Reject AVDs missing verified boot files or targeting incompatible ABIs from `supported_runtimes`.

#### Boot, Quick Boot & APK Verification
- **Emulator inventory.** Query each online emulator with `adb -s <serial> emu avd name`. ADB ignores `-t` for console commands and cannot select among multiple emulators without a serial. After the name queries, run `adb devices -l` again. Return `IdentityMismatch` if any resolved serial went offline, disappeared or changed transport ID. If a missing console token prevents a name lookup, retain that serial as unresolved with state `console_auth_required`. Continue verifying other serials. When the caller selects the affected serial, report `MissingCapability` and identify `.emulator_console_auth_token` before comparing the placeholder AVD name.
- **Pre-boot attachment snapshot:** Before spawning `emulator`, run `adb devices -l` and record all pre-existing unresolved `emulator-<port>` serials along with their `transport_id`. If an AVD already matches a healthy running serial (`adb -s <serial> emu avd name` == `avd_name`), confirm `getprop sys.boot_completed == 1` and return `AlreadyRunning` with `ownership_confirmed = false` (caller did not start it, so teardown will not kill a pre-existing operator emulator unless explicitly targeted).
- **Headless launch:** Select an unused even console port `<port>` (`5554..=5680`, with `<port>` and `<port+1>` free and absent from the pre-boot snapshot) and spawn `emulator -avd <name> -port <port> -no-window -no-audio -no-boot-anim -gpu <mode>` (append `-no-snapshot-load` when `quick_boot == false`) in its own process group (`process_group(0)`) with private `0o600` log file under `SIMBOX_HOME/android/logs/<name>.log`.
- **Process ownership.** Android uses `spawn_emulator_detached` returning `Child` with null stdin and private log output. Inject the emulator executable for hermetic tests. Keep the handle while polling ADB via `ToolRunner`, check `try_wait` for early exit and terminate and reap only the newly spawned group on boot failure. On success leave the emulator running under the bound identity. A completed `CommandOutput` cannot represent this lifecycle.
- **Boot readiness & process-to-transport binding:** Poll strictly for the reserved serial `emulator-<port>` (rejecting any other newly attached serial even if its AVD name matches) and require positive evidence that the selected transport belongs to the spawned emulator process: confirm `child.try_wait() == Ok(None)`, verify that the listening console socket on `127.0.0.1:<port>` is owned by a live PID in the spawned child's process group (via `/proc/<pid>/fd` + `/proc/net/tcp` on Linux or `lsof`/process-socket ownership on macOS, or an explicit injected binding check in hermetic tests), confirm `emu avd name` == `avd_name` on that console, and confirm `adb -s emulator-<port> shell getprop sys.boot_completed` returns `1` while the same `(serial, transport_id)` remains bound. If the spawned child exits or process-to-transport binding evidence is unavailable or belongs to a different process group, fail closed (terminate and reap only the spawned child's process group and do **not** bind the §2.3 AVD reservation). Return `DeviceIdentity::Android { avd_name, serial, transport_id }` only after that bound readiness check succeeds.
- **APK installation:** Validate regular non-symlink `.apk`, parse binary `AndroidManifest.xml` AXML in-memory (bounded 8 MiB ZIP dir, 4 MiB XML, 200× ratio cap) to verify package ID against `expected_bundle_id` before executing `adb -s <serial> install -r <abs_apk_path>` (never pass `--` before `<abs_apk_path>`, because `adb` forwards `--` to `pm` before `-S`). Fail if stdout/stderr lacks `Success` or contains `Failure [`.

#### State Capture, Restore & Explicit Limits
- **Honest Android state limit:** Stock/Google Play Android emulators do **not** allow unprivileged host-filesystem access to `/data/data/<pkg>`, nor do they permit `run-as` on non-debuggable (`android:debuggable="false"`) APKs. The driver MUST NEVER silently fall back to an empty capture or claim cross-platform `.simstate` parity for non-debuggable apps.
- **Mode A — Debuggable app-container capture (default when `device_snapshot_tag` is `None`):**
  1. Quiesce the app via `adb -s <serial> shell am force-stop <pkg>` (ensures SQLite WAL handles close cleanly inside the app process).
  2. Probe `adb -s <serial> shell run-as <pkg> id`. If `run-as` fails ("Package '...' is not debuggable" or permission denied), fail closed with `DriverErrorCode::CapabilityUnsupported` and hint: *"Rebuild with debuggable=true or use device_snapshot_tag for AVD Quick Boot snapshots."*
  3. Under `run-as <pkg>`, probe `databases`, `shared_prefs` and `files` separately. Skip only confirmed missing roots. Reject links, non-directories, access errors and inconclusive probes. Append only existing roots as literal arguments to `adb -s <serial> exec-out run-as <pkg> tar -cf -`. If all three are confirmed absent, stage an empty container without invoking tar. Reject failed or truncated streams and validate every entry against §2.4, including link and special-file exclusions. Publish the staged tree with `WorldStore::snap_with_metadata` and `quiescent_app_container` consistency.
  4. **Restore into app-owned staging with per-root rollback.**
     - **Encoded archive budget.** Set capture `max_stdout_bytes`, the restore encoder limit and restore `max_stdin_bytes` to the same `TAR_STREAM_LIMIT` of **96 MiB (100,663,296 bytes)**. Keep the §2.4 limit of 64 MiB of file contents across 4,096 files, with up to 32 MiB for tar headers, PAX records, padding and end-of-archive blocks. Check growth before allocation and reject restore overflow before spawn.
     - Emit three root directory headers (mode `0700`, including omitted roots), one entry per file and two final zero blocks. Let extraction create intermediate directories under the private stage. For paths shorter than 4,096 bytes, each file needs at most 512 bytes for its header, 511 bytes of padding and one PAX path record (512-byte header plus at most 4,608 padded bytes). Thus framing fits in `4096 × (512 + 511 + 512 + 4608) + 5 × 512` bytes, below 32 MiB even for long paths.
     - Validate `pkg` strictly against `^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$` (zero untrusted shell interpolation; never write a shell-owned `0600` file under `/data/local/tmp`, which the app UID running under `run-as` cannot read).
     - Run `adb -s <serial> shell am force-stop <pkg>`.
     - Create two private app-owned sibling directories inside the app's own data directory via fixed argv:
       - `["adb", "-s", serial, "shell", "run-as", pkg, "mkdir", "-m", "0700", ".simbox-stage-<hex>"]`
       - `["adb", "-s", serial, "shell", "run-as", pkg, "mkdir", "-m", "0700", ".simbox-bak-<hex>"]`
     - Stream the verified tar archive (containing ONLY the enrolled roots `databases/`, `shared_prefs/`, `files/`, plus empty `0700` dirs for any enrolled root omitted by the snapshot) directly over `CommandSpec.stdin` (bounded by `max_stdin_bytes = 96 * 1024 * 1024`) via `["adb", "-s", serial, "exec-in", "run-as", pkg, "tar", "-xf", "-", "-C", ".simbox-stage-<hex>"]` (or `shell -T` with raw binary stdin when `exec-in` is unavailable; never allocate a PTY).
     - **Verify integrity inside app-owned staging before touching live roots:** Run `run-as <pkg> sha256sum` over every staged file (and verify the exact file list matches the `WorldStore` snapshot manifest with zero unexpected entries). Abort and remove `.simbox-stage-<hex>` / `.simbox-bak-<hex>` on any mismatch.
     - **Pre-dispatch intent & guest-state-reconciled rollback (handles ADB timeout/lost reply after `mv`):**
       1. Probe initial presence `initial_exists[r]` for every enrolled root `r` in `["databases", "shared_prefs", "files"]` (`run-as <pkg> test -e r`), and maintain an ordered per-root intent list `dispatched_roots: Vec<&str>` recorded **BEFORE** issuing any `mv`.
       2. For each enrolled root `r`:
          - **Record intent BEFORE dispatch:** Push `r` onto `dispatched_roots` *before* sending either `mv` over ADB.
          - **Step A (Backup):** If `initial_exists[r]`, move live `r` via same-filesystem `run-as <pkg> mv r .simbox-bak-<hex>/r` (clears any stale `app.db-wal`, `app.db-shm`, or extra files not in the snapshot).
          - **Step B (Install):** Move `.simbox-stage-<hex>/r` into live `r` (`run-as <pkg> mv .simbox-stage-<hex>/r r`).
       3. **Reconciled rollback on ANY error or ADB timeout/dropped reply** (including when the guest completed `mv r .simbox-bak-<hex>/r` right before ADB timed out and never returned exit status):
          - Never rely solely on in-memory completion flags. Start with the current root even if only its backup move ran. For every root `r` in `dispatched_roots` (reverse order), actively probe the actual guest filesystem across the triad `{live = r, backup = .simbox-bak-<hex>/r, staging = .simbox-stage-<hex>/r}` via `run-as <pkg> test -e`:
            - **`live` absent, `backup` present** (e.g., Step A completed on guest before ADB timed out, or Step B failed): move `backup -> live` (`run-as <pkg> mv .simbox-bak-<hex>/r r`).
            - **`live` present, `backup` present, `staging` absent** (Step B installed staged `r`, original bytes are intact in `backup`): remove `live` (`run-as <pkg> rm -rf r`) and move `backup -> live` (`run-as <pkg> mv .simbox-bak-<hex>/r r`).
            - **`initial_exists[r] == false`, `live` present, `backup` absent, `staging` absent** (initially-absent root was installed): remove `live` (`run-as <pkg> rm -rf r`) to return to absent.
            - **`initial_exists[r] == true`, `live` present, `backup` absent, `staging` present** (Step A never occurred on guest; `live` still holds original bytes): no move needed.
            - If the root was absent initially, both live and backup are absent and staging is present, leave it absent.
            - **Ambiguous or inaccessible triad (fail closed — NEVER guess or delete):** If probing `{live, backup, staging}` fails/times out OR the observed triad cannot unambiguously prove where the original bytes live (e.g., `initial_exists[r] == true` with both `live` and `backup` absent, or all three `{live, backup, staging}` present simultaneously), **preserve all three paths intact** (do NOT delete `live`, `.simbox-bak-<hex>`, or `.simbox-stage-<hex>`) and return `DriverErrorCode::UnconfirmedEffect` with `ownership_unconfirmed = true`.
          - Only if rollback succeeds cleanly across every dispatched root, remove `.simbox-bak-<hex>` and `.simbox-stage-<hex>`.
       4. Only after all three enrolled roots commit cleanly, remove `.simbox-bak-<hex>` and `.simbox-stage-<hex>`.
- **Implementation gap.** Android `a36090f` still names all three capture roots, emits nested directory headers and applies the payload cap to the encoded restore archive. Update the encoder, preflight and both stdin paths together before integration.
- **Mode B — AVD Quick Boot snapshot (`device_snapshot_tag: Some(tag)` — end-to-end payload-verified checkpoint binding):**
  1. **Bind the console before listing or saving.** Validate `tag` as a `SafeSegment`. On capture, reject all-digit tags with `InvalidInput` before opening the console. QEMU can resolve a numeric tag to another checkpoint’s internal ID before matching names, and the console may hide those IDs. Hold the exclusive advisory lock at `SIMBOX_HOME/android/locks/<avd>.lock` across verification and save or load. Connect to the console for the selected serial, authenticate if required, verify `avd name` and recheck the original serial and transport in `adb devices -l`. Use this same socket for all console commands during the operation. Require a bare `OK` to finish each successful reply. An informational `OK:` line can precede it. Only teardown's `kill` command can terminate on `OK: killing emulator`.
  2. **Capture an immutable tag.** Send `avd snapshot list` on the bound console. Reject any tag already listed or present on disk with `InvalidInput` before stopping the app. Run `adb -t <transport_id> shell am force-stop <pkg>`, recheck the transport and reserve the tag by atomically publishing an open, private directory without overwriting an existing entry. Keep its descriptor through publication of the world manifest. Send `avd snapshot save <tag>` on the same socket. ADB's `emu` command can ignore the transport selector. Never use it for snapshot operations. Abort before pausing on save failure. A lost save acknowledgement requires reconciliation.
     - **Rollback.** On failure, verify the snapshot root and reserved tag still refer to the held directories. If either has disappeared or changed, preserve any replacement, skip deletion and require reconciliation. Remove an unused reservation locally. For an acknowledged or partial save, request `avd snapshot delete <tag>` on the original console and remove any remaining files only from the verified reservation. An explicit refusal permits lease release only when cleanup is confirmed.
  3. **Pause during capture and restore hashing.** After save on capture or before recomputing the pin on restore, require `OK` from `avd stop` before hashing. A setup failure or explicit stop refusal leaves the lease releasable. An uncertain stop requires reconciliation. After a confirmed stop, always send `avd start` on the same socket, even if hashing failed or timed out. Give resume its own budget of up to 15 seconds. If resume fails, report ownership as unconfirmed and preserve any pin error.
  4. **Image and payload integrity.** Under the exclusive AVD lock, walk `~/.android/avd/<avd>.avd/snapshots/<tag>/` with `O_NOFOLLOW`. Reject symlinks and special files.
     - Compute the AVD system-image fingerprint (`qb_image_sha256`).
     - Hash **every** checkpoint payload file in the snapshot directory (`snapshot.pb`, `ram.bin`, `ram.bin.dirty`, `textures.bin`, and every QCOW2/disk state overlay referenced by the AVD snapshot) into a canonical sorted payload manifest digest (`qb_payload_sha256`).
     - For paired disks beside `config.ini`, match each `snapshot.pb` path lexically to a verified local image. Each overlay must name its paired backing file and declare its format exactly once in header extension `0xe2792aca`. Accept `raw` or, only for a standalone `userdata-qemu.img` with no further backing file or snapshots, `qcow2`. Reject missing, duplicate and unsupported formats.
     - Hash the entire backing file under `avd/<name>` before hashing the named internal snapshot under `avd/<name>.qcow2`. Bind the saved L1 table offset, L1 and L2 mappings, and referenced data clusters. Exclude active mappings, snapshot directory placement and the L2 `COPIED` bit that QEMU recalculates from refcounts.
     - Recheck that both files retain their device and inode and have exactly one link. The backing length and modification time must stay fixed. Each overlay gets up to three attempts to complete one hash with unchanged length and modification time. Matching digests alone cannot establish stability. Then recheck all pairs across all generations in one pass. If any overlay changed, rehash each changed overlay, require its saved snapshot digest to match the pin and restart the full metadata check. Allow up to three such rehash rounds within the original deadline. Reject the checkpoint unless one full check finishes without a change.
     - **Parent chains.** Field 13 of `snapshot.pb` identifies the previously loaded snapshot. An absent or empty field ends the chain. Accept at most 16 tags including the requested tag. Each parent must be a nonnumeric `SafeSegment` in this AVD's snapshot directory. Reject duplicate parent fields, cycles, missing generations and deeper chains. Verify every generation at capture and again before restore under the same deadline and aggregate file limit.
     - **Manifest ownership.** Reserve the requested tag's top-level `parents` namespace for the driver. Bind each ancestor's payload files and internal disk mappings under `parents/<tag>/`. Hash the shared SDK and backing files once. Moving an ancestor's payload into the requested tag must invalidate the checkpoint.
     - **Integrity requirements.** Each generation must contain local RAM and either raw disks within its tag or verified local disk pairs with matching internal snapshots. Refuse external backing chains, compressed overlay clusters and layouts whose payload integrity cannot be verified under exclusive ownership. Return `CapabilityUnsupported` on capture and `InvalidArtifact` on restore.
     - Record `(qb_tag, qb_image_sha256, qb_payload_sha256)` plus the per-file payload table in `driver_manifest.json` AND `WorldStore::snap_with_metadata`, with explicit limitation: *"AVD Quick Boot snapshots are host/ABI/image-bound and non-portable."*
  5. **Verified restore under exclusive ownership.** Hold the exclusive AVD checkpoint lock through boot confirmation. After resume, compare the recomputed image fingerprint, aggregate payload digest and per-file table with the captured pin. Any mismatch, including modified RAM or disk bytes with unchanged `snapshot.pb`, returns `InvalidArtifact` before load and permits lease release.
  6. **Transport continuity.** Send `avd snapshot load <tag>` on the same verified socket only after resume and successful verification. A guest restart can rotate the ADB transport. Wait for the same serial in state `device`, confirm the AVD name on the still-open socket, and query `sys.boot_completed` via the current transport. Require `1` and recheck inventory and console identity before returning. Any load or boot verification failure after dispatch leaves ownership unconfirmed. To refresh the transport, `restore_leased` requires the same AVD and serial plus live console verification for the exact tag in the snapshot metadata. The driver supplies this evidence only for the current call and omits it from serialized outcomes. Use the returned identity's selector with the same grant for subsequent operations.

#### Teardown & Identity-Safe Cleanup
1. Resolve live `adb devices -l` -> `(serial, transport_id)`.
2. If `expected_identity` is supplied and the matched running serial (or `transport_id`) does not match, **refuse** with `DriverErrorCode::IdentityMismatch` and `Observation::Unknown` (never kill a replacement emulator).
3. If unresolved `emulator-*` entries exist and `avd_name` is absent from resolved entries, return `DriverErrorCode::UnconfirmedEffect` with `Observation::Unknown` (cannot confirm stopped).
4. **Bind shutdown to the live transport.** Require console shutdown to be enabled and a confirmed, nonempty expected transport ID. Otherwise return `UnconfirmedEffect` with ownership unconfirmed. Open `127.0.0.1:<port>` from the verified serial, authenticate if required and verify `avd name`. Keep that socket open while refreshing `adb devices -l` immediately before `kill`. Require the original serial in state `device` with the same transport ID, even for an identical AVD name. On mismatch return `IdentityMismatch`. On failed verification send nothing destructive. Send `kill` only on that same socket, never reconnect or fall back to `adb emu kill`.
5. Poll `adb devices -l` until `(serial, transport_id)` disappears within `timeout`; only then return `LifecycleTransition::Stopped` and `Observation::AllEffectsCleared`.
6. On interrupted boot (timeout or signal), terminate the spawned process group (`SIGTERM`, 2s grace, then `SIGKILL`) and reap. If termination fails or serial ownership is uncertain, mark `ownership_unconfirmed = true` and `Observation::Unknown`.

**Motion playback.** `play` holds one verified console socket for the whole recording. Read each sensor with `sensor get` before the first `sensor set`, and send nothing if either read is refused. Send readings on the recorded clock, a late one at once. At the end, after a refused reading and after cancellation, put back the earlier value of each sensor that was moved. A lost reply requires reconciliation, and nothing more is sent on that socket. The console cannot clear an override, so the sensors stay fixed until the virtual phone is moved, even across Quick Boot.

x86Sim takes the whole recording at once through `x86sim motion play`, and apps follow it on their own clock. Put both sensors in one table by filling gaps on the straight lines x86Sim itself draws, and refuse a recording that lacks one of them. Hold each end for longer than the 100 ms in which apps notice a change. Require motion in the `sim.env` of the current start, because x86Sim accepts recordings without it and nothing arrives. Refuse to replace another recording. x86Sim has no "change it only if it is still this", so a movement that someone sets between the last look and x86Sim's own write is lost, both at the handover and at the clean-up. Refuse a phone that is paused at the start or the end. A pause that ends before the recording does is not noticed.

  Add one row at a random moment inside the first hold. It changes nothing an app sees, and x86Sim keeps times and both sensors exactly, so its `.bin` file shows whether the recording is this one and whole. Check that right after the handover and again at the end. Afterwards restore a position set earlier, or clear the state if there was none, after an error and cancellation too. Do so only while the state names this recording and the path still leads to the opened folder with the same UUID. x86Sim takes a path, so a folder swapped between that check and the command is not noticed. `motion set` turns the sensors on for the next start. If the owner has turned them off meanwhile, only clear the recording and report the lost position. After a failed cleanup, read the state before saying what the phone holds. An unreadable state keeps the doubt of the earlier error. Written from x86Sim 0.18.0's published source. A made-up tilt was played on a real iPhone 18 Pro simulator (iOS 27.2, x86Sim 0.18.0): an app read the accelerometer as sent, but the raw gyroscope as π/180 of what was sent. Simbox sends radians per second, the unit x86Sim documents, and does not scale it, because `CMDeviceMotion` has not been checked. When a recording turns, `PlayOutcome.warning` says this, and text output repeats it. If it was played but the cleanup failed, the error says it.

---

### 4.2 `linux-x86sim` (`crates/simbox-world/src/drivers/x86sim.rs`)

#### Host & Tool Probing
- **Platforms:** `linux` + `x86_64` ONLY. Any other OS or architecture (including `aarch64` Linux and macOS) returns `DriverReadiness::Unsupported`, `node.ready = false`, **zero subprocesses**.
- **Lazy discovery:** Locate `x86sim` without auto-downloading anything: `SIMBOX_HOME/bin/x86sim`, `SIMBOX_HOME/x86sim/x86sim`, `PATH`, then `engine/x86sim/current/` in the folder where `simbox setup` installs it: `SIMBOX_HOME`, else `$XDG_DATA_HOME/simbox`, else `~/.local/share/simbox`. Start an `.AppImage`, or a link to one, with `x86sim` as its first argument. If it ends with 127 and one of the AppImage runtime's own "no FUSE" lines, x86Sim has not started, so run it once more with `APPIMAGE_EXTRACT_AND_RUN=1`, and put the same setting in any x86Sim command suggested to the user. The line can be on standard output or standard error, depending on the runtime. Never repeat any other failure. Missing binary -> `DriverReadiness::Offline`, `DriverErrorCode::MissingTool`.
- **Readiness & runtime inventory:** Probe `x86sim` readiness (`no_aot`), check `missing_assets` and `boot_blockers`, parse `runtimes --json` for `downloaded == true` runtimes, and probe Vulkan GPU vs CPU `lavapipe` rendering (`gpu_available = false`, label `"cpu-only"` when only `lavapipe` is usable). `node.ready == true` ONLY when x86Sim is ready, no asset is missing, Darling did not fail AND at least one runtime is downloaded. `boot_blockers`, such as too little free memory, say only that another phone cannot start: the driver is then `Degraded` and supports `Verify` alone, so a phone that already runs can still be used. What a successful `x86sim check` and the runtime list report against use goes into `warnings`, and the routing error repeats them when `linux-x86sim` is the only candidate.

#### Finding & Identifying Phones
The layout below comes from x86Sim's public v0.18.0 source. On a real x86Sim 0.18.0 simulator (a "phone" below), listing, `play`, and the refusals of capture and teardown have been tried. Nothing else has.

- `<x86sim_data_dir>` is `X86SIM_DATA_DIR` if set (Simbox's older name), then `X86SIM_DATA`, then `$XDG_DATA_HOME/x86sim`, then `~/.local/share/x86sim`. Every x86Sim command gets it as `X86SIM_DATA`, the name that the AppImage reads. A path that is not UTF-8 returns `InvalidInput`. x86Sim run from its own source checkout ignores `X86SIM_DATA`. It keeps phones in `X86SIM_ROOT` if that is set, else in the checkout, so set `X86SIM_DATA_DIR` to that folder.
- x86Sim keeps each phone in `<x86sim_data_dir>/var/device-a64` or `var/device-a64-<slug>`. `x86sim device list --json` gives that folder as `path` but gives no UUID.
- **UUID:** Read `SIMULATOR_UDID` from the folder's `sim.env`. It must be one valid UUID with no quotes or spaces, even when the list also gives one. Two different UUIDs, in `sim.env` or in the list, return `IdentityAmbiguous`.
- **Folder:** Accept only a real folder directly under `var/` whose name matches the row's `id`. Refuse links at every level. A missing, linked or unreadable `sim.env`, or one that is not UTF-8 text, returns `IdentityMismatch`.
- Leave a phone that fails these checks out of `list_devices`. A direct request for it returns the reason.
- When the display name is not a valid `SafeSegment` (for example, it contains a space), use the folder name as `device_name`.
- Pass the folder path, never the display name, to `start`, `stop`, `install`, `gpu set` and `device delete`. Read the list again after `device create`.
- x86Sim derives the UUID from the folder path. A phone that is deleted and created again under the same name has the same identity, so this driver cannot tell the two apart. A saved identity from the old phone also matches the new one.
- **Paused by x86Sim:** x86Sim's own pause leaves `state` at `running` and adds `"paused": true`. It means that x86Sim froze its own `x86sim-<pid>.scope`, which Simbox never does. Treat the phone as frozen by someone else, even when a Simbox freeze record exists: refuse every action, keep the record and report `Unknown`.
- **Pairs:** Read them from `var/device_pairs.json`. x86Sim starts and stops both halves of an active pair unless it says `"together": false`, so refuse to start or stop either one with `CapabilityUnsupported`. Deleting one half of any pair also changes the other, so always refuse that. Refuse all three when the file is damaged. A missing file means no pairs.

#### Rootless Darling, Cgroup v2 Freeze/Thaw & UUID Binding
- **Lock ordering invariant (strict):** Whenever both locks are needed, acquire the **lease/pool lock first** and the **freeze-journal lock second** (never reversed; matches `ARCHITECTURE.md`).
- **Rootless freeze strategy (synchronous completion barrier):**
  1. **Delegated user cgroup v2 (preferred, zero root):** Open `<user_cgroup>/simbox-x86sim-<uuid>` with `O_DIRECTORY | O_NOFOLLOW` (pinning the cgroup inode). Verify `cgroup.procs` contains the expected bound simulator PID(s) (each checked against `(pid, starttime_ticks)` and UUID/device-dir metadata). Refuse a group that is already frozen or being frozen (`cgroup.freeze` must hold `0` and `cgroup.events` must say `frozen 0`), before the record is written and again right before the freeze. If the group is refused, or the freeze is not written, write nothing to it: only a freeze made by this call is undone. Another program that freezes the group between that last check and the write is not noticed. Write `"1\n"` to `cgroup.freeze` — note that Linux cgroup v2 freezing is **asynchronous**. Poll `cgroup.events` on the exact pinned directory descriptor (bounded by `req.quiesce_timeout`, 10 ms backoff) until an exact line `frozen 1` is observed, then re-verify `cgroup.procs` membership (confirming no tracked simulator process escaped). On thaw, write `"0\n"` and wait for `frozen 0`.
  2. **`pidfd` + `(pid, starttime_ticks)` `SIGSTOP` / `SIGCONT` fallback (when delegated cgroup v2 is unavailable):** Discover and pin every PID in the bound simulator process tree via `(pid, starttime_ticks)` + UUID/device-dir metadata; send `SIGSTOP` to each pinned PID. Poll `/proc/<pid>/stat` (re-verifying `starttime_ticks` unchanged so PID reuse can never match an unrelated process) until EVERY bound PID reports stopped state `'T'` or `'t'`, and re-scan children until fixed point within `req.quiesce_timeout`.
  3. **Whole phone or nothing:** A real phone also runs Darling loaders, a `darlingserver` and host helpers that this driver cannot prove are its own. Look for them by UUID, phone folder, state folder (`var/run-a64…`), socket folder (`x86sim-st-<hash>`), Darling prefix (its whole path, not only the folder's name) and x86Sim's `x86sim-<pid>.scope`, before and after the pause. Resolve a relative folder against the process's working directory. A value of `X86SIM_DEVICE` that is no folder there is a phone's name, and is looked up as x86Sim does: by folder, then display name, then the end of the folder's name. No match, or more than one, counts as another phone. Also look in the default phone's state folder, socket folder and prefix when `var/run-a64/device` names this phone. If any is found, undo a pause made by this call and return `CapabilityUnsupported`. Freeze, capture and teardown of a running real phone are therefore expected to refuse. Such a process also blocks `AllEffectsCleared`. A process whose environment cannot be read, outside a known scope, is not detected.
     The prefix is in x86Sim's scratch folder: `X86SIM_SCRATCH`, else `~/scratch/x86sim` for a checkout, or `X86SIM_CACHE` and `$XDG_CACHE_HOME/x86sim` for an AppImage. If x86Sim's settings file (`X86SIM_CONFIG` or `x86sim.env`) mentions `X86SIM_SCRATCH` or cannot be read, any prefix with the right folder name counts. Limits: Simbox reads these variables from its own environment, not from the shell that started x86Sim. A phone started by hand with its own `A64_DPREFIX` is not found by its prefix. Two x86Sim folders that share a scratch folder also share prefixes.
  4. **Fail-closed timeout & rollback:** If `frozen 1` (cgroup v2) or all-PIDs-stopped (`SIGSTOP` fallback) is NOT confirmed before `req.quiesce_timeout`, roll back any pause initiated by this call (`cgroup.freeze = 0` or `SIGCONT`) and refuse the operation with `DriverErrorCode::QuiescenceFailed` (reporting `ConsistencyBoundary::UnquiescedRefused`).
- **Freeze & thaw intent journal:** Persist atomic `0o600` freeze records and `.thawing`/`.thawed` write-ahead intents under `SIMBOX_HOME/x86sim/freeze/` (locked with `flock`).
  - Before booting or thawing, check live inventory and freeze records under lock.
  - Refuse non-exclusive fallback start if a conflicting freeze record or refusal guard exists for a different UUID (`DriverErrorCode::IdentityMismatch`).
  - Record canonical `DeviceIdentity::X86Sim { device_name, uuid, device_dir }` where `device_dir` is canonicalized and verified to reside directly inside `<x86sim_data_dir>/var`.

#### State Capture & Restore
**Not supported on real phones yet.** They keep app data under `data/Containers` and have no `app-state` folder. Capture and restore return `CapabilityUnsupported` when `app-state` is missing, before any app data is changed. x86Sim itself can write a `.home-reached` file in a phone's folder when Simbox asks it for its phones. The steps below have run only against test folders that contain `app-state`.

1. **Path containment:** Walk `<device_dir>/app-state/<bundle_id>` component-by-component with `O_NOFOLLOW | O_DIRECTORY`, rejecting symlinks, non-directories, or escapes outside `x86sim_data_dir`.
2. **Quiescence held through staging:** Before reading any container file, either execute the synchronous freeze barrier above (confirming `frozen 1` + `cgroup.procs` membership, or all bound PIDs in `'T'`/`'t'` state) or verify the device is stopped. **Hold the confirmed pause continuously across the entire container scan, plist parse, sibling staging, and `WorldStore::snap_with_metadata()` source recheck.** Only thaw in a drop guard AFTER `WorldStore` commits or errors (leaving already-frozen devices frozen). If quiescence times out or membership diverges, refuse capture with `DriverErrorCode::QuiescenceFailed` (`ConsistencyBoundary::UnquiescedRefused`) — never copy live mutating SQLite WAL files.
3. **Preferences & files:**
   - Scan `Library/Preferences` case-insensitively for `<bundle_id>.plist`; fail closed on case-colliding duplicates (`DriverErrorCode::ContainerViolation`). Encode representable `UserDefaults` in `driver_manifest.json`, keeping an empty dictionary distinct from an absent plist. Preserve the original file when a nested dictionary has a `$serde_json::private::Number` key because the CLI can decode it as a number.
   - Use UTF-8 XML 1.0 without a byte order mark. The XML declaration, Apple plist DOCTYPE and ordinary comments are supported. External entities are never loaded. Use escaped text for keys and scalar values. Older readers cannot capture CDATA, text split by comments or processing instructions, or a DOCTYPE system identifier containing `>`. Capture rejects these forms before publishing a snapshot.
   - Stage allowlisted subdirs (`Documents`, `Library/Application Support`, `Library/Preferences`) excluding Keychain artifacts through the §2.4 codec into a private sibling staging directory and commit into `WorldStore::snap_with_metadata()` using the §2.4 string-map keys (using `FICLONE` on btrfs/XFS or `CopyMode::ForceCopy` / copy fallback, surfacing observed `CopyStats` / `CopyStrategy` on `CaptureOutcome`).
   - The Keychain filter can also match a preferences filename such as `com.keychain.demo.plist`. If it does, capture requires decoded defaults with no carriage returns. Otherwise it refuses before publishing because restore would need the excluded file. An absent plist remains valid.
4. **Restore:**
   - Validate `WorldStore::image(snapshot_digest)` and prepare `Library/Preferences/<bundle_id>.plist` before touching the live container. When the manifest has defaults and the file does not require raw storage, serialize them into the stage. Preserve carriage returns in keys and strings with XML character references. Refuse restore with `ContainerViolation` if the serialized plist, including markup, exceeds the 4 MiB capture limit.
   - Older snapshots can record both literal line endings and character references as carriage returns in defaults. Check the staged XML against the recorded keys and values before converting literal CR and CRLF to LF. Keep `&#13;` and `&#xD;` as CR. When the old reader reproduces the recorded defaults, use the XML to recover the line endings, including whitespace after comments. Refuse ambiguous carriage returns without matching XML. If the target plist was excluded, require decoded defaults that reproduce the original manifest exactly.
   - Apply the capture checks to every staged plist before the swap, including older snapshots. Reject malformed or unsupported XML even when the manifest contains decoded defaults. Keep binary `bplist00` files and XML with dates, data or the reserved nested key byte for byte. If an older manifest cannot decode that key, the staged plist must reproduce the original manifest exactly.
   - On refusal, keep the original file and snapshot. Restore a known-good snapshot or have the app write supported preferences and capture again. Before rolling back, test restore and recapture on a disposable copy. Older writers can emit literal carriage returns in decoded defaults. XML readers normalize them to line feeds, which can change values or merge distinct keys.
   - If `strict_permissions == true` and the snapshot/request specifies TCC permissions, fail closed BEFORE mutation with `DriverErrorCode::CapabilityUnsupported` (x86sim does not enforce Apple TCC databases). Otherwise record them in `PermissionsReport.unsupported` with a warning.
   - Under the freeze journal lock, resolve the bound device and prepare a verified sibling stage in `app-state/` using the requested `CopyMode`. Record observed `CopyStats`.
   - Before touching the live container, call `acquire_quiescence` with the smaller of `req.quiesce_timeout` and the remaining deadline. Verify the device is stopped or confirm the freeze barrier above. Refuse an unconfirmed pause with `QuiescenceFailed` before any swap.
   - Hold the guard continuously through `atomic_swap_container` and any backup-rename rollback. Preserve backups on rollback failure. Release only a pause acquired by this operation, including on error. Leave previously frozen or stopped devices in their original state.

#### Teardown & Identity-Safe Cleanup
- Act only when the UUID and folder both match. Read `sim.env` again immediately before `stop` or `device delete`.
- Pass `--stop` to `device delete` only for a phone this call found running. For a stopped phone x86Sim then refuses if it has started since. x86Sim has no "delete only if it is still this phone", so a phone replaced after the last check is not detected. That window covers writing the stop journal, x86Sim's own start-up and its status check. Closing it needs a change in x86Sim.
- A phone is gone only when its folder is gone. x86Sim stops listing a phone whose `sim.env` is missing, even when its data remains. While the folder exists, change nothing, keep any freeze record and report `Unknown`.
- Refuse a stop that cannot cover every process before undoing a pause, so that a paused phone stays paused.
- Always resolve by canonical `uuid` when present; reject duplicate or conflicting sibling inventory claims with `DriverErrorCode::IdentityAmbiguous` and `Observation::Unknown`.
- Never treat a mutable display name as a verified rollback selector when `require_confirmed_identity == true`.
- In x86sim v0.12.6 and v0.12.9, [container shutdown](https://github.com/x86sim/x86sim/blob/v0.12.9/tools/launcher/core/src/boot/container.rs#L57-L90) sends `SIGKILL` to launchers and container leftovers, but sends `SIGTERM` to earlier boot processes. [Device deletion with `--stop`](https://github.com/x86sim/x86sim/blob/v0.12.9/tools/launcher/core/src/devdelete.rs#L130-L149) can then poll for up to 60 seconds. A process held by `SIGSTOP` cannot handle `SIGTERM`.
- Before dispatch, stop the authenticated process tree, retain its pidfds and record the generations in `.stopping`. Keep the tree stopped to prevent forks. If the command is still waiting after 150 ms or half the remaining timeout, whichever comes first, send `SIGKILL` through the retained pidfds. On every command return, including failure or timeout, use a single additional 150 ms budget to kill survivors and confirm exit across the entire tree. Preserve the original command error and mark ownership unconfirmed even if cleanup succeeds.
- Keep `.stopping` until every recorded generation has exited or a retry has independently authenticated and pinned every survivor. A journal entry alone can block boot and clearance. It never authorizes signaling.
- If the device is frozen, clean up ONLY the verified UUID's cgroup/PIDs after verifying `(pid, starttime_ticks)` and UUID ownership, then verify absence in both live `x86sim` inventory AND a complete (non-truncated) scan of the freeze journal before returning `Observation::AllEffectsCleared`.
- For leased slots, `LeaseCoordinator` (§2.3) pins `(slot, revision)` BEFORE invoking `teardown` / `observe_lease_state` and stamps that exact pinned pair into `simbox_kernel::lease::Evidence`. If a boot was interrupted without transition evidence, persist `ownership_unconfirmed = true` and return `Observation::Unknown` so `LeaseFencingTable` stays in `Recovering` until `LeaseCoordinator::reconcile_recovering` confirms `Observation::AllEffectsCleared` at the current revision.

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
- **Boot & settle:** Run `xcrun simctl boot <udid>` (treating `"Unable to boot device in current state: Booted"` as `AlreadyRunning`), followed **unconditionally** by `xcrun simctl bootstatus <udid> -b` so BackBoard/DataMigration/SpringBoard settle before capture, install, or launch (per `COMMON_ISSUES.md` [Platform differences](../../COMMON_ISSUES.md#platform-differences)).
- **App install:** Require unpacked `.app` bundle (reject raw `.ipa`, resolve symlinks safely while verifying containment), run `xcrun simctl install <udid> <resolved_app>`.
- **Screenshots (when invoked by verify/sweep):** Capture to a unique temp file `/private/tmp/simbox-shot-<hex>.png` (NEVER `-`, avoiding the Xcode 27.2 literal `-` bug in `COMMON_ISSUES.md` [Files and trust boundaries](../../COMMON_ISSUES.md#files-and-trust-boundaries)), validate RFC 2083 PNG, and publish atomically.

#### State Capture & Restore (APFS `fclonefileat` + Container Swap)
1. **Quiescence:** Terminate the target app cleanly via `xcrun simctl terminate <udid> <bundle_id>` (treating `"found nothing to terminate"` / `"not running"` as already stopped). Record `ConsistencyBoundary::QuiescentAppContainer`.
2. **Container resolution:** Run `xcrun simctl get_app_container <udid> <bundle_id> data`. Validate returned path (no NUL/control chars, rewrite `/var` -> `/private/var` and `/tmp` -> `/private/tmp` so `O_NOFOLLOW` traversal matches `crates/simbox-world/src/cow.rs`).
3. **Capture with APFS clone:**
   - Read `Library/Preferences/<bundle_id>.plist` case-insensitively (failing closed on case-colliding duplicates) and encode `UserDefaults` into `driver_manifest.json`.
   - Stage allowlisted subdirs (`Documents`, `Library/Application Support`, `Library/Preferences`) excluding Keychain artifacts through §2.4 into `SIMBOX_HOME`, then call `WorldStore::snap_with_metadata()` with the §2.4 string-map keys. On APFS (same volume) with `CopyMode::Auto`, `crates/simbox-world/src/cow.rs` uses `fclonefileat` (`CloneMethod::Reflink`) and Stage 1's `CopyStats` plumbing surfaces `CopyStrategy::Reflink` on `CaptureOutcome`; with `CopyMode::ForceCopy` (`SIMBOX_FORCE_COPY=1`) or across volumes it executes checked copy and reports `CopyStrategy::Copy`.
4. **Restore:**
   - Pre-validate `WorldStore::image(snapshot_digest)` and pre-serialize `Library/Preferences/<bundle_id>.plist` BEFORE invoking `simctl` or mutating the container.
   - Terminate the app via `xcrun simctl terminate <udid> <bundle_id>`, resolve `get_app_container ... data`, stage restored subdirs on the container's filesystem (honoring `CopyMode`: APFS `fclonefileat` when `Auto` on same volume, else checked copy; surfacing `CopyStats` / `CopyStrategy` on `RestoreOutcome`), and atomically replace allowlisted subdirs with full rollback on error.
   - After container commit, apply `xcrun simctl privacy <udid> <grant|revoke|reset> <service> <bundle_id>` per service. Record requested, applied and failed actions in `PermissionsReport` and warn that privacy changes are non-transactional. Non-strict callers receive this report in `RestoreOutcome`.
   - **Strict partial commit.** On any service failure with `strict_permissions`, return `CommandFailed` with `ownership_unconfirmed = true`. Include a typed error in `DriverError.source` carrying `container_committed = true`, the bound identity, full `PermissionsReport` and warnings. Surface these details in CLI and MCP errors. Reconcile the device and retry only outstanding privacy actions. Never replay the container swap automatically. Mac-native `a709dac` reports the failure count and a post-restore hint but still needs the structured details.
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
  - `2`: operational/config/policy/tool error (`MissingTool`, `MissingCapability`, `UnsupportedHost`, `ProvenanceRefused`, `PolicyDenied`, `CapabilityUnsupported`, `IdentityMismatch`, `IdentityAmbiguous`, `LeaseBusy`, `QuiescenceFailed`, `InvalidArtifact`, `Timeout`, etc.)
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
| **L1: Unit & Kernel Contract Tests** | Every PR (Linux + macOS) | Pure Rust (`cargo test -p simbox-kernel -p simbox-world --locked`), zero external binaries | `route_step` provenance matrix (all 3 drivers × all 13 `StepKind`s + `PolicyConfig` empty/tightened/denied); **duplicate node-ID collision** (`Android` at index 0 + eligible `MacNative` at index 1 sharing an ID -> rejected with `IdentityAmbiguous`, never dispatches `Sign` to Android) + **driver/report `node_id`/`backend` mismatch** (`IdentityMismatch`); **empty inventory & missing-tool routing** on restricted steps (`Sign`/`Release` on `x86sim`-only Linux -> `MissingCapability`; advertised `Build` under Apple-hardware-only policy -> `ProvenanceRefused`); `DarwinHardwareCheck` parser (bare-metal Apple Silicon, bare-metal Intel, `VirtualMac`, KVM/QEMU/reims/VMware/AMD/missing `sysctl`); binary AXML package parser (valid, malformed, zip-bomb, mismatched package); `SafeRelPath` container codec, `BTreeMap<String, String>` metadata encoding & Keychain exclusion; `DriverErrorCode` JSON round-trip; **`LeaseCoordinator` re-grant race, retained-grant refusal & `Cooling` recovery tests** (pin `(slot, rev_0)`, advance to `rev_1` via competing acquire/release while unlocked scan runs -> `LeaseFenced`; slot A's `LeaseGrant` paired with device B's `TeardownRequest` returns `TeardownLeaseError::RetainedActive { grant, .. }` with `IdentityMismatch` BEFORE dispatch AND immediately calling `cool_and_teardown` on device A with that exact returned `grant` succeeds without restarting; recoverable `Cooling` failure returns `RetainedCooling` and succeeds on `finish_cooling_teardown`; passing slot A's retained `LeaseGrant<Cooling>` into slot B's `finish_cooling_teardown` (with B's driver and selector) is rejected BEFORE dispatch with `TeardownLeaseError::RetainedCooling { grant, error }` (`LeaseFenced`), invokes zero teardown calls on actively leased B, and immediately retrying `finish_cooling_teardown` on slot A with that exact returned `grant` succeeds; uncertain teardown error returns `TeardownLeaseError::Uncertain` and `recover` (`LeaseFencingTable::open` `Event::Crash` -> `Recovering`) followed by `reconcile_recovering` clears the slot to `Idle`; stale grant fails `restore_leased` with `LeaseFenced`). |
| **L2: Hermetic Fake-Binary Integration Tests** | Every PR (Linux + macOS + `cloud-compatibility`) | `tests/drivers_core.rs` (Stage 1) + `tests/driver_{android,x86sim,mac_native}.rs` (Stage 2A–2C) using `ToolRunner` + temp stub scripts in isolated `SIMBOX_HOME` (zero host `HOME`/`PATH`/`XDG_*` leakage per `COMMON_ISSUES.md` [Platform differences](../../COMMON_ISSUES.md#platform-differences)) | **Stage 1 round-trip gate:** compiling stubs + mock capture → `WorldStore::snap_with_metadata` → `fork_world` → restore round-trip + `CopyMode::ForceCopy` asserting `CopyStrategy::Copy` (`reflink_files == 0 && copy_files > 0`) + bounded `CommandSpec.stdin` binary streaming & cap rejection; **Missing-tool fallback** (`adb`/`emulator`/`x86sim`/`xcrun` absent -> `Offline`/`Unsupported`/`MissingCapability`, Tier 0 unaffected); **Provenance refusal** (`mac-native` on simulated KVM/Hackintosh -> `ProvenanceRefused`; `x86sim` `Build` under Apple-hardware-only policy -> `ProvenanceRefused`); **Delayed `cgroup.freeze` with active SQLite WAL writer** (`x86sim`: fake cgroup delays `frozen 0 -> frozen 1` while WAL writer appends — verify capture waits for `frozen 1` + holds pause through staging, and refuses with `QuiescenceFailed` on timeout); **Android app-owned streaming restore & Quick Boot payload pin** (verify app-owned `run-as` staging via `CommandSpec.stdin` swaps enrolled roots cleanly removing stale `app.db-wal`; **fake ADB executes backup `mv databases .simbox-bak-<hex>/databases` and then drops/times out the reply** -> rollback reconciles `{live, backup, staging}` and restores `databases` from backup while leaving initially-absent `files` absent; **ambiguous/inaccessible `{live, backup, staging}` triad during rollback** preserves all three paths untouched and returns `UnconfirmedEffect` with `ownership_unconfirmed = true`; rejects Quick Boot tag reuse; **modified RAM or disk payload bytes with unchanged `snapshot.pb`** fails closed with `InvalidArtifact`); **Capture → `WorldStore` → Fork → Restore** round-trip on real files (`Library/Application Support`, SQLite + WAL, preferences plist, Keychain exclusion, symlink rejection, rollback); **Identity-safe teardown** (serial/`transport_id` mismatch, console port rebinding, UUID conflict, UDID mismatch, interrupted boot -> `ownership_unconfirmed = true` + `Observation::Unknown`). |
| **L3: `v0.3.0` Nightly Gate** | Every `main` push + daily Nightly (Ubuntu + macOS) | Full `v0.2.0`–`v0.2.2` Nightly suite **plus** driver Nightly checks | L1 + L2 across Linux `x86_64`, macOS `arm64`, macOS `x86_64`; **observed copy-method assertions:** assert `CopyStrategy::Reflink` (`reflink_files > 0 && copy_files == 0`) on APFS / reflink Linux under `CopyMode::Auto`, AND re-run Tier 0 expense scenario + driver round-trip with **zero accelerators** (`SIMBOX_FORCE_COPY=1` / `CopyMode::ForceCopy`, asserting `CopyStrategy::Copy` with `reflink_files == 0 && copy_files > 0`, no KVM, no Android SDK, no `x86sim`, no Xcode tools on `PATH`); mixed wheel install + Python `0.1.7` upgrade/rollback smoke; `cloud-compatibility` CPU & GPU image boot checks. |
| **L4: `v0.3.0` Production Gate (Live Host Evidence)** | Before tagging `v0.3.0` | Real hardware/hosts per advertised driver, pinned to the exact candidate `main` SHA | Complete L3 green on candidate SHA **plus** live evidence bundles for **every** advertised driver (see §6.2) **plus** independent reviewer sign-off per `docs/engineering/handoffs/README.md`. |

Additional L1 and L2 regression cases for the integration requirements

- Reject device B’s restore request with device A’s grant before any driver call. Retry a retained released grant without repeating release.
- Round-trip a safe filename under a spaced parent, an Android container with only `files/`, and one with all three roots absent. Exercise a full 64 MiB payload with long paths through both stdin transports.
- Replace an emulator with the same AVD name and a new transport during authentication. Assert that no kill is sent. Exercise early child exit and boot timeout with a fake emulator.
- Block x86sim restore until the pause is confirmed and hold it through a failed swap and rollback. Verify a pre-existing pause survives.
- Fail one strict privacy update after another succeeds. Check that the error identifies the committed container and both service outcomes.

### 6.2 Live Host Evidence Protocol (Production Gate)

**Non-negotiable rule ([ROADMAP.md](../../ROADMAP.md#release-gates)):** *"A skipped hardware test cannot qualify a driver. A bounded check cannot justify an unbounded claim."*

Each advertised `v0.3.0` driver requires a recorded live evidence bundle pinned to the candidate `main` commit SHA containing **both** the `simbox_verify::oracle::VerificationReceipt` (`evidence_tier: "snapshot"` or `"local_command"`, `oracle.rs:192-201`) **and** the separate pinned `simbox_kernel::receipt::VerificationReceipt` (`evidence_tier: EvidenceTier::LiveHardware`, `receipt.rs:10-17`):

| Driver | Required Live Host | Mandatory Live Sequence | Required Evidence Fields |
| --- | --- | --- | --- |
| **`android`** | Real Linux or macOS host with Android SDK, Emulator, ADB, and a debuggable test APK | 1. `probe()` -> `Ready` (`android-host`)<br>2. `boot()` -> verified `(serial, transport_id)`<br>3. `install_app()` with AXML package verification (plus negative mismatched-package refusal)<br>4. `capture()` (debuggable container + immutable Quick Boot tag pinned by `qb_image_sha256` & `qb_payload_sha256` over `snapshot.pb` + RAM/disk payloads) into `WorldStore`<br>5. Mutate state + plant stale `app.db-wal` -> `restore()` -> verify SQLite/prefs restored and stale WAL gone (plus negative modified RAM/disk payload refusal with unchanged `snapshot.pb`)<br>6. `teardown()` via bound console kill -> verify `adb devices -l` clear (`AllEffectsCleared`) + negative serial-mismatch refusal | Commit SHA, OS/arch/FS, AVD image/API, `oracle::VerificationReceipt` (`"snapshot"`/`"local_command"`) + kernel `EvidenceTier::LiveHardware` receipt pin, capture/restore/teardown timings, non-debuggable refusal control, documented limits. |
| **`linux-x86sim`** | Real `x86_64` Linux host with `x86sim` + downloaded Apple runtime | 1. `probe()` -> `Ready` (`linux-emulated`, licensing notice present)<br>2. `boot()` -> verified canonical UUID & `device_dir`<br>3. Synchronous `freeze` (`cgroup.events == frozen 1` + `cgroup.procs` check; plus `pidfd`/`SIGSTOP` fallback check) -> `thaw`<br>4. `capture()` quiescent container (pause held through staging) -> `WorldStore` -> mutate -> `restore()` -> verify SQLite + plist defaults<br>5. Negative routing controls: unadvertised `Sign`/`Release` on `x86sim`-only Linux -> `MissingCapability`; advertised `Build` under `PolicyConfig { require_apple_hardware_for: vec![StepKind::Build], .. }` -> `ProvenanceRefused`<br>6. Identity-safe `teardown()` via `LeaseCoordinator` -> verify live inventory + freeze journal clear (`AllEffectsCleared`) | Commit SHA, kernel version, FS + observed `CopyStrategy` (`Reflink` vs `ForceCopy` `Copy`), GPU/lavapipe mode, `oracle::VerificationReceipt` + kernel `EvidenceTier::LiveHardware` receipt pin, freeze/thaw & capture/restore timings, documented limits (e.g., TCC unsupported). |
| **`mac-native`** | Real bare-metal Apple Silicon or Intel Mac (or verified Apple Silicon `VirtualMac`) with Xcode + CoreSimulator runtime | 1. `probe()` -> `Ready` (`apple-hardware`, `DarwinHardwareCheck` passed, `provenance_verified == true`)<br>2. `boot()` + `bootstatus -b` -> canonical UDID<br>3. `install_app()` (`.app`) -> `capture()` -> assert observed `CopyStrategy::Reflink` (`reflink_files > 0`) -> mutate -> `restore()` (including plist + `simctl privacy` report); repeat with `CopyMode::ForceCopy` asserting `CopyStrategy::Copy` (`reflink_files == 0`)<br>4. Disposable `simctl clone` fork + identity-safe `DestroyDisposable` teardown via `LeaseCoordinator` -> verify UDID absent (`AllEffectsCleared`) and pre-existing simulators untouched | Commit SHA, `hw.model`, macOS/Xcode versions, observed `CopyStrategy` & timings for APFS `Reflink` vs `ForceCopy` `Copy`, `oracle::VerificationReceipt` + kernel `EvidenceTier::LiveHardware` receipt pin, non-transactional TCC note, pre-existing simulator preservation proof. |
| **Tier 0 Control** | Restricted CPU-only Linux host/container (zero KVM, zero SDKs, zero `x86sim`, zero Xcode) | Run `simbox_discover`, `snap`, `fork`, `chaos`, `diff`, `equiv`, `verify`, `bisect` with `SIMBOX_FORCE_COPY=1` asserting `CopyStrategy::Copy` | Proves Tier 0 remains 100% functional without any Tier 1 tool or accelerator and `ForceCopy` actually executes. |

### 6.3 Honest `docs/PARITY.md` Update Checklist (Before Tagging `v0.3.0`)

Before `v0.3.0` is tagged, the Stage 3 integration PR MUST update `docs/PARITY.md` with strictly verified claims:

- [ ] Separate **Tier 0 (Native Rust World Engine)** from **Tier 1 (`v0.3.0` Mobile World Drivers)** with explicit `EvidenceTier` labels.
- [ ] Mark a driver `Live-verified on v0.3.0` **only** if §6.2 live evidence exists for the exact release candidate SHA; otherwise keep it marked `Implemented and mock-tested; live sign-off pending` (and do not advertise it as Production-qualified in the `v0.3.0` release notes).
- [ ] Explicitly document per-driver limits in `docs/PARITY.md`:
  - `android`: app-container capture/restore requires `android:debuggable="true"` (`run-as`); Quick Boot snapshots are host/ABI-bound and non-portable; no Apple provenance.
  - `linux-x86sim`: `x86_64` Linux only; `linux-emulated` provenance (never satisfies `sign`/`archive`/`release`/`kmp-link`/`xcode-asset`); TCC privacy permissions unsupported; only listing, `play`, and the refusals of capture and teardown have been tried on a real x86Sim simulator; app data capture and restore refused there; non-Apple hardware licensing notice applies.
  - `mac-native`: genuine Apple hardware verified via `sysctl` (fails closed on KVM/non-Apple VMs); `simctl privacy` updates are non-transactional; no native `simctl` accessibility tree dump.
- [ ] Confirm zero skipped-hardware tests were counted as passing gates and link the published live evidence run IDs and commit SHA.

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
pub use simbox_kernel::{
    MonotonicGen, RunId, SafeSegment, Sha256Digest,
    lease::{Evidence, Observation},
    provenance::{BackendKind, PolicyConfig, StepKind},
};
use simbox_kernel::{
    lease::{
        Cooling, Journal, LeaseError, LeaseFencingTable, LeaseGrant, LeaseOpError, Released,
        SlotState,
    },
    provenance::{HardwareProvenance, NodeCapabilities, RouteError, route_step},
};
use thiserror::Error;

pub use crate::cow::{CopyMode, CopyStats, CopyStrategy};
use crate::{WorldSnapshot, WorldStore};

pub mod android;
mod leased;
pub use leased::RestoreLease;
pub mod mac_native;
mod motion;
pub use motion::{Motion, Platform, PlayOutcome, PlayRequest, Reading, Sensor};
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeviceIdentity {
    Android {
        avd_name: SafeSegment,
        serial: String,               // e.g. "emulator-5554"
        transport_id: Option<String>, // ADB transport_id to defeat port reuse
    },
    X86Sim {
        device_name: SafeSegment,
        uuid: String,        // canonical RFC 4122 UUID
        device_dir: PathBuf, // canonicalized absolute path under x86sim data dir
    },
    CoreSimulator {
        device_name: SafeSegment,
        udid: String, // canonical CoreSimulator UUID
    },
}

impl DeviceIdentity {
    // Live inventory and the configured simulator root are checked by the backend.
    fn valid_for(&self, backend: BackendKind) -> bool {
        let uuid = |s: &str| {
            s.len() == 36
                && s.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                })
        };
        let positive = |s: &str| {
            s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok_and(|n| n > 0)
        };
        match (backend, self) {
            (
                BackendKind::Android,
                Self::Android {
                    serial,
                    transport_id,
                    ..
                },
            ) => {
                serial
                    .strip_prefix("emulator-")
                    .is_some_and(|s| positive(s) && s.parse::<u16>().is_ok())
                    && transport_id.as_deref().is_none_or(positive)
            }
            (BackendKind::MacNative, Self::CoreSimulator { udid, .. }) => uuid(udid),
            (
                BackendKind::LinuxX86Sim,
                Self::X86Sim {
                    uuid: value,
                    device_dir,
                    ..
                },
            ) => {
                uuid(value)
                    && device_dir.is_absolute()
                    && device_dir.file_name().is_some()
                    && !device_dir
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                    && !device_dir.as_os_str().as_encoded_bytes().contains(&0)
            }
            _ => false,
        }
    }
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
    pub state: String, // "running" | "frozen" | "stopped" | "offline" | "unauthorized"
    pub runtime: Option<String>,
    pub ownership_unconfirmed: bool,
    /// The authoritative inventory contained another conflicting identity claim,
    /// including claims filtered out before a usable device row was returned.
    #[serde(default)]
    pub identity_ambiguous: bool,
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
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
/// Synchronous, object-safe Tier 1 mobile driver interface.
/// Construction MUST be O(1) with ZERO subprocesses or filesystem mutations.
/// All probing is strictly lazy and bounded by caller-supplied deadlines.
pub trait WorldDriver: Send + Sync {
    fn backend(&self) -> BackendKind;
    fn node_id(&self) -> &SafeSegment;

    /// Explain missing prerequisites for a directly targeted device operation.
    /// General step routing still reports MissingCapability for an empty inventory.
    fn check_tools(&self, _deadline: Instant) -> DriverResult<()> {
        Ok(())
    }

    /// Refuse a teardown that `teardown` would refuse too, without changing the
    /// device. A leased teardown asks before it gives up its active lease, so
    /// `teardown` must still check again.
    fn check_teardown(&self, _req: &TeardownRequest) -> DriverResult<()> {
        Ok(())
    }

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

    // The proof lives in the private leased module, so external drivers can
    // implement restore but cannot override this hook to authorize a rebind.
    #[doc(hidden)]
    fn restore_for_lease(
        &self,
        store: &WorldStore,
        req: &RestoreRequest,
    ) -> DriverResult<(RestoreOutcome, Option<leased::VerifiedQuickBoot>)> {
        self.restore(store, req).map(|outcome| (outcome, None))
    }

    /// Play recorded movement into the device's virtual sensors, then put back
    /// the values they had before.
    fn play(&self, _req: &PlayRequest) -> DriverResult<PlayOutcome> {
        Err(DriverError::new(
            DriverErrorCode::CapabilityUnsupported,
            "this driver cannot play recorded movement",
        ))
    }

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
    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput>;
}

/// Ordered registry of local Tier 1 mobile drivers.
/// `default_local()` performs ZERO probing; callers trigger `probe_all` or `route` on demand.
pub struct DriverRegistry {
    drivers: Vec<Box<dyn WorldDriver>>,
}

impl DriverRegistry {
    pub fn default_local() -> Self {
        Self::local_at(crate::world::home())
    }

    /// Pin the same root the caller uses for the lease journal and world store.
    pub fn local_at(home: Option<PathBuf>) -> Self {
        Self {
            drivers: vec![
                Box::new(mac_native::MacNativeDriver::new_default()),
                Box::new(x86sim::X86SimDriver::with_config(
                    x86sim::X86SimConfig::host_at(home),
                )),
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
                    hint: Some(
                        "Assign a unique SafeSegment node_id to each registered driver.".into(),
                    ),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
        }
        Ok(Self { drivers })
    }

    /// Narrow the candidate set before probing. Never substitute another backend.
    pub fn only(mut self, backend: BackendKind) -> Self {
        self.drivers.retain(|driver| driver.backend() == backend);
        self
    }

    pub fn route_device(
        &self,
        policy: &PolicyConfig,
        deadline: Instant,
    ) -> DriverResult<(&dyn WorldDriver, CapabilityReport)> {
        let [_] = self.drivers.as_slice() else {
            return Err(DriverError::new(
                DriverErrorCode::MissingCapability,
                "device operations require one registered backend",
            ));
        };
        self.route_checked(StepKind::Verify, policy, deadline)
    }

    /// Recovery only looks at what still runs, so it must also work on a computer
    /// that can use an Android emulator but not start one.
    pub fn route_recovery(
        &self,
        policy: &PolicyConfig,
        deadline: Instant,
    ) -> DriverResult<(&dyn WorldDriver, CapabilityReport)> {
        let step = StepKind::Verify;
        match (self.route_device(policy, deadline), self.drivers.as_slice()) {
            (Err(error), [driver])
                if driver.backend() == BackendKind::Android
                    && matches!(
                        error.code,
                        DriverErrorCode::MissingCapability | DriverErrorCode::MissingTool
                    )
                    && !policy.require_apple_hardware_for.contains(&step) =>
            {
                // Without a list, nothing could tell what still runs.
                driver.list_devices(deadline)?;
                Ok((driver.as_ref(), driver.probe(deadline)))
            }
            (routed, _) => routed,
        }
    }

    /// Preserve admission decisions but report a selected driver's host/tool
    /// refusal when its probe could not advertise a ready node.
    pub fn route_checked(
        &self,
        step: StepKind,
        policy: &PolicyConfig,
        deadline: Instant,
    ) -> DriverResult<(&dyn WorldDriver, CapabilityReport)> {
        match self.route(step, policy, deadline) {
            Err(e) if e.code == DriverErrorCode::MissingCapability => {
                let mut reason = match self.drivers.as_slice() {
                    [driver] => driver.check_tools(deadline).err().unwrap_or(e),
                    _ => e,
                };
                if step.requires_apple() || policy.require_apple_hardware_for.contains(&step) {
                    let apple = "Route this step to a verified genuine Apple hardware node.";
                    reason.hint = Some(match (reason.code, reason.hint.take()) {
                        (DriverErrorCode::MissingTool, Some(tool)) => format!(
                            "{apple} Installing tools alone cannot satisfy this requirement. For supported local operations: {tool}"
                        ),
                        _ => apple.into(),
                    });
                }
                Err(reason)
            }
            result => result,
        }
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
                    hint: Some(
                        "Each driver must report its own canonical node_id and backend.".into(),
                    ),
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
                ready: report.node.ready
                    && matches!(
                        report.readiness,
                        DriverReadiness::Ready | DriverReadiness::Degraded
                    )
                    && (report.node.backend != BackendKind::MacNative
                        || (report.host_os == "darwin" && report.provenance_verified)),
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
            // The checks were cut short, so what they found missing may be there.
            Err(RouteError::Unavailable) if crate::cancellation::is_cancelled() => {
                return Err(DriverError::new(
                    DriverErrorCode::CommandFailed,
                    "stopped before it began",
                ));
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
                        format!(
                            "ready or Darwin candidate refused by hardware provenance for {step:?}"
                        ),
                        "Route restricted Apple steps to a verified genuine Apple hardware node.",
                    )
                } else {
                    // With several candidates the reasons would not say whose they are.
                    let reason = match reports.as_slice() {
                        [report] if !report.warnings.is_empty() => {
                            format!(": {}", report.warnings.join(" "))
                        }
                        _ => String::new(),
                    };
                    (
                        DriverErrorCode::MissingCapability,
                        format!("no ready node is available with capability for {step:?}{reason}"),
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

/// Binding of one `LeaseFencingTable` slot to its exact driver and canonical
/// device identity. Prevents a grant for slot A from ever dispatching against device B
/// or crediting device B's teardown observation to slot A. Only a verified
/// in-place Quick Boot restore can refresh the live Android transport.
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
    /// Refused BEFORE committing `Release` (binding mismatch, invalid request, a
    /// `check_teardown` refusal, or `LeaseOpError::Retained` on `release`). Caller keeps
    /// `LeaseGrant` and may retry directly.
    RetainedActive {
        grant: LeaseGrant,
        error: DriverError,
    },
    /// Committed `Release` (`SlotState::Released`), then `begin_cool` returned `Retained`.
    /// Caller keeps `LeaseGrant<Released>` and may retry `begin_cool` and complete teardown
    /// via `LeaseCoordinator::cool_released_and_teardown` without skipping cooling.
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

/// Only active and cooling grants enter recovery on reopen. Preserve the
/// phase separately from the cause (all three can report LeaseFenced).
#[derive(Debug, Error)]
enum DiscardedGrant {
    #[error("lease left active or cooling, reopen and reconcile before retrying")]
    Abandoned(#[source] Option<Box<dyn std::error::Error + Send + Sync>>),
    #[error("lease released before cooling began")]
    Released(#[source] Option<Box<dyn std::error::Error + Send + Sync>>),
}

impl TeardownLeaseError {
    pub fn into_one_shot_error(self) -> DriverError {
        match self {
            Self::RetainedActive { mut error, .. } | Self::RetainedCooling { mut error, .. } => {
                error.source = Some(Box::new(DiscardedGrant::Abandoned(error.source.take())));
                error
            }
            Self::RetainedReleased { mut error, .. } => {
                if error.code == DriverErrorCode::LeaseFenced {
                    error.hint = Some(
                        "The lease was released. Address the refusal before retrying teardown."
                            .into(),
                    );
                }
                error.source = Some(Box::new(DiscardedGrant::Released(error.source.take())));
                error
            }
            Self::Uncertain(error) => error,
        }
    }
}

/// The same request with the time left since `started`, when the caller handed it over.
fn with_time_left(req: &TeardownRequest, started: Instant) -> DriverResult<TeardownRequest> {
    let timeout = req.timeout.saturating_sub(started.elapsed());
    if timeout.is_zero() {
        return Err(DriverError::new(
            DriverErrorCode::Timeout,
            "no time left to start the teardown",
        ));
    }
    Ok(TeardownRequest {
        timeout,
        ..req.clone()
    })
}

impl<J: Journal> LeaseCoordinator<J> {
    pub fn new(binding: SlotBinding, table: LeaseFencingTable<J>) -> Self {
        Self {
            binding,
            table: Mutex::new(table),
        }
    }

    pub fn snapshot(&self) -> DriverResult<simbox_kernel::lease::Snapshot> {
        self.lock_table()?
            .snapshot()
            .cloned()
            .map_err(|e| map_lease_err(&e))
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
                hint: Some(
                    "Dispatch lease operations only through the bound driver handle.".into(),
                ),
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
        let evidence = self.lease_evidence(driver, selector, deadline)?;
        self.lock_table()?
            .acquire(owner, &evidence)
            .map_err(|e| map_lease_err(&e))
    }

    fn lease_evidence(
        &self,
        driver: &dyn WorldDriver,
        selector: &DeviceSelector,
        deadline: Instant,
    ) -> DriverResult<Evidence> {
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
        Ok(evidence)
    }

    fn verify_active_slot(table: &LeaseFencingTable<J>, grant: &LeaseGrant) -> DriverResult<()> {
        if table.snapshot().is_ok_and(|s| &s.slot != grant.slot()) {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "active grant belongs to a different device slot",
            ));
        }
        Ok(())
    }

    /// Scoped leased mutation dispatch: keeps `&LeaseGrant` borrowed across verification
    /// and execution, verifying slot↔(driver, device) binding AND `LeaseFencingTable::check`
    /// under the writer lock immediately before invoking `op`.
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

    /// Verifies slot↔(driver, device) binding and asks `WorldDriver::check_teardown` BEFORE
    /// transitioning `Active -> Released -> Cooling`.
    /// Retains and returns the live move-only grant inside `TeardownLeaseError` on pre-commit
    /// refusals (`RetainedActive`/`RetainedReleased`) and recoverable cooling failures
    /// (`RetainedCooling`), matching `crates/simbox-kernel/src/lease.rs:71-93`.
    /// On uncertain teardown/journal side effects, returns `TeardownLeaseError::Uncertain`;
    /// the caller unsticks `Cooling` by calling `LeaseCoordinator::recover` -> `reconcile_recovering`.
    #[allow(
        clippy::result_large_err,
        reason = "The public error returns the move-only grant inline for retry"
    )]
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
                    hint: Some(
                        "Enable require_confirmed_identity before cooling a leased slot.".into(),
                    ),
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
            if let Err(error) = Self::verify_active_slot(&guard, &grant)
                .and_then(|()| with_time_left(req, started).map(drop))
            {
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
            return Err(TeardownLeaseError::RetainedReleased {
                grant: released_grant,
                error,
            });
        }
        let cooling_grant = {
            let mut guard = match self.lock_table() {
                Ok(g) => g,
                Err(error) => return Err(TeardownLeaseError::Uncertain(error)),
            };
            if let Err(error) = with_time_left(req, started) {
                return Err(TeardownLeaseError::RetainedReleased {
                    grant: released_grant,
                    error,
                });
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
    #[allow(
        clippy::result_large_err,
        reason = "The public error returns the move-only grant inline for retry"
    )]
    pub fn finish_cooling_teardown(
        &self,
        driver: &dyn WorldDriver,
        cooling_grant: LeaseGrant<Cooling>,
        req: &TeardownRequest,
    ) -> Result<TeardownOutcome, TeardownLeaseError> {
        self.finish_cooling(driver, cooling_grant, req, Instant::now())
    }

    #[allow(
        clippy::result_large_err,
        reason = "The public error returns the move-only grant inline for retry"
    )]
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
        if outcome.ownership_unconfirmed {
            return Err(TeardownLeaseError::Uncertain(DriverError {
                ownership_unconfirmed: true,
                ..DriverError::new(
                    DriverErrorCode::UnconfirmedEffect,
                    "teardown ownership unconfirmed",
                )
            }));
        }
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
        // An Android teardown or confirmed one-shot operation may already
        // have completed. Never fabricate a recovery transition or probe a
        // replacement device for a clean slot.
        if self.binding.backend == BackendKind::Android {
            self.verify_binding(driver, selector)?;
            if matches!(
                self.snapshot()?.state,
                SlotState::Idle | SlotState::Released(_)
            ) {
                return Ok(());
            }
        }
        let evidence = self.lease_evidence(driver, selector, deadline)?;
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

impl DriverError {
    /// A caller must resolve this boundary before attempting another mutation.
    pub fn requires_reconciliation(&self) -> bool {
        if self.ownership_unconfirmed || self.code == DriverErrorCode::UnconfirmedEffect {
            return true;
        }
        match self
            .source
            .as_deref()
            .and_then(|e| e.downcast_ref::<DiscardedGrant>())
        {
            Some(DiscardedGrant::Abandoned(_)) => true,
            Some(DiscardedGrant::Released(_)) => false,
            None => self.code == DriverErrorCode::LeaseFenced,
        }
    }

    pub fn new(code: DriverErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            ownership_unconfirmed: false,
            source: None,
        }
    }
}

impl From<std::io::Error> for DriverError {
    fn from(error: std::io::Error) -> Self {
        Self {
            source: Some(Box::new(error)),
            ..Self::new(DriverErrorCode::IoError, "driver I/O failed")
        }
    }
}

mod observation_serde {
    use super::Observation;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(value: &Observation, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match value {
            Observation::RunningAndUnfrozen => "running_and_unfrozen",
            Observation::AllEffectsCleared => "all_effects_cleared",
            Observation::Unknown => "unknown",
        })
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Observation, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "running_and_unfrozen" => Ok(Observation::RunningAndUnfrozen),
            "all_effects_cleared" => Ok(Observation::AllEffectsCleared),
            "unknown" => Ok(Observation::Unknown),
            _ => Err(D::Error::custom("invalid lease observation")),
        }
    }
}

impl CapabilityReport {
    /// Fail closed until the caller has verified hardware and inventoried tools.
    pub fn unavailable(driver: &dyn WorldDriver, supported_host: bool, reason: &str) -> Self {
        let backend = driver.backend();
        let notice = match backend {
            BackendKind::LinuxX86Sim => Some((
                "apple-non-apple-hardware",
                "Running Apple Simulator runtimes or SDKs on non-Apple Linux hardware falls outside Apple's standard grants. Use an authorized Mac for signing and release.",
            )),
            BackendKind::MacNative => Some((
                "apple-hardware-sla",
                "Hardware verification alone does not confer legal compliance or supply signing credentials.",
            )),
            _ => None,
        };
        Self {
            node: NodeCapabilities {
                id: driver.node_id().clone(),
                backend,
                ready: false,
                supported_steps: vec![],
                provenance: match backend {
                    BackendKind::Android => HardwareProvenance::AndroidHost,
                    BackendKind::LinuxX86Sim => HardwareProvenance::LinuxEmulated,
                    _ => HardwareProvenance::ExternalProvider,
                },
            },
            readiness: if supported_host {
                DriverReadiness::Offline
            } else {
                DriverReadiness::Unsupported
            },
            provenance_verified: false,
            host_os: if cfg!(target_os = "macos") {
                "darwin"
            } else {
                std::env::consts::OS
            }
            .into(),
            host_arch: std::env::consts::ARCH.into(),
            gpu_available: false,
            gpu_name: None,
            kvm_available: false,
            engine_version: None,
            supported_platforms: vec![],
            supported_runtimes: vec![],
            capture_boundaries: vec![],
            limitations: vec![reason.into()],
            warnings: vec![],
            licensing_notice: notice.map(|(id, summary)| LicensingNotice {
                notice_id: id.into(),
                summary: summary.into(),
                reference_doc: "NOTICE.md#apple-licensing-risks".into(),
            }),
        }
    }
}

pub use process::DefaultToolRunner;

mod process {
    use super::*;
    use rustix::{
        fs::{OFlags, fcntl_setfl},
        process::{Pid, Signal, kill_process_group},
    };
    use std::{
        env,
        io::{self, Read, Write},
        os::unix::{fs::PermissionsExt, process::CommandExt},
        process::{Child, Command, Stdio},
        thread,
    };

    #[derive(Debug, Default)]
    pub struct DefaultToolRunner;

    // Retain the unreaped leader until every pipe is closed. This pins the
    // process group ID even if a grandchild outlives the tool and keeps a pipe.
    struct Group {
        child: Child,
        reaped: bool,
    }

    impl Drop for Group {
        fn drop(&mut self) {
            if self.reaped {
                return;
            }
            if let Some(pid) = Pid::from_raw(self.child.id() as i32) {
                let _ = kill_process_group(pid, Signal::TERM);
                thread::sleep(Duration::from_millis(50));
                let _ = kill_process_group(pid, Signal::KILL);
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    // One nonblocking operation per stream per turn. Even an endless stream
    // cannot starve the other pipes or the deadline check.
    fn drain(
        pipe: &mut Option<impl Read>,
        bytes: &mut Vec<u8>,
        limit: usize,
        truncated: &mut bool,
    ) -> io::Result<bool> {
        let Some(reader) = pipe else { return Ok(false) };
        let mut buf = [0; 16384];
        match reader.read(&mut buf) {
            Ok(0) => *pipe = None,
            Ok(n) => {
                let keep = n.min(limit.saturating_sub(bytes.len()));
                bytes.extend_from_slice(&buf[..keep]);
                *truncated |= keep < n;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
        Ok(true)
    }

    fn feed(pipe: &mut Option<impl Write>, input: &mut &[u8]) -> io::Result<bool> {
        let Some(writer) = pipe else { return Ok(false) };
        if !input.is_empty() {
            match writer.write(input) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => *input = &input[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
        }
        if input.is_empty() {
            *pipe = None;
        }
        Ok(true)
    }

    impl ToolRunner for DefaultToolRunner {
        fn which(&self, name: &str) -> Option<PathBuf> {
            if name.is_empty() || name.contains('/') {
                return None;
            }
            env::split_paths(&env::var_os("PATH")?)
                .filter(|path| path.is_absolute())
                .map(|path| path.join(name))
                .find(|path| {
                    path.metadata()
                        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                })
        }

        fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput> {
            let mut input = spec.stdin.as_deref().unwrap_or_default();
            if input.len() > spec.max_stdin_bytes {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidInput,
                    "stdin exceeds command limit",
                ));
            }
            if spec.timeout.is_zero() {
                return Err(DriverError::new(
                    DriverErrorCode::Timeout,
                    "deadline expired before spawn",
                ));
            }
            if crate::cancellation::is_cancelled() {
                return Err(DriverError::new(
                    DriverErrorCode::CommandFailed,
                    "request cancelled before spawn",
                ));
            }
            let start = Instant::now();
            let child = Command::new(&spec.program)
                .args(&spec.args)
                .envs(&spec.env_overrides)
                .env("LC_ALL", "C")
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| DriverError {
                    code: match e.kind() {
                        io::ErrorKind::NotFound => DriverErrorCode::MissingTool,
                        io::ErrorKind::InvalidInput => DriverErrorCode::InvalidInput,
                        _ => DriverErrorCode::CommandFailed,
                    },
                    message: format!("could not start {}", spec.program.display()),
                    ..e.into()
                })?;
            let mut group = Group {
                child,
                reaped: false,
            };
            let child = &mut group.child;
            let uncertain = |error: io::Error| DriverError {
                ownership_unconfirmed: true,
                ..error.into()
            };
            let nonblock = |e: rustix::io::Errno| uncertain(e.into());
            if let Some(pipe) = &child.stdin {
                fcntl_setfl(pipe, OFlags::NONBLOCK).map_err(nonblock)?;
            }
            if let Some(pipe) = &child.stdout {
                fcntl_setfl(pipe, OFlags::NONBLOCK).map_err(nonblock)?;
            }
            if let Some(pipe) = &child.stderr {
                fcntl_setfl(pipe, OFlags::NONBLOCK).map_err(nonblock)?;
            }
            let mut output = CommandOutput {
                status_code: None,
                stdout: vec![],
                stderr: vec![],
                stdout_truncated: false,
                stderr_truncated: false,
            };
            let mut stdin_broken = false;
            loop {
                if crate::cancellation::is_cancelled() {
                    // Drop reaps the local group. A device might already have
                    // acted, so retain the same recovery fence as a timeout.
                    return Err(DriverError {
                        ownership_unconfirmed: true,
                        ..DriverError::new(
                            DriverErrorCode::UnconfirmedEffect,
                            "request cancelled after spawn",
                        )
                    });
                }
                if start.elapsed() >= spec.timeout {
                    return Err(DriverError {
                        ownership_unconfirmed: true,
                        ..DriverError::new(DriverErrorCode::Timeout, "command exceeded deadline")
                    });
                }
                let mut progress = match feed(&mut child.stdin, &mut input) {
                    Ok(progressed) => progressed,
                    Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                        child.stdin = None;
                        stdin_broken = true;
                        true
                    }
                    Err(e) => return Err(uncertain(e)),
                };
                progress |= drain(
                    &mut child.stdout,
                    &mut output.stdout,
                    spec.max_stdout_bytes,
                    &mut output.stdout_truncated,
                )
                .map_err(uncertain)?;
                progress |= drain(
                    &mut child.stderr,
                    &mut output.stderr,
                    spec.max_stderr_bytes,
                    &mut output.stderr_truncated,
                )
                .map_err(uncertain)?;
                if child.stdin.is_none()
                    && child.stdout.is_none()
                    && child.stderr.is_none()
                    && let Some(status) = child.try_wait().map_err(uncertain)?
                {
                    output.status_code = status.code();
                    // No descriptors remain and the leader has been reaped.
                    group.reaped = true;
                    if stdin_broken && !input.is_empty() && output.status_code == Some(0) {
                        return Err(uncertain(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "command exited 0 without consuming all stdin",
                        )));
                    }
                    return Ok(output);
                }
                if !progress {
                    thread::sleep(
                        Duration::from_millis(1).min(spec.timeout.saturating_sub(start.elapsed())),
                    );
                }
            }
        }
    }
}

/// Evidence from kern.hv_vmm_present, hw.model and machdep.cpu.brand_string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinHardwareCheck {
    pub provenance: HardwareProvenance,
    pub is_apple_virtual_mac: bool,
}

impl DarwinHardwareCheck {
    pub fn verified(&self) -> bool {
        self.provenance == HardwareProvenance::AppleHardware
    }

    pub fn probe(runner: &dyn ToolRunner, host_os: &str, arch: &str, deadline: Instant) -> Self {
        let Some(sysctl) = (host_os == "darwin" && Instant::now() < deadline)
            .then(|| runner.which("sysctl"))
            .flatten()
        else {
            return Self::UNVERIFIED;
        };
        let read = |key: &str| {
            let timeout = deadline
                .checked_duration_since(Instant::now())?
                .min(Duration::from_secs(5));
            let output = runner
                .run(&CommandSpec {
                    program: sysctl.clone(),
                    args: vec!["-n".into(), key.into()],
                    env_overrides: BTreeMap::new(),
                    stdin: None,
                    max_stdin_bytes: 0,
                    timeout,
                    max_stdout_bytes: 256 * 1024,
                    max_stderr_bytes: 256 * 1024,
                })
                .ok()?;
            if output.status_code != Some(0) || output.stdout_truncated || output.stderr_truncated {
                return None;
            }
            String::from_utf8(output.stdout).ok()
        };
        Self::parse(
            arch,
            read("kern.hv_vmm_present").as_deref(),
            read("hw.model").as_deref(),
            read("machdep.cpu.brand_string").as_deref(),
        )
    }

    const UNVERIFIED: Self = Self {
        provenance: HardwareProvenance::ExternalProvider,
        is_apple_virtual_mac: false,
    };

    pub fn parse(arch: &str, hv: Option<&str>, model: Option<&str>, brand: Option<&str>) -> Self {
        let (Some(hv), Some(model), Some(brand)) = (hv, model, brand) else {
            return Self::UNVERIFIED;
        };
        let (hv, model, brand) = (hv.trim(), model.trim(), brand.trim());
        if [hv, model, brand]
            .iter()
            .any(|s| s.is_empty() || s.chars().any(char::is_control))
        {
            return Self::UNVERIFIED;
        }
        let combined = format!("{model} {brand}").to_ascii_lowercase();
        let contains = |markers: &[&str]| markers.iter().any(|word| combined.contains(word));
        if contains(&["kvm", "qemu", "bochs", "reims"]) {
            return Self {
                provenance: HardwareProvenance::LinuxKvm,
                ..Self::UNVERIFIED
            };
        }
        if contains(&[
            "vmware",
            "virtualbox",
            "vbox",
            "parallels",
            "hyper-v",
            "hyperv",
            "bhyve",
            "amd",
            "ryzen",
            "epyc",
            "athlon",
            "threadripper",
            "cyrix",
            "centaur",
            "hygon",
            "zhaoxin",
            "virtual cpu",
        ]) || combined
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|word| word.starts_with("xen") || word == "via")
        {
            return Self::UNVERIFIED;
        }
        let family = model.trim_end_matches(|c: char| c.is_ascii_digit() || c == ',');
        let suffix = &model[family.len()..];
        let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if !suffix.is_empty()
            && !suffix
                .split_once(',')
                .is_some_and(|(a, b)| numeric(a) && numeric(b))
        {
            return Self::UNVERIFIED;
        }
        let cpu = brand.to_ascii_lowercase();
        let apple =
            matches!(arch, "arm64" | "aarch64") && cpu.contains("apple") && !cpu.contains("intel");
        let intel = arch == "x86_64" && cpu.contains("intel") && !cpu.contains("apple");
        let bare = matches!(
            family,
            "Mac"
                | "MacBook"
                | "MacBookAir"
                | "MacBookPro"
                | "Macmini"
                | "MacPro"
                | "MacStudio"
                | "iMac"
                | "iMacPro"
                | "Xserve"
        );
        let virtual_mac = hv == "1" && family == "VirtualMac" && apple;
        if virtual_mac || (hv == "0" && bare && (apple || intel)) {
            Self {
                provenance: HardwareProvenance::AppleHardware,
                is_apple_virtual_mac: virtual_mac,
            }
        } else {
            Self::UNVERIFIED
        }
    }
}

pub use container::*;

mod container {
    use super::*;
    use crate::{cow, open_files::OpenFiles};
    use rustix::fs::FileType;
    use simbox_kernel::SafeRelPath;
    use std::{
        fs::File,
        io::{self, Read, Seek, Write},
        os::unix::fs::MetadataExt,
    };

    pub const MAX_SIMSTATE_FILES: usize = 4096;
    pub const MAX_SIMSTATE_DATA_BYTES: u64 = 64 * 1024 * 1024;
    pub const MAX_SIMSTATE_JSON_BYTES: u64 = 4 * 1024 * 1024;
    const SCHEMA: &str = "simbox.driver-capture.v1";
    const MANIFEST: &str = "driver_manifest.json";

    const IOS: &[(&str, &str)] = &[
        ("Documents", "state/documents"),
        ("Library/Application Support", "state/application_support"),
        ("Library/Preferences", "state/preferences"),
    ];
    const ANDROID: &[(&str, &str)] = &[
        ("databases", "state/databases"),
        ("shared_prefs", "state/shared_prefs"),
        ("files", "state/files"),
    ];

    fn violation(message: &str) -> DriverError {
        DriverError::new(DriverErrorCode::ContainerViolation, message)
    }

    fn unsafe_path(e: io::Error) -> DriverError {
        DriverError {
            source: Some(Box::new(e)),
            ..violation("unsafe or inaccessible container path")
        }
    }

    /// Matches fabric.protocol.is_keychain_artifact, including backup extensions.
    pub fn is_keychain_artifact(name: &str) -> bool {
        let folded = name.to_lowercase().replace('ſ', "s");
        let name = ["-shm", "-wal", "-journal"]
            .iter()
            .find_map(|s| folded.strip_suffix(s))
            .unwrap_or(&folded);
        matches!(name, "keychain" | "keychains")
            || name.ends_with(".keychain")
            || name.ends_with(".keychain-db")
            || name.contains(".keychain.")
            || name.contains(".keychain-db.")
            || (name.starts_with("keychain")
                && (name.ends_with(".db") || name.contains(".db.") || name.contains(".db-")))
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct QuickBootPin {
        pub qb_tag: SafeSegment,
        pub qb_image_sha256: Sha256Digest,
        pub qb_payload_sha256: Sha256Digest,
        pub payloads: BTreeMap<SafeRelPath, Sha256Digest>,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct DriverCaptureManifest {
        pub format: String,
        pub backend: BackendKind,
        pub bundle_id: String,
        pub defaults: Option<BTreeMap<String, serde_json::Value>>,
        pub permissions: BTreeMap<String, String>,
        pub escaped_paths: BTreeMap<SafeRelPath, String>,
        pub excluded_paths: Vec<String>,
        pub quick_boot: Option<QuickBootPin>,
        pub limitations: Vec<String>,
    }

    impl DriverCaptureManifest {
        pub fn new(backend: BackendKind, bundle_id: impl Into<String>) -> Self {
            Self {
                format: SCHEMA.into(),
                backend,
                bundle_id: bundle_id.into(),
                defaults: None,
                permissions: BTreeMap::new(),
                escaped_paths: BTreeMap::new(),
                excluded_paths: vec![],
                quick_boot: None,
                limitations: vec![],
            }
        }

        fn roots(&self) -> &'static [(&'static str, &'static str)] {
            if self.backend == BackendKind::Android {
                ANDROID
            } else {
                IOS
            }
        }

        /// The flat map and the rich manifest must describe the same capture.
        pub fn metadata(&self) -> DriverResult<BTreeMap<String, String>> {
            let (backend, provenance, kind) = match self.backend {
                BackendKind::Android => ("android", "android-host", "android"),
                BackendKind::LinuxX86Sim => ("linux-x86sim", "linux-emulated", "x86sim"),
                BackendKind::MacNative => ("mac-native", "apple-hardware", "core_simulator"),
                _ => return Err(violation("unsupported capture backend")),
            };
            let android = self.backend == BackendKind::Android;
            let valid = (2..=255).contains(&self.bundle_id.len())
                && self
                    .bundle_id
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && (!android || self.bundle_id.contains('.'))
                && self.bundle_id.split('.').all(|s| {
                    !s.is_empty()
                        && (!android || s.as_bytes()[0].is_ascii_alphabetic())
                        && s.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b == b'_' || (!android && b == b'-')
                        })
                });
            if self.format != SCHEMA || !valid || (!android && self.quick_boot.is_some()) {
                return Err(violation("invalid capture schema, bundle ID or checkpoint"));
            }
            let consistency = if self.quick_boot.is_some() {
                "quiescent_device_snapshot"
            } else {
                "quiescent_app_container"
            };
            let mut map: BTreeMap<_, _> = [
                ("schema", SCHEMA),
                ("backend", backend),
                ("provenance", provenance),
                ("bundle_id", &self.bundle_id),
                ("consistency", consistency),
                ("identity_kind", kind),
                ("manifest_path", MANIFEST),
            ]
            .into_iter()
            .map(|(k, v)| (format!("simbox.driver.{k}"), v.to_owned()))
            .collect();
            if let Some(pin) = &self.quick_boot {
                for (key, value) in [
                    ("qb_tag", pin.qb_tag.to_string()),
                    ("qb_image_sha256", pin.qb_image_sha256.to_string()),
                    ("qb_payload_sha256", pin.qb_payload_sha256.to_string()),
                ] {
                    map.insert(format!("simbox.driver.android.{key}"), value);
                }
            }
            Ok(map)
        }

        /// Use the exact original path as the escape key, so identical bytes
        /// under two different names remain two independent files.
        pub fn encode_path(&self, path: &str) -> DriverResult<SafeRelPath> {
            validate_path(path)?;
            if path.split('/').any(is_keychain_artifact) {
                return Err(violation("Keychain path"));
            }
            let (tail, prefix) = self
                .roots()
                .iter()
                .find_map(|(root, prefix)| {
                    path.strip_prefix(root)?
                        .strip_prefix('/')
                        .map(|tail| (tail, prefix))
                })
                .ok_or_else(|| violation("path outside enrolled roots"))?;
            if let Ok(direct) = SafeRelPath::new(format!("{prefix}/{tail}")) {
                return Ok(direct);
            }
            SafeRelPath::new(format!(
                "state/escaped/{}.blob",
                Sha256Digest::of(path.as_bytes())
            ))
            .map_err(|_| violation("invalid escaped path"))
        }

        pub fn decode_path(&self, member: &SafeRelPath) -> DriverResult<String> {
            let path = if let Some(original) = self.escaped_paths.get(member) {
                original.clone()
            } else {
                self.roots()
                    .iter()
                    .find_map(|(root, prefix)| {
                        let tail = member.as_str().strip_prefix(prefix)?.strip_prefix('/')?;
                        Some(format!("{root}/{tail}"))
                    })
                    .ok_or_else(|| violation("unknown stored path"))?
            };
            if self.encode_path(&path)? != *member {
                return Err(violation("noncanonical driver path mapping"));
            }
            Ok(path)
        }
    }

    fn validate_path(path: &str) -> DriverResult<()> {
        if path.len() >= 4096
            || path.contains("..")
            || path.contains('\\')
            || path.chars().any(char::is_control)
            || path.split('/').count() > 254
            || path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part.len() > 255)
        {
            return Err(violation("unsafe relative container path"));
        }
        Ok(())
    }

    #[derive(Debug, Default)]
    pub struct ContainerStats {
        pub files: usize,
        pub bytes: u64,
        pub copy_stats: CopyStats,
    }

    impl ContainerStats {
        fn copy(
            &mut self,
            mut src: File,
            root: &File,
            target: &str,
            original: &str,
            mode: CopyMode,
        ) -> DriverResult<()> {
            let meta = src.metadata()?;
            let size = meta.len();
            let lower = original.to_ascii_lowercase();
            if meta.nlink() != 1
                || self.files >= MAX_SIMSTATE_FILES
                || size > MAX_SIMSTATE_DATA_BYTES - self.bytes
                || (size > MAX_SIMSTATE_JSON_BYTES
                    && (lower.ends_with(".plist")
                        || lower.ends_with(".json")
                        || lower.starts_with("shared_prefs/")
                        || lower.starts_with("library/preferences/")))
            {
                return Err(violation("hard link or oversized container payload"));
            }
            let mut parent = root.try_clone()?;
            let mut parts = target.split('/').rev();
            let name = parts
                .next()
                .ok_or_else(|| violation("missing target name"))?;
            for part in parts.rev() {
                parent = match cow::mkdir(&parent, part.as_ref()) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        cow::subdir(&parent, part.as_ref())?
                    }
                    other => other?,
                };
            }
            let (mut out, method) = cow::clone_into(&src, &parent, name.as_ref(), mode)?;
            src.rewind()?;
            out.rewind()?;
            if out.metadata()?.len() != size || cow::hash(&src)? != cow::hash(&out)? {
                return Err(violation("container changed while staging"));
            }
            cow::set_mode(&out, 0o600)?;
            parent.sync_all()?;
            self.copy_stats.record(method);
            self.files += 1;
            self.bytes += size;
            Ok(())
        }
    }

    fn stage_at(dest: &Path) -> DriverResult<(cow::Stage, &std::ffi::OsStr)> {
        let parent = cow::directory(
            dest.parent().ok_or_else(|| violation("missing parent"))?,
            false,
        )
        .map_err(unsafe_path)?;
        let name = dest
            .file_name()
            .ok_or_else(|| violation("missing destination"))?;
        Ok((cow::Stage::new(&parent)?, name))
    }

    /// Caller holds quiescence across staging and snapshot publication. The
    /// destination must be new. Any failure discards only our private stage.
    pub fn stage_container(
        source: &Path,
        dest: &Path,
        manifest: &mut DriverCaptureManifest,
        mode: CopyMode,
    ) -> DriverResult<ContainerStats> {
        manifest.metadata()?;
        let root = cow::directory(source, false).map_err(unsafe_path)?;
        // Refuse before creating the private stage, so a rejected request
        // never writes even a transient directory into the live container.
        if dest
            .parent()
            .ok_or_else(|| violation("missing parent"))?
            .canonicalize()?
            .starts_with(source.canonicalize()?)
        {
            return Err(violation("staging inside container"));
        }
        let (mut stage, name) = stage_at(dest)?;
        let protected = OpenFiles::current()?;
        let mut stats = ContainerStats::default();
        let mut escaped = BTreeMap::new();
        let mut excluded = Vec::new();
        let mut budget = cow::MAX_ENTRIES;
        let mut pending = Vec::new();
        for &(path, _) in manifest.roots() {
            match cow::descend(&root, Path::new(path)) {
                Ok(_) => pending.push(path.to_owned()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(unsafe_path(e)),
            }
        }
        while let Some(path) = pending.pop() {
            let dir = cow::descend(&root, Path::new(&path)).map_err(unsafe_path)?;
            for child in cow::names(&dir).map_err(unsafe_path)? {
                budget = budget
                    .checked_sub(1)
                    .ok_or_else(|| violation("too many container entries"))?;
                let leaf = child
                    .to_str()
                    .ok_or_else(|| violation("non UTF-8 container entry"))?;
                let original = format!("{path}/{leaf}");
                validate_path(&original)?;
                let kind = cow::kind(&dir, &child).map_err(unsafe_path)?;
                if !matches!(kind, FileType::Directory | FileType::RegularFile) {
                    return Err(violation("symlink or special file in container"));
                }
                if is_keychain_artifact(leaf) {
                    excluded.push(original);
                } else if kind == FileType::Directory {
                    pending.push(original);
                } else {
                    let src = cow::open_source(&dir, &child, &protected).map_err(unsafe_path)?;
                    let member = manifest.encode_path(&original)?;
                    stats.copy(src, &stage.dir, member.as_str(), &original, mode)?;
                    if member.as_str().starts_with("state/escaped/") {
                        escaped.insert(member, original);
                    }
                }
            }
        }
        manifest.escaped_paths = escaped;
        manifest.excluded_paths = excluded;
        let mut file = cow::create_file(&stage.dir, MANIFEST.as_ref())?;
        let bytes =
            serde_json::to_vec(manifest).map_err(|_| violation("invalid driver manifest"))?;
        if bytes.len() as u64 > MAX_SIMSTATE_JSON_BYTES {
            return Err(violation("driver manifest too large"));
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        // `cow::mkdir` deliberately leaves directory durability to the caller.
        // Sync every nested directory bottom-up before publishing the stage so
        // a crash cannot expose a tree whose intermediate parents were never
        // committed.
        cow::sync_tree(&stage.dir)?;
        stage.publish(name)?;
        Ok(stats)
    }

    /// Decode a digest-verified snapshot into a new private sibling. Live
    /// container swaps and permission changes belong to the individual driver.
    pub fn restore_container(
        store: &WorldStore,
        digest: Sha256Digest,
        dest: &Path,
        backend: BackendKind,
        bundle_id: &str,
    ) -> DriverResult<(DriverCaptureManifest, ContainerStats)> {
        let image = store.image(&digest.to_string()).map_err(|e| DriverError {
            code: DriverErrorCode::InvalidArtifact,
            ..e.into()
        })?;
        let mut bytes = Vec::new();
        image
            .file(Path::new(MANIFEST))
            .map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    DriverError {
                        code: DriverErrorCode::InvalidArtifact,
                        message: format!("missing {MANIFEST} in snapshot"),
                        hint: None,
                        ownership_unconfirmed: false,
                        source: Some(Box::new(e)),
                    }
                } else {
                    e.into()
                }
            })?
            .take(MAX_SIMSTATE_JSON_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_SIMSTATE_JSON_BYTES {
            return Err(violation("oversized driver manifest"));
        }
        let manifest: DriverCaptureManifest =
            serde_json::from_slice(&bytes).map_err(|_| violation("invalid driver manifest"))?;
        if manifest.backend != backend
            || manifest.bundle_id != bundle_id
            || manifest.metadata()? != image.manifest.metadata
        {
            return Err(violation("driver metadata mismatch"));
        }
        let (mut stage, name) = stage_at(dest)?;
        let mut stats = ContainerStats::default();
        let mut escaped = 0;
        for entry in &image.manifest.entries {
            if entry.sha256.is_none() || entry.path == Path::new(MANIFEST) {
                continue;
            }
            let member = SafeRelPath::new(
                entry
                    .path
                    .to_str()
                    .ok_or_else(|| violation("invalid member"))?,
            )
            .map_err(|_| violation("invalid member"))?;
            let original = manifest.decode_path(&member)?;
            if member.as_str().starts_with("state/escaped/") {
                escaped += 1;
            }
            stats.copy(
                image.file(&entry.path)?,
                &stage.dir,
                &original,
                &original,
                store.copy_mode(),
            )?;
        }
        if escaped != manifest.escaped_paths.len() {
            return Err(violation("unexpected escaped path entries"));
        }
        cow::sync_tree(&stage.dir)?;
        stage.publish(name)?;
        Ok((manifest, stats))
    }
}

#[test]
fn default_registry_includes_each_local_backend_once() {
    let registry = DriverRegistry::default_local();
    let backends: Vec<_> = registry
        .drivers
        .iter()
        .map(|driver| driver.backend())
        .collect();
    assert_eq!(backends.len(), 3);
    for backend in [
        BackendKind::Android,
        BackendKind::LinuxX86Sim,
        BackendKind::MacNative,
    ] {
        assert!(backends.contains(&backend));
    }
}

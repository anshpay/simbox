//! Linux `x86_64` zero-VM Apple Simulator driver (`linux-x86sim`, Tier 1).
//!
//! Enforces strict UUID + `device_dir` binding, rootless delegated cgroup v2
//! freeze/thaw (with `(pid, starttime_ticks)` `SIGSTOP`/`SIGCONT` fallback),
//! atomic `0o600` freeze/thaw intent journaling, canonical `WorldStore` container
//! staging with Keychain exclusion, and fail-closed `linux-emulated` provenance.
//!
//! Restore requires a stopped device and leaves it stopped. A frozen app can
//! retain open files in the old container, so stop the device before restore
//! and explicitly boot it afterwards to reopen files in the restored tree.

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::{OsStr, OsString},
    fs::{File, Permissions},
    io::{self, Read, Seek, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use rustix::fs::{self as rfs, AtFlags, FileType, FlockOperation, Mode, OFlags};
#[cfg(target_os = "linux")]
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use serde::{Deserialize, Serialize};
use simbox_kernel::{
    MonotonicGen, SafeSegment,
    lease::{Evidence, Observation},
    provenance::{BackendKind, HardwareProvenance, StepKind},
};

use super::*;
use crate::cow;
use identity::{
    InventoryRow, confirm_phone, named_phone, open_phone_dir, parse_inventory_json, phone_dir,
    phone_dir_gone, refuse_paired_phone, uuid_counts,
};
use processes::same_dir;

mod identity;
mod motion;
mod processes;

const DEFAULT_NODE_ID: &str = "local-x86sim";
const MAX_CMD_STDOUT_BYTES: usize = 1024 * 1024;
const MAX_CMD_STDERR_BYTES: usize = 256 * 1024;
const MAX_PROBE_CMD_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_FREEZE_RECORD_BYTES: u64 = 128 * 1024;
const MAX_FREEZE_JOURNAL_ENTRIES: usize = 1024;
const MAX_PROC_FILE_BYTES: u64 = 64 * 1024;
const MAX_PLIST_DEPTH: usize = 32;
const MAX_APP_BUNDLE_ENTRIES: usize = 16_384;
const DEFAULT_FREEZE_POLL_INTERVAL: Duration = Duration::from_millis(10);
const STOP_GRACE_PERIOD: Duration = Duration::from_millis(150);
const STOP_CLEANUP_BUDGET: Duration = Duration::from_millis(150);

const SUPPORTED_STEPS: &[StepKind] = &[
    StepKind::Preflight,
    StepKind::Boot,
    StepKind::DevRun,
    StepKind::Build,
    StepKind::Test,
    StepKind::XcTest,
    StepKind::Verify,
    StepKind::Sweep,
];

/// Injectable process signaling abstraction so unit tests can exercise the
/// `(pid, starttime_ticks)` `SIGSTOP`/`SIGCONT` and `SIGTERM`/`SIGKILL` paths
/// hermetically without signaling live host PIDs.
pub trait ProcessSignaler: Send + Sync {
    /// Bind the task before the driver validates its identity. Never fall back to kill(pid).
    fn pin(&self, proc_root: &Path, pid: u32) -> io::Result<Box<dyn PinnedProcess + '_>>;
}

pub trait PinnedProcess {
    fn signal(&self, sig: ProcessSignal) -> io::Result<()>;
}

struct PinnedTask<'a> {
    identity: BoundPid,
    handle: Box<dyn PinnedProcess + 'a>,
}

/// Subset of POSIX signals used by `X86SimDriver` for scoped simulator control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessSignal {
    Stop,
    Cont,
    Term,
    Kill,
}

#[derive(Debug, Default)]
pub struct OsProcessSignaler;

impl ProcessSignaler for OsProcessSignaler {
    #[cfg(not(target_os = "linux"))]
    fn pin(&self, _: &Path, _: u32) -> io::Result<Box<dyn PinnedProcess + '_>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    #[cfg(target_os = "linux")]
    fn pin(&self, proc_root: &Path, pid: u32) -> io::Result<Box<dyn PinnedProcess + '_>> {
        if proc_root != Path::new("/proc")
            || std::fs::read_link("/proc/self")? != Path::new(&std::process::id().to_string())
        {
            return Err(invalid_io(
                "procfs must describe the caller's PID namespace",
            ));
        }
        let raw = i32::try_from(pid).map_err(|_| invalid_io("PID out of i32 range"))?;
        let Some(target) = Pid::from_raw(raw) else {
            return Err(invalid_io("refusing invalid PID 0"));
        };
        if pid <= 1 || pid == std::process::id() {
            return Err(invalid_io("refusing to signal init or self"));
        }
        Ok(Box::new(pidfd_open(target, PidfdFlags::empty())?))
    }
}

#[cfg(target_os = "linux")]
impl PinnedProcess for std::os::fd::OwnedFd {
    fn signal(&self, sig: ProcessSignal) -> io::Result<()> {
        let native = match sig {
            ProcessSignal::Stop => Signal::STOP,
            ProcessSignal::Cont => Signal::CONT,
            ProcessSignal::Term => Signal::TERM,
            ProcessSignal::Kill => Signal::KILL,
        };
        pidfd_send_signal(self, native).map_err(io::Error::from)
    }
}

/// Configuration for `X86SimDriver`. All paths and host probes remain strictly
/// lazy; construction performs zero subprocesses and zero filesystem mutations.
pub struct X86SimConfig {
    pub node_id: SafeSegment,
    pub runner: Arc<dyn ToolRunner>,
    pub signaler: Arc<dyn ProcessSignaler>,
    pub host_os: String,
    pub host_arch: String,
    pub simbox_home: PathBuf,
    /// Where `simbox setup` keeps the programs it installs.
    pub setup_home: PathBuf,
    pub x86sim_data_dir: PathBuf,
    pub x86sim_binary: Option<PathBuf>,
    /// Optional delegated user cgroup v2 directory (e.g.
    /// `/sys/fs/cgroup/user.slice/user-1000.slice/...`). When `None`, discovered
    /// lazily from `<proc_root>/self/cgroup` on Linux without requiring root.
    pub cgroup_user_root: Option<PathBuf>,
    /// Procfs root (defaults to `/proc`; injectable for hermetic tests).
    pub proc_root: PathBuf,
    pub freeze_poll_interval: Duration,
    pub env_overrides: BTreeMap<String, String>,
}

impl X86SimConfig {
    pub fn default_host() -> Self {
        Self::host_at(crate::world::home())
    }

    pub(super) fn host_at(home: Option<PathBuf>) -> Self {
        let Ok(node_id) = SafeSegment::new(DEFAULT_NODE_ID) else {
            unreachable!("fixed ASCII node ID is a valid segment")
        };
        let simbox_home = home.unwrap_or_else(|| PathBuf::from("/tmp/simbox"));
        let setup_home =
            setup_home(|name| env::var_os(name)).unwrap_or_else(|| simbox_home.clone());
        let x86sim_data_dir = default_x86sim_data_dir(|name| env::var_os(name));
        Self {
            node_id,
            runner: Arc::new(DefaultToolRunner),
            signaler: Arc::new(OsProcessSignaler),
            host_os: if cfg!(target_os = "macos") {
                "darwin".into()
            } else {
                env::consts::OS.into()
            },
            host_arch: env::consts::ARCH.into(),
            simbox_home,
            setup_home,
            x86sim_data_dir,
            x86sim_binary: None,
            cgroup_user_root: None,
            proc_root: PathBuf::from("/proc"),
            freeze_poll_interval: DEFAULT_FREEZE_POLL_INTERVAL,
            env_overrides: BTreeMap::new(),
        }
    }
}

/// Linux `x86_64` zero-VM Apple Simulator `WorldDriver`.
pub struct X86SimDriver {
    cfg: X86SimConfig,
    container_io: Arc<dyn ContainerIo>,
    /// This host has no FUSE, so the `AppImage` had to be unpacked to run.
    unpacks_appimage: AtomicBool,
}

impl X86SimDriver {
    /// O(1) lazy default constructor used by `DriverRegistry::default_local()`.
    /// Performs zero subprocesses and zero filesystem mutations.
    pub fn new_default() -> Self {
        Self::with_config(X86SimConfig::default_host())
    }

    pub fn with_config(cfg: X86SimConfig) -> Self {
        Self {
            cfg,
            container_io: Arc::new(OsContainerIo),
            unpacks_appimage: AtomicBool::new(false),
        }
    }

    pub fn with_container_io(mut self, container_io: Arc<dyn ContainerIo>) -> Self {
        self.container_io = container_io;
        self
    }

    /// Explicit provenance gate for callers inspecting step admission directly.
    /// `linux-x86sim` has `HardwareProvenance::LinuxEmulated` and MUST fail
    /// closed on Apple-hardware-only steps (`Sign`, `Archive`, `Release`,
    /// `KmpLink`, `XcodeAsset`).
    pub fn check_step_provenance(step: StepKind) -> DriverResult<()> {
        if step.requires_apple() {
            return Err(DriverError {
                code: DriverErrorCode::ProvenanceRefused,
                message: format!(
                    "step {step:?} requires genuine Apple hardware; linux-x86sim has provenance 'linux-emulated'"
                ),
                hint: Some(
                    "Route Sign, Archive, Release, KmpLink, and XcodeAsset steps to a verified mac-native node."
                        .into(),
                ),
                ownership_unconfirmed: false,
                source: None,
            });
        }
        Ok(())
    }

    fn is_supported_host(&self) -> bool {
        self.cfg.host_os == "linux" && self.cfg.host_arch == "x86_64"
    }

    fn require_supported_host(&self) -> DriverResult<()> {
        if !self.is_supported_host() {
            return Err(DriverError {
                code: DriverErrorCode::UnsupportedHost,
                message: format!(
                    "linux-x86sim requires linux/x86_64 (current host: {}/{})",
                    self.cfg.host_os, self.cfg.host_arch
                ),
                hint: Some(
                    "Run linux-x86sim on an x86_64 Linux host or route to mac-native / android."
                        .into(),
                ),
                ownership_unconfirmed: false,
                source: None,
            });
        }
        Ok(())
    }

    fn find_binary(&self) -> Option<PathBuf> {
        if let Some(explicit) = &self.cfg.x86sim_binary {
            return Some(explicit.clone());
        }
        for candidate in [
            self.cfg.simbox_home.join("bin").join("x86sim"),
            self.cfg.simbox_home.join("x86sim").join("x86sim"),
        ] {
            if is_executable_regular_file(&candidate) {
                return Some(candidate);
            }
        }
        if let Some(found) = self.cfg.runner.which("x86sim") {
            return Some(found);
        }
        // `simbox setup` installs here.
        let installed = self.cfg.setup_home.join("engine/x86sim/current");
        ["x86sim.AppImage", "x86sim"]
            .map(|name| installed.join(name))
            .into_iter()
            .find(|path| is_executable_regular_file(path))
    }

    fn require_binary(&self) -> DriverResult<PathBuf> {
        self.require_supported_host()?;
        self.find_binary().ok_or_else(|| {
            DriverError {
            code: DriverErrorCode::MissingTool,
            message: "x86sim binary not found under SIMBOX_HOME or PATH".into(),
            hint: Some(
                "Install x86sim or add it to PATH; Tier 0 commands remain available without x86sim."
                    .into(),
            ),
            ownership_unconfirmed: false,
            source: None,
        }
        })
    }

    fn run_x86sim(
        &self,
        binary: &Path,
        args: Vec<String>,
        timeout: Duration,
    ) -> DriverResult<CommandOutput> {
        self.run_x86sim_with_input(binary, args, Vec::new(), timeout)
    }

    fn run_x86sim_with_input(
        &self,
        binary: &Path,
        mut args: Vec<String>,
        input: Vec<u8>,
        timeout: Duration,
    ) -> DriverResult<CommandOutput> {
        if timeout.is_zero() {
            return Err(DriverError::new(
                DriverErrorCode::Timeout,
                "deadline expired before invoking x86sim",
            ));
        }
        let deadline = Instant::now() + timeout;
        let appimage = is_appimage(binary);
        if appimage {
            args.insert(0, "x86sim".into());
        }
        let mut env_overrides = self.cfg.env_overrides.clone();
        env_overrides.insert("LC_ALL".into(), "C".into());
        // x86Sim must use the folder that this driver reads.
        let Some(data) = self.cfg.x86sim_data_dir.to_str() else {
            return Err(DriverError::new(
                DriverErrorCode::InvalidInput,
                "the path of x86Sim's data folder is not valid UTF-8",
            ));
        };
        env_overrides.insert("X86SIM_DATA".into(), data.into());
        let mut spec = CommandSpec {
            program: binary.to_path_buf(),
            args,
            env_overrides,
            max_stdin_bytes: input.len(),
            stdin: (!input.is_empty()).then_some(input),
            timeout,
            max_stdout_bytes: MAX_CMD_STDOUT_BYTES,
            max_stderr_bytes: MAX_CMD_STDERR_BYTES,
        };
        let out = self.cfg.runner.run(&spec)?;
        // Without FUSE an AppImage stops before x86Sim starts, so running it again is safe.
        if !appimage || !is_fuse_error(&out) {
            return Ok(out);
        }
        self.unpacks_appimage.store(true, Ordering::Relaxed);
        spec.env_overrides
            .insert("APPIMAGE_EXTRACT_AND_RUN".into(), "1".into());
        spec.timeout = Self::remaining(deadline)?;
        self.cfg.runner.run(&spec)
    }

    fn remaining(deadline: Instant) -> DriverResult<Duration> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| DriverError::new(DriverErrorCode::Timeout, "operation deadline expired"))
    }

    fn freeze_dir(&self) -> PathBuf {
        self.cfg.simbox_home.join("x86sim").join("freeze")
    }

    fn staging_parent_dir(&self) -> PathBuf {
        self.cfg.simbox_home.join("x86sim").join("staging")
    }

    fn devices_root(&self) -> PathBuf {
        self.cfg.x86sim_data_dir.join("var")
    }

    fn resolve_cgroup_user_root(&self) -> Option<PathBuf> {
        if let Some(configured) = &self.cfg.cgroup_user_root {
            return validate_cgroup_root_dir(configured).then(|| configured.clone());
        }
        if !cfg!(target_os = "linux") {
            return None;
        }
        discover_linux_user_cgroup(&self.cfg.proc_root)
    }

    fn validate_expected_identity(
        &self,
        selector: &DeviceSelector,
    ) -> DriverResult<Option<X86SimIdentityParts>> {
        let Some(expected) = &selector.expected_identity else {
            return Ok(None);
        };
        let DeviceIdentity::X86Sim {
            device_name,
            uuid,
            device_dir,
        } = expected
        else {
            return Err(DriverError {
                code: DriverErrorCode::IdentityMismatch,
                message: "expected_identity variant does not match linux-x86sim backend".into(),
                hint: Some("Supply a DeviceIdentity::X86Sim identity.".into()),
                ownership_unconfirmed: false,
                source: None,
            });
        };
        if device_name != &selector.name {
            return Err(DriverError {
                code: DriverErrorCode::IdentityMismatch,
                message: format!(
                    "expected_identity device_name '{}' does not match selector '{}'",
                    device_name, selector.name
                ),
                hint: Some("Bind selector.name and expected_identity to the same device.".into()),
                ownership_unconfirmed: false,
                source: None,
            });
        }
        let canonical_uuid = parse_canonical_uuid(uuid).ok_or_else(|| DriverError {
            code: DriverErrorCode::IdentityMismatch,
            message: format!("invalid canonical RFC 4122 UUID '{uuid}'"),
            hint: Some("Use a canonical 36-character RFC 4122 UUID.".into()),
            ownership_unconfirmed: false,
            source: None,
        })?;
        let canonical_dir = phone_dir(&self.devices_root(), device_dir)?;
        Ok(Some(X86SimIdentityParts {
            device_name: device_name.clone(),
            uuid: canonical_uuid,
            device_dir: canonical_dir,
            original: expected.clone(),
        }))
    }

    fn query_inventory(&self, binary: &Path, timeout: Duration) -> DriverResult<Vec<InventoryRow>> {
        let out = self.run_x86sim(
            binary,
            vec!["device".into(), "list".into(), "--json".into()],
            timeout,
        )?;
        if out.status_code != Some(0) || out.stdout_truncated {
            return Err(DriverError {
                code: DriverErrorCode::CommandFailed,
                message: format!(
                    "x86sim device list --json failed (status={:?}, truncated={}): {}",
                    out.status_code,
                    out.stdout_truncated,
                    truncate_stderr(&out.stderr)
                ),
                hint: Some("Check x86sim installation and runtime permissions.".into()),
                ownership_unconfirmed: false,
                source: None,
            });
        }
        let text = std::str::from_utf8(&out.stdout).map_err(|_| {
            DriverError::new(
                DriverErrorCode::CommandFailed,
                "x86sim device list --json returned non-UTF-8 output",
            )
        })?;
        parse_inventory_json(text, &self.devices_root())
    }

    fn resolve_target_device(
        &self,
        rows: &[InventoryRow],
        selector: &DeviceSelector,
        freeze_scan: &FreezeJournalScan,
    ) -> DriverResult<ResolvedDevice> {
        // Only teardown may reconcile an interrupted stop. In particular, a
        // stopped or absent inventory row cannot authorize lease clearance.
        let device = self.resolve_inventory_device(rows, selector, freeze_scan);
        if freeze_scan
            .teardowns
            .values()
            .any(|r| r.device_name == selector.name.as_str())
            || device
                .as_ref()
                .is_ok_and(|d| freeze_scan.teardowns.contains_key(&d.uuid))
        {
            return Err(unconfirmed(DriverError::new(
                DriverErrorCode::UnconfirmedEffect,
                "previous x86sim teardown requires reconciliation",
            )));
        }
        device
    }

    fn resolve_inventory_device(
        &self,
        rows: &[InventoryRow],
        selector: &DeviceSelector,
        freeze_scan: &FreezeJournalScan,
    ) -> DriverResult<ResolvedDevice> {
        let expected = self.validate_expected_identity(selector)?;
        if freeze_scan.incomplete {
            return Err(DriverError {
                ownership_unconfirmed: true,
                ..DriverError::new(
                    DriverErrorCode::UnconfirmedEffect,
                    "cannot verify device with an incomplete freeze journal",
                )
            });
        }
        // Reject duplicate UUID claims across the entire inventory first.
        let uuid_counts = uuid_counts(rows);
        if let Some(exp) = &expected
            && uuid_counts.get(exp.uuid.as_str()).copied().unwrap_or(0) > 1
        {
            return Err(DriverError::new(
                DriverErrorCode::IdentityAmbiguous,
                format!(
                    "multiple x86sim devices claim canonical UUID '{}'",
                    exp.uuid
                ),
            ));
        }

        let name_matches: Vec<&InventoryRow> =
            rows.iter().filter(|r| r.name == selector.name).collect();
        if name_matches.len() > 1 {
            return Err(DriverError::new(
                DriverErrorCode::IdentityAmbiguous,
                format!(
                    "multiple x86sim devices are called '{}'; rename one in x86Sim",
                    selector.name
                ),
            ));
        }

        let matched = if let Some(exp) = &expected {
            // Check by UUID first, then check name conflict.
            let uuid_match = rows.iter().find(|r| r.uuid_claims.contains(&exp.uuid));
            if let Some(row) = uuid_match {
                if row.uuid_claims.len() > 1 {
                    return Err(DriverError::new(
                        DriverErrorCode::IdentityAmbiguous,
                        "conflicting inventory row claims the expected UUID",
                    ));
                }
                if row.name != exp.device_name {
                    return Err(DriverError::new(
                        DriverErrorCode::IdentityMismatch,
                        format!(
                            "UUID '{}' belongs to device '{}', not '{}'",
                            exp.uuid, row.name, exp.device_name
                        ),
                    ));
                }
                row
            } else if let Some(name_row) = name_matches
                .first()
                .copied()
                .or_else(|| rows.iter().find(|r| r.device_dir == exp.device_dir))
            {
                return Err(DriverError {
                    code: DriverErrorCode::IdentityMismatch,
                    message: format!(
                        "device '{}' now has UUID {:?}, expected '{}'",
                        selector.name, name_row.uuid_claims, exp.uuid
                    ),
                    hint: Some(
                        "Refusing to operate on a replacement simulator with a different UUID."
                            .into(),
                    ),
                    ownership_unconfirmed: false,
                    source: None,
                });
            } else {
                return Err(DriverError::new(
                    DriverErrorCode::DeviceNotFound,
                    format!(
                        "x86sim device '{}' (UUID {}) not found",
                        selector.name, exp.uuid
                    ),
                ));
            }
        } else {
            let Some(row) = name_matches.first().copied() else {
                return Err(DriverError::new(
                    DriverErrorCode::DeviceNotFound,
                    format!("x86sim device '{}' not found", selector.name),
                ));
            };
            row
        };

        let uuid = matched.uuid()?.clone();
        if uuid_counts.get(uuid.as_str()).copied().unwrap_or(0) > 1 {
            return Err(DriverError::new(
                DriverErrorCode::IdentityAmbiguous,
                format!("duplicate inventory rows claim UUID '{uuid}'"),
            ));
        }
        let device_dir = phone_dir(&self.devices_root(), &matched.device_dir)?;
        if let Some(exp) = &expected
            && (exp.uuid != uuid || exp.device_dir != device_dir)
        {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                format!(
                    "resolved identity for '{}' does not match expected UUID/device_dir",
                    selector.name
                ),
            ));
        }

        if freeze_scan.restores.contains(&uuid) {
            return Err(unconfirmed(DriverError::new(
                DriverErrorCode::UnconfirmedEffect,
                format!(
                    "Keep the device stopped. Inspect {uuid}.restoring and {uuid}.restoring-removal \
                     in x86sim/freeze. The intent and any pending removal marker block reuse. \
                     A marker containing only 'confirmed' and a newline can stay. Verify the app \
                     container and sync repaired files and all affected directories through \
                     app-state before removing the intent and any pending marker. Then sync \
                     the freeze directory."
                ),
            )));
        }
        let frozen_record = freeze_scan.records.get(&uuid).cloned();
        if frozen_record
            .as_ref()
            .is_some_and(|r| r.device_name != matched.name.as_str() || r.device_dir != device_dir)
        {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "freeze record does not match device identity",
            ));
        }
        // Even next to a freeze record, x86Sim's own pause is not ours to undo.
        if matched.paused {
            return Err(paused_elsewhere());
        }
        // A pending freeze also blocks the running/stopped fast paths. Only a
        // verified record may authorize reuse, but either phase can be resumed.
        let state = normalize_device_state(&matched.state, frozen_record.is_some());
        if state == "frozen" && frozen_record.is_none() {
            return Err(paused_elsewhere());
        }
        let identity = expected
            .map(|e| e.original)
            .unwrap_or_else(|| DeviceIdentity::X86Sim {
                device_name: matched.name.clone(),
                uuid: uuid.clone(),
                device_dir: device_dir.clone(),
            });

        Ok(ResolvedDevice {
            identity,
            device_name: matched.name.clone(),
            uuid,
            device_dir,
            state,
            runtime: matched.runtime.clone(),
            frozen_record,
        })
    }

    fn teardown_inventory_cleared(
        &self,
        rows: &[InventoryRow],
        device: &ResolvedDevice,
        deleted: bool,
    ) -> bool {
        let bound = device.bound_selector();
        match self.resolve_target_device(rows, &bound, &FreezeJournalScan::default()) {
            Ok(found) => !deleted && found.state == "stopped",
            Err(err) => {
                err.code == DriverErrorCode::DeviceNotFound && phone_dir_gone(&device.device_dir)
            }
        }
    }

    /// Opens `app-state`, the folder this driver's capture and restore use.
    /// Neither may create it: no app would read data placed there.
    fn open_app_state(&self, device_dir: &Path) -> DriverResult<File> {
        let device_dir = phone_dir(&self.devices_root(), device_dir)?;
        let phone = open_phone_dir(&self.devices_root(), &device_dir).map_err(|e| {
            container_violation_with_source("x86sim device directory missing or symlinked", e)
        })?;
        match cow::subdir(&phone, OsStr::new("app-state")) {
            Ok(dir) => Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(DriverError {
                hint: Some("x86Sim keeps app data in data/Containers, which Simbox cannot save or restore yet.".into()),
                ..DriverError::new(
                    DriverErrorCode::CapabilityUnsupported,
                    "saving and restoring app data is not supported yet for this x86Sim phone (it has no app-state folder); no app data was changed",
                )
            }),
            Err(e) => Err(container_violation_with_source(
                "x86sim app-state parent is symlinked or not a directory",
                e,
            )),
        }
    }

    fn open_contained_app_container(
        &self,
        device_dir: &Path,
        bundle_id: &str,
    ) -> DriverResult<PathBuf> {
        cow::subdir(&self.open_app_state(device_dir)?, bundle_id.as_ref()).map_err(|e| {
            container_violation_with_source(
                "x86sim app container missing, non-directory, or symlinked",
                e,
            )
        })?;
        let app_path = device_dir.join("app-state").join(bundle_id);
        let canon = app_path.canonicalize().map_err(|e| {
            container_violation_with_source("cannot canonicalize app container path", e)
        })?;
        if !canon.starts_with(device_dir) {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "x86sim app container escapes device root",
            ));
        }
        Ok(canon)
    }

    fn freeze_device_locked(
        &self,
        device_name: &SafeSegment,
        uuid: &str,
        device_dir: &Path,
        quiesce_timeout: Duration,
    ) -> DriverResult<(FreezeRecord, Vec<String>)> {
        let mut warnings = Vec::new();
        let mut record = FreezeRecord::pending(device_name, uuid, device_dir);
        let deadline = Instant::now() + quiesce_timeout;
        match self.device_cgroup(uuid)? {
            Ok(cg_dir) => {
                record.mode = FreezeBackend::CgroupV2;
                record.cgroup_rel = Some(device_cgroup_name(uuid));
                self.freeze_via_cgroup_v2(&cg_dir, &mut record, deadline)?;
                return Ok((record, warnings));
            }
            Err(warning) => warnings.push(warning),
        }

        self.freeze_signals_locked(&mut record, deadline)?;
        Ok((record, warnings))
    }

    /// The phone's own cgroup, or why its processes have to be paused one by one.
    fn device_cgroup(&self, uuid: &str) -> DriverResult<Result<File, String>> {
        let Some(cg_root) = self.resolve_cgroup_user_root() else {
            return Ok(Err(
                "delegated cgroup v2 freezer unavailable; using (pid, starttime_ticks) SIGSTOP fallback"
                    .into(),
            ));
        };
        let cg_rel = device_cgroup_name(uuid);
        let cg_root_fd = cow::directory(&cg_root, false).map_err(|e| DriverError {
            source: Some(Box::new(e)),
            ..DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "delegated cgroup v2 root became unavailable",
            )
        })?;
        match cow::subdir(&cg_root_fd, cg_rel.as_ref()) {
            Ok(cg_dir) => Ok(Ok(cg_dir)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Err(format!(
                "dedicated cgroup '{cg_rel}' not present; falling back to pidfd/SIGSTOP quiescence"
            ))),
            Err(e) => Err(DriverError {
                source: Some(Box::new(e)),
                ..DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    format!("unsafe or unreadable device cgroup '{cg_rel}'"),
                )
            }),
        }
    }

    fn freeze_signals_locked(
        &self,
        record: &mut FreezeRecord,
        deadline: Instant,
    ) -> DriverResult<()> {
        let result = self.freeze_via_sigstop(record, deadline);
        if let Err(err) = result.and_then(|()| self.finalize_freeze(record)) {
            if record.pids.is_empty() {
                return Err(err);
            }
            let rollback =
                self.thaw_record(record, deadline.saturating_duration_since(Instant::now()));
            return Err(self.after_rollback(record, err, rollback));
        }
        Ok(())
    }

    fn finalize_freeze(&self, record: &mut FreezeRecord) -> DriverResult<()> {
        record.frozen = true;
        record.ownership_unconfirmed = false;
        write_freeze_record(&self.freeze_dir(), record)
    }

    fn after_rollback(
        &self,
        record: &mut FreezeRecord,
        mut err: DriverError,
        rollback: DriverResult<()>,
    ) -> DriverError {
        if let Err(cleanup) =
            rollback.and_then(|()| clear_freeze_and_intent(&self.freeze_dir(), &record.uuid))
        {
            err.ownership_unconfirmed = true;
            err.message
                .push_str(&format!("; rollback unconfirmed: {cleanup}"));
            record.ownership_unconfirmed = true;
            if let Err(journal) = write_freeze_record(&self.freeze_dir(), record) {
                err.message
                    .push_str(&format!("; could not persist recovery record: {journal}"));
            }
        }
        err
    }

    fn freeze_via_cgroup_v2(
        &self,
        cg_dir: &File,
        record: &mut FreezeRecord,
        deadline: Instant,
    ) -> DriverResult<()> {
        let (uuid, device_dir) = (&record.uuid.clone(), &record.device_dir.clone());
        let meta = cg_dir.metadata()?;
        record.cgroup_id = Some((meta.dev(), meta.ino()));
        record.pids = self.check_group(cg_dir, uuid, device_dir)?;
        write_freeze_record(&self.freeze_dir(), record)?;
        // Members can change, and someone else can freeze the group, while the
        // journal is being synced. Nothing is undone until this call has frozen it.
        if let Err(err) = self
            .verify_recorded_group(cg_dir, record)
            .and_then(|()| Self::remaining(deadline))
            .and_then(|_| refuse_frozen_group(cg_dir))
            .and_then(|()| write_cgroup_freeze(cg_dir, true))
        {
            return Err(self.after_rollback(record, err, Ok(())));
        }
        let result = self
            .wait_for_cgroup(cg_dir, true, deadline)
            .and_then(|()| self.verify_cgroup_procs(cg_dir, uuid, device_dir))
            .and_then(|post_pids| {
                // A verified process outside the group would keep running while it is frozen.
                if self.whole_phone(uuid, device_dir)? != post_pids {
                    return Err(DriverError::new(
                        DriverErrorCode::QuiescenceFailed,
                        "simulator processes changed while its cgroup was being frozen",
                    ));
                }
                if record
                    .pids
                    .iter()
                    .any(|pid| post_pids.binary_search(pid).is_err())
                {
                    return Err(DriverError::new(
                        DriverErrorCode::QuiescenceFailed,
                        "bound simulator PID escaped cgroup.procs during freeze",
                    ));
                }
                record.pids = post_pids;
                self.finalize_freeze(record)
            });
        if let Err(err) = result {
            // Roll back on the pinned descriptor even if the path was replaced. This
            // group was frozen above, so resume it whatever has joined or left since.
            let rollback = Self::verify_group_identity(cg_dir, record)
                .and_then(|()| write_cgroup_freeze(cg_dir, false))
                .and_then(|()| self.wait_for_cgroup(cg_dir, false, deadline));
            return Err(self.after_rollback(record, err, rollback));
        }
        Ok(())
    }

    /// The processes in a group that Simbox may freeze. Changes nothing.
    fn check_group(
        &self,
        cg_dir: &File,
        uuid: &str,
        device_dir: &Path,
    ) -> DriverResult<Vec<BoundPid>> {
        refuse_frozen_group(cg_dir)?;
        let pids = self.verify_cgroup_procs(cg_dir, uuid, device_dir)?;
        self.whole_phone(uuid, device_dir)?;
        if pids.is_empty() {
            return Err(DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "device cgroup.procs contains no verified simulator processes",
            ));
        }
        Ok(pids)
    }

    fn wait_for_cgroup(&self, cg_dir: &File, frozen: bool, deadline: Instant) -> DriverResult<()> {
        loop {
            if read_cgroup_frozen(cg_dir)? == Some(frozen) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(DriverError::new(
                    if frozen {
                        DriverErrorCode::QuiescenceFailed
                    } else {
                        DriverErrorCode::Timeout
                    },
                    format!(
                        "timed out waiting for cgroup.events 'frozen {}'",
                        u8::from(frozen)
                    ),
                ));
            }
            let sleep_for = self
                .cfg
                .freeze_poll_interval
                .min(deadline.saturating_duration_since(Instant::now()));
            if !sleep_for.is_zero() {
                thread::sleep(sleep_for);
            }
        }
    }

    fn verify_cgroup_procs(
        &self,
        cg_dir: &File,
        uuid: &str,
        device_dir: &Path,
    ) -> DriverResult<Vec<BoundPid>> {
        // Refuse cgroups with descendant sub-cgroups (cgroup.freeze is recursive in v2).
        for entry in cow::names(cg_dir).map_err(|e| DriverError {
            source: Some(Box::new(e)),
            ..DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "failed to inspect device cgroup directory",
            )
        })? {
            if cow::kind(cg_dir, &entry)? == FileType::Directory {
                return Err(DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    "refusing to control cgroup containing descendant sub-cgroups",
                ));
            }
        }

        let raw = read_anchored_file(cg_dir, OsStr::new("cgroup.procs"), MAX_PROC_FILE_BYTES)
            .map_err(|e| DriverError {
                source: Some(Box::new(e)),
                ..DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    "failed to read cgroup.procs",
                )
            })?;
        let text = std::str::from_utf8(&raw).map_err(|_| {
            DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "non-UTF-8 content in cgroup.procs",
            )
        })?;
        let mut members = BTreeSet::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pid: u32 = trimmed.parse().map_err(|_| {
                DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    format!("invalid PID '{trimmed}' in cgroup.procs"),
                )
            })?;
            members.insert(pid);
        }
        let verified = self.discover_bound_pids(uuid, device_dir)?;
        if !members.iter().copied().eq(verified.iter().map(|bp| bp.pid)) {
            return Err(DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "cgroup.procs does not exactly match the verified simulator process tree",
            ));
        }
        Ok(verified)
    }

    fn verify_group_identity(dir: &File, record: &FreezeRecord) -> DriverResult<()> {
        let meta = dir.metadata()?;
        if record.cgroup_id != Some((meta.dev(), meta.ino())) || record.pids.is_empty() {
            return Err(DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "device cgroup identity changed since freeze",
            ));
        }
        Ok(())
    }

    fn verify_recorded_group(&self, dir: &File, record: &FreezeRecord) -> DriverResult<()> {
        Self::verify_group_identity(dir, record)?;
        if self.verify_cgroup_procs(dir, &record.uuid, &record.device_dir)? != record.pids {
            return Err(DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "device cgroup identity or membership changed since freeze",
            ));
        }
        Ok(())
    }

    fn open_recorded_group(&self, record: &FreezeRecord) -> DriverResult<File> {
        let name = format!("simbox-x86sim-{}", record.uuid);
        if record.cgroup_rel.as_ref() != Some(&name) {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "freeze record cgroup_rel does not match bound UUID",
            ));
        }
        let root = self.resolve_cgroup_user_root().ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "delegated cgroup root unavailable",
            )
        })?;
        let dir = cow::subdir(&cow::directory(&root, false)?, name.as_ref()).map_err(|e| {
            DriverError {
                source: Some(Box::new(e)),
                ..DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    "cannot open recorded device cgroup",
                )
            }
        })?;
        Self::verify_group_identity(&dir, record)?;
        Ok(dir)
    }

    fn freeze_via_sigstop(&self, record: &mut FreezeRecord, deadline: Instant) -> DriverResult<()> {
        let uuid = &record.uuid;
        let device_dir = &record.device_dir;
        // Refuse before stopping anything, and again before reporting success.
        self.whole_phone(uuid, device_dir)?;
        loop {
            let discovered = self.discover_bound_pids(uuid, device_dir)?;
            if discovered.is_empty() && record.pids.is_empty() {
                return Err(no_verified_processes());
            }
            let new_tasks: Vec<_> = discovered
                .iter()
                .copied()
                .filter(|bp| {
                    record
                        .pids
                        .binary_search_by_key(&bp.pid, |p| p.pid)
                        .is_err()
                })
                .collect();
            let newly_signaled = !new_tasks.is_empty();
            if newly_signaled {
                let pinned = self.pin_bound_pids(&new_tasks, uuid, device_dir)?;
                for task in pinned {
                    let bp = task.identity;
                    let index = record.pids.partition_point(|p| p.pid < bp.pid);
                    record.pids.insert(index, bp);
                    // Include this generation before SIGSTOP, retaining all earlier
                    // targets even if the next discovery finds another child.
                    if let Err(err) = write_freeze_record(&self.freeze_dir(), record) {
                        record.pids.remove(index);
                        return Err(err);
                    }
                    if let Err(err) = Self::remaining(deadline) {
                        record.pids.remove(index);
                        return Err(if record.pids.is_empty() {
                            self.after_rollback(record, err, Ok(()))
                        } else {
                            err
                        });
                    }
                    task.handle
                        .signal(ProcessSignal::Stop)
                        .map_err(|err| DriverError {
                            source: Some(Box::new(err)),
                            ..DriverError::new(
                                DriverErrorCode::QuiescenceFailed,
                                format!("failed to send SIGSTOP to bound PID {}", bp.pid),
                            )
                        })?;
                }
            }

            let mut all_stopped = !discovered.is_empty();
            for bp in &discovered {
                match self.read_proc_stat(bp.pid)? {
                    Some(stat) if stat.starttime_ticks == bp.starttime_ticks => {
                        if !matches!(stat.state, 'T' | 't') {
                            all_stopped = false;
                        }
                    }
                    Some(_) => {
                        return Err(DriverError::new(
                            DriverErrorCode::QuiescenceFailed,
                            format!("PID {} starttime changed during freeze", bp.pid),
                        ));
                    }
                    None => {
                        // Process exited while stopping.
                    }
                }
            }

            if all_stopped && !newly_signaled {
                // Confirm fixed point: rescan once more to ensure no new child appeared.
                let rescan = self.whole_phone(uuid, device_dir)?;
                if !rescan.is_empty() && rescan == record.pids {
                    return Ok(());
                }
            }

            if Instant::now() >= deadline {
                return Err(DriverError {
                    code: DriverErrorCode::QuiescenceFailed,
                    message: "timed out waiting for bound simulator PIDs to enter stopped state"
                        .into(),
                    hint: Some(
                        "Increase quiesce_timeout or use delegated cgroup v2 freezing.".into(),
                    ),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
            let sleep_for = self
                .cfg
                .freeze_poll_interval
                .min(deadline.saturating_duration_since(Instant::now()));
            if !sleep_for.is_zero() {
                thread::sleep(sleep_for);
            }
        }
    }

    fn recover_thaw(
        &self,
        record: &FreezeRecord,
        scan: &FreezeJournalScan,
        deadline: Instant,
    ) -> DriverResult<LifecycleTransition> {
        self.resume_record(record, deadline, Some(scan))
            .map_err(unconfirmed)
    }

    fn thaw_record(&self, record: &FreezeRecord, timeout: Duration) -> DriverResult<()> {
        self.resume_record(record, Instant::now() + timeout, None)
            .map(|_| ())
            .map_err(unconfirmed)
    }

    fn resume_record(
        &self,
        record: &FreezeRecord,
        deadline: Instant,
        recovery: Option<&FreezeJournalScan>,
    ) -> DriverResult<LifecycleTransition> {
        if record.pids.is_empty() {
            return Err(DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "freeze record has no bound processes",
            ));
        }
        // Rollback and temporary freezes manage their own journal. For a
        // recovery, only an intent from a previous attempt can explain frozen 0.
        let prior_intent = recovery.is_some_and(|scan| scan.has_intent_for(&record.uuid));
        let needs_intent = recovery.is_some() && !prior_intent;
        let prepare = || -> DriverResult<()> {
            if needs_intent {
                write_thaw_intent(&self.freeze_dir(), &record.uuid)?;
            }
            if recovery.is_some() {
                Self::remaining(deadline)?;
            }
            Ok(())
        };
        match record.mode {
            FreezeBackend::CgroupV2 => {
                let group = self.open_recorded_group(record);
                // Never turn an unexplained thaw into a matching intent on retry.
                if let Ok(dir) = &group
                    && (record.frozen || prior_intent)
                {
                    let frozen = read_cgroup_frozen(dir)?;
                    if frozen == Some(false) && prior_intent {
                        // A pending freeze can still be taking effect at frozen 0.
                        // Require evidence that its request was actually cancelled.
                        if record.frozen
                            || read_anchored_file(dir, OsStr::new("cgroup.freeze"), 16)?
                                .trim_ascii()
                                == b"0"
                        {
                            self.verify_cgroup_procs(dir, &record.uuid, &record.device_dir)?;
                            return Ok(LifecycleTransition::AlreadyRunning);
                        }
                    }
                    if record.frozen && frozen != Some(true) {
                        return Err(DriverError::new(
                            DriverErrorCode::QuiescenceFailed,
                            "recorded cgroup is not frozen",
                        ));
                    }
                }
                // Retain the request on failed group verification, but never
                // issue a control write until the group has been verified.
                prepare()?;
                let cg_dir = group?;
                self.verify_recorded_group(&cg_dir, record)?;
                write_cgroup_freeze(&cg_dir, false)?;
                self.wait_for_cgroup(&cg_dir, false, deadline)?;
                self.verify_cgroup_procs(&cg_dir, &record.uuid, &record.device_dir)?;
                Ok(LifecycleTransition::Thawed)
            }
            FreezeBackend::PidSignal => {
                prepare()?;
                self.resume_bound_pids(record)?;
                loop {
                    let mut any_stopped = false;
                    for bp in &record.pids {
                        if let Some(stat) = self.read_proc_stat(bp.pid)?
                            && stat.starttime_ticks == bp.starttime_ticks
                            && matches!(stat.state, 'T' | 't')
                        {
                            any_stopped = true;
                        }
                    }
                    if !any_stopped {
                        return Ok(LifecycleTransition::Thawed);
                    }
                    if Instant::now() >= deadline {
                        return Err(DriverError {
                            ownership_unconfirmed: true,
                            ..DriverError::new(
                                DriverErrorCode::Timeout,
                                "timed out waiting for thawed simulator PIDs to resume",
                            )
                        });
                    }
                    let sleep_for = self
                        .cfg
                        .freeze_poll_interval
                        .min(deadline.saturating_duration_since(Instant::now()));
                    if !sleep_for.is_zero() {
                        thread::sleep(sleep_for);
                    }
                }
            }
        }
    }

    // A cgroup can turn over its entire cohort after thaw. Reopen and
    // authenticate the current tree after the inventory call. Only a surviving
    // recorded generation provides affirmative ownership evidence.
    fn confirm_running_after_thaw(
        &self,
        record: &FreezeRecord,
        device: &ResolvedDevice,
    ) -> DriverResult<bool> {
        let live = match record.mode {
            FreezeBackend::CgroupV2 => {
                let dir = self.open_recorded_group(record)?;
                if read_cgroup_frozen(&dir)? != Some(false) {
                    return Err(DriverError::new(
                        DriverErrorCode::QuiescenceFailed,
                        "device cgroup did not remain thawed",
                    ));
                }
                self.verify_cgroup_procs(&dir, &record.uuid, &record.device_dir)?
            }
            FreezeBackend::PidSignal => {
                self.discover_bound_pids(&record.uuid, &record.device_dir)?
            }
        };
        let mut running = false;
        if device.state == "running" {
            for task in live {
                if self.read_proc_stat(task.pid)?.is_some_and(|stat| {
                    stat.starttime_ticks == task.starttime_ticks
                        && !matches!(stat.state, 'Z' | 'X' | 'T' | 't')
                }) {
                    if record.pids.binary_search(&task).is_ok() {
                        return Ok(true);
                    }
                    running = true;
                }
            }
        }
        if running && record.mode == FreezeBackend::CgroupV2 {
            return Ok(false);
        }
        Err(DriverError::new(
            DriverErrorCode::UnconfirmedEffect,
            "cannot confirm a running bound simulator after thaw",
        ))
    }

    fn discover_bound_pids(&self, uuid: &str, device_dir: &Path) -> DriverResult<Vec<BoundPid>> {
        let proc_fd = cow::directory(&self.cfg.proc_root, false)?;
        let binary = rfs::stat(self.require_binary()?).map_err(io::Error::from)?;
        let mut children: BTreeMap<u32, Vec<BoundPid>> = BTreeMap::new();
        let mut pending = Vec::new();
        let mut exited = Vec::new();
        for name in cow::names(&proc_fd)? {
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if pid <= 1 || (self.cfg.proc_root == Path::new("/proc") && pid == std::process::id()) {
                continue;
            }
            let Some(stat) = self.read_proc_stat(pid)? else {
                continue;
            };
            if matches!(stat.state, 'Z' | 'X') {
                continue;
            }
            let task = BoundPid {
                pid,
                starttime_ticks: stat.starttime_ticks,
            };
            children.entry(stat.parent).or_default().push(task);

            // argv[0], comm and inherited environment alone cannot authenticate a root.
            // Follow only the kernel's exe link and compare to the configured executable.
            let Ok(dir) = cow::subdir(&proc_fd, &name) else {
                continue;
            };
            if !rfs::statat(&dir, "exe", AtFlags::empty())
                .is_ok_and(|exe| (exe.st_dev, exe.st_ino) == (binary.st_dev, binary.st_ino))
            {
                continue;
            }
            match unless_exited(process_claim(&dir, uuid, device_dir))? {
                Some(DeviceClaim::Matches) => pending.push(task),
                None | Some(DeviceClaim::Blank) => exited.push(pid),
                Some(DeviceClaim::Conflicts | DeviceClaim::Unmarked) => {}
            }
        }
        for pid in exited {
            require_childless(&children, pid)?;
        }
        self.follow_children(&proc_fd, pending, children, uuid, device_dir)
    }

    fn follow_children(
        &self,
        proc_fd: &File,
        mut pending: Vec<BoundPid>,
        mut children: BTreeMap<u32, Vec<BoundPid>>,
        uuid: &str,
        device_dir: &Path,
    ) -> DriverResult<Vec<BoundPid>> {
        // A worker can exec a different program and discard all device markers.
        // Follow parent edges only from authenticated roots, checking both generations.
        let mut found = BTreeSet::new();
        while let Some(task) = pending.pop() {
            if !found.insert(task) {
                continue;
            }
            for child in children.remove(&task.pid).unwrap_or_default() {
                if child.starttime_ticks < task.starttime_ticks {
                    continue;
                }
                let claim = match self.read_proc_stat(child.pid)? {
                    Some(s) if s.starttime_ticks == child.starttime_ticks => {
                        // It lost its parent, which the check of `task` below reports.
                        if s.parent != task.pid {
                            continue;
                        }
                        unless_exited(
                            cow::subdir(proc_fd, child.pid.to_string().as_ref())
                                .and_then(|dir| process_claim(&dir, uuid, device_dir)),
                        )?
                    }
                    _ => None,
                };
                match claim {
                    Some(DeviceClaim::Conflicts) => {
                        return Err(DriverError::new(
                            DriverErrorCode::IdentityAmbiguous,
                            "simulator descendant claims a different device",
                        ));
                    }
                    Some(_) => pending.push(child),
                    None => require_childless(&children, child.pid)?,
                }
            }
            if !self.read_proc_stat(task.pid)?.is_some_and(|s| {
                s.starttime_ticks == task.starttime_ticks && !matches!(s.state, 'Z' | 'X')
            }) {
                return Err(changed_during_discovery());
            }
        }
        Ok(found.into_iter().collect())
    }

    fn pin_task(&self, identity: BoundPid) -> DriverResult<PinnedTask<'_>> {
        let handle = self
            .cfg
            .signaler
            .pin(&self.cfg.proc_root, identity.pid)
            .map_err(|err| DriverError {
                source: Some(Box::new(err)),
                ..DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    format!(
                        "cannot pin simulator PID {} for safe signaling",
                        identity.pid
                    ),
                )
            })?;
        Ok(PinnedTask { identity, handle })
    }

    fn resume_bound_pids(&self, record: &FreezeRecord) -> DriverResult<()> {
        // Keep each pin result separate. A failed pin or a lost generation must
        // not strand other tasks that we can still authenticate after pinning.
        let mut failure = None;
        let mut pins = Vec::new();
        for bp in &record.pids {
            match self.generation_alive(bp) {
                Ok(true) => pins.push((bp, self.pin_task(*bp))),
                Ok(false) => continue,
                Err(err) => {
                    failure.get_or_insert(err);
                }
            }
        }
        let current = self.discover_bound_pids(&record.uuid, &record.device_dir)?;
        for (bp, pin) in pins {
            if let Err(err) = self.resume_bound_pid(bp, pin, &current) {
                failure.get_or_insert(err);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn resume_bound_pid(
        &self,
        bp: &BoundPid,
        pin: DriverResult<PinnedTask<'_>>,
        current: &[BoundPid],
    ) -> DriverResult<()> {
        let Some(stat) = self.read_proc_stat(bp.pid)? else {
            return Ok(());
        };
        if matches!(stat.state, 'Z' | 'X') {
            return Ok(());
        }
        if stat.starttime_ticks != bp.starttime_ticks || current.binary_search(bp).is_err() {
            return Err(DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                format!(
                    "simulator PID {} identity or starttime changed after pinning",
                    bp.pid
                ),
            ));
        }
        if let Err(err) = pin?.handle.signal(ProcessSignal::Cont)
            && self.generation_alive(bp)?
        {
            return Err(DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                format!("failed to resume bound PID {}: {err}", bp.pid),
            ));
        }
        Ok(())
    }

    // Pin the whole cohort before rechecking the tree. A parent may exit on TERM,
    // so keep the same handles for its descendants through escalation.
    fn pin_bound_pids(
        &self,
        pids: &[BoundPid],
        uuid: &str,
        device_dir: &Path,
    ) -> DriverResult<Vec<PinnedTask<'_>>> {
        if pids.is_empty() {
            return Ok(Vec::new());
        }
        let handles = pids
            .iter()
            .map(|&bp| self.pin_task(bp))
            .collect::<DriverResult<Vec<_>>>()?;
        let current = self.discover_bound_pids(uuid, device_dir)?;
        if pids.iter().any(|bp| current.binary_search(bp).is_err()) {
            return Err(DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "simulator PID identity or starttime changed after pinning",
            ));
        }
        Ok(handles)
    }

    fn read_proc_stat(&self, pid: u32) -> DriverResult<Option<ProcStat>> {
        let proc_fd = cow::directory(&self.cfg.proc_root, false)?;
        let stat = cow::subdir(&proc_fd, pid.to_string().as_ref())
            .and_then(|dir| read_anchored_file(&dir, OsStr::new("stat"), MAX_PROC_FILE_BYTES));
        let Some(bytes) = unless_exited(stat)? else {
            return Ok(None);
        };
        // The comm field may contain arbitrary bytes. Only parse the ASCII suffix.
        parse_proc_stat(&String::from_utf8_lossy(&bytes))
            .map(Some)
            .ok_or_else(|| {
                DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    format!("unreadable process state for PID {pid}"),
                )
            })
    }

    fn acquire_quiescence<'a>(
        &'a self,
        resolved: &ResolvedDevice,
        quiesce_timeout: Duration,
    ) -> DriverResult<(QuiescenceGuard<'a>, Vec<String>)> {
        if resolved.state == "stopped" {
            self.confirm_stopped(resolved)?;
            return Ok((
                QuiescenceGuard {
                    driver: self,
                    temporary_freeze: None,
                    thaw_timeout: quiesce_timeout,
                },
                Vec::new(),
            ));
        }

        if resolved.state == "frozen" {
            // Confirm frozen state holds; do not thaw on drop.
            self.confirm_still_frozen(resolved.require_freeze_record()?)?;
            return Ok((
                QuiescenceGuard {
                    driver: self,
                    temporary_freeze: None,
                    thaw_timeout: quiesce_timeout,
                },
                Vec::new(),
            ));
        }

        let (record, warnings) = self.freeze_device_locked(
            &resolved.device_name,
            &resolved.uuid,
            &resolved.device_dir,
            quiesce_timeout,
        )?;
        Ok((
            QuiescenceGuard {
                driver: self,
                temporary_freeze: Some(record),
                thaw_timeout: quiesce_timeout,
            },
            warnings,
        ))
    }

    /// Refuses a phone that x86Sim lists as stopped while its processes still run.
    fn confirm_stopped(&self, device: &ResolvedDevice) -> DriverResult<()> {
        if self
            .whole_phone(&device.uuid, &device.device_dir)?
            .is_empty()
        {
            return Ok(());
        }
        Err(DriverError::new(
            DriverErrorCode::QuiescenceFailed,
            "inventory reports stopped but verified bound simulator processes are still alive",
        ))
    }

    fn confirm_still_frozen(&self, record: &FreezeRecord) -> DriverResult<()> {
        if !record.frozen || record.ownership_unconfirmed || record.pids.is_empty() {
            return Err(DriverError {
                ownership_unconfirmed: true,
                ..DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    "freeze requires recovery before reuse",
                )
            });
        }
        let live = self.whole_phone(&record.uuid, &record.device_dir)?;
        match record.mode {
            FreezeBackend::CgroupV2 => {
                let cg_dir = self.open_recorded_group(record)?;
                self.verify_recorded_group(&cg_dir, record)?;
                if read_cgroup_frozen(&cg_dir)? != Some(true) {
                    return Err(DriverError::new(
                        DriverErrorCode::QuiescenceFailed,
                        "frozen device cgroup is no longer in 'frozen 1' state",
                    ));
                }
                Ok(())
            }
            FreezeBackend::PidSignal => {
                if live != record.pids {
                    return Err(DriverError::new(
                        DriverErrorCode::QuiescenceFailed,
                        "frozen PID membership changed",
                    ));
                }
                for bp in &record.pids {
                    if !self.read_proc_stat(bp.pid)?.is_some_and(|stat| {
                        stat.starttime_ticks == bp.starttime_ticks
                            && matches!(stat.state, 'T' | 't')
                    }) {
                        return Err(DriverError::new(
                            DriverErrorCode::QuiescenceFailed,
                            format!("bound PID {} is no longer stopped", bp.pid),
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    // A durable record can veto clearance, but never authorizes signaling a
    // PID. Only replace it if each surviving generation was freshly pinned.
    fn reconcile_teardown(
        &self,
        scan: &FreezeJournalScan,
        uuid: &str,
        device_name: &SafeSegment,
        device_dir: &Path,
        pinned: &[BoundPid],
    ) -> DriverResult<bool> {
        let Some(record) = scan.teardowns.get(uuid) else {
            return Ok(true);
        };
        if record.device_name != device_name.as_str() || record.device_dir != device_dir {
            return Err(unconfirmed(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "teardown record does not match device identity",
            )));
        }
        for bp in &record.pids {
            if pinned.binary_search(bp).is_err()
                && self.generation_alive(bp).map_err(unconfirmed)?
            {
                return Ok(false);
            }
        }
        if pinned.is_empty() {
            clear_journal_files(&self.freeze_dir(), uuid, &[".stopping"]).map_err(unconfirmed)?;
        }
        Ok(true)
    }

    /// What a freeze refuses before it changes anything.
    fn check_freeze(&self, device: &ResolvedDevice) -> DriverResult<()> {
        match device.state.as_str() {
            "stopped" => return Ok(()),
            "frozen" => return self.confirm_still_frozen(device.require_freeze_record()?),
            _ => {}
        }
        if let Ok(cg_dir) = self.device_cgroup(&device.uuid)? {
            self.check_group(&cg_dir, &device.uuid, &device.device_dir)?;
        } else if self
            .whole_phone(&device.uuid, &device.device_dir)?
            .is_empty()
        {
            return Err(no_verified_processes());
        }
        Ok(())
    }

    /// What a stop or delete refuses before it changes anything.
    fn check_stop(&self, device: &ResolvedDevice, delete: bool) -> DriverResult<()> {
        let paused = device.frozen_record.is_some();
        let stopped = device.state == "stopped" && !paused;
        if stopped && !delete {
            return Ok(());
        }
        refuse_paired_phone(&self.devices_root(), &device.uuid, delete)?;
        if stopped {
            return self.confirm_stopped(device);
        }
        let found = self.whole_phone(&device.uuid, &device.device_dir)?;
        if found.is_empty() && !paused {
            return Err(no_verified_processes());
        }
        Ok(())
    }

    fn pin_for_teardown(
        &self,
        device: &ResolvedDevice,
        scan: &FreezeJournalScan,
        deadline: Instant,
    ) -> DriverResult<Vec<PinnedTask<'_>>> {
        if device.state == "stopped" {
            // Only delete can reach here for a stopped device. Reconciliation
            // already checked the journal, now rule out a stale inventory row.
            self.acquire_quiescence(device, Self::remaining(deadline)?)?;
            confirm_phone(&self.devices_root(), &device.device_dir, &device.uuid)?;
            return Ok(Vec::new());
        }

        // SIGSTOP survives cgroup removal by device delete. Stop to a fixed
        // point before binding the final cohort, and never SIGCONT it between
        // the durable handoff to .stopping and reaping the last generation.
        let mut freeze =
            FreezeRecord::pending(&device.device_name, &device.uuid, &device.device_dir);
        self.freeze_signals_locked(&mut freeze, deadline)?;
        let bind = || {
            let pinned = self.pin_bound_pids(&freeze.pids, &device.uuid, &device.device_dir)?;
            self.confirm_still_frozen(&freeze)?;
            if !self.reconcile_teardown(
                scan,
                &device.uuid,
                &device.device_name,
                &device.device_dir,
                &freeze.pids,
            )? {
                return Err(unconfirmed(DriverError::new(
                    DriverErrorCode::UnconfirmedEffect,
                    "surviving simulator process could not be authenticated after interrupted teardown",
                )));
            }
            let record = TeardownRecord {
                schema: 1,
                uuid: device.uuid.clone(),
                device_name: device.device_name.as_str().to_owned(),
                device_dir: device.device_dir.clone(),
                pids: freeze.pids.clone(),
            };
            confirm_phone(&self.devices_root(), &device.device_dir, &device.uuid)?;
            Self::remaining(deadline)?;
            write_journal_record(
                &self.freeze_dir(),
                &format!("{}.stopping", device.uuid),
                &record,
            )?;
            Ok(pinned)
        };
        let pinned = match bind() {
            Ok(pinned) => pinned,
            Err(err) => {
                let rollback =
                    self.thaw_record(&freeze, deadline.saturating_duration_since(Instant::now()));
                return Err(self.after_rollback(&mut freeze, err, rollback));
            }
        };
        clear_freeze_and_intent(&self.freeze_dir(), &device.uuid).map_err(unconfirmed)?;
        Ok(pinned)
    }

    fn generation_alive(&self, identity: &BoundPid) -> DriverResult<bool> {
        Ok(self.read_proc_stat(identity.pid)?.is_some_and(|stat| {
            stat.starttime_ticks == identity.starttime_ticks && !matches!(stat.state, 'Z' | 'X')
        }))
    }

    // A stopped task cannot handle SIGTERM. Resuming it could let it fork
    // outside the journaled cohort. A pidfd remains authoritative even if the
    // parent exits or procfs becomes unreadable. Check every pin independently.
    fn kill_remaining_bound_pids(&self, pinned: &[PinnedTask<'_>], deadline: Instant) {
        for task in pinned {
            if Instant::now() >= deadline {
                break;
            }
            if !matches!(self.generation_alive(&task.identity), Ok(false)) {
                // Exit confirmation below handles both an exit race and a denied signal.
                let _ = task.handle.signal(ProcessSignal::Kill);
            }
        }
    }

    fn finish_teardown(&self, uuid: &str, pinned: &[PinnedTask<'_>]) -> DriverResult<()> {
        if pinned.is_empty() {
            return Ok(());
        }
        // The tool may have consumed the entire request deadline. Give the
        // whole cohort one bounded cleanup window before dropping its pins.
        let until = Instant::now() + STOP_CLEANUP_BUDGET;
        self.kill_remaining_bound_pids(pinned, until);
        for task in pinned {
            Self::remaining(until)?;
            while self.generation_alive(&task.identity)? {
                if Instant::now() >= until {
                    return Err(DriverError::new(
                        DriverErrorCode::UnconfirmedEffect,
                        format!(
                            "cannot confirm exit of pinned simulator PID {}",
                            task.identity.pid
                        ),
                    ));
                }
                thread::sleep(
                    self.cfg
                        .freeze_poll_interval
                        .min(until.saturating_duration_since(Instant::now())),
                );
            }
        }
        clear_journal_files(&self.freeze_dir(), uuid, &[".stopping"])
    }

    fn run_teardown_command(
        &self,
        binary: &Path,
        args: Vec<String>,
        command: &str,
        deadline: Instant,
        pinned: &[PinnedTask<'_>],
    ) -> DriverResult<()> {
        let run = || {
            let out = self.run_x86sim(binary, args, Self::remaining(deadline)?)?;
            if out.status_code != Some(0) {
                return Err(DriverError::new(
                    DriverErrorCode::CommandFailed,
                    format!("x86sim {command} failed: {}", truncate_stderr(&out.stderr)),
                ));
            }
            Ok(())
        };
        if pinned.is_empty() {
            return run();
        }

        // x86sim can send TERM to a boot process and wait for the device
        // to turn off. Keep the pins on this thread so we can break that
        // wait without extending the command deadline or detaching a thread.
        thread::scope(|scope| {
            let (done, completion) = mpsc::channel();
            let request = crate::cancellation::current();
            let worker = thread::Builder::new().spawn_scoped(scope, move || {
                let result = crate::cancellation::scope(request, run);
                let _ = done.send(());
                result
            })?;
            let grace =
                STOP_GRACE_PERIOD.min(deadline.saturating_duration_since(Instant::now()) / 2);
            let until = Instant::now() + grace;
            loop {
                let remaining = until.saturating_duration_since(Instant::now());
                if remaining.is_zero() || crate::cancellation::is_cancelled() {
                    self.kill_remaining_bound_pids(pinned, deadline);
                    break;
                }
                let poll = remaining.min(Duration::from_millis(5));
                if completion.recv_timeout(poll) != Err(mpsc::RecvTimeoutError::Timeout) {
                    break;
                }
            }
            worker
                .join()
                .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
        })
    }
}

impl WorldDriver for X86SimDriver {
    fn backend(&self) -> BackendKind {
        BackendKind::LinuxX86Sim
    }

    fn node_id(&self) -> &SafeSegment {
        &self.cfg.node_id
    }

    fn check_tools(&self, _deadline: Instant) -> DriverResult<()> {
        self.require_binary().map(|_| ())
    }

    fn check_teardown(&self, req: &TeardownRequest) -> DriverResult<()> {
        let binary = self.require_binary()?;
        let deadline = Instant::now() + req.timeout;
        self.validate_expected_identity(&req.selector)?;
        let freeze_dir = self.freeze_dir();
        let _freeze_lock = FreezeDirLock::acquire(&freeze_dir, deadline)?;
        let freeze_scan = scan_freeze_journal_unlocked(&freeze_dir)?;
        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let device = match self.resolve_inventory_device(&rows, &req.selector, &freeze_scan) {
            Ok(device) => device,
            // `teardown` clears up after a phone that is already gone.
            Err(err) if err.code == DriverErrorCode::DeviceNotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        match req.mode {
            TeardownMode::Freeze => self.check_freeze(&device),
            TeardownMode::Stop => self.check_stop(&device, false),
            TeardownMode::DestroyDisposable => self.check_stop(&device, true),
        }
    }

    fn probe(&self, deadline: Instant) -> CapabilityReport {
        if !self.is_supported_host() {
            let mut report = CapabilityReport::unavailable(
                self,
                false,
                &format!(
                    "linux-x86sim requires linux/x86_64 (current host: {}/{})",
                    self.cfg.host_os, self.cfg.host_arch
                ),
            );
            report.host_os = self.cfg.host_os.clone();
            report.host_arch = self.cfg.host_arch.clone();
            return report;
        }

        let Some(binary) = self.find_binary() else {
            let mut report = CapabilityReport::unavailable(
                self,
                true,
                "x86sim binary not found under SIMBOX_HOME or PATH",
            );
            report.host_os = self.cfg.host_os.clone();
            report.host_arch = self.cfg.host_arch.clone();
            return report;
        };

        let mut report = CapabilityReport::unavailable(self, true, "");
        report.host_os = self.cfg.host_os.clone();
        report.host_arch = self.cfg.host_arch.clone();
        report.limitations.clear();
        report.capture_boundaries = vec![ConsistencyBoundary::QuiescentAppContainer];
        report
            .limitations
            .push("TCC privacy permissions are not enforced by linux-x86sim".into());

        let cgroup_available = self.resolve_cgroup_user_root().is_some();
        if !cgroup_available {
            report.limitations.push(
                "delegated cgroup v2 freezer unavailable; using pidfd/SIGSTOP quiescence fallback (zero root)"
                    .into(),
            );
        }

        // Check `x86sim check --no-aot --json`.
        let Ok(rem) = Self::remaining(deadline) else {
            report.limitations.push("probe deadline expired".into());
            return report;
        };
        let check_out = self.run_x86sim(
            &binary,
            vec!["check".into(), "--no-aot".into(), "--json".into()],
            rem.min(MAX_PROBE_CMD_TIMEOUT),
        );
        let parsed_check = match check_out {
            Ok(out) if out.status_code == Some(0) && !out.stdout_truncated => {
                std::str::from_utf8(&out.stdout)
                    .ok()
                    .and_then(|s| parse_check_json(s).ok())
            }
            _ => None,
        };
        let Some(check) = parsed_check else {
            report
                .limitations
                .push("x86sim check --no-aot --json failed or returned invalid JSON".into());
            return report;
        };

        report.engine_version = check.version.clone();
        // What stops use goes into `warnings`, which the routing error repeats.
        if !check.ready {
            report
                .warnings
                .push("x86Sim is not ready, see `x86sim check`.".into());
        }
        for asset in &check.missing_assets {
            report.warnings.push(format!("x86Sim is missing: {asset}."));
        }
        for blocker in &check.boot_blockers {
            report
                .warnings
                .push(format!("x86Sim cannot start another phone: {blocker}."));
        }
        if check.darling_failed {
            report
                .warnings
                .push("x86Sim's rootless Darling check failed.".into());
        } else if !check.rootless_darling {
            let darling_bin = self
                .cfg
                .x86sim_data_dir
                .join("darling-prefix")
                .join("bin")
                .join("darling");
            if !is_executable_regular_file(&darling_bin) {
                report
                    .warnings
                    .push("rootless Darling prefix not detected; non-rootless or incomplete Darling state".into());
            }
        }

        // Probe downloaded runtimes via `x86sim runtime list --json`.
        let mut downloaded_runtimes = Vec::new();
        let mut platforms = BTreeSet::new();
        if let Ok(rem) = Self::remaining(deadline)
            && let Ok(out) = self.run_x86sim(
                &binary,
                vec!["runtime".into(), "list".into(), "--json".into()],
                rem.min(MAX_PROBE_CMD_TIMEOUT),
            )
            && out.status_code == Some(0)
            && !out.stdout_truncated
            && let Ok(text) = std::str::from_utf8(&out.stdout)
            && let Ok((rts, plats)) = parse_runtimes_json(text)
        {
            downloaded_runtimes = rts;
            platforms = plats;
        }
        if downloaded_runtimes.is_empty() {
            report
                .warnings
                .push("No downloaded Apple Simulator runtime was found.".into());
        }
        report.supported_runtimes = downloaded_runtimes;
        report.supported_platforms = platforms.into_iter().collect();

        // Probe GPU / Vulkan vs CPU lavapipe rendering via `x86sim gpu --json`.
        if let Ok(rem) = Self::remaining(deadline)
            && let Ok(out) = self.run_x86sim(
                &binary,
                vec!["gpu".into(), "--json".into()],
                rem.min(MAX_PROBE_CMD_TIMEOUT),
            )
            && out.status_code == Some(0)
            && !out.stdout_truncated
            && let Ok(text) = std::str::from_utf8(&out.stdout)
            && let Ok(gpu_probe) = parse_gpu_json(text)
        {
            report.gpu_available = gpu_probe.hw_gpu_available;
            report.gpu_name = gpu_probe.gpu_name;
            if !gpu_probe.hw_gpu_available {
                report
                    .warnings
                    .push("cpu-only rendering (lavapipe software Vulkan)".into());
            }
        }
        if !report.gpu_available && report.gpu_name.is_none() && !check.gpu_summary.is_empty() {
            let low = check.gpu_summary.to_ascii_lowercase();
            if low.contains("lavapipe") || low.contains("llvmpipe") || low.contains("cpu") {
                report.gpu_name = Some("lavapipe".into());
                report
                    .warnings
                    .push("cpu-only rendering (lavapipe software Vulkan)".into());
            }
        }

        let is_ready = check.ready
            && !check.darling_failed
            && check.missing_assets.is_empty()
            && !report.supported_runtimes.is_empty();

        if is_ready {
            report.node.ready = true;
            // No room for another phone must not hide the ones already running.
            let can_start = check.boot_blockers.is_empty();
            report.node.supported_steps = if can_start {
                SUPPORTED_STEPS.to_vec()
            } else {
                vec![StepKind::Verify]
            };
            report.readiness = if can_start && report.gpu_available && cgroup_available {
                DriverReadiness::Ready
            } else {
                DriverReadiness::Degraded
            };
        } else {
            report.node.ready = false;
            report.node.supported_steps.clear();
            report.readiness = DriverReadiness::Offline;
        }

        // Provenance is ALWAYS LinuxEmulated and NEVER verified Apple hardware.
        report.node.provenance = HardwareProvenance::LinuxEmulated;
        report.provenance_verified = false;
        report
    }

    fn list_devices(&self, deadline: Instant) -> DriverResult<Vec<DeviceRecord>> {
        let binary = self.require_binary()?;
        let timeout = Self::remaining(deadline)?;
        let rows = self.query_inventory(&binary, timeout)?;
        let freeze_scan = scan_freeze_journal_locked(&self.freeze_dir(), deadline)?;

        let uuid_counts = uuid_counts(&rows);
        let mut records = Vec::with_capacity(rows.len());
        for row in &rows {
            let Ok(uuid) = row.uuid().cloned() else {
                continue;
            };
            let device_dir = row.device_dir.clone();
            let frozen = freeze_scan.records.get(&uuid).is_some_and(|r| r.frozen)
                || row.state.eq_ignore_ascii_case("frozen");
            let ownership_unconfirmed = row.paused
                || (frozen && !freeze_scan.records.get(&uuid).is_some_and(|r| r.frozen))
                || uuid_counts.get(uuid.as_str()).copied().unwrap_or(0) > 1
                || freeze_scan
                    .records
                    .get(&uuid)
                    .is_some_and(|r| r.ownership_unconfirmed)
                || freeze_scan.teardowns.contains_key(&uuid)
                || freeze_scan.restores.contains(&uuid)
                || freeze_scan.incomplete;
            let identity_ambiguous = uuid_counts.get(uuid.as_str()).copied().unwrap_or(0) > 1;
            records.push(DeviceRecord {
                identity: DeviceIdentity::X86Sim {
                    device_name: row.name.clone(),
                    uuid,
                    device_dir,
                },
                state: normalize_device_state(&row.state, frozen),
                runtime: row.runtime.clone(),
                ownership_unconfirmed,
                identity_ambiguous,
            });
        }
        Ok(records)
    }

    fn boot(&self, req: &BootRequest) -> DriverResult<BootOutcome> {
        let started = Instant::now();
        let binary = self.require_binary()?;
        if req.timeout.is_zero() {
            return Err(DriverError::new(
                DriverErrorCode::Timeout,
                "boot timeout must be non-zero",
            ));
        }
        let deadline = started + req.timeout;
        if let Some(preset) = &req.preset {
            validate_safe_arg(preset, "preset")?;
        }
        if let Some(gpu_mode) = &req.gpu_mode {
            validate_safe_arg(gpu_mode, "gpu_mode")?;
        }
        let expected = self.validate_expected_identity(&req.selector)?;

        let freeze_dir = self.freeze_dir();
        let _freeze_lock = FreezeDirLock::acquire(&freeze_dir, deadline)?;
        let freeze_scan = scan_freeze_journal_unlocked(&freeze_dir)?;
        if freeze_scan.incomplete {
            return Err(DriverError {
                code: DriverErrorCode::IdentityAmbiguous,
                message: "freeze journal contains unreadable or corrupted records; refusing boot"
                    .into(),
                hint: Some(
                    "Inspect and reconcile SIMBOX_HOME/x86sim/freeze before retrying.".into(),
                ),
                ownership_unconfirmed: true,
                source: None,
            });
        }

        // Refuse non-exclusive fallback start if a conflicting freeze record exists for this name.
        for rec in freeze_scan.records.values() {
            if rec.device_name == req.selector.name.as_str()
                && let Some(exp) = &expected
                && rec.uuid != exp.uuid
            {
                return Err(DriverError {
                    code: DriverErrorCode::IdentityMismatch,
                    message: format!(
                        "conflicting freeze record for '{}' belongs to UUID '{}', expected '{}'",
                        req.selector.name, rec.uuid, exp.uuid
                    ),
                    hint: Some(
                        "Reconcile or clean up the frozen simulator before booting a different UUID."
                            .into(),
                    ),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
        }

        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let mut warnings = Vec::new();

        let target = match self.resolve_target_device(&rows, &req.selector, &freeze_scan) {
            Ok(resolved) => {
                if resolved.state == "frozen" {
                    let rec = resolved.require_freeze_record()?;
                    let transition = self.recover_thaw(rec, &freeze_scan, deadline)?;
                    // The surviving journal masks inventory state as frozen. Check the raw
                    // inventory against the original binding before removing recovery evidence.
                    let post = self
                        .query_inventory(&binary, Self::remaining(deadline).map_err(unconfirmed)?)
                        .map_err(unconfirmed)?;
                    let bound = resolved.bound_selector();
                    let confirmed = self
                        .resolve_target_device(&post, &bound, &FreezeJournalScan::default())
                        .map_err(unconfirmed)?;
                    let original_running = self
                        .confirm_running_after_thaw(rec, &confirmed)
                        .map_err(unconfirmed)?;
                    clear_freeze_and_intent(&freeze_dir, &rec.uuid).map_err(unconfirmed)?;
                    return Ok(BootOutcome {
                        ownership_confirmed: rec.frozen
                            && original_running
                            && transition == LifecycleTransition::Thawed,
                        identity: resolved.identity,
                        transition,
                        duration_ms: elapsed_ms(started),
                        warnings,
                    });
                }
                if resolved.state == "running" {
                    warnings.push(
                        "simulator was already running before boot; ownership_confirmed=false"
                            .into(),
                    );
                    return Ok(BootOutcome {
                        identity: resolved.identity,
                        transition: LifecycleTransition::AlreadyRunning,
                        ownership_confirmed: false,
                        duration_ms: elapsed_ms(started),
                        warnings,
                    });
                }
                // Device exists and is stopped -> check conflicting freeze records before starting.
                for rec in freeze_scan.records.values() {
                    if rec.device_name == resolved.device_name.as_str() && rec.uuid != resolved.uuid
                    {
                        return Err(DriverError::new(
                            DriverErrorCode::IdentityMismatch,
                            format!(
                                "conflicting freeze record for '{}' (UUID {}) blocks start of UUID {}",
                                resolved.device_name, rec.uuid, resolved.uuid
                            ),
                        ));
                    }
                }
                resolved
            }
            Err(e) if e.code == DriverErrorCode::DeviceNotFound => {
                if expected.is_some() {
                    return Err(e);
                }
                let Some(preset) = &req.preset else {
                    return Err(e);
                };
                // Refuse creating a device with a name that already has a freeze record.
                if freeze_scan
                    .records
                    .values()
                    .any(|r| r.device_name == req.selector.name.as_str())
                {
                    return Err(DriverError::new(
                        DriverErrorCode::IdentityMismatch,
                        format!(
                            "conflicting freeze record exists for device name '{}'",
                            req.selector.name
                        ),
                    ));
                }
                let out = self.run_x86sim(
                    &binary,
                    vec![
                        "device".into(),
                        "create".into(),
                        "--model".into(),
                        preset.clone(),
                        req.selector.name.as_str().to_owned(),
                    ],
                    Self::remaining(deadline)?,
                )?;
                if out.status_code != Some(0) {
                    return Err(DriverError::new(
                        DriverErrorCode::CommandFailed,
                        format!(
                            "x86sim device create failed: {}",
                            truncate_stderr(&out.stderr)
                        ),
                    ));
                }
                // x86Sim picks the folder and the UUID, so ask it which phone this is.
                let rows = self
                    .query_inventory(&binary, Self::remaining(deadline).map_err(unconfirmed)?)
                    .map_err(unconfirmed)?;
                self.resolve_target_device(&rows, &req.selector, &freeze_scan)
                    .map_err(unconfirmed)?
            }
            Err(e) => return Err(e),
        };
        refuse_paired_phone(&self.devices_root(), &target.uuid, false)?;
        let bound = target.bound_selector();
        let phone = target.phone_arg()?;

        if let Some(gpu_mode) = &req.gpu_mode {
            let out = self.run_x86sim(
                &binary,
                vec![
                    "--phone".into(),
                    phone.clone(),
                    "gpu".into(),
                    "set".into(),
                    gpu_mode.clone(),
                ],
                Self::remaining(deadline)?,
            )?;
            if out.status_code != Some(0) {
                return Err(DriverError::new(
                    DriverErrorCode::CommandFailed,
                    format!("x86sim gpu set failed: {}", truncate_stderr(&out.stderr)),
                ));
            }
        }

        let start_out = self
            .run_x86sim(
                &binary,
                vec!["start".into(), phone],
                Self::remaining(deadline)?,
            )
            .map_err(unconfirmed)?;
        if start_out.status_code != Some(0) {
            return Err(DriverError {
                code: DriverErrorCode::CommandFailed,
                message: format!(
                    "x86sim start failed: {}",
                    truncate_stderr(&start_out.stderr)
                ),
                hint: Some("Inspect x86sim boot logs and inventory before retrying.".into()),
                ownership_unconfirmed: true,
                source: None,
            });
        }

        // Affirmatively confirm canonical UUID, device_dir, and running state.
        let post_rows = self
            .query_inventory(&binary, Self::remaining(deadline).map_err(unconfirmed)?)
            .map_err(unconfirmed)?;
        let post_scan = scan_freeze_journal_unlocked(&freeze_dir).map_err(unconfirmed)?;
        let confirmed = self
            .resolve_target_device(&post_rows, &bound, &post_scan)
            .map_err(unconfirmed)?;
        if confirmed.state != "running" {
            return Err(DriverError {
                code: DriverErrorCode::UnconfirmedEffect,
                message: format!(
                    "x86sim device '{}' is in state '{}' after start",
                    req.selector.name, confirmed.state
                ),
                hint: Some("Reconcile simulator state before retrying or tearing down.".into()),
                ownership_unconfirmed: true,
                source: None,
            });
        }

        Ok(BootOutcome {
            identity: confirmed.identity,
            transition: LifecycleTransition::Booted,
            ownership_confirmed: true,
            duration_ms: elapsed_ms(started),
            warnings,
        })
    }

    fn install_app(
        &self,
        selector: &DeviceSelector,
        artifact_path: &Path,
        expected_bundle_id: Option<&str>,
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity> {
        let binary = self.require_binary()?;
        if timeout.is_zero() {
            return Err(DriverError::new(
                DriverErrorCode::Timeout,
                "install timeout must be non-zero",
            ));
        }
        let deadline = Instant::now() + timeout;
        if let Some(bid) = expected_bundle_id {
            validate_bundle_id(bid)?;
        }
        validate_no_nul_or_parent(artifact_path, "artifact_path")?;
        if artifact_path.extension() != Some(OsStr::new("app")) {
            return Err(DriverError {
                code: DriverErrorCode::InvalidArtifact,
                message: format!(
                    "linux-x86sim requires an unpacked .app bundle, got '{}'",
                    artifact_path.display()
                ),
                hint: Some("Pass a valid unpacked .app bundle directory.".into()),
                ownership_unconfirmed: false,
                source: None,
            });
        }
        let app_dir = cow::directory(artifact_path, false).map_err(|e| DriverError {
            code: DriverErrorCode::InvalidArtifact,
            message: format!(
                "invalid or symlinked .app bundle '{}'",
                artifact_path.display()
            ),
            hint: Some("Ensure the .app artifact is a real directory without symlinks.".into()),
            ownership_unconfirmed: false,
            source: Some(Box::new(e)),
        })?;
        validate_app_bundle_tree(&app_dir, expected_bundle_id)?;

        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let freeze_scan = scan_freeze_journal_locked(&self.freeze_dir(), deadline)?;
        let resolved = self.resolve_target_device(&rows, selector, &freeze_scan)?;

        let canonical_app = artifact_path.canonicalize().map_err(|e| DriverError {
            code: DriverErrorCode::InvalidArtifact,
            message: "failed to canonicalize .app bundle path".into(),
            hint: None,
            ownership_unconfirmed: false,
            source: Some(Box::new(e)),
        })?;
        let out = self.run_x86sim(
            &binary,
            vec![
                "--phone".into(),
                resolved.phone_arg()?,
                "install".into(),
                canonical_app.to_string_lossy().into_owned(),
            ],
            Self::remaining(deadline)?,
        )?;
        if out.status_code != Some(0) {
            return Err(DriverError::new(
                DriverErrorCode::CommandFailed,
                format!("x86sim install failed: {}", truncate_stderr(&out.stderr)),
            ));
        }
        Ok(resolved.identity)
    }

    fn play(&self, req: &PlayRequest) -> DriverResult<PlayOutcome> {
        self.play_motion(req)
    }

    fn capture(&self, store: &WorldStore, req: &CaptureRequest) -> DriverResult<CaptureOutcome> {
        let binary = self.require_binary()?;
        validate_bundle_id(&req.bundle_id)?;
        if req.timeout.is_zero() || req.quiesce_timeout.is_zero() {
            return Err(DriverError::new(
                DriverErrorCode::Timeout,
                "capture and quiesce timeouts must be non-zero",
            ));
        }
        if req.device_snapshot_tag.is_some() {
            return Err(DriverError {
                code: DriverErrorCode::CapabilityUnsupported,
                message: "device_snapshot_tag is unsupported on linux-x86sim".into(),
                hint: Some(
                    "Omit device_snapshot_tag to capture a quiescent app container into WorldStore."
                        .into(),
                ),
                ownership_unconfirmed: false,
                source: None,
            });
        }
        let deadline = Instant::now() + req.timeout;

        let freeze_dir = self.freeze_dir();
        let _freeze_lock = FreezeDirLock::acquire(&freeze_dir, deadline)?;
        let freeze_scan = scan_freeze_journal_unlocked(&freeze_dir)?;
        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let resolved = self.resolve_target_device(&rows, &req.selector, &freeze_scan)?;

        let container_dir =
            self.open_contained_app_container(&resolved.device_dir, &req.bundle_id)?;

        // Acquire and hold quiescence continuously across container scan, plist
        // parse, sibling staging, AND `WorldStore::snap_with_metadata_and_stats`.
        let quiesce_budget = req.quiesce_timeout.min(Self::remaining(deadline)?);
        let (quiesce_guard, mut warnings) = self.acquire_quiescence(&resolved, quiesce_budget)?;

        quiesce_guard.run(|| {
        let mut limitations =
            vec!["TCC privacy permissions are not enforced by linux-x86sim".into()];
        if self.resolve_cgroup_user_root().is_none() {
            limitations.push(
                "delegated cgroup v2 freezer unavailable; used (pid, starttime_ticks) SIGSTOP fallback"
                    .into(),
            );
        }

        let (defaults, plist_warnings) = read_preferences_defaults(&container_dir, &req.bundle_id)?;
        warnings.extend(plist_warnings);

        let mut manifest = DriverCaptureManifest::new(BackendKind::LinuxX86Sim, &req.bundle_id);
        manifest.defaults = defaults;
        manifest.limitations = limitations.clone();

        let staging_parent = self.staging_parent_dir();
        let staging_parent_fd = cow::directory(&staging_parent, true)?;
        let stage_name = unique_token("x86sim-cap");
        let stage_dir = staging_parent.join(&stage_name);
        let _stage_cleanup = TempDirCleanup {
            parent: staging_parent_fd,
            name: OsString::from(&stage_name),
            disarmed: false,
        };

        let container_stats =
            stage_container(&container_dir, &stage_dir, &mut manifest, store.copy_mode())?;
        let metadata = manifest.metadata()?;
        let (snap, mut copy_stats) =
            store.snap_with_metadata_and_stats(&stage_dir, req.epoch_ms, metadata)?;
        copy_stats.reflink_files += container_stats.copy_stats.reflink_files;
        copy_stats.copy_files += container_stats.copy_stats.copy_files;
        let snapshot_digest = snap.digest.parse().map_err(|_| {
            DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "WorldStore returned invalid snapshot digest",
            )
        })?;

        Ok(CaptureOutcome {
            snapshot_digest,
            epoch_ms: req.epoch_ms,
            manifest_entries: snap.manifest.entries.len(),
            snapshot: Some(snap),
            identity: resolved.identity,
            consistency: ConsistencyBoundary::QuiescentAppContainer,
            files_captured: container_stats.files,
            total_bytes: container_stats.bytes,
            copy_stats,
            copy_strategy: copy_stats.strategy(),
            excluded_paths: manifest.excluded_paths,
            limitations,
            warnings,
        })
        })
    }

    fn restore(&self, store: &WorldStore, req: &RestoreRequest) -> DriverResult<RestoreOutcome> {
        let binary = self.require_binary()?;
        validate_bundle_id(&req.bundle_id)?;
        if req.timeout.is_zero() || req.quiesce_timeout.is_zero() {
            return Err(DriverError::new(
                DriverErrorCode::Timeout,
                "restore and quiesce timeouts must be non-zero",
            ));
        }
        let deadline = Instant::now() + req.timeout;

        let freeze_dir = self.freeze_dir();
        let _freeze_lock = FreezeDirLock::acquire(&freeze_dir, deadline)?;
        let freeze_scan = scan_freeze_journal_unlocked(&freeze_dir)?;
        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let resolved = self.resolve_target_device(&rows, &req.selector, &freeze_scan)?;

        let app_state_fd = self.open_app_state(&resolved.device_dir)?;
        let app_state_path = resolved.device_dir.join("app-state");

        // Pre-validate snapshot and stage into a sibling directory inside `app-state/`
        // BEFORE mutating the live container.
        let stage_name = bounded_sibling_name(&req.bundle_id, "stage");
        let staged_path = app_state_path.join(&stage_name);
        let mut stage_cleanup = TempDirCleanup {
            parent: app_state_fd.try_clone()?,
            name: OsString::from(&stage_name),
            disarmed: false,
        };

        let (manifest, stats) = restore_container(
            store,
            req.snapshot_digest,
            &staged_path,
            BackendKind::LinuxX86Sim,
            &req.bundle_id,
        )?;

        // Enforce TCC permissions policy BEFORE mutating the live container.
        let mut permissions = PermissionsReport::default();
        let mut warnings = Vec::new();
        if !manifest.permissions.is_empty() {
            permissions.requested = manifest.permissions.clone();
            if req.strict_permissions {
                return Err(DriverError {
                    code: DriverErrorCode::CapabilityUnsupported,
                    message: format!(
                        "linux-x86sim does not enforce TCC permissions (strict_permissions=true): {:?}",
                        manifest.permissions.keys().collect::<Vec<_>>()
                    ),
                    hint: Some("Target a mac-native node or set strict_permissions=false.".into()),
                    ownership_unconfirmed: false,
                    source: None,
                });
            }
            permissions.unsupported = manifest.permissions.clone();
            warnings.push(
                "linux-x86sim does not apply Apple TCC permissions; recorded under permissions.unsupported"
                    .into(),
            );
        }

        // Pre-serialize `Library/Preferences/<bundle_id>.plist` BEFORE touching live container.
        let mut defaults_written = false;
        if let Some(defaults) = &manifest.defaults {
            let plist_bytes = serialize_xml_plist(defaults)?;
            write_staged_preferences_plist(
                &app_state_fd,
                &stage_name,
                &req.bundle_id,
                &plist_bytes,
            )?;
            defaults_written = true;
        }
        // Defaults are added after `restore_container` publishes the stage,
        // so sync the complete tree again. This covers newly-created nested
        // `Library/Preferences` directories before the live replacement is
        // committed and the restore fence can be cleared.
        let staged_fd = cow::subdir(&app_state_fd, stage_name.as_ref())?;
        cow::sync_tree(&staged_fd)?;

        // x86sim has no standalone app termination command. Recheck the bound
        // device after staging and refuse to resume stale file descriptors.
        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let current =
            self.resolve_target_device(&rows, &resolved.bound_selector(), &freeze_scan)?;
        if current.state != "stopped" {
            return Err(DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "stop the x86sim device before restore so the app releases its open files",
            ));
        }
        let quiesce_budget = req.quiesce_timeout.min(Self::remaining(deadline)?);
        let (quiesce_guard, q_warnings) = self.acquire_quiescence(&current, quiesce_budget)?;
        warnings.extend(q_warnings);

        quiesce_guard.run(|| {
            // The freeze lock serializes this intent with lease observations. Record
            // both possible locations of the old tree before the first rename.
            let backup_name = bounded_sibling_name(&req.bundle_id, "bak");
            let filename = format!("{}.restoring", resolved.uuid);
            let intent = serde_json::json!({
                "schema": 1,
                "uuid": resolved.uuid,
                "device_name": resolved.device_name.as_str(),
                "bundle_id": req.bundle_id,
                "stage": stage_name,
                "backup": backup_name,
            });
            let dir = cow::directory(&freeze_dir, true)?;
            let bytes = journal_bytes(&intent)?;
            atomic_write_private(&dir, &filename, &bytes).map_err(unconfirmed)?;
            let clear_intent = || {
                clear_restore_intent(self.container_io.as_ref(), &dir, &filename, &bytes)
                    .map_err(unconfirmed)
            };
            let previous = match atomic_swap_container(
                self.container_io.as_ref(),
                &app_state_fd,
                &app_state_path,
                &stage_name,
                &req.bundle_id,
                &backup_name,
            ) {
                Ok(previous) => previous,
                Err(err) if err.ownership_unconfirmed => return Err(err),
                Err(err) => {
                    // Either no rename happened or the original was rolled back.
                    // A rollback must also be durable before dropping the intent.
                    let mut original = err;
                    if let Err(sync) = self.container_io.sync_parent(&app_state_fd) {
                        original
                            .message
                            .push_str(&format!("; rollback directory sync failed: {sync}"));
                        return Err(unconfirmed(original));
                    }
                    if let Err(cleanup) = clear_intent() {
                        original.ownership_unconfirmed |= cleanup.ownership_unconfirmed;
                        original.message.push_str(&format!(
                            "; restore-intent cleanup failed while preserving original error: {cleanup}"
                        ));
                        if original.hint.is_none() {
                            original.hint = cleanup.hint;
                        }
                    }
                    return Err(original);
                }
            };
            // After exchange the stage name holds the old tree. Keep it until
            // the replacement is durable, just like a fallback backup.
            stage_cleanup.disarmed = true;
            self.container_io
                .sync_parent(&app_state_fd)
                .map_err(|err| {
                    let mut failure = unconfirmed(DriverError::from(err));
                    failure.message = format!(
                        "restored container published but directory sync failed: {}",
                        failure.message
                    );
                    if let Some(name) = &previous {
                        failure.hint = Some(format!(
                            "Previous container preserved at '{}'.",
                            app_state_path.join(name).display()
                        ));
                    }
                    failure
                })?;
            clear_intent()?;
            if let Some(name) = previous
                && let Err(err) = remove_dir_tree_anchored(&app_state_fd, name.as_ref())
            {
                warnings.push(format!(
                    "restored container committed, but cleanup of previous tree '{}' failed: {err}",
                    app_state_path.join(name).display()
                ));
            }

            Ok(RestoreOutcome {
                identity: resolved.identity,
                files_restored: stats.files,
                total_bytes: stats.bytes,
                copy_stats: stats.copy_stats,
                copy_strategy: stats.copy_stats.strategy(),
                defaults_written,
                permissions,
                warnings,
            })
        })
    }

    fn teardown(&self, req: &TeardownRequest) -> DriverResult<TeardownOutcome> {
        let binary = self.require_binary()?;
        if req.timeout.is_zero() {
            return Err(DriverError::new(
                DriverErrorCode::Timeout,
                "teardown timeout must be non-zero",
            ));
        }
        let deadline = Instant::now() + req.timeout;

        // Mutable display names alone MUST NEVER authorize destructive teardown.
        let expected = self.validate_expected_identity(&req.selector)?;
        if (req.require_confirmed_identity || req.mode == TeardownMode::DestroyDisposable)
            && expected.is_none()
        {
            return Err(DriverError {
                code: DriverErrorCode::IdentityMismatch,
                message: format!(
                    "teardown of '{}' requires confirmed DeviceIdentity::X86Sim (UUID + device_dir)",
                    req.selector.name
                ),
                hint: Some(
                    "Set selector.expected_identity to the bound DeviceIdentity::X86Sim before teardown."
                        .into(),
                ),
                ownership_unconfirmed: false,
                source: None,
            });
        }

        let freeze_dir = self.freeze_dir();
        let _freeze_lock = FreezeDirLock::acquire(&freeze_dir, deadline)?;
        let freeze_scan = scan_freeze_journal_unlocked(&freeze_dir)?;
        if freeze_scan.incomplete {
            return Err(DriverError {
                code: DriverErrorCode::UnconfirmedEffect,
                message: "freeze journal scan incomplete; cannot safely confirm teardown".into(),
                hint: Some("Inspect SIMBOX_HOME/x86sim/freeze for corrupted records.".into()),
                ownership_unconfirmed: true,
                source: None,
            });
        }

        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let mut warnings = Vec::new();

        let resolved = match self.resolve_inventory_device(&rows, &req.selector, &freeze_scan) {
            Ok(res) => res,
            Err(e) if e.code == DriverErrorCode::DeviceNotFound => {
                // Device is already absent from live inventory. If we have an expected
                // identity, clean up any stale freeze record strictly matching that UUID.
                if let Some(exp) = &expected {
                    // x86Sim also stops listing a phone that only lost its `sim.env`.
                    // It can no longer be identified, so leave it and any pause as
                    // they are.
                    if !phone_dir_gone(&exp.device_dir) {
                        warnings.push(format!(
                            "x86Sim no longer lists this phone, but its folder is still at '{}', so Simbox cannot confirm that it is gone",
                            exp.device_dir.display()
                        ));
                        return Ok(TeardownOutcome {
                            transition: LifecycleTransition::Noop,
                            identity: Some(exp.original.clone()),
                            observation: Observation::Unknown,
                            ownership_unconfirmed: true,
                            warnings,
                        });
                    }
                    let cohort_cleared = self.reconcile_teardown(
                        &freeze_scan,
                        &exp.uuid,
                        &exp.device_name,
                        &exp.device_dir,
                        &[],
                    )?;
                    if let Some(rec) = freeze_scan.records.get(&exp.uuid) {
                        if rec.device_name != exp.device_name.as_str()
                            || rec.device_dir != exp.device_dir
                        {
                            return Err(unconfirmed(DriverError::new(
                                DriverErrorCode::IdentityMismatch,
                                "freeze record does not match absent device identity",
                            )));
                        }
                        self.recover_thaw(rec, &freeze_scan, deadline)?;
                        clear_freeze_and_intent(&freeze_dir, &rec.uuid).map_err(unconfirmed)?;
                    }
                    let post_scan = scan_freeze_journal_unlocked(&freeze_dir)?;
                    let cleared = cohort_cleared
                        && phone_dir_gone(&exp.device_dir)
                        && !post_scan.has_pending_effects(&exp.uuid)
                        && self.no_phone_processes(&exp.uuid, &exp.device_dir)?;
                    return Ok(TeardownOutcome {
                        transition: LifecycleTransition::AlreadyStopped,
                        identity: Some(exp.original.clone()),
                        observation: if cleared {
                            Observation::AllEffectsCleared
                        } else {
                            Observation::Unknown
                        },
                        ownership_unconfirmed: !cleared,
                        warnings,
                    });
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };

        if (req.mode == TeardownMode::Freeze || resolved.state == "stopped")
            && !self.reconcile_teardown(
                &freeze_scan,
                &resolved.uuid,
                &resolved.device_name,
                &resolved.device_dir,
                &[],
            )?
        {
            return Ok(TeardownOutcome {
                transition: LifecycleTransition::Noop,
                identity: Some(resolved.identity),
                observation: Observation::Unknown,
                ownership_unconfirmed: true,
                warnings,
            });
        }

        match req.mode {
            TeardownMode::Freeze => {
                if resolved.state == "frozen" {
                    self.confirm_still_frozen(resolved.require_freeze_record()?)?;
                    return Ok(TeardownOutcome {
                        transition: LifecycleTransition::Noop,
                        identity: Some(resolved.identity),
                        observation: Observation::Unknown,
                        ownership_unconfirmed: false,
                        warnings,
                    });
                }
                if resolved.state == "stopped" {
                    let cleared = !freeze_scan.has_intent_for(&resolved.uuid)
                        && self.no_phone_processes(&resolved.uuid, &resolved.device_dir)?;
                    return Ok(TeardownOutcome {
                        transition: LifecycleTransition::AlreadyStopped,
                        identity: Some(resolved.identity),
                        observation: if cleared {
                            Observation::AllEffectsCleared
                        } else {
                            Observation::Unknown
                        },
                        ownership_unconfirmed: !cleared,
                        warnings,
                    });
                }
                let (_, f_warnings) = self.freeze_device_locked(
                    &resolved.device_name,
                    &resolved.uuid,
                    &resolved.device_dir,
                    Self::remaining(deadline)?,
                )?;
                warnings.extend(f_warnings);
                Ok(TeardownOutcome {
                    transition: LifecycleTransition::Frozen,
                    identity: Some(resolved.identity),
                    observation: Observation::Unknown,
                    ownership_unconfirmed: false,
                    warnings,
                })
            }
            TeardownMode::Stop | TeardownMode::DestroyDisposable => {
                let delete = req.mode == TeardownMode::DestroyDisposable;
                let was_stopped = resolved.state == "stopped" && resolved.frozen_record.is_none();
                // Refuse before a pause is undone, so that it stays in place.
                self.check_stop(&resolved, delete)?;
                if let Some(rec) = &resolved.frozen_record {
                    self.recover_thaw(rec, &freeze_scan, deadline)?;
                    clear_freeze_and_intent(&freeze_dir, &rec.uuid).map_err(unconfirmed)?;
                }
                if delete || !was_stopped {
                    let pinned = self.pin_for_teardown(&resolved, &freeze_scan, deadline)?;
                    let phone = resolved.phone_arg()?;
                    let (command, args) = if delete {
                        let mut args = vec!["device".into(), "delete".into()];
                        // Without this, x86Sim refuses if the phone has started since.
                        if !was_stopped {
                            args.push("--stop".into());
                        }
                        args.extend([phone, "--json".into()]);
                        ("device delete", args)
                    } else {
                        ("stop", vec!["stop".into(), phone])
                    };
                    let result =
                        self.run_teardown_command(&binary, args, command, deadline, &pinned);
                    let cleanup = self.finish_teardown(&resolved.uuid, &pinned);
                    if let Err(mut err) = result {
                        if let Err(cleanup) = cleanup {
                            err.message
                                .push_str(&format!("; teardown cleanup unconfirmed: {cleanup}"));
                        }
                        return Err(unconfirmed(err));
                    }
                    cleanup.map_err(unconfirmed)?;
                }

                let post_rows = self
                    .query_inventory(&binary, Self::remaining(deadline).map_err(unconfirmed)?)
                    .map_err(unconfirmed)?;
                let post_scan = scan_freeze_journal_unlocked(&freeze_dir).map_err(unconfirmed)?;
                let processes_gone = self
                    .no_phone_processes(&resolved.uuid, &resolved.device_dir)
                    .map_err(unconfirmed)?;
                let cleared = self.teardown_inventory_cleared(&post_rows, &resolved, delete)
                    && !post_scan.has_pending_effects(&resolved.uuid)
                    && processes_gone;

                Ok(TeardownOutcome {
                    transition: if delete {
                        LifecycleTransition::Deleted
                    } else if was_stopped {
                        LifecycleTransition::AlreadyStopped
                    } else {
                        LifecycleTransition::Stopped
                    },
                    identity: Some(resolved.identity),
                    observation: if cleared {
                        Observation::AllEffectsCleared
                    } else {
                        Observation::Unknown
                    },
                    ownership_unconfirmed: !cleared,
                    warnings,
                })
            }
        }
    }

    fn observe_lease_state(
        &self,
        selector: &DeviceSelector,
        slot: &SafeSegment,
        revision: MonotonicGen,
        deadline: Instant,
    ) -> DriverResult<Evidence> {
        let binary = self.require_binary()?;
        Self::remaining(deadline)?;
        let expected = self.validate_expected_identity(selector)?;
        // A stop or restore must not run between the journal and inventory reads.
        let freeze_dir = self.freeze_dir();
        let _freeze_lock = FreezeDirLock::acquire(&freeze_dir, deadline)?;
        let freeze_scan = scan_freeze_journal_unlocked(&freeze_dir)?;
        if freeze_scan.incomplete
            || expected
                .as_ref()
                .is_some_and(|exp| freeze_scan.restores.contains(&exp.uuid))
        {
            return Ok(Evidence {
                slot: slot.clone(),
                revision,
                observation: Observation::Unknown,
            });
        }
        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        // Reconciliation is the one narrowly scoped path allowed to clear an
        // interrupted teardown. Authenticate the current inventory against the
        // expected identity, then clear `.stopping` only after every recorded
        // process generation has exited. A surviving generation keeps the
        // recovery fence in place.
        let mut effective_scan = freeze_scan.clone();
        if let Some(expected) = expected.as_ref()
            && let Some(record) = freeze_scan.teardowns.get(&expected.uuid)
        {
            let mut identity_scan = freeze_scan.clone();
            identity_scan.teardowns.remove(&expected.uuid);
            if let Ok(resolved) = self.resolve_target_device(&rows, selector, &identity_scan)
                && resolved.state == "stopped"
                && self.reconcile_teardown(
                    &freeze_scan,
                    &resolved.uuid,
                    &resolved.device_name,
                    &resolved.device_dir,
                    &[],
                )?
            {
                debug_assert_eq!(record.uuid, resolved.uuid);
                effective_scan.teardowns.remove(&expected.uuid);
            }
        }
        let observation = match self.resolve_target_device(&rows, selector, &effective_scan) {
            Ok(resolved) => {
                let has_freeze_state = resolved.frozen_record.is_some()
                    || freeze_scan.has_intent_for(&resolved.uuid)
                    || resolved.state == "frozen";
                if has_freeze_state {
                    // Per simbox-kernel/src/lease.rs: a surviving freeze record alone is Unknown.
                    Observation::Unknown
                } else if resolved.state == "running" {
                    Observation::RunningAndUnfrozen
                } else if resolved.state == "stopped" {
                    if self.no_phone_processes(&resolved.uuid, &resolved.device_dir)? {
                        Observation::AllEffectsCleared
                    } else {
                        Observation::Unknown
                    }
                } else {
                    Observation::Unknown
                }
            }
            Err(e) if e.code == DriverErrorCode::DeviceNotFound => {
                let has_surviving = expected
                    .as_ref()
                    .is_some_and(|exp| freeze_scan.has_pending_effects(&exp.uuid))
                    || freeze_scan
                        .records
                        .values()
                        .any(|r| r.device_name == selector.name.as_str());
                let gone = match &expected {
                    Some(exp) => {
                        phone_dir_gone(&exp.device_dir)
                            && self.no_phone_processes(&exp.uuid, &exp.device_dir)?
                    }
                    None => false,
                };
                if has_surviving || !gone {
                    Observation::Unknown
                } else {
                    Observation::AllEffectsCleared
                }
            }
            Err(_) => Observation::Unknown,
        };

        Ok(Evidence {
            slot: slot.clone(),
            revision,
            observation,
        })
    }
}

// ---------------------------------------------------------------------------
// RAII quiescence guard
// ---------------------------------------------------------------------------

struct QuiescenceGuard<'a> {
    driver: &'a X86SimDriver,
    temporary_freeze: Option<FreezeRecord>,
    thaw_timeout: Duration,
}

impl QuiescenceGuard<'_> {
    // All ordinary exits, including early errors, go through explicit cleanup.
    // Drop is only a last resort during unwinding.
    fn run<T>(mut self, operation: impl FnOnce() -> DriverResult<T>) -> DriverResult<T> {
        let result = operation();
        match (result, self.finish()) {
            (result, Ok(())) => result,
            (Ok(_), Err(cleanup)) => Err(unconfirmed(cleanup)),
            (Err(mut err), Err(cleanup)) => {
                err.message
                    .push_str(&format!("; temporary thaw failed: {cleanup}"));
                Err(unconfirmed(err))
            }
        }
    }

    fn finish(&mut self) -> DriverResult<()> {
        let Some(mut record) = self.temporary_freeze.take() else {
            return Ok(());
        };
        let dir = self.driver.freeze_dir();
        // A journal failure must never prevent an attempted resume.
        let intent = write_thaw_intent(&dir, &record.uuid);
        let thaw = self.driver.thaw_record(&record, self.thaw_timeout);
        if let Err(err) = thaw {
            return Err(self.driver.after_rollback(
                &mut record,
                DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    "temporary freeze cleanup failed",
                ),
                Err(err),
            ));
        }
        clear_freeze_and_intent(&dir, &record.uuid)?;
        intent
    }
}

impl Drop for QuiescenceGuard<'_> {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

// ---------------------------------------------------------------------------
// Internal data types & parsers
// ---------------------------------------------------------------------------

struct X86SimIdentityParts {
    device_name: SafeSegment,
    uuid: String,
    device_dir: PathBuf,
    original: DeviceIdentity,
}

struct ResolvedDevice {
    identity: DeviceIdentity,
    device_name: SafeSegment,
    uuid: String,
    device_dir: PathBuf,
    state: String,
    runtime: Option<String>,
    frozen_record: Option<FreezeRecord>,
}

impl ResolvedDevice {
    fn bound_selector(&self) -> DeviceSelector {
        DeviceSelector {
            name: self.device_name.clone(),
            expected_identity: Some(self.identity.clone()),
        }
    }

    /// How to name this phone to x86Sim. Only its folder always means one phone.
    fn phone_arg(&self) -> DriverResult<String> {
        self.device_dir.to_str().map(str::to_owned).ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::InvalidInput,
                "x86sim device_dir is not valid UTF-8",
            )
        })
    }

    fn require_freeze_record(&self) -> DriverResult<&FreezeRecord> {
        self.frozen_record.as_ref().ok_or_else(paused_elsewhere)
    }
}

fn paused_elsewhere() -> DriverError {
    unconfirmed(DriverError::new(
        DriverErrorCode::QuiescenceFailed,
        "x86Sim reports this phone as paused, but Simbox did not pause it. Resume it where it was paused",
    ))
}

struct CheckProbe {
    ready: bool,
    version: Option<String>,
    missing_assets: Vec<String>,
    boot_blockers: Vec<String>,
    rootless_darling: bool,
    darling_failed: bool,
    gpu_summary: String,
}

struct GpuProbe {
    hw_gpu_available: bool,
    gpu_name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundPid {
    pid: u32,
    starttime_ticks: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FreezeBackend {
    CgroupV2,
    PidSignal,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FreezeRecord {
    schema: u32,
    device_name: String,
    uuid: String,
    device_dir: PathBuf,
    mode: FreezeBackend,
    cgroup_rel: Option<String>,
    // Missing on older records, which cannot authorize a cgroup write.
    cgroup_id: Option<(u64, u64)>,
    pids: Vec<BoundPid>,
    // False until the backend confirms quiescence. A pending record is
    // recovery evidence only, even if all recorded tasks appear stopped.
    frozen: bool,
    ownership_unconfirmed: bool,
}

impl FreezeRecord {
    fn pending(device_name: &SafeSegment, uuid: &str, device_dir: &Path) -> Self {
        Self {
            schema: 1,
            device_name: device_name.as_str().to_owned(),
            uuid: uuid.to_owned(),
            device_dir: device_dir.to_path_buf(),
            mode: FreezeBackend::PidSignal,
            cgroup_rel: None,
            cgroup_id: None,
            pids: Vec::new(),
            frozen: false,
            ownership_unconfirmed: true,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TeardownRecord {
    schema: u32,
    device_name: String,
    uuid: String,
    device_dir: PathBuf,
    pids: Vec<BoundPid>,
}

#[derive(Clone, Default)]
struct FreezeJournalScan {
    teardowns: BTreeMap<String, TeardownRecord>,
    restores: BTreeSet<String>,
    records: BTreeMap<String, FreezeRecord>,
    intents: BTreeSet<String>,
    incomplete: bool,
}

impl FreezeJournalScan {
    fn has_pending_effects(&self, uuid: &str) -> bool {
        self.incomplete
            || self.records.contains_key(uuid)
            || self.has_intent_for(uuid)
            || self.restores.contains(uuid)
            || self.teardowns.contains_key(uuid)
    }

    fn has_intent_for(&self, uuid: &str) -> bool {
        self.intents.contains(uuid)
    }
}

struct ProcStat {
    state: char,
    parent: u32,
    starttime_ticks: u64,
}

/// The Python side, which runs `simbox setup`, follows `XDG_DATA_HOME` when `SIMBOX_HOME`
/// is not set. [`crate::world::home`] does not.
fn setup_home(variable: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if variable("SIMBOX_HOME").is_some_and(|value| !value.is_empty()) {
        return None;
    }
    let xdg = variable("XDG_DATA_HOME")?;
    let xdg = xdg
        .to_str()
        .map_or(Path::new(&xdg), |text| Path::new(text.trim()));
    xdg.is_absolute().then(|| xdg.join("simbox"))
}

/// `X86SIM_DATA` is x86Sim's own setting. `X86SIM_DATA_DIR` is Simbox's older name
/// for it, which x86Sim does not know, so it still comes first for those who set it.
fn default_x86sim_data_dir(variable: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    let set = |name| variable(name).filter(|value| !value.is_empty());
    if let Some(p) = set("X86SIM_DATA_DIR").or_else(|| set("X86SIM_DATA")) {
        return PathBuf::from(p);
    }
    if let Some(xdg) = set("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("x86sim");
    }
    if let Some(home) = set("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("x86sim");
    }
    PathBuf::from("/tmp/x86sim")
}

fn unconfirmed(mut err: DriverError) -> DriverError {
    err.ownership_unconfirmed = true;
    err
}

fn invalid_io(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn truncate_stderr(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.len() > 240 {
        format!("{}...", &trimmed[..trimmed.floor_char_boundary(240)])
    } else {
        trimmed.to_owned()
    }
}

fn container_violation_with_source(msg: &str, err: io::Error) -> DriverError {
    DriverError {
        code: DriverErrorCode::ContainerViolation,
        message: msg.into(),
        hint: None,
        ownership_unconfirmed: false,
        source: Some(Box::new(err)),
    }
}

/// An AppImage takes page and phone names too. `x86sim` first makes it read a command.
/// A link to it is often called just `x86sim`, so the file behind the link counts too.
fn is_appimage(binary: &Path) -> bool {
    let named = |path: &Path| {
        path.extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("appimage"))
    };
    named(binary) || binary.canonicalize().is_ok_and(|file| named(&file))
}

/// Whether the AppImage could not open itself because the host has no usable FUSE.
/// The AppImage runtime then ends with 127. x86Sim's own errors can contain a phone's
/// name with any text, but they end with another code.
fn is_fuse_error(out: &CommandOutput) -> bool {
    out.status_code == Some(127)
        // Which stream has the message depends on the runtime's version.
        && [&out.stderr, &out.stdout].into_iter().any(|stream| {
            String::from_utf8_lossy(stream).lines().any(|line| {
                [
                    "dlopen(): error loading libfuse.so.2",
                    "Cannot mount AppImage, please check your FUSE setup.",
                ]
                .contains(&line.trim_end())
            })
        })
}

fn is_executable_regular_file(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
}

fn validate_no_nul_or_parent(path: &Path, label: &str) -> DriverResult<()> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) || raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(DriverError::new(
            DriverErrorCode::InvalidInput,
            format!("{label} contains empty or control characters"),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            format!("{label} must not contain parent '..' components"),
        ));
    }
    Ok(())
}

fn validate_safe_arg(val: &str, label: &str) -> DriverResult<()> {
    if val.is_empty()
        || val.len() > 128
        || val.starts_with('-')
        || val.contains("..")
        || val.contains('/')
        || val.contains('\\')
        || val.chars().any(char::is_control)
    {
        return Err(DriverError::new(
            DriverErrorCode::InvalidInput,
            format!("invalid {label}: '{val}'"),
        ));
    }
    Ok(())
}

fn validate_bundle_id(bundle_id: &str) -> DriverResult<()> {
    let valid = (2..=255).contains(&bundle_id.len())
        && bundle_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && bundle_id.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        });
    if !valid {
        return Err(DriverError::new(
            DriverErrorCode::InvalidInput,
            format!("invalid bundle_id '{bundle_id}'"),
        ));
    }
    Ok(())
}

fn parse_canonical_uuid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 36
        && trimmed.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn canonicalize_or_lexical(path: &Path) -> DriverResult<PathBuf> {
    if let Ok(canon) = path.canonicalize() {
        return Ok(canon);
    }
    // Walk up to the nearest existing ancestor so symlinked system prefixes
    // (e.g. `/var` -> `/private/var` on macOS) normalize consistently even
    // when the leaf directory has not yet been created.
    let mut missing = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(canon) = cur.canonicalize() {
            let mut out = canon;
            for part in missing.into_iter().rev() {
                out.push(part);
            }
            return Ok(out);
        }
        let Some(name) = cur.file_name() else {
            return Ok(path.to_path_buf());
        };
        missing.push(name.to_owned());
        let Some(parent) = cur.parent() else {
            return Ok(path.to_path_buf());
        };
        cur = parent;
    }
}

fn reject_symlink_component(devices_root: &Path, device_name: &str) -> DriverResult<()> {
    if let Ok(meta) = std::fs::symlink_metadata(devices_root) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "x86sim devices root must be a real directory, not a symlink",
            ));
        }
        let dev_path = devices_root.join(device_name);
        if let Ok(dev_meta) = std::fs::symlink_metadata(&dev_path)
            && (dev_meta.file_type().is_symlink() || !dev_meta.file_type().is_dir())
        {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                format!("x86sim device directory '{device_name}' is a symlink or non-directory"),
            ));
        }
    }
    Ok(())
}

fn normalize_device_state(raw: &str, frozen: bool) -> String {
    if frozen {
        return "frozen".into();
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "running" | "booted" => "running".into(),
        "frozen" => "frozen".into(),
        "stopped" | "shutdown" | "off" | "created" => "stopped".into(),
        "unauthorized" => "unauthorized".into(),
        _ => "offline".into(),
    }
}

#[derive(PartialEq, Eq)]
enum DeviceClaim {
    Matches,
    Conflicts,
    Unmarked,
    /// No arguments and no environment, as older kernels show a process that has exited.
    Blank,
}

/// An exited process counts as gone only if the scan saw nothing under it. Its
/// children get a new parent, so no later scan can tell that they belong here.
fn require_childless(children: &BTreeMap<u32, Vec<BoundPid>>, pid: u32) -> DriverResult<()> {
    if children.contains_key(&pid) {
        return Err(changed_during_discovery());
    }
    Ok(())
}

fn no_verified_processes() -> DriverError {
    DriverError::new(
        DriverErrorCode::QuiescenceFailed,
        "no verified bound simulator PIDs found for SIGSTOP quiescence",
    )
}

fn changed_during_discovery() -> DriverError {
    DriverError::new(
        DriverErrorCode::QuiescenceFailed,
        "simulator process changed during discovery",
    )
}

/// A `/proc` read, or `None` when the process has exited. A process that exits
/// before its file is opened gives ENOENT; one that exits after gives ESRCH.
fn unless_exited<T>(read: io::Result<T>) -> io::Result<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                || e.raw_os_error() == Some(nix::libc::ESRCH) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn process_claim(pid_dir: &File, uuid: &str, device_dir: &Path) -> io::Result<DeviceClaim> {
    let cmdline = read_anchored_file(pid_dir, OsStr::new("cmdline"), MAX_PROC_FILE_BYTES)?;
    let environ = read_anchored_file(pid_dir, OsStr::new("environ"), MAX_PROC_FILE_BYTES)?;
    if cmdline.is_empty() && environ.is_empty() {
        return Ok(DeviceClaim::Blank);
    }
    let dir = device_dir.as_os_str().as_bytes();
    let mut matched = false;
    let mut args = cmdline.split(|b| *b == 0).skip(1);
    while let Some(arg) = args.next() {
        let valid = match arg {
            b"--uuid" => args
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case(uuid.as_bytes())),
            b"--dir" | b"--device-dir" => args.next() == Some(dir),
            _ if arg.starts_with(b"--uuid=") => arg[7..].eq_ignore_ascii_case(uuid.as_bytes()),
            _ if arg.starts_with(b"--dir=") => &arg[6..] == dir,
            _ if arg.starts_with(b"--device-dir=") => &arg[13..] == dir,
            _ => continue,
        };
        if !valid {
            return Ok(DeviceClaim::Conflicts);
        }
        matched = true;
    }
    for entry in environ.split(|b| *b == 0) {
        let Some(split) = entry.iter().position(|b| *b == b'=') else {
            continue;
        };
        let value = &entry[split + 1..];
        let valid = match &entry[..split] {
            b"X86SIM_DEVICE_UUID" | b"SIMULATOR_UDID" => {
                value.eq_ignore_ascii_case(uuid.as_bytes())
            }
            b"X86SIM_DEVICE_DIR" => value == dir,
            name @ (b"A64_DEVICE" | b"X86SIM_DEVICE") => {
                // x86Sim goes by these too. They only rule a process out: one that
                // names this phone still needs one of the marks above.
                if names_another_folder(pid_dir, name, value, device_dir)? {
                    return Ok(DeviceClaim::Conflicts);
                }
                continue;
            }
            _ => continue,
        };
        if !valid {
            return Ok(DeviceClaim::Conflicts);
        }
        matched = true;
    }
    Ok(if !matched {
        DeviceClaim::Unmarked
    } else if has_conflicting_uuid(&cmdline, uuid) || has_conflicting_uuid(&environ, uuid) {
        DeviceClaim::Conflicts
    } else {
        DeviceClaim::Matches
    })
}

fn names_another_folder(
    pid_dir: &File,
    variable: &[u8],
    value: &[u8],
    device_dir: &Path,
) -> io::Result<bool> {
    let device = variable == b"X86SIM_DEVICE";
    if device && value.is_empty() {
        // The same to x86Sim as not being set. An empty `A64_DEVICE` is a folder.
        return Ok(false);
    }
    let mut path = PathBuf::from(OsStr::from_bytes(value));
    if path.is_relative() {
        // As x86Sim does, resolve a relative folder where the process runs.
        let cwd = rfs::readlinkat(pid_dir, "cwd", Vec::new())?;
        path = Path::new(OsStr::from_bytes(cwd.as_bytes())).join(path);
    }
    Ok(!if device {
        names_phone(value, &path, device_dir)
    } else {
        same_dir(&path, device_dir)
    })
}

/// Whether `X86SIM_DEVICE=value` means this phone. `path` is the value as a folder.
fn names_phone(value: &[u8], path: &Path, device_dir: &Path) -> bool {
    if value.contains(&b'/') || path.exists() {
        return same_dir(path, device_dir);
    }
    // x86Sim then takes it for the name of a phone.
    std::str::from_utf8(value)
        .ok()
        .zip(device_dir.parent())
        .and_then(|(name, var)| named_phone(var, name))
        .is_some_and(|dir| same_dir(&dir, device_dir))
}

fn has_conflicting_uuid(blob: &[u8], expected_lower: &str) -> bool {
    let text = String::from_utf8_lossy(blob);
    let bytes = text.as_bytes();
    if bytes.len() < 36 {
        return false;
    }
    for i in 0..=bytes.len() - 36 {
        if bytes[i + 8] == b'-'
            && bytes[i + 13] == b'-'
            && bytes[i + 18] == b'-'
            && bytes[i + 23] == b'-'
        {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_hexdigit();
            let after_ok = i + 36 == bytes.len() || !bytes[i + 36].is_ascii_hexdigit();
            if before_ok
                && after_ok
                && let Ok(slice) = std::str::from_utf8(&bytes[i..i + 36])
                && let Some(found) = parse_canonical_uuid(slice)
                && found != expected_lower
            {
                return true;
            }
        }
    }
    false
}

fn parse_proc_stat(text: &str) -> Option<ProcStat> {
    let rparen = text.rfind(')')?;
    let rest = text.get(rparen + 1..)?.trim_start();
    let mut fields = rest.split_ascii_whitespace();
    let state = fields.next()?.chars().next()?;
    let parent = fields.next()?.parse().ok()?;
    // After field 4 (ppid), skip fields 5..=21 to reach starttime.
    let starttime_ticks = fields.nth(17)?.parse::<u64>().ok()?;
    Some(ProcStat {
        state,
        parent,
        starttime_ticks,
    })
}

fn parse_check_json(raw: &str) -> DriverResult<CheckProbe> {
    let doc: serde_json::Value = serde_json::from_str(raw).map_err(|_| {
        DriverError::new(
            DriverErrorCode::CommandFailed,
            "failed to parse x86sim check JSON",
        )
    })?;
    let obj = doc.as_object().ok_or_else(|| {
        DriverError::new(
            DriverErrorCode::CommandFailed,
            "x86sim check JSON root must be an object",
        )
    })?;
    if obj.get("schema").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err(DriverError::new(
            DriverErrorCode::CommandFailed,
            "unsupported x86sim check JSON schema",
        ));
    }
    let ready = obj
        .get("ready")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::CommandFailed,
                "x86sim check JSON missing boolean 'ready'",
            )
        })?;
    let version = obj
        .get("version")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let checks = obj
        .get("checks")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::CommandFailed,
                "x86sim check JSON missing 'checks' array",
            )
        })?;

    let mut missing_assets = Vec::new();
    let mut rootless_darling = false;
    let mut darling_failed = false;
    let mut gpu_summary = String::new();

    for item in checks {
        let Some(entry) = item.as_object() else {
            continue;
        };
        let name = entry
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let level = entry
            .get("level")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let detail = entry
            .get("detail")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();

        if level == "fail" && matches!(name, "Apple's simulator parts" | "Runtimes") {
            missing_assets.push(name.to_owned());
        }
        if name == "Darling" {
            if level == "fail" {
                darling_failed = true;
            } else if level == "ok" {
                let low = detail.to_ascii_lowercase();
                if low.contains("without root")
                    || low.contains("user namespace")
                    || low.contains("nonroot")
                    || low.contains("rootless")
                {
                    rootless_darling = true;
                }
            }
        }
        if name == "GPU for phones" {
            gpu_summary = detail.to_owned();
        }
    }

    let mut boot_blockers = Vec::new();
    if let Some(limits) = obj.get("limits").and_then(serde_json::Value::as_object)
        && let Some(reasons) = limits.get("reasons").and_then(serde_json::Value::as_array)
    {
        for r in reasons {
            if let Some(s) = r.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                boot_blockers.push(s.to_owned());
            }
        }
    }

    Ok(CheckProbe {
        ready,
        version,
        missing_assets,
        boot_blockers,
        rootless_darling,
        darling_failed,
        gpu_summary,
    })
}

fn parse_runtimes_json(raw: &str) -> DriverResult<(Vec<String>, BTreeSet<String>)> {
    let doc: serde_json::Value = serde_json::from_str(raw).map_err(|_| {
        DriverError::new(
            DriverErrorCode::CommandFailed,
            "failed to parse x86sim runtime list JSON",
        )
    })?;
    let obj = doc.as_object().ok_or_else(|| {
        DriverError::new(
            DriverErrorCode::CommandFailed,
            "x86sim runtime list JSON root must be an object",
        )
    })?;
    if obj.get("schema").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err(DriverError::new(
            DriverErrorCode::CommandFailed,
            "unsupported x86sim runtime list JSON schema",
        ));
    }
    let rows = obj
        .get("runtimes")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::CommandFailed,
                "x86sim runtime list JSON missing 'runtimes' array",
            )
        })?;

    let mut runtimes = Vec::new();
    let mut platforms = BTreeSet::new();
    for item in rows {
        let Some(row) = item.as_object() else {
            continue;
        };
        if row.get("downloaded").and_then(serde_json::Value::as_bool) != Some(true) {
            continue;
        }
        let build = row
            .get("build")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let name = row
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let version = row
            .get("version")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let plat_raw = row
            .get("platform")
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        let plat = match plat_raw.as_str() {
            "xros" | "visionos" => "visionos",
            "watchos" => "watchos",
            "tvos" => "tvos",
            "ipados" => "ipados",
            "ios" | "" => {
                let name_low = name.to_ascii_lowercase();
                if name_low.contains("visionos") || name_low.contains("xros") {
                    "visionos"
                } else if name_low.contains("watchos") {
                    "watchos"
                } else if name_low.contains("tvos") {
                    "tvos"
                } else if name_low.contains("ipados") {
                    "ipados"
                } else {
                    "ios"
                }
            }
            _ => "ios",
        };
        platforms.insert(plat.to_owned());
        if plat == "ios" {
            platforms.insert("ipados".to_owned());
        }

        let token = if !name.is_empty() && !build.is_empty() && !name.contains(build) {
            format!("{name} ({build})")
        } else if !name.is_empty() {
            name.to_owned()
        } else if !version.is_empty() && !build.is_empty() {
            format!("{plat} {version} ({build})")
        } else if !build.is_empty() {
            build.to_owned()
        } else {
            continue;
        };
        runtimes.push(token);
    }
    Ok((runtimes, platforms))
}

fn parse_gpu_json(raw: &str) -> DriverResult<GpuProbe> {
    let doc: serde_json::Value = serde_json::from_str(raw).map_err(|_| {
        DriverError::new(
            DriverErrorCode::CommandFailed,
            "failed to parse x86sim gpu JSON",
        )
    })?;
    let obj = doc.as_object().ok_or_else(|| {
        DriverError::new(
            DriverErrorCode::CommandFailed,
            "x86sim gpu JSON root must be an object",
        )
    })?;
    if obj.get("schema").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err(DriverError::new(
            DriverErrorCode::CommandFailed,
            "unsupported x86sim gpu JSON schema",
        ));
    }
    let gpus = obj
        .get("gpus")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::CommandFailed,
                "x86sim gpu JSON missing 'gpus' array",
            )
        })?;

    let mut hw_name: Option<String> = None;
    let mut sw_name: Option<String> = None;
    for entry in gpus {
        let Some(g) = entry.as_object() else {
            continue;
        };
        let usable = g
            .get("usable")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        if !usable {
            continue;
        }
        let gtype = g
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let name = g
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let low = name.to_ascii_lowercase();
        let is_sw = gtype == "cpu" || low.contains("lavapipe") || low.contains("llvmpipe");
        if is_sw {
            if sw_name.is_none() {
                sw_name = Some(name.to_owned());
            }
        } else if hw_name.is_none() {
            hw_name = Some(name.to_owned());
        }
    }

    if let Some(hw) = hw_name {
        Ok(GpuProbe {
            hw_gpu_available: true,
            gpu_name: Some(hw),
        })
    } else {
        Ok(GpuProbe {
            hw_gpu_available: false,
            gpu_name: sw_name,
        })
    }
}

// ---------------------------------------------------------------------------
// Cgroup v2 helpers (zero root, O_DIRECTORY | O_NOFOLLOW anchored)
// ---------------------------------------------------------------------------

fn validate_cgroup_root_dir(path: &Path) -> bool {
    if validate_no_nul_or_parent(path, "cgroup_user_root").is_err() || !path.is_absolute() {
        return false;
    }
    let Ok(dir) = cow::directory(path, false) else {
        return false;
    };
    rfs::accessat(
        &dir,
        ".",
        rfs::Access::READ_OK | rfs::Access::WRITE_OK,
        AtFlags::EACCESS,
    )
    .is_ok()
}

fn discover_linux_user_cgroup(proc_root: &Path) -> Option<PathBuf> {
    let proc_fd = cow::directory(proc_root, false).ok()?;
    let self_fd = cow::subdir(&proc_fd, OsStr::new(&std::process::id().to_string())).ok()?;
    let raw = read_anchored_file(&self_fd, OsStr::new("cgroup"), MAX_PROC_FILE_BYTES).ok()?;
    let text = std::str::from_utf8(&raw).ok()?;
    for line in text.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let trimmed = rel.trim().trim_start_matches('/');
            if trimmed.is_empty() || trimmed.contains("..") {
                return None;
            }
            let candidate = Path::new("/sys/fs/cgroup").join(trimmed);
            if validate_cgroup_root_dir(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn read_anchored_file(dir: &File, name: &OsStr, limit: u64) -> io::Result<Vec<u8>> {
    let file: File = rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?
    .into();
    let meta = rfs::fstat(&file)?;
    if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile {
        return Err(invalid_io("expected a regular file"));
    }
    let mut out = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(invalid_io("file exceeds read cap"));
    }
    Ok(out)
}

fn write_cgroup_freeze(cg_dir: &File, freeze: bool) -> DriverResult<()> {
    let mut file: File = rfs::openat(
        cg_dir,
        OsStr::new("cgroup.freeze"),
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| DriverError {
        source: Some(Box::new(io::Error::from(e))),
        ..DriverError::new(
            DriverErrorCode::QuiescenceFailed,
            "failed to open cgroup.freeze",
        )
    })?
    .into();
    let meta = rfs::fstat(&file).map_err(|e| DriverError {
        source: Some(Box::new(io::Error::from(e))),
        ..DriverError::new(
            DriverErrorCode::QuiescenceFailed,
            "failed to stat cgroup.freeze",
        )
    })?;
    if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile {
        return Err(DriverError::new(
            DriverErrorCode::QuiescenceFailed,
            "cgroup.freeze is not a regular file",
        ));
    }
    let payload: &[u8] = if freeze { b"1\n" } else { b"0\n" };
    file.write_all(payload).map_err(|e| DriverError {
        source: Some(Box::new(e)),
        ..DriverError::new(
            DriverErrorCode::QuiescenceFailed,
            "failed to write cgroup.freeze",
        )
    })?;
    Ok(())
}

fn device_cgroup_name(uuid: &str) -> String {
    format!("simbox-x86sim-{uuid}")
}

/// Refuses a group that is frozen, or being frozen, before Simbox freezes it.
/// Undoing a freeze would otherwise wake what someone else had paused.
fn refuse_frozen_group(cg_dir: &File) -> DriverResult<()> {
    let wanted = read_anchored_file(cg_dir, OsStr::new("cgroup.freeze"), 16)?;
    if wanted.trim_ascii() == b"0" && read_cgroup_frozen(cg_dir)? == Some(false) {
        return Ok(());
    }
    Err(DriverError::new(
        DriverErrorCode::QuiescenceFailed,
        "this phone's cgroup is already frozen, but Simbox did not freeze it. Unfreeze it where it was frozen",
    ))
}

fn read_cgroup_frozen(cg_dir: &File) -> DriverResult<Option<bool>> {
    let bytes = read_anchored_file(cg_dir, OsStr::new("cgroup.events"), MAX_PROC_FILE_BYTES)
        .map_err(|e| DriverError {
            source: Some(Box::new(e)),
            ..DriverError::new(
                DriverErrorCode::QuiescenceFailed,
                "failed to read cgroup.events",
            )
        })?;
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        DriverError::new(DriverErrorCode::QuiescenceFailed, "non-UTF-8 cgroup.events")
    })?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "frozen 1" {
            return Ok(Some(true));
        }
        if trimmed == "frozen 0" {
            return Ok(Some(false));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Freeze journal (advisory flock + atomic 0o600 records & thaw intents)
// ---------------------------------------------------------------------------

struct FreezeDirLock {
    _file: File,
}

impl FreezeDirLock {
    fn acquire(freeze_dir: &Path, deadline: Instant) -> DriverResult<Self> {
        let dir = cow::directory(freeze_dir, true)?;
        let lock_file: File = rfs::openat(
            &dir,
            OsStr::new(".freeze.lock"),
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(io::Error::from)?
        .into();
        let meta = rfs::fstat(&lock_file).map_err(io::Error::from)?;
        if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "freeze lock path is not a regular file",
            ));
        }
        loop {
            let remaining = X86SimDriver::remaining(deadline)?;
            match rfs::flock(&lock_file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => break,
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    thread::sleep(remaining.min(Duration::from_millis(5)))
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(io::Error::from(e).into()),
            }
        }
        Ok(Self { _file: lock_file })
    }
}

fn scan_freeze_journal_locked(
    freeze_dir: &Path,
    deadline: Instant,
) -> DriverResult<FreezeJournalScan> {
    if !freeze_dir.exists() {
        return Ok(FreezeJournalScan::default());
    }
    let _lock = FreezeDirLock::acquire(freeze_dir, deadline)?;
    scan_freeze_journal_unlocked(freeze_dir)
}

fn scan_freeze_journal_unlocked(freeze_dir: &Path) -> DriverResult<FreezeJournalScan> {
    let dir = match cow::directory(freeze_dir, false) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(FreezeJournalScan::default()),
        Err(e) => return Err(e.into()),
    };
    let names = cow::names(&dir)?;
    let mut scan = FreezeJournalScan::default();
    if names.len() > MAX_FREEZE_JOURNAL_ENTRIES {
        scan.incomplete = true;
        return Ok(scan);
    }
    for name in names {
        let Some(s) = name.to_str() else {
            scan.incomplete = true;
            continue;
        };
        if s == ".freeze.lock" || s.starts_with(".tmp-") {
            continue;
        }
        if let Some(stem) = s.strip_suffix(".restoring-removal") {
            // This marker is written before unlinking the restore intent. It
            // remains recovery evidence if the unlink sync or any attempted
            // republication fails. A confirmed marker is safe to ignore after
            // the intent removal was durably synced.
            if parse_canonical_uuid(stem).as_deref() == Some(stem)
                && read_anchored_file(&dir, &name, MAX_FREEZE_RECORD_BYTES)
                    .ok()
                    .as_deref()
                    != Some(b"confirmed\n")
            {
                scan.restores.insert(stem.to_owned());
            }
            continue;
        }
        if let Some(stem) = s.strip_suffix(".restoring") {
            // Presence alone fences the device, even if the repair details are
            // damaged or unreadable. Never follow a journal symlink.
            if parse_canonical_uuid(stem).as_deref() == Some(stem) {
                scan.restores.insert(stem.to_owned());
            } else {
                scan.incomplete = true;
            }
            continue;
        }
        if let Some(stem) = s.strip_suffix(".stopping") {
            let record = read_anchored_file(&dir, &name, MAX_FREEZE_RECORD_BYTES)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<TeardownRecord>(&bytes).ok());
            if let Some(rec) = record
                && rec.schema == 1
                && rec.uuid == stem
                && parse_canonical_uuid(stem).as_deref() == Some(stem)
                && !rec.pids.is_empty()
            {
                scan.teardowns.insert(rec.uuid.clone(), rec);
            } else {
                scan.incomplete = true;
            }
            continue;
        }
        if let Some(stem) = s.strip_suffix(".thawing") {
            let intent = read_anchored_file(&dir, &name, MAX_FREEZE_RECORD_BYTES)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
            if parse_canonical_uuid(stem).as_deref() == Some(stem)
                && intent == Some(serde_json::json!({"schema":1, "uuid":stem, "state":"thawing"}))
            {
                scan.intents.insert(stem.to_owned());
            } else {
                scan.incomplete = true;
            }
            continue;
        }
        if s.ends_with(".thawed") {
            continue;
        }
        let Some(stem) = s.strip_suffix(".json") else {
            continue;
        };
        let Some(expected_uuid) = parse_canonical_uuid(stem) else {
            scan.incomplete = true;
            continue;
        };
        match read_anchored_file(&dir, &name, MAX_FREEZE_RECORD_BYTES) {
            Ok(bytes) => match serde_json::from_slice::<FreezeRecord>(&bytes) {
                Ok(rec)
                    if rec.schema == 1
                        && rec.uuid == expected_uuid
                        && (rec.frozen || rec.ownership_unconfirmed) =>
                {
                    scan.records.insert(expected_uuid, rec);
                }
                _ => {
                    scan.incomplete = true;
                }
            },
            Err(_) => {
                scan.incomplete = true;
            }
        }
    }
    Ok(scan)
}

fn atomic_write_private(dir: &File, filename: &str, data: &[u8]) -> DriverResult<()> {
    let tmp_name = unique_token(".tmp-frz");
    let mut file = cow::create_file(dir, tmp_name.as_ref())?;
    file.write_all(data)?;
    cow::set_mode(&file, 0o600)?;
    file.sync_all()?;
    drop(file);
    rfs::renameat(dir, tmp_name.as_str(), dir, filename).map_err(|e| {
        let _ = rfs::unlinkat(dir, tmp_name.as_str(), AtFlags::empty());
        io::Error::from(e)
    })?;
    dir.sync_all()?;
    Ok(())
}

fn write_freeze_record(freeze_dir: &Path, record: &FreezeRecord) -> DriverResult<()> {
    write_journal_record(freeze_dir, &format!("{}.json", record.uuid), record)
}

fn write_journal_record(
    freeze_dir: &Path,
    filename: &str,
    record: &impl Serialize,
) -> DriverResult<()> {
    let dir = cow::directory(freeze_dir, true)?;
    atomic_write_private(&dir, filename, &journal_bytes(record)?)
}

fn journal_bytes(record: &impl Serialize) -> DriverResult<Vec<u8>> {
    let bytes = serde_json::to_vec(record).map_err(|_| {
        DriverError::new(
            DriverErrorCode::IoError,
            "failed to serialize x86sim journal record",
        )
    })?;
    if bytes.len() as u64 > MAX_FREEZE_RECORD_BYTES {
        return Err(DriverError::new(
            DriverErrorCode::QuiescenceFailed,
            "x86sim record exceeds the journal read limit",
        ));
    }
    Ok(bytes)
}

fn write_thaw_intent(freeze_dir: &Path, uuid: &str) -> DriverResult<()> {
    let dir = cow::directory(freeze_dir, true)?;
    let payload = format!("{{\"schema\":1,\"uuid\":\"{uuid}\",\"state\":\"thawing\"}}\n");
    atomic_write_private(&dir, &format!("{uuid}.thawing"), payload.as_bytes())
}

fn clear_freeze_and_intent(freeze_dir: &Path, uuid: &str) -> DriverResult<()> {
    clear_journal_files(freeze_dir, uuid, &[".json", ".thawing"])
}

fn clear_restore_intent(
    io: &dyn ContainerIo,
    dir: &File,
    filename: &str,
    intent: &[u8],
) -> DriverResult<()> {
    // Keep independent evidence across the visibility window between unlink
    // and directory-sync. If the original intent cannot be republished, this
    // marker still fences recovery when the filesystem becomes readable again.
    let pending = format!("{filename}-removal");
    atomic_write_private(dir, &pending, intent)?;
    rfs::unlinkat(dir, filename, AtFlags::empty()).map_err(io::Error::from)?;
    if let Err(sync) = io.sync_journal(dir) {
        // An unlink is immediately visible even if it failed to persist.
        // Restore the fence before releasing the freeze lock.
        let mut failure = DriverError::from(sync);
        failure.message = "failed to sync restore intent removal".into();
        if let Err(republish) = atomic_write_private(dir, filename, intent) {
            failure.hint = Some(format!(
                "Could not confirm republication of {filename} ({republish}); {pending} remains as recovery evidence. Verify the container and journal before reconciliation."
            ));
        } else {
            // The original fence is back in place, so the independent marker
            // is no longer needed for this failed removal attempt.
            let _ = rfs::unlinkat(dir, pending.as_str(), AtFlags::empty());
        }
        return Err(failure);
    }
    // The primary intent removal is durable. Mark the independent evidence as
    // confirmed before best-effort cleanup. If cleanup itself is interrupted,
    // a confirmed marker is harmless and will not fence a later reconciliation.
    atomic_write_private(dir, &pending, b"confirmed\n")?;
    let _ = rfs::unlinkat(dir, pending.as_str(), AtFlags::empty());
    Ok(())
}

fn clear_journal_files(freeze_dir: &Path, uuid: &str, suffixes: &[&str]) -> DriverResult<()> {
    let dir = match cow::directory(freeze_dir, false) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for suffix in suffixes {
        let fname = format!("{uuid}{suffix}");
        match rfs::unlinkat(&dir, fname.as_str(), AtFlags::empty()) {
            Ok(()) => {}
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(io::Error::from(e).into()),
        }
    }
    dir.sync_all()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// App bundle validation & container atomic swap
// ---------------------------------------------------------------------------

fn validate_app_bundle_tree(app_dir: &File, expected_bundle_id: Option<&str>) -> DriverResult<()> {
    let mut budget = MAX_APP_BUNDLE_ENTRIES;
    let mut pending = vec![PathBuf::new()];
    let mut info_plist_bytes: Option<Vec<u8>> = None;

    while let Some(rel) = pending.pop() {
        let dir = if rel.as_os_str().is_empty() {
            app_dir.try_clone()?
        } else {
            cow::descend(app_dir, &rel).map_err(|e| DriverError {
                code: DriverErrorCode::InvalidArtifact,
                message: "unsafe directory inside .app bundle".into(),
                hint: None,
                ownership_unconfirmed: false,
                source: Some(Box::new(e)),
            })?
        };
        for entry in cow::names(&dir)? {
            budget = budget.checked_sub(1).ok_or_else(|| {
                DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    ".app bundle exceeds maximum entry count",
                )
            })?;
            let kind = cow::kind(&dir, &entry).map_err(|e| DriverError {
                code: DriverErrorCode::InvalidArtifact,
                message: "unreadable entry inside .app bundle".into(),
                hint: None,
                ownership_unconfirmed: false,
                source: Some(Box::new(e)),
            })?;
            match kind {
                FileType::Directory => pending.push(rel.join(&entry)),
                FileType::RegularFile => {
                    if rel.as_os_str().is_empty() && entry == OsStr::new("Info.plist") {
                        let bytes = read_anchored_file(&dir, &entry, MAX_SIMSTATE_JSON_BYTES)
                            .map_err(|e| DriverError {
                                code: DriverErrorCode::InvalidArtifact,
                                message: "failed to read Info.plist in .app bundle".into(),
                                hint: None,
                                ownership_unconfirmed: false,
                                source: Some(Box::new(e)),
                            })?;
                        info_plist_bytes = Some(bytes);
                    }
                }
                _ => {
                    return Err(DriverError::new(
                        DriverErrorCode::InvalidArtifact,
                        "refusing symlink or special file inside .app bundle",
                    ));
                }
            }
        }
    }

    if let Some(expected_bid) = expected_bundle_id {
        let bytes = info_plist_bytes.ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "expected_bundle_id requires a readable Info.plist",
            )
        })?;
        if bytes.starts_with(b"bplist") {
            return Err(DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "cannot verify expected_bundle_id in a binary Info.plist",
            ));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "Info.plist is not valid UTF-8 XML",
            )
        })?;
        let (map, _) = parse_xml_plist(text).map_err(|_| {
            DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "malformed XML Info.plist in .app bundle",
            )
        })?;
        let actual_bid = map
            .get("CFBundleIdentifier")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "Info.plist requires a string CFBundleIdentifier",
                )
            })?;
        if actual_bid != expected_bid {
            return Err(DriverError {
                code: DriverErrorCode::InvalidArtifact,
                message: format!(
                    ".app Info.plist CFBundleIdentifier '{actual_bid}' does not match expected '{expected_bid}'"
                ),
                hint: Some("Build or pass the .app matching expected_bundle_id.".into()),
                ownership_unconfirmed: false,
                source: None,
            });
        }
    }
    Ok(())
}

struct TempDirCleanup {
    parent: File,
    name: OsString,
    disarmed: bool,
}

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = remove_dir_tree_anchored(&self.parent, &self.name);
        }
    }
}

fn remove_dir_tree_anchored(parent: &File, name: &OsStr) -> io::Result<()> {
    let kind = match cow::kind(parent, name) {
        Ok(k) => k,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if kind != FileType::Directory {
        return rfs::unlinkat(parent, name, AtFlags::empty()).map_err(io::Error::from);
    }
    let dir = cow::subdir(parent, name)?;
    let _ = dir.set_permissions(Permissions::from_mode(0o700));
    let mut stack: Vec<(File, OsString)> = Vec::new();
    let mut cur = dir;
    loop {
        let mut descended = false;
        for entry in cow::names(&cur)? {
            match cow::kind(&cur, &entry)? {
                FileType::Directory => {
                    let child = cow::subdir(&cur, &entry)?;
                    let _ = child.set_permissions(Permissions::from_mode(0o700));
                    stack.push((cur, entry));
                    cur = child;
                    descended = true;
                    break;
                }
                _ => {
                    rfs::unlinkat(&cur, &entry, AtFlags::empty())?;
                }
            }
        }
        if descended {
            continue;
        }
        let Some((prev, child_name)) = stack.pop() else {
            break;
        };
        drop(cur);
        rfs::unlinkat(&prev, &child_name, AtFlags::REMOVEDIR)?;
        cur = prev;
    }
    drop(cur);
    rfs::unlinkat(parent, name, AtFlags::REMOVEDIR)?;
    Ok(())
}

fn unique_token(prefix: &str) -> String {
    format!("{prefix}-{:016x}", rand::random::<u64>())
}

fn bounded_sibling_name(bundle_id: &str, kind: &str) -> String {
    let suffix = format!(".simbox-{kind}-{:016x}", rand::random::<u64>());
    if bundle_id.len() + suffix.len() <= 250 {
        format!("{bundle_id}{suffix}")
    } else {
        suffix
    }
}

/// Host operations whose availability and durability depend on the restore filesystem.
pub trait ContainerIo: Send + Sync {
    /// Return false only if exchange is unsupported and neither name changed.
    fn try_exchange(&self, parent: &File, staged: &str, live: &str) -> io::Result<bool>;
    fn sync_parent(&self, parent: &File) -> io::Result<()>;
    /// Persist removal of a restore intent after a durable commit or rollback.
    fn sync_journal(&self, journal: &File) -> io::Result<()> {
        journal.sync_all()
    }
}

struct OsContainerIo;

impl ContainerIo for OsContainerIo {
    #[cfg(target_os = "linux")]
    fn try_exchange(&self, parent: &File, staged: &str, live: &str) -> io::Result<bool> {
        match rfs::renameat_with(parent, staged, parent, live, rfs::RenameFlags::EXCHANGE) {
            Ok(()) => Ok(true),
            Err(
                rustix::io::Errno::NOSYS | rustix::io::Errno::INVAL | rustix::io::Errno::OPNOTSUPP,
            ) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn try_exchange(&self, _: &File, _: &str, _: &str) -> io::Result<bool> {
        Ok(false)
    }

    fn sync_parent(&self, parent: &File) -> io::Result<()> {
        parent.sync_all()
    }
}

// Returns the previous tree to remove only after syncing the parent directory.
fn atomic_swap_container(
    container_io: &dyn ContainerIo,
    app_state_fd: &File,
    app_state_path: &Path,
    staged_name: &str,
    bundle_id: &str,
    backup_name: &str,
) -> DriverResult<Option<String>> {
    match cow::kind(app_state_fd, bundle_id.as_ref()) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            match rfs::renameat_with(
                app_state_fd,
                staged_name,
                app_state_fd,
                bundle_id,
                rfs::RenameFlags::NOREPLACE,
            ) {
                Ok(()) => {}
                Err(
                    rustix::io::Errno::NOSYS
                    | rustix::io::Errno::INVAL
                    | rustix::io::Errno::OPNOTSUPP,
                ) => {
                    rfs::renameat(app_state_fd, staged_name, app_state_fd, bundle_id)
                        .map_err(io::Error::from)?;
                }
                Err(e) => return Err(io::Error::from(e).into()),
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            rfs::renameat(app_state_fd, staged_name, app_state_fd, bundle_id)
                .map_err(io::Error::from)?;
            return Ok(None);
        }
        Ok(FileType::Directory) => {}
        Ok(_) => {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                format!("live app container '{bundle_id}' is a symlink or non-directory"),
            ));
        }
        Err(e) => return Err(e.into()),
    }

    if container_io.try_exchange(app_state_fd, staged_name, bundle_id)? {
        return Ok(Some(staged_name.to_owned()));
    }

    // Fallback: backup-rename + replacement + rollback (preserving backup on rollback failure).
    rfs::renameat(app_state_fd, bundle_id, app_state_fd, backup_name).map_err(io::Error::from)?;
    if let Err(install_err) = rfs::renameat(app_state_fd, staged_name, app_state_fd, bundle_id) {
        let install_io = io::Error::from(install_err);
        if let Err(rb_err) = rfs::renameat(app_state_fd, backup_name, app_state_fd, bundle_id) {
            let preserved = app_state_path.join(backup_name);
            return Err(DriverError {
                code: DriverErrorCode::IoError,
                message: format!(
                    "container replace failed ({install_io}) and rollback failed ({}); original backup preserved at '{}'",
                    io::Error::from(rb_err),
                    preserved.display()
                ),
                hint: Some("Manually restore from the preserved backup directory.".into()),
                ownership_unconfirmed: true,
                source: Some(Box::new(install_io)),
            });
        }
        return Err(DriverError {
            code: DriverErrorCode::IoError,
            message: format!("container replace failed and rolled back cleanly: {install_io}"),
            hint: None,
            ownership_unconfirmed: false,
            source: Some(Box::new(install_io)),
        });
    }
    Ok(Some(backup_name.to_owned()))
}

// ---------------------------------------------------------------------------
// Preferences plist scanning & pure-Rust bounded Apple XML plist 1.0 codec
// ---------------------------------------------------------------------------

type PlistDefaultsMap = BTreeMap<String, serde_json::Value>;

fn read_preferences_defaults(
    container_dir: &Path,
    bundle_id: &str,
) -> DriverResult<(Option<PlistDefaultsMap>, Vec<String>)> {
    let root = cow::directory(container_dir, false)
        .map_err(|e| container_violation_with_source("unreadable app container", e))?;
    let prefs_dir = match cow::descend(&root, Path::new("Library/Preferences")) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((None, Vec::new())),
        Err(e) => {
            return Err(container_violation_with_source(
                "unsafe or symlinked Library/Preferences directory",
                e,
            ));
        }
    };

    let target = format!("{bundle_id}.plist");
    let mut matches = Vec::new();
    for entry in cow::names(&prefs_dir)? {
        let Some(name) = entry.to_str() else {
            continue;
        };
        if name.eq_ignore_ascii_case(&target) {
            let kind = cow::kind(&prefs_dir, &entry)
                .map_err(|e| container_violation_with_source("unreadable preferences entry", e))?;
            if kind != FileType::RegularFile {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    format!("preferences entry '{name}' is a symlink or non-regular file"),
                ));
            }
            matches.push(entry);
        }
    }

    if matches.len() > 1 {
        return Err(DriverError {
            code: DriverErrorCode::ContainerViolation,
            message: format!("case-colliding duplicate preferences plists found for '{bundle_id}'"),
            hint: Some("Remove duplicate case-colliding .plist files before capture.".into()),
            ownership_unconfirmed: false,
            source: None,
        });
    }
    let Some(matched_name) = matches.pop() else {
        return Ok((None, Vec::new()));
    };

    let mut file = cow::regular(&prefs_dir, &matched_name)
        .map_err(|e| container_violation_with_source("failed to open preferences plist", e))?;
    let meta = file.metadata()?;
    if meta.nlink() != 1 || meta.len() > MAX_SIMSTATE_JSON_BYTES {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "preferences plist is hard-linked or exceeds size cap",
        ));
    }
    let mut bytes = Vec::new();
    file.rewind()?;
    file.take(MAX_SIMSTATE_JSON_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SIMSTATE_JSON_BYTES {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "preferences plist exceeds size cap",
        ));
    }

    if bytes.starts_with(b"bplist00") {
        // Binary plist raw bytes are still preserved inside `state/preferences/` by
        // `stage_container`; surface an honest warning rather than corrupting defaults.
        return Ok((
            None,
            vec![
                "binary plist encountered in Library/Preferences; preserved raw file without XML defaults decode"
                    .into(),
            ],
        ));
    }

    let text = std::str::from_utf8(&bytes).map_err(|_| {
        DriverError::new(
            DriverErrorCode::ContainerViolation,
            "preferences plist is not valid UTF-8 XML",
        )
    })?;
    match parse_xml_plist(text)? {
        (map, false) => Ok((Some(map), Vec::new())),
        (_, true) => Ok((
            None,
            vec!["preserved raw preferences plist containing data or date values".into()],
        )),
    }
}

fn write_staged_preferences_plist(
    app_state_fd: &File,
    staged_name: &str,
    bundle_id: &str,
    plist_bytes: &[u8],
) -> DriverResult<()> {
    let staged_fd = cow::subdir(app_state_fd, staged_name.as_ref())?;
    let lib_fd = match cow::subdir(&staged_fd, OsStr::new("Library")) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            cow::mkdir(&staged_fd, OsStr::new("Library"))?
        }
        Err(e) => return Err(e.into()),
    };
    let prefs_fd = match cow::subdir(&lib_fd, OsStr::new("Preferences")) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            cow::mkdir(&lib_fd, OsStr::new("Preferences"))?
        }
        Err(e) => return Err(e.into()),
    };

    let canonical_name = format!("{bundle_id}.plist");
    for entry in cow::names(&prefs_fd)? {
        if let Some(name) = entry.to_str()
            && name.eq_ignore_ascii_case(&canonical_name)
        {
            rfs::unlinkat(&prefs_fd, &entry, AtFlags::empty()).map_err(io::Error::from)?;
        }
    }
    atomic_write_private(&prefs_fd, &canonical_name, plist_bytes)
}

fn serialize_xml_plist(defaults: &BTreeMap<String, serde_json::Value>) -> DriverResult<Vec<u8>> {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n",
    );
    write_xml_dict(&mut out, defaults, 0)?;
    out.push_str("</plist>\n");
    Ok(out.into_bytes())
}

fn write_xml_dict(
    out: &mut String,
    map: &BTreeMap<String, serde_json::Value>,
    depth: usize,
) -> DriverResult<()> {
    if depth > MAX_PLIST_DEPTH {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "plist nesting exceeds maximum depth",
        ));
    }
    if map.is_empty() {
        out.push_str("<dict/>\n");
        return Ok(());
    }
    out.push_str("<dict>\n");
    for (k, v) in map {
        out.push_str("<key>");
        xml_escape_into(out, k);
        out.push_str("</key>\n");
        write_xml_value(out, v, depth + 1)?;
    }
    out.push_str("</dict>\n");
    Ok(())
}

fn write_xml_value(out: &mut String, val: &serde_json::Value, depth: usize) -> DriverResult<()> {
    if depth > MAX_PLIST_DEPTH {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "plist nesting exceeds maximum depth",
        ));
    }
    match val {
        serde_json::Value::Bool(true) => out.push_str("<true/>\n"),
        serde_json::Value::Bool(false) => out.push_str("<false/>\n"),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str("<integer>");
                out.push_str(&i.to_string());
                out.push_str("</integer>\n");
            } else if let Some(u) = n.as_u64() {
                out.push_str("<integer>");
                out.push_str(&u.to_string());
                out.push_str("</integer>\n");
            } else if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
                out.push_str("<real>");
                out.push_str(&f.to_string());
                out.push_str("</real>\n");
            } else {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "non-finite numeric value in plist defaults",
                ));
            }
        }
        serde_json::Value::String(s) => {
            out.push_str("<string>");
            xml_escape_into(out, s);
            out.push_str("</string>\n");
        }
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                out.push_str("<array/>\n");
            } else {
                out.push_str("<array>\n");
                for item in items {
                    write_xml_value(out, item, depth + 1)?;
                }
                out.push_str("</array>\n");
            }
        }
        serde_json::Value::Object(obj) => {
            let sorted: BTreeMap<String, serde_json::Value> =
                obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            write_xml_dict(out, &sorted, depth + 1)?;
        }
        serde_json::Value::Null => {
            out.push_str("<string></string>\n");
        }
    }
    Ok(())
}

fn xml_escape_into(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
}

struct XmlCursor<'a> {
    src: &'a str,
    pos: usize,
    requires_raw: bool,
}

impl<'a> XmlCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            requires_raw: false,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws_and_prolog(&mut self) -> DriverResult<()> {
        loop {
            while let Some(b) = self.rest().as_bytes().first() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.rest().starts_with("<!--") {
                let end = self.rest().find("-->").ok_or_else(|| {
                    DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "unterminated XML comment in plist",
                    )
                })?;
                self.pos += end + 3;
                continue;
            }
            if self.rest().starts_with("<?") {
                let end = self.rest().find("?>").ok_or_else(|| {
                    DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "unterminated XML processing instruction in plist",
                    )
                })?;
                self.pos += end + 2;
                continue;
            }
            if self.rest().starts_with("<!DOCTYPE") {
                let end = self.rest().find('>').ok_or_else(|| {
                    DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "unterminated DOCTYPE in plist",
                    )
                })?;
                self.pos += end + 1;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn read_tag(&mut self) -> DriverResult<(&'a str, bool, bool)> {
        self.skip_ws_and_prolog()?;
        if !self.rest().starts_with('<') {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "expected XML tag in plist",
            ));
        }
        let close = self.rest().find('>').ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::ContainerViolation,
                "unterminated XML tag in plist",
            )
        })?;
        let inner = &self.rest()[1..close];
        self.pos += close + 1;
        let trimmed = inner.trim();
        let is_closing = trimmed.starts_with('/');
        let is_self_closing = !is_closing && trimmed.ends_with('/');
        let core = trimmed.trim_start_matches('/').trim_end_matches('/').trim();
        let name = core.split_ascii_whitespace().next().unwrap_or_default();
        if name.is_empty() {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "empty XML tag name in plist",
            ));
        }
        Ok((name, is_closing, is_self_closing))
    }

    fn read_text_until_close(&mut self, expected_tag: &str) -> DriverResult<String> {
        let lt = self.rest().find('<').ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::ContainerViolation,
                format!("missing closing tag </{expected_tag}> in plist"),
            )
        })?;
        let raw_text = &self.rest()[..lt];
        self.pos += lt;
        let (tag, is_closing, _) = self.read_tag()?;
        if !is_closing || tag != expected_tag {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                format!("mismatched closing tag </{tag}>, expected </{expected_tag}>"),
            ));
        }
        xml_unescape(raw_text)
    }

    fn parse_value(&mut self, depth: usize) -> DriverResult<serde_json::Value> {
        let (tag, is_closing, is_self_closing) = self.read_tag()?;
        if is_closing {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                format!("unexpected closing tag </{tag}> in plist"),
            ));
        }
        self.parse_value_after_open(tag, is_self_closing, depth)
    }

    fn parse_value_after_open(
        &mut self,
        tag: &str,
        is_self_closing: bool,
        depth: usize,
    ) -> DriverResult<serde_json::Value> {
        if depth > MAX_PLIST_DEPTH {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "XML plist nesting exceeds maximum depth",
            ));
        }
        match tag {
            "true" => {
                if !is_self_closing {
                    let _ = self.read_text_until_close("true")?;
                }
                Ok(serde_json::Value::Bool(true))
            }
            "false" => {
                if !is_self_closing {
                    let _ = self.read_text_until_close("false")?;
                }
                Ok(serde_json::Value::Bool(false))
            }
            "date" | "data" => {
                // These types require raw preservation for preferences and
                // must never authenticate as strings in an Info.plist.
                self.requires_raw = true;
                if !is_self_closing {
                    self.read_text_until_close(tag)?;
                }
                Ok(serde_json::Value::Null)
            }
            "string" => {
                if is_self_closing {
                    Ok(serde_json::Value::String(String::new()))
                } else {
                    Ok(serde_json::Value::String(self.read_text_until_close(tag)?))
                }
            }
            "integer" => {
                if is_self_closing {
                    return Err(DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "empty <integer/> in plist",
                    ));
                }
                let text = self.read_text_until_close("integer")?;
                let trimmed = text.trim();
                if let Ok(i) = trimmed.parse::<i64>() {
                    Ok(serde_json::Value::Number(i.into()))
                } else if let Ok(u) = trimmed.parse::<u64>() {
                    Ok(serde_json::Value::Number(u.into()))
                } else {
                    Err(DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "invalid <integer> value in plist",
                    ))
                }
            }
            "real" => {
                if is_self_closing {
                    return Err(DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "empty <real/> in plist",
                    ));
                }
                let text = self.read_text_until_close("real")?;
                let f: f64 = text.trim().parse().map_err(|_| {
                    DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "invalid <real> value in plist",
                    )
                })?;
                let num = serde_json::Number::from_f64(f).ok_or_else(|| {
                    DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "non-finite <real> value in plist",
                    )
                })?;
                Ok(serde_json::Value::Number(num))
            }
            "array" => {
                if is_self_closing {
                    return Ok(serde_json::Value::Array(Vec::new()));
                }
                let mut items = Vec::new();
                loop {
                    let (next_tag, next_closing, next_self) = self.read_tag()?;
                    if next_closing {
                        if next_tag == "array" {
                            return Ok(serde_json::Value::Array(items));
                        }
                        return Err(DriverError::new(
                            DriverErrorCode::ContainerViolation,
                            "mismatched closing tag inside <array>",
                        ));
                    }
                    items.push(self.parse_value_after_open(next_tag, next_self, depth + 1)?);
                }
            }
            "dict" => {
                let map = self.parse_dict_body(is_self_closing, depth + 1)?;
                let mut obj = serde_json::Map::new();
                for (k, v) in map {
                    obj.insert(k, v);
                }
                Ok(serde_json::Value::Object(obj))
            }
            other => Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                format!("unsupported XML plist element <{other}>"),
            )),
        }
    }

    fn parse_dict_body(
        &mut self,
        is_self_closing: bool,
        depth: usize,
    ) -> DriverResult<BTreeMap<String, serde_json::Value>> {
        if depth > MAX_PLIST_DEPTH {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "XML plist nesting exceeds maximum depth",
            ));
        }
        let mut map = BTreeMap::new();
        if is_self_closing {
            return Ok(map);
        }
        loop {
            let (tag, is_closing, is_self) = self.read_tag()?;
            if is_closing {
                if tag == "dict" {
                    return Ok(map);
                }
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    format!("unexpected closing tag </{tag}> inside <dict>"),
                ));
            }
            if tag != "key" {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    format!("expected <key> inside <dict>, got <{tag}>"),
                ));
            }
            let key = if is_self {
                String::new()
            } else {
                self.read_text_until_close("key")?
            };
            let value = self.parse_value(depth + 1)?;
            if map.insert(key, value).is_some() {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "duplicate dictionary key in XML plist",
                ));
            }
        }
    }
}

fn xml_unescape(raw: &str) -> DriverResult<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';').ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::ContainerViolation,
                "unterminated XML entity in plist",
            )
        })?;
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                let code = u32::from_str_radix(&num[2..], 16).map_err(|_| {
                    DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "invalid hex XML entity in plist",
                    )
                })?;
                let ch = char::from_u32(code).ok_or_else(|| {
                    DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "invalid Unicode code point in XML entity",
                    )
                })?;
                out.push(ch);
            }
            num if num.starts_with('#') => {
                let code: u32 = num[1..].parse().map_err(|_| {
                    DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "invalid decimal XML entity in plist",
                    )
                })?;
                let ch = char::from_u32(code).ok_or_else(|| {
                    DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "invalid Unicode code point in XML entity",
                    )
                })?;
                out.push(ch);
            }
            _ => {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    format!("unknown XML entity '&{entity};' in plist"),
                ));
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_xml_plist(raw: &str) -> DriverResult<(PlistDefaultsMap, bool)> {
    let mut cursor = XmlCursor::new(raw);
    let (root_tag, is_closing, is_self) = cursor.read_tag()?;
    if root_tag != "plist" || is_closing || is_self {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "XML plist missing opening <plist> root element",
        ));
    }
    let (dict_tag, dict_closing, dict_self) = cursor.read_tag()?;
    if dict_tag != "dict" || dict_closing {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "XML plist root payload must be a <dict>",
        ));
    }
    let map = cursor.parse_dict_body(dict_self, 0)?;
    let (end_tag, end_closing, _) = cursor.read_tag()?;
    if end_tag != "plist" || !end_closing {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "XML plist missing closing </plist> tag",
        ));
    }
    cursor.skip_ws_and_prolog()?;
    if !cursor.rest().is_empty() {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "unexpected trailing content after </plist>",
        ));
    }
    Ok((map, cursor.requires_raw))
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn a_process_that_exits_while_it_is_read_is_gone_not_an_error() {
        let mut child = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let path = PathBuf::from(format!("/proc/{}", child.id()));
        let dir = File::open(&path).unwrap();
        let open_stat = File::open(path.join("stat")).unwrap();
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());

        // Opened before the exit and read after it.
        let late = io::read_to_string(open_stat);
        assert_eq!(
            late.as_ref().unwrap_err().raw_os_error(),
            Some(nix::libc::ESRCH)
        );
        assert_eq!(unless_exited(late).unwrap(), None);
        // The folder opened before the exit, its files after it.
        let claim = process_claim(&dir, "uuid", Path::new("/phone"));
        assert!(unless_exited(claim).unwrap().is_none());

        // Nothing left to open. No process can have this number.
        let missing = File::open(format!("/proc/{}", u32::MAX));
        assert_eq!(
            missing.as_ref().unwrap_err().raw_os_error(),
            Some(nix::libc::ENOENT)
        );
        assert!(unless_exited(missing).unwrap().is_none());

        let denied = io::Error::from_raw_os_error(nix::libc::EACCES);
        assert!(unless_exited::<()>(Err(denied)).is_err());
    }

    #[test]
    fn the_data_folder_is_the_one_x86sim_would_use() {
        let folder = |set: &[(&str, &str)]| {
            default_x86sim_data_dir(|name| {
                let found = set.iter().find(|(known, _)| *known == name);
                found.map(|(_, value)| value.into())
            })
        };
        let home = ("HOME", "/home/me");
        let xdg = ("XDG_DATA_HOME", "/xdg");
        let own = ("X86SIM_DATA", "/own");
        let older = ("X86SIM_DATA_DIR", "/older");
        assert_eq!(folder(&[home]), Path::new("/home/me/.local/share/x86sim"));
        assert_eq!(folder(&[home, xdg]), Path::new("/xdg/x86sim"));
        assert_eq!(folder(&[home, xdg, own]), Path::new("/own"));
        assert_eq!(folder(&[home, xdg, own, older]), Path::new("/older"));
        let unset = [home, ("X86SIM_DATA", ""), ("X86SIM_DATA_DIR", "")];
        assert_eq!(folder(&unset), folder(&[home]));
    }

    #[test]
    fn the_setup_folder_is_the_one_simbox_setup_uses() {
        let folder = |simbox: &str, xdg: &str| {
            setup_home(|name| match name {
                "SIMBOX_HOME" => Some(simbox.into()),
                "XDG_DATA_HOME" => Some(xdg.into()),
                _ => None,
            })
        };
        assert_eq!(folder("", "/xdg"), Some("/xdg/simbox".into()));
        assert_eq!(folder("", " /xdg "), Some("/xdg/simbox".into()));
        // None means Simbox's own folder.
        assert_eq!(folder("/simbox", "/xdg"), None);
        assert_eq!(folder("", ""), None);
        assert_eq!(folder("", "relative"), None);
        assert_eq!(setup_home(|_| None), None);
    }

    const PHONE: &str = "/phone";
    const UUID: &str = "11111111-2222-3333-4444-555555555555";

    /// A made-up `/proc`. A process without `args` exits right after its status is read.
    struct Proc(tempfile::TempDir);

    impl Proc {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            for program in ["x86sim", "unrelated"] {
                fs::write(dir.path().join(program), "").unwrap();
            }
            Self(dir)
        }

        fn add(&self, pid: u32, parent: u32, program: &str, args: Option<&str>) {
            let dir = self.0.path().join(pid.to_string());
            fs::create_dir(&dir).unwrap();
            let stat = format!("{pid} (it) S {parent}{} 7 0\n", " 0".repeat(17));
            fs::write(dir.join("stat"), stat).unwrap();
            std::os::unix::fs::symlink(self.0.path().join(program), dir.join("exe")).unwrap();
            if let Some(args) = args {
                fs::write(dir.join("cmdline"), args).unwrap();
                fs::write(dir.join("environ"), "").unwrap();
            }
        }

        fn driver(&self) -> X86SimDriver {
            X86SimDriver::with_config(X86SimConfig {
                host_os: "linux".into(),
                host_arch: "x86_64".into(),
                x86sim_binary: Some(self.0.path().join("x86sim")),
                proc_root: self.0.path().into(),
                ..X86SimConfig::default_host()
            })
        }

        fn discover(&self) -> Result<Vec<u32>, String> {
            pids(self.driver().discover_bound_pids(UUID, Path::new(PHONE)))
        }
    }

    fn pids(found: DriverResult<Vec<BoundPid>>) -> Result<Vec<u32>, String> {
        found
            .map(|tasks| tasks.iter().map(|task| task.pid).collect())
            .map_err(|error| error.message)
    }

    fn changed() -> Result<Vec<u32>, String> {
        Err("simulator process changed during discovery".into())
    }

    #[test]
    fn a_child_that_exits_is_gone_only_if_nothing_ran_under_it() {
        let root = format!("x86sim\0--uuid={UUID}\0");
        let proc = Proc::new();
        proc.add(100, 1, "x86sim", Some(&root));
        proc.add(200, 100, "unrelated", None);
        assert_eq!(proc.discover(), Ok(vec![100]));
        proc.add(300, 200, "unrelated", Some("worker"));
        assert_eq!(proc.discover(), changed());
    }

    #[test]
    fn a_child_that_is_gone_before_it_is_checked_follows_the_same_rule() {
        let root = format!("x86sim\0--uuid={UUID}\0");
        let proc = Proc::new();
        proc.add(100, 1, "x86sim", Some(&root));
        // 200 was in the scan and has left `/proc`, or another process has its number.
        let task = |pid| BoundPid {
            pid,
            starttime_ticks: 7,
        };
        let follow = |children: &[(u32, u32)]| {
            let children = children
                .iter()
                .map(|&(parent, pid)| (parent, vec![task(pid)]));
            pids(proc.driver().follow_children(
                &File::open(proc.0.path()).unwrap(),
                vec![task(100)],
                children.collect(),
                UUID,
                Path::new(PHONE),
            ))
        };
        let check = || {
            assert_eq!(follow(&[(100, 200)]), Ok(vec![100]));
            assert_eq!(follow(&[(100, 200), (200, 300)]), changed());
        };
        check();
        proc.add(200, 100, "unrelated", Some("newcomer"));
        let stat = proc.0.path().join("200/stat");
        let newer = fs::read_to_string(&stat).unwrap().replace(" 7 0", " 8 0");
        fs::write(stat, newer).unwrap();
        check();
    }

    #[test]
    fn a_simulator_that_exits_before_it_is_identified_follows_the_same_rule() {
        for args in [None, Some("")] {
            let proc = Proc::new();
            proc.add(100, 1, "x86sim", args);
            assert_eq!(proc.discover(), Ok(vec![]));
            proc.add(200, 100, "unrelated", Some("worker"));
            assert_eq!(proc.discover(), changed());
        }

        let proc = Proc::new();
        proc.add(100, 1, "unrelated", None);
        proc.add(200, 100, "unrelated", Some("worker"));
        assert_eq!(proc.discover(), Ok(vec![]));
    }
}

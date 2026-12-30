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
use serde_json::Value;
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
            return Err(Code::ProvenanceRefused
                .err(format!(
                    "step {step:?} requires genuine Apple hardware; linux-x86sim has provenance 'linux-emulated'"
                ))
                .hint("Route Sign, Archive, Release, KmpLink, and XcodeAsset steps to a verified mac-native node."));
        }
        Ok(())
    }

    fn is_supported_host(&self) -> bool {
        self.cfg.host_os == "linux" && self.cfg.host_arch == "x86_64"
    }

    fn require_supported_host(&self) -> DriverResult<()> {
        if !self.is_supported_host() {
            return Err(Code::UnsupportedHost
                .err(format!(
                    "linux-x86sim requires linux/x86_64 (current host: {}/{})",
                    self.cfg.host_os, self.cfg.host_arch
                ))
                .hint(
                    "Run linux-x86sim on an x86_64 Linux host or route to mac-native / android.",
                ));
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
            Code::MissingTool
                .err("x86sim binary not found under SIMBOX_HOME or PATH")
                .hint("Install x86sim or add it to PATH; Tier 0 commands remain available without x86sim.")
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
            return Err(Code::Timeout.err("deadline expired before invoking x86sim"));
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
            return Err(
                Code::InvalidInput.err("the path of x86Sim's data folder is not valid UTF-8")
            );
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
            .ok_or_else(|| Code::Timeout.err("operation deadline expired"))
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
            return Err(Code::IdentityMismatch
                .err("expected_identity variant does not match linux-x86sim backend")
                .hint("Supply a DeviceIdentity::X86Sim identity."));
        };
        if device_name != &selector.name {
            return Err(Code::IdentityMismatch
                .err(format!(
                    "expected_identity device_name '{}' does not match selector '{}'",
                    device_name, selector.name
                ))
                .hint("Bind selector.name and expected_identity to the same device."));
        }
        let canonical_uuid = parse_canonical_uuid(uuid).ok_or_else(|| {
            Code::IdentityMismatch
                .err(format!("invalid canonical RFC 4122 UUID '{uuid}'"))
                .hint("Use a canonical 36-character RFC 4122 UUID.")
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
            return Err(Code::CommandFailed
                .err(format!(
                    "x86sim device list --json failed (status={:?}, truncated={}): {}",
                    out.status_code,
                    out.stdout_truncated,
                    truncate_stderr(&out.stderr)
                ))
                .hint("Check x86sim installation and runtime permissions."));
        }
        let text = std::str::from_utf8(&out.stdout).map_err(|_| {
            Code::CommandFailed.err("x86sim device list --json returned non-UTF-8 output")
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
            return Err(Code::UnconfirmedEffect
                .err("previous x86sim teardown requires reconciliation")
                .unconfirmed());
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
            return Err(Code::UnconfirmedEffect
                .err("cannot verify device with an incomplete freeze journal")
                .unconfirmed());
        }
        // Reject duplicate UUID claims across the entire inventory first.
        let uuid_counts = uuid_counts(rows);
        if let Some(exp) = &expected
            && uuid_counts.get(exp.uuid.as_str()).copied().unwrap_or(0) > 1
        {
            return Err(Code::IdentityAmbiguous.err(format!(
                "multiple x86sim devices claim canonical UUID '{}'",
                exp.uuid
            )));
        }

        let name_matches: Vec<&InventoryRow> =
            rows.iter().filter(|r| r.name == selector.name).collect();
        if name_matches.len() > 1 {
            return Err(Code::IdentityAmbiguous.err(format!(
                "multiple x86sim devices are called '{}'; rename one in x86Sim",
                selector.name
            )));
        }

        let matched = if let Some(exp) = &expected {
            // Check by UUID first, then check name conflict.
            let uuid_match = rows.iter().find(|r| r.uuid_claims.contains(&exp.uuid));
            if let Some(row) = uuid_match {
                if row.uuid_claims.len() > 1 {
                    return Err(Code::IdentityAmbiguous
                        .err("conflicting inventory row claims the expected UUID"));
                }
                if row.name != exp.device_name {
                    return Err(Code::IdentityMismatch.err(format!(
                        "UUID '{}' belongs to device '{}', not '{}'",
                        exp.uuid, row.name, exp.device_name
                    )));
                }
                row
            } else if let Some(name_row) = name_matches
                .first()
                .copied()
                .or_else(|| rows.iter().find(|r| r.device_dir == exp.device_dir))
            {
                return Err(Code::IdentityMismatch
                    .err(format!(
                        "device '{}' now has UUID {:?}, expected '{}'",
                        selector.name, name_row.uuid_claims, exp.uuid
                    ))
                    .hint(
                        "Refusing to operate on a replacement simulator with a different UUID.",
                    ));
            } else {
                return Err(Code::DeviceNotFound.err(format!(
                    "x86sim device '{}' (UUID {}) not found",
                    selector.name, exp.uuid
                )));
            }
        } else {
            let Some(row) = name_matches.first().copied() else {
                return Err(Code::DeviceNotFound
                    .err(format!("x86sim device '{}' not found", selector.name)));
            };
            row
        };

        let uuid = matched.uuid()?.clone();
        if uuid_counts.get(uuid.as_str()).copied().unwrap_or(0) > 1 {
            return Err(Code::IdentityAmbiguous
                .err(format!("duplicate inventory rows claim UUID '{uuid}'")));
        }
        let device_dir = phone_dir(&self.devices_root(), &matched.device_dir)?;
        if let Some(exp) = &expected
            && (exp.uuid != uuid || exp.device_dir != device_dir)
        {
            return Err(Code::IdentityMismatch.err(format!(
                "resolved identity for '{}' does not match expected UUID/device_dir",
                selector.name
            )));
        }

        if freeze_scan.restores.contains(&uuid) {
            return Err(Code::UnconfirmedEffect.err(format!(
                    "Keep the device stopped. Inspect {uuid}.restoring and {uuid}.restoring-removal \
                     in x86sim/freeze. The intent and any pending removal marker block reuse. \
                     A marker containing only 'confirmed' and a newline can stay. Verify the app \
                     container and sync repaired files and all affected directories through \
                     app-state before removing the intent and any pending marker. Then sync \
                     the freeze directory."
                )).unconfirmed());
        }
        let frozen_record = freeze_scan.records.get(&uuid).cloned();
        if frozen_record
            .as_ref()
            .is_some_and(|r| r.device_name != matched.name.as_str() || r.device_dir != device_dir)
        {
            return Err(Code::IdentityMismatch.err("freeze record does not match device identity"));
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
            Err(err) => err.code == Code::DeviceNotFound && phone_dir_gone(&device.device_dir),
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
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(Code::CapabilityUnsupported
                .err("saving and restoring app data is not supported yet for this x86Sim phone (it has no app-state folder); no app data was changed")
                .hint("x86Sim keeps app data in data/Containers, which Simbox cannot save or restore yet.")),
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
            return Err(Code::ContainerViolation.err("x86sim app container escapes device root"));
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
        let cg_root_fd = cow::directory(&cg_root, false).map_err(|e| {
            Code::QuiescenceFailed
                .err("delegated cgroup v2 root became unavailable")
                .caused_by(e)
        })?;
        match cow::subdir(&cg_root_fd, cg_rel.as_ref()) {
            Ok(cg_dir) => Ok(Ok(cg_dir)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Err(format!(
                "dedicated cgroup '{cg_rel}' not present; falling back to pidfd/SIGSTOP quiescence"
            ))),
            Err(e) => Err(Code::QuiescenceFailed
                .err(format!("unsafe or unreadable device cgroup '{cg_rel}'"))
                .caused_by(e)),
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
                    return Err(Code::QuiescenceFailed
                        .err("simulator processes changed while its cgroup was being frozen"));
                }
                if record
                    .pids
                    .iter()
                    .any(|pid| post_pids.binary_search(pid).is_err())
                {
                    return Err(Code::QuiescenceFailed
                        .err("bound simulator PID escaped cgroup.procs during freeze"));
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
            return Err(Code::QuiescenceFailed
                .err("device cgroup.procs contains no verified simulator processes"));
        }
        Ok(pids)
    }

    fn wait_for_cgroup(&self, cg_dir: &File, frozen: bool, deadline: Instant) -> DriverResult<()> {
        loop {
            if read_cgroup_frozen(cg_dir)? == Some(frozen) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err((if frozen {
                    Code::QuiescenceFailed
                } else {
                    Code::Timeout
                })
                .err(format!(
                    "timed out waiting for cgroup.events 'frozen {}'",
                    u8::from(frozen)
                )));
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
        for entry in cow::names(cg_dir).map_err(|e| {
            Code::QuiescenceFailed
                .err("failed to inspect device cgroup directory")
                .caused_by(e)
        })? {
            if cow::kind(cg_dir, &entry)? == FileType::Directory {
                return Err(Code::QuiescenceFailed
                    .err("refusing to control cgroup containing descendant sub-cgroups"));
            }
        }

        let raw = read_anchored_file(cg_dir, OsStr::new("cgroup.procs"), MAX_PROC_FILE_BYTES)
            .map_err(|e| {
                Code::QuiescenceFailed
                    .err("failed to read cgroup.procs")
                    .caused_by(e)
            })?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Code::QuiescenceFailed.err("non-UTF-8 content in cgroup.procs"))?;
        let mut members = BTreeSet::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pid: u32 = trimmed.parse().map_err(|_| {
                Code::QuiescenceFailed.err(format!("invalid PID '{trimmed}' in cgroup.procs"))
            })?;
            members.insert(pid);
        }
        let verified = self.discover_bound_pids(uuid, device_dir)?;
        if !members.iter().copied().eq(verified.iter().map(|bp| bp.pid)) {
            return Err(Code::QuiescenceFailed
                .err("cgroup.procs does not exactly match the verified simulator process tree"));
        }
        Ok(verified)
    }

    fn verify_group_identity(dir: &File, record: &FreezeRecord) -> DriverResult<()> {
        let meta = dir.metadata()?;
        if record.cgroup_id != Some((meta.dev(), meta.ino())) || record.pids.is_empty() {
            return Err(Code::QuiescenceFailed.err("device cgroup identity changed since freeze"));
        }
        Ok(())
    }

    fn verify_recorded_group(&self, dir: &File, record: &FreezeRecord) -> DriverResult<()> {
        Self::verify_group_identity(dir, record)?;
        if self.verify_cgroup_procs(dir, &record.uuid, &record.device_dir)? != record.pids {
            return Err(Code::QuiescenceFailed
                .err("device cgroup identity or membership changed since freeze"));
        }
        Ok(())
    }

    fn open_recorded_group(&self, record: &FreezeRecord) -> DriverResult<File> {
        let name = format!("simbox-x86sim-{}", record.uuid);
        if record.cgroup_rel.as_ref() != Some(&name) {
            return Err(
                Code::IdentityMismatch.err("freeze record cgroup_rel does not match bound UUID")
            );
        }
        let root = self
            .resolve_cgroup_user_root()
            .ok_or_else(|| Code::QuiescenceFailed.err("delegated cgroup root unavailable"))?;
        let dir = cow::subdir(&cow::directory(&root, false)?, name.as_ref()).map_err(|e| {
            Code::QuiescenceFailed
                .err("cannot open recorded device cgroup")
                .caused_by(e)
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
                    task.handle.signal(ProcessSignal::Stop).map_err(|err| {
                        Code::QuiescenceFailed
                            .err(format!("failed to send SIGSTOP to bound PID {}", bp.pid))
                            .caused_by(err)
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
                        return Err(Code::QuiescenceFailed
                            .err(format!("PID {} starttime changed during freeze", bp.pid)));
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
                return Err(Code::QuiescenceFailed
                    .err("timed out waiting for bound simulator PIDs to enter stopped state")
                    .hint("Increase quiesce_timeout or use delegated cgroup v2 freezing."));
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
            .map_err(DriverError::unconfirmed)
    }

    fn thaw_record(&self, record: &FreezeRecord, timeout: Duration) -> DriverResult<()> {
        self.resume_record(record, Instant::now() + timeout, None)
            .map(|_| ())
            .map_err(DriverError::unconfirmed)
    }

    fn resume_record(
        &self,
        record: &FreezeRecord,
        deadline: Instant,
        recovery: Option<&FreezeJournalScan>,
    ) -> DriverResult<LifecycleTransition> {
        if record.pids.is_empty() {
            return Err(Code::QuiescenceFailed.err("freeze record has no bound processes"));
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
                        return Err(Code::QuiescenceFailed.err("recorded cgroup is not frozen"));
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
                        return Err(Code::Timeout
                            .err("timed out waiting for thawed simulator PIDs to resume")
                            .unconfirmed());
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
                    return Err(Code::QuiescenceFailed.err("device cgroup did not remain thawed"));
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
        Err(Code::UnconfirmedEffect.err("cannot confirm a running bound simulator after thaw"))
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
                        return Err(Code::IdentityAmbiguous
                            .err("simulator descendant claims a different device"));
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
            .map_err(|err| {
                Code::QuiescenceFailed
                    .err(format!(
                        "cannot pin simulator PID {} for safe signaling",
                        identity.pid
                    ))
                    .caused_by(err)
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
            return Err(Code::QuiescenceFailed.err(format!(
                "simulator PID {} identity or starttime changed after pinning",
                bp.pid
            )));
        }
        if let Err(err) = pin?.handle.signal(ProcessSignal::Cont)
            && self.generation_alive(bp)?
        {
            return Err(
                Code::QuiescenceFailed.err(format!("failed to resume bound PID {}: {err}", bp.pid))
            );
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
            return Err(Code::QuiescenceFailed
                .err("simulator PID identity or starttime changed after pinning"));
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
                Code::QuiescenceFailed.err(format!("unreadable process state for PID {pid}"))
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
        Err(Code::QuiescenceFailed.err(
            "inventory reports stopped but verified bound simulator processes are still alive",
        ))
    }

    fn confirm_still_frozen(&self, record: &FreezeRecord) -> DriverResult<()> {
        if !record.frozen || record.ownership_unconfirmed || record.pids.is_empty() {
            return Err(Code::QuiescenceFailed
                .err("freeze requires recovery before reuse")
                .unconfirmed());
        }
        let live = self.whole_phone(&record.uuid, &record.device_dir)?;
        match record.mode {
            FreezeBackend::CgroupV2 => {
                let cg_dir = self.open_recorded_group(record)?;
                self.verify_recorded_group(&cg_dir, record)?;
                if read_cgroup_frozen(&cg_dir)? != Some(true) {
                    return Err(Code::QuiescenceFailed
                        .err("frozen device cgroup is no longer in 'frozen 1' state"));
                }
                Ok(())
            }
            FreezeBackend::PidSignal => {
                if live != record.pids {
                    return Err(Code::QuiescenceFailed.err("frozen PID membership changed"));
                }
                for bp in &record.pids {
                    if !self.read_proc_stat(bp.pid)?.is_some_and(|stat| {
                        stat.starttime_ticks == bp.starttime_ticks
                            && matches!(stat.state, 'T' | 't')
                    }) {
                        return Err(Code::QuiescenceFailed
                            .err(format!("bound PID {} is no longer stopped", bp.pid)));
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
            return Err(Code::IdentityMismatch
                .err("teardown record does not match device identity")
                .unconfirmed());
        }
        for bp in &record.pids {
            if pinned.binary_search(bp).is_err()
                && self
                    .generation_alive(bp)
                    .map_err(DriverError::unconfirmed)?
            {
                return Ok(false);
            }
        }
        if pinned.is_empty() {
            clear_journal_files(&self.freeze_dir(), uuid, &[".stopping"])
                .map_err(DriverError::unconfirmed)?;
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
                return Err(Code::UnconfirmedEffect
                    .err("surviving simulator process could not be authenticated after interrupted teardown")
                    .unconfirmed());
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
        clear_freeze_and_intent(&self.freeze_dir(), &device.uuid)
            .map_err(DriverError::unconfirmed)?;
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
                    return Err(Code::UnconfirmedEffect.err(format!(
                        "cannot confirm exit of pinned simulator PID {}",
                        task.identity.pid
                    )));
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
                return Err(Code::CommandFailed.err(format!(
                    "x86sim {command} failed: {}",
                    truncate_stderr(&out.stderr)
                )));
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
            Err(err) if err.code == Code::DeviceNotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        match req.mode {
            TeardownMode::Freeze => self.check_freeze(&device),
            TeardownMode::Stop => self.check_stop(&device, false),
            TeardownMode::DestroyDisposable => self.check_stop(&device, true),
        }
    }

    fn probe(&self, deadline: Instant) -> CapabilityReport {
        let mut report = CapabilityReport::unavailable(self, self.is_supported_host(), "");
        report.host_os = self.cfg.host_os.clone();
        report.host_arch = self.cfg.host_arch.clone();
        report.limitations.clear();
        let binary = match self.require_binary() {
            Ok(binary) => binary,
            Err(error) => {
                report.limitations.push(error.message);
                return report;
            }
        };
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

        let probe = |args: &[&str], remaining: Duration| {
            let args = args.iter().map(|arg| String::from(*arg)).collect();
            let out = self
                .run_x86sim(&binary, args, remaining.min(MAX_PROBE_CMD_TIMEOUT))
                .ok()?;
            if out.status_code != Some(0) || out.stdout_truncated {
                return None;
            }
            String::from_utf8(out.stdout).ok()
        };
        let Ok(rem) = Self::remaining(deadline) else {
            report.limitations.push("probe deadline expired".into());
            return report;
        };
        let Some(check) = probe(&["check", "--no-aot", "--json"], rem)
            .and_then(|text| parse_check_json(&text).ok())
        else {
            report
                .limitations
                .push("x86sim check --no-aot --json failed or returned invalid JSON".into());
            return report;
        };

        report.engine_version = check.version;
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

        let probe_if_time = |args: &[&str]| probe(args, Self::remaining(deadline).ok()?);
        let (downloaded_runtimes, platforms) = probe_if_time(&["runtime", "list", "--json"])
            .and_then(|text| parse_runtimes_json(&text).ok())
            .unwrap_or_default();
        if downloaded_runtimes.is_empty() {
            report
                .warnings
                .push("No downloaded Apple Simulator runtime was found.".into());
        }
        report.supported_runtimes = downloaded_runtimes;
        report.supported_platforms = platforms.into_iter().collect();

        if let Some(gpu_probe) =
            probe_if_time(&["gpu", "--json"]).and_then(|text| parse_gpu_json(&text).ok())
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
            return Err(Code::Timeout.err("boot timeout must be non-zero"));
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
            return Err(Code::IdentityAmbiguous
                .err("freeze journal contains unreadable or corrupted records; refusing boot")
                .hint("Inspect and reconcile SIMBOX_HOME/x86sim/freeze before retrying.")
                .unconfirmed());
        }

        // Refuse non-exclusive fallback start if a conflicting freeze record exists for this name.
        for rec in freeze_scan.records.values() {
            if rec.device_name == req.selector.name.as_str()
                && let Some(exp) = &expected
                && rec.uuid != exp.uuid
            {
                return Err(Code::IdentityMismatch
                    .err(format!(
                        "conflicting freeze record for '{}' belongs to UUID '{}', expected '{}'",
                        req.selector.name, rec.uuid, exp.uuid
                    ))
                    .hint("Reconcile or clean up the frozen simulator before booting a different UUID."));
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
                        .query_inventory(
                            &binary,
                            Self::remaining(deadline).map_err(DriverError::unconfirmed)?,
                        )
                        .map_err(DriverError::unconfirmed)?;
                    let bound = resolved.bound_selector();
                    let confirmed = self
                        .resolve_target_device(&post, &bound, &FreezeJournalScan::default())
                        .map_err(DriverError::unconfirmed)?;
                    let original_running = self
                        .confirm_running_after_thaw(rec, &confirmed)
                        .map_err(DriverError::unconfirmed)?;
                    clear_freeze_and_intent(&freeze_dir, &rec.uuid)
                        .map_err(DriverError::unconfirmed)?;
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
                        return Err(Code::IdentityMismatch.err(format!(
                            "conflicting freeze record for '{}' (UUID {}) blocks start of UUID {}",
                            resolved.device_name, rec.uuid, resolved.uuid
                        )));
                    }
                }
                resolved
            }
            Err(e) if e.code == Code::DeviceNotFound => {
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
                    return Err(Code::IdentityMismatch.err(format!(
                        "conflicting freeze record exists for device name '{}'",
                        req.selector.name
                    )));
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
                    return Err(Code::CommandFailed.err(format!(
                        "x86sim device create failed: {}",
                        truncate_stderr(&out.stderr)
                    )));
                }
                // x86Sim picks the folder and the UUID, so ask it which phone this is.
                let rows = self
                    .query_inventory(
                        &binary,
                        Self::remaining(deadline).map_err(DriverError::unconfirmed)?,
                    )
                    .map_err(DriverError::unconfirmed)?;
                self.resolve_target_device(&rows, &req.selector, &freeze_scan)
                    .map_err(DriverError::unconfirmed)?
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
                return Err(Code::CommandFailed.err(format!(
                    "x86sim gpu set failed: {}",
                    truncate_stderr(&out.stderr)
                )));
            }
        }

        let start_out = self
            .run_x86sim(
                &binary,
                vec!["start".into(), phone],
                Self::remaining(deadline)?,
            )
            .map_err(DriverError::unconfirmed)?;
        if start_out.status_code != Some(0) {
            return Err(Code::CommandFailed
                .err(format!(
                    "x86sim start failed: {}",
                    truncate_stderr(&start_out.stderr)
                ))
                .hint("Inspect x86sim boot logs and inventory before retrying.")
                .unconfirmed());
        }

        // Affirmatively confirm canonical UUID, device_dir, and running state.
        let post_rows = self
            .query_inventory(
                &binary,
                Self::remaining(deadline).map_err(DriverError::unconfirmed)?,
            )
            .map_err(DriverError::unconfirmed)?;
        let post_scan =
            scan_freeze_journal_unlocked(&freeze_dir).map_err(DriverError::unconfirmed)?;
        let confirmed = self
            .resolve_target_device(&post_rows, &bound, &post_scan)
            .map_err(DriverError::unconfirmed)?;
        if confirmed.state != "running" {
            return Err(Code::UnconfirmedEffect
                .err(format!(
                    "x86sim device '{}' is in state '{}' after start",
                    req.selector.name, confirmed.state
                ))
                .hint("Reconcile simulator state before retrying or tearing down.")
                .unconfirmed());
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
            return Err(Code::Timeout.err("install timeout must be non-zero"));
        }
        let deadline = Instant::now() + timeout;
        if let Some(bid) = expected_bundle_id {
            validate_bundle_id(bid)?;
        }
        validate_no_nul_or_parent(artifact_path, "artifact_path")?;
        if artifact_path.extension() != Some(OsStr::new("app")) {
            return Err(Code::InvalidArtifact
                .err(format!(
                    "linux-x86sim requires an unpacked .app bundle, got '{}'",
                    artifact_path.display()
                ))
                .hint("Pass a valid unpacked .app bundle directory."));
        }
        let app_dir = cow::directory(artifact_path, false).map_err(|e| {
            Code::InvalidArtifact
                .err(format!(
                    "invalid or symlinked .app bundle '{}'",
                    artifact_path.display()
                ))
                .hint("Ensure the .app artifact is a real directory without symlinks.")
                .caused_by(e)
        })?;
        validate_app_bundle_tree(&app_dir, expected_bundle_id)?;

        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let freeze_scan = scan_freeze_journal_locked(&self.freeze_dir(), deadline)?;
        let resolved = self.resolve_target_device(&rows, selector, &freeze_scan)?;

        let canonical_app = artifact_path.canonicalize().map_err(|e| {
            Code::InvalidArtifact
                .err("failed to canonicalize .app bundle path")
                .caused_by(e)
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
            return Err(Code::CommandFailed.err(format!(
                "x86sim install failed: {}",
                truncate_stderr(&out.stderr)
            )));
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
            return Err(Code::Timeout.err("capture and quiesce timeouts must be non-zero"));
        }
        if req.device_snapshot_tag.is_some() {
            return Err(Code::CapabilityUnsupported
                .err("device_snapshot_tag is unsupported on linux-x86sim")
                .hint("Omit device_snapshot_tag to capture a quiescent app container into WorldStore."));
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
            let mut manifest = DriverCaptureManifest::new(BackendKind::LinuxX86Sim, &req.bundle_id);
            manifest.limitations =
                vec!["TCC privacy permissions are not enforced by linux-x86sim".into()];
            if self.resolve_cgroup_user_root().is_none() {
                manifest.limitations.push(
                    "delegated cgroup v2 freezer unavailable; used (pid, starttime_ticks) SIGSTOP fallback"
                        .into(),
                );
            }

            let root = cow::directory(&container_dir, false)
                .map_err(|e| container_violation_with_source("unreadable app container", e))?;
            let bytes = read_preferences(&root, &req.bundle_id)?;
            match parse_preferences(bytes.as_deref(), PlistMode::Current)? {
                Preferences::Defaults(map) => manifest.defaults = Some(map),
                Preferences::RawXml(_) => warnings.push(
                    "preserved raw preferences plist containing data, dates or reserved JSON keys".into(),
                ),
                Preferences::Binary => warnings.push(
                    "binary plist encountered in Library/Preferences; preserved raw file without XML defaults decode".into(),
                ),
                Preferences::Absent => {}
            }

            let staging_parent = self.staging_parent_dir();
            let staging_parent_fd = cow::directory(&staging_parent, true)?;
            let stage_name = unique_token("x86sim-cap");
            let stage_dir = staging_parent.join(&stage_name);
            let _stage_cleanup = TempDirCleanup {
                parent: staging_parent_fd,
                name: OsString::from(&stage_name),
                disarmed: false,
            };

            manifest.publish(
                &container_dir,
                &stage_dir,
                store,
                req.epoch_ms,
                resolved.identity,
                warnings,
            )
        })
    }

    fn restore(&self, store: &WorldStore, req: &RestoreRequest) -> DriverResult<RestoreOutcome> {
        let binary = self.require_binary()?;
        validate_bundle_id(&req.bundle_id)?;
        if req.timeout.is_zero() || req.quiesce_timeout.is_zero() {
            return Err(Code::Timeout.err("restore and quiesce timeouts must be non-zero"));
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
                return Err(Code::CapabilityUnsupported.err(format!(
                        "linux-x86sim does not enforce TCC permissions (strict_permissions=true): {:?}",
                        manifest.permissions.keys().collect::<Vec<_>>()
                    )).hint("Target a mac-native node or set strict_permissions=false."));
            }
            permissions.unsupported = manifest.permissions.clone();
            warnings.push(
                "linux-x86sim does not apply Apple TCC permissions; recorded under permissions.unsupported"
                    .into(),
            );
        }

        let staged_fd = cow::subdir(&app_state_fd, stage_name.as_ref())?;
        let defaults_written = if let Some(defaults) = restore_defaults(&staged_fd, manifest)? {
            let plist_bytes = serialize_xml_plist(defaults)?;
            write_staged_preferences_plist(&staged_fd, &req.bundle_id, &plist_bytes)?;
            true
        } else {
            false
        };
        // Defaults are added after `restore_container` publishes the stage,
        // so sync the complete tree again. This covers newly-created nested
        // `Library/Preferences` directories before the live replacement is
        // committed and the restore fence can be cleared.
        cow::sync_tree(&staged_fd)?;

        // x86sim has no standalone app termination command. Recheck the bound
        // device after staging and refuse to resume stale file descriptors.
        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let current =
            self.resolve_target_device(&rows, &resolved.bound_selector(), &freeze_scan)?;
        if current.state != "stopped" {
            return Err(Code::QuiescenceFailed
                .err("stop the x86sim device before restore so the app releases its open files"));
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
            atomic_write_private(&dir, &filename, &bytes).map_err(DriverError::unconfirmed)?;
            let clear_intent = || {
                clear_restore_intent(self.container_io.as_ref(), &dir, &filename, &bytes)
                    .map_err(DriverError::unconfirmed)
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
                        return Err(original.unconfirmed());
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
                    let mut failure = DriverError::from(err).unconfirmed();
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
            return Err(Code::Timeout.err("teardown timeout must be non-zero"));
        }
        let deadline = Instant::now() + req.timeout;

        // Mutable display names alone MUST NEVER authorize destructive teardown.
        let expected = self.validate_expected_identity(&req.selector)?;
        if (req.require_confirmed_identity || req.mode == TeardownMode::DestroyDisposable)
            && expected.is_none()
        {
            return Err(Code::IdentityMismatch
                .err(format!(
                    "teardown of '{}' requires confirmed DeviceIdentity::X86Sim (UUID + device_dir)",
                    req.selector.name
                ))
                .hint("Set selector.expected_identity to the bound DeviceIdentity::X86Sim before teardown."));
        }

        let freeze_dir = self.freeze_dir();
        let _freeze_lock = FreezeDirLock::acquire(&freeze_dir, deadline)?;
        let freeze_scan = scan_freeze_journal_unlocked(&freeze_dir)?;
        if freeze_scan.incomplete {
            return Err(Code::UnconfirmedEffect
                .err("freeze journal scan incomplete; cannot safely confirm teardown")
                .hint("Inspect SIMBOX_HOME/x86sim/freeze for corrupted records.")
                .unconfirmed());
        }

        let rows = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let mut warnings = Vec::new();

        let resolved = match self.resolve_inventory_device(&rows, &req.selector, &freeze_scan) {
            Ok(res) => res,
            Err(e) if e.code == Code::DeviceNotFound => {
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
                            return Err(Code::IdentityMismatch
                                .err("freeze record does not match absent device identity")
                                .unconfirmed());
                        }
                        self.recover_thaw(rec, &freeze_scan, deadline)?;
                        clear_freeze_and_intent(&freeze_dir, &rec.uuid)
                            .map_err(DriverError::unconfirmed)?;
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
                    clear_freeze_and_intent(&freeze_dir, &rec.uuid)
                        .map_err(DriverError::unconfirmed)?;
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
                        return Err(err.unconfirmed());
                    }
                    cleanup.map_err(DriverError::unconfirmed)?;
                }

                let post_rows = self
                    .query_inventory(
                        &binary,
                        Self::remaining(deadline).map_err(DriverError::unconfirmed)?,
                    )
                    .map_err(DriverError::unconfirmed)?;
                let post_scan =
                    scan_freeze_journal_unlocked(&freeze_dir).map_err(DriverError::unconfirmed)?;
                let processes_gone = self
                    .no_phone_processes(&resolved.uuid, &resolved.device_dir)
                    .map_err(DriverError::unconfirmed)?;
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
            Err(e) if e.code == Code::DeviceNotFound => {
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
            (Ok(_), Err(cleanup)) => Err(cleanup.unconfirmed()),
            (Err(mut err), Err(cleanup)) => {
                err.message
                    .push_str(&format!("; temporary thaw failed: {cleanup}"));
                Err(err.unconfirmed())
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
                Code::QuiescenceFailed.err("temporary freeze cleanup failed"),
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
        self.device_dir
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| Code::InvalidInput.err("x86sim device_dir is not valid UTF-8"))
    }

    fn require_freeze_record(&self) -> DriverResult<&FreezeRecord> {
        self.frozen_record.as_ref().ok_or_else(paused_elsewhere)
    }
}

fn paused_elsewhere() -> DriverError {
    Code::QuiescenceFailed
        .err("x86Sim reports this phone as paused, but Simbox did not pause it. Resume it where it was paused")
        .unconfirmed()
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
    Code::ContainerViolation.err(msg).caused_by(err)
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
        return Err(Code::InvalidInput.err(format!("{label} contains empty or control characters")));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Code::ContainerViolation
            .err(format!("{label} must not contain parent '..' components")));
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
        return Err(Code::InvalidInput.err(format!("invalid {label}: '{val}'")));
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
        return Err(Code::InvalidInput.err(format!("invalid bundle_id '{bundle_id}'")));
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
            return Err(Code::ContainerViolation
                .err("x86sim devices root must be a real directory, not a symlink"));
        }
        let dev_path = devices_root.join(device_name);
        if let Ok(dev_meta) = std::fs::symlink_metadata(&dev_path)
            && (dev_meta.file_type().is_symlink() || !dev_meta.file_type().is_dir())
        {
            return Err(Code::ContainerViolation.err(format!(
                "x86sim device directory '{device_name}' is a symlink or non-directory"
            )));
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
    Code::QuiescenceFailed.err("no verified bound simulator PIDs found for SIGSTOP quiescence")
}

fn changed_during_discovery() -> DriverError {
    Code::QuiescenceFailed.err("simulator process changed during discovery")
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

fn parse_x86sim_json(raw: &str, command: &str) -> DriverResult<Value> {
    let doc: Value = serde_json::from_str(raw)
        .map_err(|_| Code::CommandFailed.err(format!("failed to parse x86sim {command} JSON")))?;
    if !doc.is_object() {
        return Err(
            Code::CommandFailed.err(format!("x86sim {command} JSON root must be an object"))
        );
    }
    if doc["schema"].as_u64() != Some(1) {
        return Err(Code::CommandFailed.err(format!("unsupported x86sim {command} JSON schema")));
    }
    Ok(doc)
}

fn parse_check_json(raw: &str) -> DriverResult<CheckProbe> {
    let doc = parse_x86sim_json(raw, "check")?;
    let ready = doc["ready"]
        .as_bool()
        .ok_or_else(|| Code::CommandFailed.err("x86sim check JSON missing boolean 'ready'"))?;
    let version = doc["version"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let checks = doc["checks"]
        .as_array()
        .ok_or_else(|| Code::CommandFailed.err("x86sim check JSON missing 'checks' array"))?;

    let mut missing_assets = Vec::new();
    let mut rootless_darling = false;
    let mut darling_failed = false;
    let mut gpu_summary = String::new();

    for entry in checks {
        let name = entry["name"].as_str().unwrap_or_default();
        let level = entry["level"].as_str().unwrap_or_default();
        let detail = entry["detail"].as_str().unwrap_or_default();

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

    let boot_blockers = doc["limits"]["reasons"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|reason| !reason.is_empty())
        .map(str::to_owned)
        .collect();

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
    let doc = parse_x86sim_json(raw, "runtime list")?;
    let rows = doc["runtimes"].as_array().ok_or_else(|| {
        Code::CommandFailed.err("x86sim runtime list JSON missing 'runtimes' array")
    })?;

    let mut runtimes = Vec::new();
    let mut platforms = BTreeSet::new();
    for row in rows {
        if row["downloaded"].as_bool() != Some(true) {
            continue;
        }
        let field = |key: &str| row[key].as_str().unwrap_or_default().trim();
        let build = field("build");
        let name = field("name");
        let version = field("version");
        let plat_raw = field("platform").to_ascii_lowercase();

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
    let doc = parse_x86sim_json(raw, "gpu")?;
    let gpus = doc["gpus"]
        .as_array()
        .ok_or_else(|| Code::CommandFailed.err("x86sim gpu JSON missing 'gpus' array"))?;

    let mut sw_name = None;
    for gpu in gpus {
        if gpu["usable"].as_bool() == Some(false) {
            continue;
        }
        let name = gpu["name"].as_str().unwrap_or_default().trim();
        if name.is_empty() {
            continue;
        }
        let cpu = gpu["type"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("cpu"));
        let low = name.to_ascii_lowercase();
        if cpu || low.contains("lavapipe") || low.contains("llvmpipe") {
            sw_name.get_or_insert(name);
        } else {
            return Ok(GpuProbe {
                hw_gpu_available: true,
                gpu_name: Some(name.to_owned()),
            });
        }
    }
    Ok(GpuProbe {
        hw_gpu_available: false,
        gpu_name: sw_name.map(str::to_owned),
    })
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
    .map_err(|e| {
        Code::QuiescenceFailed
            .err("failed to open cgroup.freeze")
            .caused_by(io::Error::from(e))
    })?
    .into();
    let meta = rfs::fstat(&file).map_err(|e| {
        Code::QuiescenceFailed
            .err("failed to stat cgroup.freeze")
            .caused_by(io::Error::from(e))
    })?;
    if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile {
        return Err(Code::QuiescenceFailed.err("cgroup.freeze is not a regular file"));
    }
    let payload: &[u8] = if freeze { b"1\n" } else { b"0\n" };
    file.write_all(payload).map_err(|e| {
        Code::QuiescenceFailed
            .err("failed to write cgroup.freeze")
            .caused_by(e)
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
    Err(Code::QuiescenceFailed
        .err("this phone's cgroup is already frozen, but Simbox did not freeze it. Unfreeze it where it was frozen"))
}

fn read_cgroup_frozen(cg_dir: &File) -> DriverResult<Option<bool>> {
    let bytes = read_anchored_file(cg_dir, OsStr::new("cgroup.events"), MAX_PROC_FILE_BYTES)
        .map_err(|e| {
            Code::QuiescenceFailed
                .err("failed to read cgroup.events")
                .caused_by(e)
        })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Code::QuiescenceFailed.err("non-UTF-8 cgroup.events"))?;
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
            return Err(Code::ContainerViolation.err("freeze lock path is not a regular file"));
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
    let bytes = serde_json::to_vec(record)
        .map_err(|_| Code::IoError.err("failed to serialize x86sim journal record"))?;
    if bytes.len() as u64 > MAX_FREEZE_RECORD_BYTES {
        return Err(Code::QuiescenceFailed.err("x86sim record exceeds the journal read limit"));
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
            cow::descend(app_dir, &rel).map_err(|e| {
                Code::InvalidArtifact
                    .err("unsafe directory inside .app bundle")
                    .caused_by(e)
            })?
        };
        for entry in cow::names(&dir)? {
            budget = budget.checked_sub(1).ok_or_else(|| {
                Code::InvalidArtifact.err(".app bundle exceeds maximum entry count")
            })?;
            let kind = cow::kind(&dir, &entry).map_err(|e| {
                Code::InvalidArtifact
                    .err("unreadable entry inside .app bundle")
                    .caused_by(e)
            })?;
            match kind {
                FileType::Directory => pending.push(rel.join(&entry)),
                FileType::RegularFile => {
                    if rel.as_os_str().is_empty() && entry == OsStr::new("Info.plist") {
                        let bytes = read_anchored_file(&dir, &entry, MAX_SIMSTATE_JSON_BYTES)
                            .map_err(|e| {
                                Code::InvalidArtifact
                                    .err("failed to read Info.plist in .app bundle")
                                    .caused_by(e)
                            })?;
                        info_plist_bytes = Some(bytes);
                    }
                }
                _ => {
                    return Err(Code::InvalidArtifact
                        .err("refusing symlink or special file inside .app bundle"));
                }
            }
        }
    }

    if let Some(expected_bid) = expected_bundle_id {
        let bytes = info_plist_bytes.ok_or_else(|| {
            Code::InvalidArtifact.err("expected_bundle_id requires a readable Info.plist")
        })?;
        if bytes.starts_with(b"bplist") {
            return Err(Code::InvalidArtifact
                .err("cannot verify expected_bundle_id in a binary Info.plist"));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Code::InvalidArtifact.err("Info.plist is not valid UTF-8 XML"))?;
        let (map, _) = parse_xml_plist(text, PlistMode::Current)
            .map_err(|_| Code::InvalidArtifact.err("malformed XML Info.plist in .app bundle"))?;
        let actual_bid = map
            .get("CFBundleIdentifier")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                Code::InvalidArtifact.err("Info.plist requires a string CFBundleIdentifier")
            })?;
        if actual_bid != expected_bid {
            return Err(Code::InvalidArtifact.err(format!(
                    ".app Info.plist CFBundleIdentifier '{actual_bid}' does not match expected '{expected_bid}'"
                )).hint("Build or pass the .app matching expected_bundle_id."));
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
            return Err(Code::ContainerViolation.err(format!(
                "live app container '{bundle_id}' is a symlink or non-directory"
            )));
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
            return Err(Code::IoError
                .err(format!(
                    "container replace failed ({install_io}) and rollback failed ({}); original backup preserved at '{}'",
                    io::Error::from(rb_err),
                    preserved.display()
                ))
                .hint("Manually restore from the preserved backup directory.")
                .unconfirmed()
                .caused_by(install_io));
        }
        return Err(Code::IoError
            .err(format!(
                "container replace failed and rolled back cleanly: {install_io}"
            ))
            .caused_by(install_io));
    }
    Ok(Some(backup_name.to_owned()))
}

// ---------------------------------------------------------------------------
// Preferences plist scanning & pure-Rust bounded Apple XML plist 1.0 codec
// ---------------------------------------------------------------------------

type PlistDefaultsMap = BTreeMap<String, Value>;

fn ambiguous_cr() -> DriverError {
    Code::ContainerViolation
        .err("cannot distinguish literal and referenced CR without matching preferences XML")
}

fn has_cr(map: &PlistDefaultsMap) -> bool {
    fn contains_cr(value: &Value) -> bool {
        match value {
            Value::String(s) => s.contains('\r'),
            Value::Array(items) => items.iter().any(contains_cr),
            Value::Object(obj) => obj.iter().any(|(k, v)| k.contains('\r') || contains_cr(v)),
            _ => false,
        }
    }
    map.iter().any(|(k, v)| k.contains('\r') || contains_cr(v))
}

enum Preferences {
    Absent,
    Binary,
    RawXml(PlistDefaultsMap),
    Defaults(PlistDefaultsMap),
}

fn matches_manifest(manifest: &DriverCaptureManifest, original: &[u8]) -> bool {
    let mut encoded = vec![0; original.len()];
    serde_json::to_writer(encoded.as_mut_slice(), manifest).is_ok() && encoded == original
}

pub(super) fn validate_exclusions(
    manifest: &DriverCaptureManifest,
    original: Option<&[u8]>,
) -> DriverResult<()> {
    let target = format!("Library/Preferences/{}.plist", manifest.bundle_id);
    if manifest
        .excluded_paths
        .iter()
        .any(|p| p.eq_ignore_ascii_case(&target))
    {
        let Some(map) = &manifest.defaults else {
            return Err(Code::ContainerViolation
                .err("Keychain exclusion removed the only preferences plist"));
        };
        if has_cr(map) {
            return Err(ambiguous_cr());
        }
        // A legacy number tag can decode successfully as a different value.
        if original.is_some_and(|bytes| !matches_manifest(manifest, bytes)) {
            return Err(Code::ContainerViolation.err("lossy defaults without preferences XML"));
        }
    }
    Ok(())
}

fn restore_defaults(
    root: &File,
    manifest: DriverCaptureManifest,
) -> DriverResult<Option<PlistDefaultsMap>> {
    let bytes = read_preferences(root, &manifest.bundle_id)?;
    let parse = |mode| parse_preferences(bytes.as_deref(), mode);
    let literal_cr = bytes.as_deref().is_some_and(|b| b.contains(&b'\r'));
    // Validate even when defaults are absent or a legacy dictionary decoded as a number.
    let (xml, map) = match (parse(PlistMode::Restore)?, manifest.defaults) {
        (Preferences::RawXml(_) | Preferences::Binary, _) | (_, None) => return Ok(None),
        (Preferences::Defaults(xml), Some(map)) if xml == map => return Ok(Some(map)),
        (Preferences::Absent, Some(map)) if !has_cr(&map) => return Ok(Some(map)),
        (Preferences::Defaults(xml), Some(map)) => (xml, map),
        (Preferences::Absent, Some(_)) => return Err(ambiguous_cr()),
    };
    // Legacy readers also dropped whitespace after comments and processing instructions.
    let require_match = literal_cr || has_cr(&map);
    for mode in [PlistMode::LegacyLiteral, PlistMode::LegacyNormalized] {
        match parse(mode) {
            Ok(Preferences::Defaults(old)) if old == map => return Ok(Some(xml)),
            _ if !require_match => return Ok(Some(map)),
            Err(err) => return Err(err),
            _ => {}
        }
    }
    Err(ambiguous_cr())
}

// Older manifests with a nonnumeric value under serde_json's number tag can
// fail decoding altogether. Defer just defaults until the file is staged.
pub(super) fn legacy_manifest(bytes: &[u8]) -> DriverResult<DriverCaptureManifest> {
    #[derive(Deserialize)]
    struct Legacy {
        #[serde(rename = "defaults")]
        _defaults: serde::de::IgnoredAny,
        #[serde(flatten)]
        manifest: DriverCaptureManifest,
    }
    if !std::str::from_utf8(bytes).is_ok_and(|s| s.contains(r#""$serde_json::private::Number":"#)) {
        return Err(Code::ContainerViolation.err("invalid driver manifest"));
    }
    serde_json::from_slice::<Legacy>(bytes)
        .map(|legacy| legacy.manifest)
        .map_err(|_| Code::ContainerViolation.err("invalid driver manifest"))
}

pub(super) fn recover_defaults(
    root: &File,
    manifest: &mut DriverCaptureManifest,
    original: &[u8],
) -> DriverResult<()> {
    let invalid = || Code::ContainerViolation.err("invalid driver manifest");
    let bytes = read_preferences(root, &manifest.bundle_id)?;
    // Only accept an exact reconstruction, including every other field.
    for mode in [PlistMode::LegacyNormalized, PlistMode::LegacyLiteral] {
        let Preferences::RawXml(defaults) = parse_preferences(bytes.as_deref(), mode)? else {
            return Err(invalid());
        };
        manifest.defaults = Some(defaults);
        if matches_manifest(manifest, original) {
            return Ok(());
        }
    }
    Err(invalid())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PlistMode {
    Current,
    Restore,
    LegacyNormalized,
    LegacyLiteral,
}

fn read_preferences(root: &File, bundle_id: &str) -> DriverResult<Option<Vec<u8>>> {
    let prefs_dir = match cow::descend(root, Path::new("Library/Preferences")) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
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
                return Err(Code::ContainerViolation.err(format!(
                    "preferences entry '{name}' is a symlink or non-regular file"
                )));
            }
            matches.push(entry);
        }
    }

    if matches.len() > 1 {
        return Err(Code::ContainerViolation
            .err(format!(
                "case-colliding duplicate preferences plists found for '{bundle_id}'"
            ))
            .hint("Remove duplicate case-colliding .plist files before capture."));
    }
    let Some(matched_name) = matches.pop() else {
        return Ok(None);
    };

    let mut file = cow::regular(&prefs_dir, &matched_name)
        .map_err(|e| container_violation_with_source("failed to open preferences plist", e))?;
    let meta = file.metadata()?;
    if meta.nlink() != 1 || meta.len() > MAX_SIMSTATE_JSON_BYTES {
        return Err(
            Code::ContainerViolation.err("preferences plist is hard-linked or exceeds size cap")
        );
    }
    let mut bytes = Vec::new();
    file.rewind()?;
    file.take(MAX_SIMSTATE_JSON_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SIMSTATE_JSON_BYTES {
        return Err(Code::ContainerViolation.err("preferences plist exceeds size cap"));
    }

    Ok(Some(bytes))
}

fn parse_preferences(bytes: Option<&[u8]>, mode: PlistMode) -> DriverResult<Preferences> {
    let Some(bytes) = bytes else {
        return Ok(Preferences::Absent);
    };
    if bytes.starts_with(b"bplist00") {
        return Ok(Preferences::Binary);
    }

    let text = std::str::from_utf8(bytes)
        .map_err(|_| Code::ContainerViolation.err("preferences plist is not valid UTF-8 XML"))?;
    match parse_xml_plist(text, mode)? {
        (map, false) => Ok(Preferences::Defaults(map)),
        (map, true) => Ok(Preferences::RawXml(map)),
    }
}

fn write_staged_preferences_plist(
    staged_fd: &File,
    bundle_id: &str,
    plist_bytes: &[u8],
) -> DriverResult<()> {
    let lib_fd = match cow::subdir(staged_fd, OsStr::new("Library")) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            cow::mkdir(staged_fd, OsStr::new("Library"))?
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

struct PlistXml(String);

impl PlistXml {
    fn push(&mut self, text: &str) -> DriverResult<()> {
        let limit = MAX_SIMSTATE_JSON_BYTES as usize;
        let len = self.0.len().saturating_add(text.len());
        if len > limit {
            return Err(
                Code::ContainerViolation.err("serialized preferences plist exceeds size cap")
            );
        }
        if len > self.0.capacity() {
            let capacity = len.next_power_of_two().min(limit);
            self.0.reserve_exact(capacity - self.0.len());
        }
        self.0.push_str(text);
        Ok(())
    }
}

fn serialize_xml_plist(defaults: PlistDefaultsMap) -> DriverResult<Vec<u8>> {
    let mut out = PlistXml(String::new());
    out.push(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n",
    )?;
    write_xml_dict(&mut out, defaults.into_iter(), 0)?;
    out.push("</plist>\n")?;
    Ok(out.0.into_bytes())
}

fn write_xml_dict(
    out: &mut PlistXml,
    entries: impl ExactSizeIterator<Item = (String, Value)>,
    depth: usize,
) -> DriverResult<()> {
    if depth > MAX_PLIST_DEPTH {
        return Err(Code::ContainerViolation.err("plist nesting exceeds maximum depth"));
    }
    if entries.len() == 0 {
        out.push("<dict/>\n")?;
        return Ok(());
    }
    out.push("<dict>\n")?;
    for (k, v) in entries {
        out.push("<key>")?;
        xml_escape_into(out, &k)?;
        out.push("</key>\n")?;
        write_xml_value(out, v, depth + 1)?;
    }
    out.push("</dict>\n")?;
    Ok(())
}

fn write_xml_value(out: &mut PlistXml, val: Value, depth: usize) -> DriverResult<()> {
    if depth > MAX_PLIST_DEPTH {
        return Err(Code::ContainerViolation.err("plist nesting exceeds maximum depth"));
    }
    match val {
        Value::Bool(true) => out.push("<true/>\n")?,
        Value::Bool(false) => out.push("<false/>\n")?,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push("<integer>")?;
                out.push(&i.to_string())?;
                out.push("</integer>\n")?;
            } else if let Some(u) = n.as_u64() {
                out.push("<integer>")?;
                out.push(&u.to_string())?;
                out.push("</integer>\n")?;
            } else if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
                out.push("<real>")?;
                out.push(&f.to_string())?;
                out.push("</real>\n")?;
            } else {
                return Err(
                    Code::ContainerViolation.err("non-finite numeric value in plist defaults")
                );
            }
        }
        Value::String(s) => {
            out.push("<string>")?;
            xml_escape_into(out, &s)?;
            out.push("</string>\n")?;
        }
        Value::Array(items) => {
            if items.is_empty() {
                out.push("<array/>\n")?;
            } else {
                out.push("<array>\n")?;
                for item in items {
                    write_xml_value(out, item, depth + 1)?;
                }
                out.push("</array>\n")?;
            }
        }
        Value::Object(mut obj) => {
            // A no-op unless another crate enables serde_json's preserve_order.
            obj.sort_keys();
            write_xml_dict(out, obj.into_iter(), depth + 1)?;
        }
        Value::Null => {
            out.push("<string></string>\n")?;
        }
    }
    Ok(())
}

fn xml_char(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r' | ' '..='\u{fffd}' | '\u{10000}'..)
}

fn xml_escape_into(out: &mut PlistXml, s: &str) -> DriverResult<()> {
    let mut start = 0;
    for (pos, ch) in s.char_indices() {
        let entity = match ch {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '\r' => "&#13;",
            other if xml_char(other) => continue,
            _ => return Err(Code::ContainerViolation.err("invalid XML character in plist")),
        };
        out.push(&s[start..pos])?;
        out.push(entity)?;
        start = pos + ch.len_utf8();
    }
    out.push(&s[start..])
}

fn invalid_xml() -> DriverError {
    Code::ContainerViolation.err("malformed or unsupported XML in plist")
}

struct XmlCursor<'a> {
    src: &'a str,
    pos: usize,
    requires_raw: bool,
    mode: PlistMode,
}

impl<'a> XmlCursor<'a> {
    fn new(src: &'a str, mode: PlistMode) -> Self {
        Self {
            src,
            pos: 0,
            requires_raw: false,
            mode,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn take(&mut self, token: &str) -> bool {
        if self.rest().starts_with(token) {
            self.pos += token.len();
            true
        } else {
            false
        }
    }

    fn space(&mut self) -> bool {
        let start = self.pos;
        self.pos = self.src.len() - self.rest().trim_ascii_start().len();
        self.pos != start
    }

    fn until(&mut self, token: &str) -> DriverResult<&'a str> {
        let (text, _) = self.rest().split_once(token).ok_or_else(invalid_xml)?;
        self.pos += text.len() + token.len();
        Ok(text)
    }

    fn quoted(&mut self) -> DriverResult<&'a str> {
        if self.take("\"") {
            self.until("\"")
        } else if self.take("'") {
            self.until("'")
        } else {
            Err(invalid_xml())
        }
    }

    fn attribute(&mut self, name: &str) -> DriverResult<&'a str> {
        if !self.take(name) {
            return Err(invalid_xml());
        }
        self.space();
        if !self.take("=") {
            return Err(invalid_xml());
        }
        self.space();
        self.quoted()
    }

    // Accept the Apple prolog without loading a DTD or allowing internal entity declarations.
    fn prolog(&mut self) -> DriverResult<()> {
        if self
            .rest()
            .strip_prefix("<?xml")
            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_whitespace()))
        {
            self.pos += "<?xml".len();
            self.space();
            if self.attribute("version")? != "1.0" {
                return Err(invalid_xml());
            }
            let mut space = self.space();
            if space && self.rest().starts_with("encoding") {
                if !self.attribute("encoding")?.eq_ignore_ascii_case("UTF-8") {
                    return Err(invalid_xml());
                }
                space = self.space();
            }
            if space && self.rest().starts_with("standalone") {
                if !matches!(self.attribute("standalone")?, "yes" | "no") {
                    return Err(invalid_xml());
                }
                self.space();
            }
            if !self.take("?>") {
                return Err(invalid_xml());
            }
        }
        self.skip_misc()?;
        if self.take("<!DOCTYPE") {
            if !self.space() || !self.take("plist") {
                return Err(invalid_xml());
            }
            if self.space() && self.take("PUBLIC") {
                if !self.space()
                    || !matches!(
                        self.quoted()?,
                        "-//Apple//DTD PLIST 1.0//EN" | "-//Apple Computer//DTD PLIST 1.0//EN"
                    )
                    || !self.space()
                    || self.quoted()?.contains('>')
                {
                    return Err(invalid_xml());
                }
                self.space();
            }
            if !self.take(">") {
                return Err(invalid_xml());
            }
        }
        Ok(())
    }

    fn misc(&mut self) -> DriverResult<bool> {
        if self.take("<!--") {
            self.until("--")?;
            if !self.take(">") {
                return Err(invalid_xml());
            }
        } else if self.take("<?") {
            let pi = self.until("?>")?;
            let target = pi.split_ascii_whitespace().next().ok_or_else(invalid_xml)?;
            if !pi.starts_with(target)
                || target.eq_ignore_ascii_case("xml")
                || !target.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                || !target
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            {
                return Err(invalid_xml());
            }
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn skip_misc(&mut self) -> DriverResult<()> {
        self.space();
        while self.misc()? {
            self.space();
        }
        Ok(())
    }

    fn read_tag(&mut self) -> DriverResult<(&'a str, bool, bool)> {
        self.skip_misc()?;
        if !self.take("<") {
            return Err(invalid_xml());
        }
        let closing = self.take("/");
        let end = self
            .rest()
            .find([' ', '\t', '\n', '\r', '/', '>'])
            .ok_or_else(invalid_xml)?;
        let name = &self.rest()[..end];
        self.pos += name.len();
        if self.space() && !closing && name == "plist" && self.rest().starts_with("version") {
            if self.attribute("version")? != "1.0" {
                return Err(invalid_xml());
            }
            self.space();
        }
        let empty = !closing && self.take("/");
        if name.is_empty() || !self.take(">") {
            return Err(invalid_xml());
        }
        Ok((name, closing, empty))
    }

    fn read_text_until_close(&mut self, expected_tag: &str) -> DriverResult<String> {
        self.read_text_parts(expected_tag).map(|(text, _)| text)
    }

    fn read_text_parts(&mut self, expected_tag: &str) -> DriverResult<(String, usize)> {
        let lt = self.rest().find('<').ok_or_else(invalid_xml)?;
        let raw = &self.rest()[..lt];
        self.pos += lt;
        if raw.contains("]]>") {
            return Err(invalid_xml());
        }
        let mut text = String::with_capacity(raw.len());
        xml_unescape_into(&mut text, raw, self.mode)?;
        let prefix_len = text.len();
        while matches!(self.mode, PlistMode::Current | PlistMode::Restore) && self.misc()? {
            let start = self.pos;
            self.space();
            xml_unescape_into(&mut text, &self.src[start..self.pos], self.mode)?;
        }
        if self.read_tag()? != (expected_tag, true, false) {
            return Err(invalid_xml());
        }
        Ok((text, prefix_len))
    }

    fn parse_value(&mut self, depth: usize) -> DriverResult<Value> {
        let (tag, is_closing, is_self_closing) = self.read_tag()?;
        if is_closing {
            return Err(
                Code::ContainerViolation.err(format!("unexpected closing tag </{tag}> in plist"))
            );
        }
        self.parse_value_after_open(tag, is_self_closing, depth)
    }

    fn parse_value_after_open(
        &mut self,
        tag: &str,
        is_self_closing: bool,
        depth: usize,
    ) -> DriverResult<Value> {
        if depth > MAX_PLIST_DEPTH {
            return Err(Code::ContainerViolation.err("XML plist nesting exceeds maximum depth"));
        }
        match tag {
            "true" | "false" => {
                if !is_self_closing {
                    self.read_text_until_close(tag)?;
                }
                Ok(Value::Bool(tag == "true"))
            }
            "date" | "data" => {
                // Skip defaults serialization and restore the original file for these types.
                self.requires_raw = true;
                if !is_self_closing {
                    self.read_text_until_close(tag)?;
                }
                Ok(Value::Null)
            }
            "string" if is_self_closing => Ok(Value::String(String::new())),
            "string" => self.read_text_until_close(tag).map(Value::String),
            "integer" => {
                if is_self_closing {
                    return Err(Code::ContainerViolation.err("empty <integer/> in plist"));
                }
                let text = self.read_text_until_close("integer")?;
                let trimmed = text.trim();
                if let Ok(i) = trimmed.parse::<i64>() {
                    Ok(Value::Number(i.into()))
                } else if let Ok(u) = trimmed.parse::<u64>() {
                    Ok(Value::Number(u.into()))
                } else {
                    Err(Code::ContainerViolation.err("invalid <integer> value in plist"))
                }
            }
            "real" => {
                if is_self_closing {
                    return Err(Code::ContainerViolation.err("empty <real/> in plist"));
                }
                let text = self.read_text_until_close("real")?;
                let f: f64 = text
                    .trim()
                    .parse()
                    .map_err(|_| Code::ContainerViolation.err("invalid <real> value in plist"))?;
                let num = serde_json::Number::from_f64(f).ok_or_else(|| {
                    Code::ContainerViolation.err("non-finite <real> value in plist")
                })?;
                Ok(Value::Number(num))
            }
            "array" => {
                if is_self_closing {
                    return Ok(Value::Array(Vec::new()));
                }
                let mut items = Vec::new();
                loop {
                    let (next_tag, next_closing, next_self) = self.read_tag()?;
                    if next_closing {
                        if next_tag == "array" {
                            return Ok(Value::Array(items));
                        }
                        return Err(
                            Code::ContainerViolation.err("mismatched closing tag inside <array>")
                        );
                    }
                    items.push(self.parse_value_after_open(next_tag, next_self, depth + 1)?);
                }
            }
            "dict" => {
                let map = self.parse_dict_body(is_self_closing, depth + 1)?;
                Ok(Value::Object(map.into_iter().collect()))
            }
            other => {
                Err(Code::ContainerViolation
                    .err(format!("unsupported XML plist element <{other}>")))
            }
        }
    }

    fn parse_dict_body(
        &mut self,
        is_self_closing: bool,
        depth: usize,
    ) -> DriverResult<PlistDefaultsMap> {
        if depth > MAX_PLIST_DEPTH {
            return Err(Code::ContainerViolation.err("XML plist nesting exceeds maximum depth"));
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
                return Err(Code::ContainerViolation
                    .err(format!("unexpected closing tag </{tag}> inside <dict>")));
            }
            if tag != "key" {
                return Err(Code::ContainerViolation
                    .err(format!("expected <key> inside <dict>, got <{tag}>")));
            }
            let key = if is_self {
                String::new()
            } else {
                let (key, prefix_len) = self.read_text_parts("key")?;
                // Older captures could shorten this key to serde_json's number tag.
                // Keep the staged dictionary instead of restoring it as a number.
                let manifest_key = match self.mode {
                    PlistMode::Restore => &key[..prefix_len],
                    _ => &key,
                };
                if depth > 0 && manifest_key == "$serde_json::private::Number" {
                    self.requires_raw = true;
                }
                key
            };
            let value = self.parse_value(depth + 1)?;
            if map.insert(key, value).is_some() {
                return Err(Code::ContainerViolation.err("duplicate dictionary key in XML plist"));
            }
        }
    }
}

fn xml_unescape_into(out: &mut String, raw: &str, mode: PlistMode) -> DriverResult<()> {
    let mut rest = raw;
    while let Some(pos) =
        rest.find(|ch| ch == '&' || (ch == '\r' && mode != PlistMode::LegacyLiteral))
    {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        // XML normalizes literal CR and CRLF before resolving character references.
        if rest.as_bytes()[pos] == b'\r' {
            out.push('\n');
            rest = after.strip_prefix('\n').unwrap_or(after);
            continue;
        }
        let semi = after
            .find(';')
            .ok_or_else(|| Code::ContainerViolation.err("unterminated XML entity in plist"))?;
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with('#') => {
                let (digits, radix, kind) = if let Some(digits) = num.strip_prefix("#x") {
                    (digits, 16, "hex")
                } else {
                    (&num[1..], 10, "decimal")
                };
                let invalid =
                    || Code::ContainerViolation.err(format!("invalid {kind} XML entity in plist"));
                if digits.starts_with('+') {
                    return Err(invalid());
                }
                let code = u32::from_str_radix(digits, radix).map_err(|_| invalid())?;
                let ch = char::from_u32(code)
                    .filter(|&ch| xml_char(ch))
                    .ok_or_else(|| {
                        Code::ContainerViolation.err("invalid Unicode code point in XML entity")
                    })?;
                out.push(ch);
            }
            _ => {
                return Err(Code::ContainerViolation
                    .err(format!("unknown XML entity '&{entity};' in plist")));
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(())
}

fn parse_xml_plist(raw: &str, mode: PlistMode) -> DriverResult<(PlistDefaultsMap, bool)> {
    if !raw.chars().all(xml_char) {
        return Err(invalid_xml());
    }
    let mut cursor = XmlCursor::new(raw, mode);
    cursor.prolog()?;
    let (root_tag, is_closing, is_self) = cursor.read_tag()?;
    if root_tag != "plist" || is_closing || is_self {
        return Err(Code::ContainerViolation.err("XML plist missing opening <plist> root element"));
    }
    let (dict_tag, dict_closing, dict_self) = cursor.read_tag()?;
    if dict_tag != "dict" || dict_closing {
        return Err(Code::ContainerViolation.err("XML plist root payload must be a <dict>"));
    }
    let map = cursor.parse_dict_body(dict_self, 0)?;
    let (end_tag, end_closing, _) = cursor.read_tag()?;
    if end_tag != "plist" || !end_closing {
        return Err(Code::ContainerViolation.err("XML plist missing closing </plist> tag"));
    }
    cursor.skip_misc()?;
    if !cursor.rest().is_empty() {
        return Err(Code::ContainerViolation.err("unexpected trailing content after </plist>"));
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

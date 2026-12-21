//! Native macOS (`mac-native`) CoreSimulator & Xcode WorldDriver.
//!
//! Enforces genuine Apple hardware provenance (`DarwinHardwareCheck`) fail-closed,
//! UDID-bound `xcrun simctl` lifecycle operations, APFS copy-on-write container
//! capture/restore via `WorldStore`, RFC 2083 PNG screenshot verification, and
//! identity-safe teardown.

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use rustix::fs::{self as rfs, AtFlags, FileType};
use serde::{
    Deserialize,
    de::{self, MapAccess, Visitor},
};
use simbox_kernel::{
    MonotonicGen, SafeSegment, Sha256Digest,
    lease::{
        Cooling, Evidence, FileJournal, LeaseFencingTable, LeaseGrant, Observation, Released,
        SlotState,
    },
    provenance::{BackendKind, StepKind},
};

use crate::{WorldStore, cow};

use super::{
    BootOutcome, BootRequest, CapabilityReport, CaptureOutcome, CaptureRequest, CommandOutput,
    CommandSpec, ConsistencyBoundary, CopyMode, CopyStats, DarwinHardwareCheck, DefaultToolRunner,
    DeviceIdentity, DeviceRecord, DeviceSelector, DriverCaptureManifest, DriverError,
    DriverErrorCode, DriverReadiness, DriverResult, LeaseCoordinator, LifecycleTransition,
    PermissionsReport, RestoreOutcome, RestoreRequest, SlotBinding, TeardownLeaseError,
    TeardownMode, TeardownOutcome, TeardownRequest, ToolRunner, WorldDriver, restore_container,
    stage_container,
};

const MAX_JSON_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_SHORT_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_PNG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BUNDLE_SCAN_ENTRIES: usize = 16_384;
const DEFAULT_PROBE_CAP: Duration = Duration::from_secs(10);

const SIMCTL_STEPS: &[StepKind] = &[
    StepKind::Preflight,
    StepKind::Boot,
    StepKind::DevRun,
    StepKind::Verify,
    StepKind::Sweep,
];

const XCODEBUILD_STEPS: &[StepKind] = &[
    StepKind::Preflight,
    StepKind::Build,
    StepKind::Test,
    StepKind::XcTest,
    StepKind::KmpLink,
    StepKind::XcodeAsset,
    StepKind::Sign,
    StepKind::Archive,
    StepKind::Release,
];

const ALL_STEPS: &[StepKind] = &[
    StepKind::Preflight,
    StepKind::DevRun,
    StepKind::Build,
    StepKind::Test,
    StepKind::XcTest,
    StepKind::KmpLink,
    StepKind::XcodeAsset,
    StepKind::Sign,
    StepKind::Archive,
    StepKind::Release,
    StepKind::Verify,
    StepKind::Sweep,
    StepKind::Boot,
];

/// Tier 1 `mac-native` WorldDriver backed by CoreSimulator (`xcrun simctl`) and Xcode.
///
/// Construction is O(1) with zero subprocesses or filesystem mutations.
pub struct MacNativeDriver {
    id: SafeSegment,
    runner: Arc<dyn ToolRunner>,
    host_os: String,
    host_arch: String,
    staging_root: Option<PathBuf>,
    screenshot_tmp_dir: Option<PathBuf>,
    lease_root: Option<PathBuf>,
    // Only the private dispatch handle inside CloneLease can carry this directory.
    cooling_binding: Option<File>,
}

/// The coordinator holds the exclusive lock on the clone's durable journal.
/// Only its grant-consuming methods can reach the private destructive driver.
pub struct CloneLease {
    coordinator: LeaseCoordinator<FileJournal>,
    dispatch: MacNativeDriver,
}

#[allow(
    clippy::result_large_err,
    reason = "Preserve the coordinator's move-only grants for retry"
)]
impl CloneLease {
    pub fn coordinator(&self) -> &LeaseCoordinator<FileJournal> {
        &self.coordinator
    }

    pub fn cool_and_teardown(
        &self,
        grant: LeaseGrant,
        req: &TeardownRequest,
    ) -> Result<TeardownOutcome, TeardownLeaseError> {
        self.coordinator
            .cool_and_teardown(&self.dispatch, grant, req)
    }

    pub fn cool_released_and_teardown(
        &self,
        grant: LeaseGrant<Released>,
        req: &TeardownRequest,
    ) -> Result<TeardownOutcome, TeardownLeaseError> {
        self.coordinator
            .cool_released_and_teardown(&self.dispatch, grant, req)
    }

    pub fn finish_cooling_teardown(
        &self,
        grant: LeaseGrant<Cooling>,
        req: &TeardownRequest,
    ) -> Result<TeardownOutcome, TeardownLeaseError> {
        self.coordinator
            .finish_cooling_teardown(&self.dispatch, grant, req)
    }
}

impl MacNativeDriver {
    /// O(1) default constructor. Performs zero probing or host I/O.
    pub fn new_default() -> Self {
        let Ok(id) = SafeSegment::new("local-mac-native") else {
            unreachable!("fixed ASCII node ID is a valid segment")
        };
        Self::new(id, Arc::new(DefaultToolRunner))
    }

    /// Construct a driver with an explicit node ID and injectable `ToolRunner`.
    pub fn new(id: SafeSegment, runner: Arc<dyn ToolRunner>) -> Self {
        Self {
            id,
            runner,
            host_os: if cfg!(target_os = "macos") {
                "darwin"
            } else {
                std::env::consts::OS
            }
            .to_owned(),
            host_arch: std::env::consts::ARCH.to_owned(),
            staging_root: None,
            screenshot_tmp_dir: None,
            lease_root: None,
            cooling_binding: None,
        }
    }

    /// Override detected host OS and architecture (for deterministic cross-platform testing).
    #[must_use]
    pub fn with_host(mut self, host_os: impl Into<String>, host_arch: impl Into<String>) -> Self {
        self.host_os = host_os.into();
        self.host_arch = host_arch.into();
        self
    }

    /// Override the parent directory used for private capture/restore staging.
    #[must_use]
    pub fn with_staging_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.staging_root = Some(root.into());
        self
    }

    /// Override the temporary directory used for intermediate screenshot capture.
    #[must_use]
    pub fn with_screenshot_tmp_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.screenshot_tmp_dir = Some(dir.into());
        self
    }

    /// Launch an installed app on the resolved simulator UDID.
    pub fn launch_app(
        &self,
        selector: &DeviceSelector,
        bundle_id: &str,
        args: &[String],
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity> {
        let deadline = start_deadline(timeout)?;
        validate_ios_bundle_id(bundle_id)?;
        for arg in args {
            if arg.contains('\0') {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidInput,
                    "launch argument contains NUL byte",
                ));
            }
        }
        let xcrun = self.require_ready_xcrun(deadline)?;
        let resolved = self.resolve_device(&xcrun, selector, deadline)?;
        let path = self.get_app_container(&xcrun, &resolved.udid, bundle_id, deadline)?;
        let _container = self.lock_container(&path)?;
        let mut argv = vec![
            "simctl".to_owned(),
            "launch".to_owned(),
            resolved.udid.clone(),
            bundle_id.to_owned(),
        ];
        argv.extend(args.iter().cloned());
        let output = self.run_cmd(&xcrun, argv, deadline, MAX_SHORT_OUTPUT_BYTES)?;
        require_success(&output, "simctl launch", false)?;
        Ok(resolved.identity(selector))
    }

    /// Terminate an app on the resolved simulator UDID.
    /// Treats already-stopped diagnostics as a clean no-op.
    pub fn terminate_app(
        &self,
        selector: &DeviceSelector,
        bundle_id: &str,
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity> {
        let deadline = start_deadline(timeout)?;
        validate_ios_bundle_id(bundle_id)?;
        let xcrun = self.require_ready_xcrun(deadline)?;
        let resolved = self.resolve_device(&xcrun, selector, deadline)?;
        self.terminate_udid(&xcrun, &resolved.udid, bundle_id, deadline)?;
        Ok(resolved.identity(selector))
    }

    /// Capture a simulator screenshot to a unique temporary PNG file (never `-`),
    /// validate it per RFC 2083, and publish it atomically to `dest_path`.
    pub fn screenshot(
        &self,
        selector: &DeviceSelector,
        dest_path: &Path,
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity> {
        let deadline = start_deadline(timeout)?;
        validate_host_path(dest_path, "screenshot destination")?;
        let dest_parent = dest_path.parent().ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::InvalidInput,
                "screenshot destination has no parent directory",
            )
        })?;
        let dest_name = dest_path.file_name().ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::InvalidInput,
                "screenshot destination has no file name",
            )
        })?;
        let xcrun = self.require_ready_xcrun(deadline)?;
        let resolved = self.resolve_device(&xcrun, selector, deadline)?;

        let tmp_dir = self.screenshot_tmp_dir();
        let tmp_root = cow::directory(&tmp_dir, true).map_err(|e| DriverError {
            source: Some(Box::new(e)),
            ..DriverError::new(
                DriverErrorCode::IoError,
                "could not open screenshot temp directory",
            )
        })?;
        let tmp_name = format!("simbox-shot-{:032x}.png", rand::random::<u128>());
        let tmp_path = tmp_dir.join(&tmp_name);
        let _tmp_guard = TempFileGuard::new(tmp_path.clone());

        let argv = vec![
            "simctl".to_owned(),
            "io".to_owned(),
            resolved.udid.clone(),
            "screenshot".to_owned(),
            tmp_path.to_string_lossy().into_owned(),
        ];
        let output = self.run_cmd(&xcrun, argv, deadline, MAX_SHORT_OUTPUT_BYTES)?;
        require_success(&output, "simctl io screenshot", false)?;

        let png_bytes = read_bounded_regular(&tmp_root, OsStr::new(&tmp_name), MAX_PNG_BYTES)?;
        validate_png_rfc2083(&png_bytes)?;

        publish_atomic_file(dest_parent, dest_name, &png_bytes)?;
        Ok(resolved.identity(selector))
    }

    /// Override the private, persistent lease directory (independent of temporary staging).
    #[must_use]
    pub fn with_lease_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.lease_root = Some(root.into());
        self
    }

    fn lease_directory(&self, create: bool) -> DriverResult<File> {
        let root = if let Some(root) = &self.lease_root {
            root.clone()
        } else {
            std::env::var_os("SIMBOX_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .map(|home| PathBuf::from(home).join(".local/share/simbox"))
                })
                .filter(|home| home.is_absolute())
                .ok_or_else(|| {
                    DriverError::new(
                        DriverErrorCode::InvalidInput,
                        "missing absolute Simbox home",
                    )
                })?
                .join("leases/mac-native")
        };
        let dir = cow::directory(&root.join(self.id.as_str()), create)?;
        if dir.metadata()?.mode() & 0o077 != 0 {
            return Err(DriverError::new(
                DriverErrorCode::LeaseFenced,
                "clone journal directory must be private",
            ));
        }
        Ok(dir)
    }

    /// Verify freshness against both inventories before publishing an immutable
    /// slot binding and its empty kernel log together, without replacing any journal.
    pub fn clone_simulator(
        &self,
        selector: &DeviceSelector,
        disposable_name: &SafeSegment,
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity> {
        let deadline = start_deadline(timeout)?;
        let xcrun = self.require_ready_xcrun(deadline)?;
        let leases = self.lease_directory(true)?;
        let before = self.list_sim_devices(&xcrun, deadline)?;
        let resolved = resolve_device_from_list(&before, selector)?;
        if before.iter().any(|d| d.name == disposable_name.as_str()) {
            return Err(DriverError::new(
                DriverErrorCode::IdentityAmbiguous,
                "clone name already exists",
            ));
        }
        let argv = vec![
            "simctl".into(),
            "clone".into(),
            resolved.udid,
            disposable_name.as_str().into(),
        ];
        let output = self
            .run_cmd(&xcrun, argv, deadline, MAX_SHORT_OUTPUT_BYTES)
            .map_err(unconfirmed)?;
        require_success(&output, "simctl clone", true)?;
        let udid = std::str::from_utf8(&output.stdout)
            .unwrap_or_default()
            .trim();
        if output.stdout_truncated
            || !is_canonical_uuid(udid)
            || before.iter().any(|d| d.udid.eq_ignore_ascii_case(udid))
        {
            return Err(unconfirmed(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "simctl clone did not return a fresh canonical UDID",
            )));
        }
        let after = self
            .list_sim_devices(&xcrun, deadline)
            .map_err(unconfirmed)?;
        let mut named = after.iter().filter(|d| d.name == disposable_name.as_str());
        let Some(clone) = named.next().filter(|d| {
            d.udid.eq_ignore_ascii_case(udid)
                && d.runtime == resolved.runtime
                && d.is_available
                && named.next().is_none()
        }) else {
            return Err(unconfirmed(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "inventory did not uniquely confirm the new clone",
            )));
        };
        let identity = DeviceIdentity::CoreSimulator {
            device_name: disposable_name.clone(),
            udid: clone.udid.clone(),
        };
        let publish = || -> DriverResult<()> {
            let mut stage = cow::Stage::new(&leases)?;
            let mut binding = cow::create_file(&stage.dir, "binding.json".as_ref())?;
            serde_json::to_writer(&mut binding, &(&self.id, &identity))
                .map_err(io::Error::other)?;
            binding.sync_all()?;
            cow::create_file(&stage.dir, "transitions".as_ref())?.sync_all()?;
            stage.publish(OsStr::new(&udid.to_ascii_uppercase()))?;
            Ok(())
        };
        publish().map_err(unconfirmed)?;
        Ok(identity)
    }

    fn verify_binding(
        &self,
        dir: &File,
        name: &str,
        identity: &DeviceIdentity,
    ) -> DriverResult<()> {
        let bytes = read_bounded_regular(dir, name.as_ref(), 4096)?;
        let binding: (SafeSegment, DeviceIdentity) =
            serde_json::from_slice(&bytes).map_err(|_| {
                DriverError::new(
                    DriverErrorCode::LeaseFenced,
                    "invalid clone journal binding",
                )
            })?;
        if binding.0 != self.id || &binding.1 != identity {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "clone journal binding mismatch",
            ));
        }
        Ok(())
    }

    fn verify_clone_record(
        &self,
        dir: &File,
        identity: &DeviceIdentity,
    ) -> DriverResult<CloneRecord> {
        let mut record = None;
        for candidate in [
            CloneRecord::Active,
            CloneRecord::Deleting,
            CloneRecord::Deleted,
        ] {
            match cow::kind(dir, candidate.name().as_ref()) {
                Ok(_) if record.is_some() => {
                    return Err(DriverError::new(
                        DriverErrorCode::LeaseFenced,
                        "conflicting clone bindings",
                    ));
                }
                Ok(_) => record = Some(candidate),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        let record = record.ok_or_else(|| {
            DriverError::new(DriverErrorCode::LeaseFenced, "missing clone binding")
        })?;
        self.verify_binding(dir, record.name(), identity)?;
        Ok(record)
    }

    // An interrupted delete may have succeeded. Never replay it against a
    // possibly reused UDID, even if the name and Shutdown state still match.
    fn confirm_deletion(
        &self,
        dir: &File,
        record: CloneRecord,
        xcrun: &Path,
        udid: &str,
        deadline: Instant,
    ) -> DriverResult<Observation> {
        let devices = self
            .list_sim_devices(xcrun, deadline)
            .map_err(unconfirmed)?;
        if devices.iter().any(|d| d.udid.eq_ignore_ascii_case(udid)) {
            return Err(unconfirmed(DriverError::new(
                if record == CloneRecord::Deleted {
                    DriverErrorCode::LeaseFenced
                } else {
                    DriverErrorCode::UnconfirmedEffect
                },
                "clone UDID present after deletion intent",
            )));
        }
        if record == CloneRecord::Deleting {
            record
                .advance(dir, CloneRecord::Deleted)
                .map_err(|e| unconfirmed(e.into()))?;
        } else {
            dir.sync_all().map_err(|e| unconfirmed(e.into()))?;
        }
        Ok(Observation::AllEffectsCleared)
    }

    /// Open the existing journal only. A missing, locked or damaged journal
    /// never creates a fresh grant or resets the generation.
    pub fn open_clone_lease(&self, identity: &DeviceIdentity) -> DriverResult<CloneLease> {
        let DeviceIdentity::CoreSimulator { udid, .. } = identity else {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "expected CoreSimulator clone",
            ));
        };
        if !is_canonical_uuid(udid) {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "invalid clone UDID",
            ));
        }
        let slot = SafeSegment::new(udid.to_ascii_uppercase()).map_err(|_| {
            DriverError::new(DriverErrorCode::IdentityMismatch, "invalid clone slot")
        })?;
        let dir = cow::subdir(&self.lease_directory(false)?, slot.as_str().as_ref())?;
        let file: File = rfs::openat(
            &dir,
            "transitions",
            rfs::OFlags::RDWR
                | rfs::OFlags::NOFOLLOW
                | rfs::OFlags::CLOEXEC
                | rfs::OFlags::NONBLOCK,
            rfs::Mode::empty(),
        )
        .map_err(io::Error::from)?
        .into();
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
            return Err(DriverError::new(
                DriverErrorCode::LeaseFenced,
                "unsafe clone journal",
            ));
        }
        let journal = FileJournal::lock(file, super::MAX_SIMSTATE_JSON_BYTES)
            .map_err(|e| super::map_lease_err(&e))?;
        let record = self.verify_clone_record(&dir, identity)?;
        let table = LeaseFencingTable::open(slot, journal).map_err(|e| super::map_lease_err(&e))?;
        // Replay converts interrupted Cooling to Recovering. Never reopen a
        // completed deletion as an idle slot, even if its UDID reappears.
        if record != CloneRecord::Active
            && !matches!(
                table
                    .snapshot()
                    .map_err(|e| super::map_lease_err(&e))?
                    .state,
                SlotState::Recovering(_)
            )
        {
            return Err(DriverError::new(
                DriverErrorCode::LeaseFenced,
                "clone deletion has started",
            ));
        }
        let binding = SlotBinding {
            node_id: self.id.clone(),
            backend: self.backend(),
            device: identity.clone(),
        };
        let mut dispatch = Self::new(self.id.clone(), self.runner.clone())
            .with_host(&self.host_os, &self.host_arch);
        dispatch.cooling_binding = Some(dir);
        Ok(CloneLease {
            coordinator: LeaseCoordinator::new(binding, table),
            dispatch,
        })
    }

    fn require_darwin_provenance(&self, deadline: Instant) -> DriverResult<DarwinHardwareCheck> {
        if self.host_os != "darwin" {
            return Err(DriverError {
                hint: Some("Run mac-native operations on a verified macOS host.".into()),
                ..DriverError::new(
                    DriverErrorCode::CapabilityUnsupported,
                    format!(
                        "mac-native driver is unsupported on '{}' (requires macOS/Darwin)",
                        self.host_os
                    ),
                )
            });
        }
        let hw = DarwinHardwareCheck::probe(
            self.runner.as_ref(),
            &self.host_os,
            &self.host_arch,
            deadline,
        );
        if !hw.verified() {
            return Err(DriverError {
                hint: Some(
                    "Route mac-native operations to verified genuine Apple hardware.".into(),
                ),
                ..DriverError::new(
                    DriverErrorCode::ProvenanceRefused,
                    format!(
                        "Darwin host failed genuine Apple hardware verification (provenance: {:?})",
                        hw.provenance
                    ),
                )
            });
        }
        Ok(hw)
    }

    fn require_ready_xcrun(&self, deadline: Instant) -> DriverResult<PathBuf> {
        let _ = self.require_darwin_provenance(deadline)?;
        self.runner.which("xcrun").ok_or_else(|| DriverError {
            hint: Some("Install Xcode or Apple Command Line Tools so xcrun is on PATH.".into()),
            ..DriverError::new(
                DriverErrorCode::MissingTool,
                "missing required tool 'xcrun'",
            )
        })
    }

    fn run_cmd(
        &self,
        program: &Path,
        args: Vec<String>,
        deadline: Instant,
        max_stdout_bytes: usize,
    ) -> DriverResult<CommandOutput> {
        let timeout = remaining(deadline)?;
        self.runner.run(&CommandSpec {
            program: program.to_path_buf(),
            args,
            env_overrides: BTreeMap::new(),
            stdin: None,
            max_stdin_bytes: 0,
            timeout,
            max_stdout_bytes,
            max_stderr_bytes: MAX_SHORT_OUTPUT_BYTES,
        })
    }

    fn verify_bundle_id(&self, app: &Path, expected: &str, deadline: Instant) -> DriverResult<()> {
        let root = cow::directory(app, false).map_err(|e| DriverError {
            source: Some(Box::new(e)),
            ..DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "could not open app bundle",
            )
        })?;
        let bytes = read_bounded_regular(
            &root,
            OsStr::new("Info.plist"),
            super::MAX_SIMSTATE_JSON_BYTES,
        )
        .map_err(|e| DriverError {
            code: DriverErrorCode::InvalidArtifact,
            ..e
        })?;
        // Decode binary and XML plists from the bounded, no-follow read. -n suppresses
        // the trailing newline so the identifier can be compared byte for byte.
        let output = self.runner.run(&CommandSpec {
            program: "/usr/bin/plutil".into(),
            args: [
                "-extract",
                "CFBundleIdentifier",
                "raw",
                "-expect",
                "string",
                "-n",
                "-o",
                "-",
                "-",
            ]
            .map(String::from)
            .into(),
            env_overrides: BTreeMap::new(),
            stdin: Some(bytes),
            max_stdin_bytes: super::MAX_SIMSTATE_JSON_BYTES as usize,
            timeout: remaining(deadline)?,
            max_stdout_bytes: 255,
            max_stderr_bytes: MAX_SHORT_OUTPUT_BYTES,
        })?;
        if output.status_code != Some(0)
            || output.stdout_truncated
            || output.stdout != expected.as_bytes()
        {
            return Err(DriverError::new(
                DriverErrorCode::InvalidArtifact,
                format!("could not verify Info.plist CFBundleIdentifier against '{expected}'"),
            ));
        }
        Ok(())
    }

    fn list_sim_devices(&self, xcrun: &Path, deadline: Instant) -> DriverResult<Vec<SimDevice>> {
        let output = self.run_cmd(
            xcrun,
            vec![
                "simctl".into(),
                "list".into(),
                "devices".into(),
                "--json".into(),
            ],
            deadline,
            MAX_JSON_OUTPUT_BYTES,
        )?;
        require_success(&output, "simctl list devices --json", false)?;
        if output.stdout_truncated || output.stdout.len() > MAX_JSON_OUTPUT_BYTES {
            return Err(unconfirmed(DriverError::new(
                DriverErrorCode::CommandFailed,
                "simctl list devices --json output exceeded size limit",
            )));
        }
        parse_simctl_devices(&output.stdout)
    }

    fn resolve_device(
        &self,
        xcrun: &Path,
        selector: &DeviceSelector,
        deadline: Instant,
    ) -> DriverResult<SimDevice> {
        let devices = self.list_sim_devices(xcrun, deadline)?;
        resolve_device_from_list(&devices, selector)
    }

    fn terminate_udid(
        &self,
        xcrun: &Path,
        udid: &str,
        bundle_id: &str,
        deadline: Instant,
    ) -> DriverResult<()> {
        let output = self
            .run_cmd(
                xcrun,
                vec![
                    "simctl".into(),
                    "terminate".into(),
                    udid.to_owned(),
                    bundle_id.to_owned(),
                ],
                deadline,
                MAX_SHORT_OUTPUT_BYTES,
            )
            .map_err(|e| DriverError {
                code: if e.code == DriverErrorCode::Timeout {
                    DriverErrorCode::QuiescenceFailed
                } else {
                    e.code
                },
                ..e
            })?;
        if output.status_code == Some(0) {
            return Ok(());
        }
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .to_ascii_lowercase();
        if combined.contains("found nothing to terminate") || combined.contains("not running") {
            return Ok(());
        }
        Err(DriverError::new(
            DriverErrorCode::QuiescenceFailed,
            format!(
                "failed to quiesce app '{bundle_id}' on simulator {udid}: {}",
                combined.trim()
            ),
        ))
    }

    fn get_app_container(
        &self,
        xcrun: &Path,
        udid: &str,
        bundle_id: &str,
        deadline: Instant,
    ) -> DriverResult<PathBuf> {
        let output = self.run_cmd(
            xcrun,
            vec![
                "simctl".into(),
                "get_app_container".into(),
                udid.to_owned(),
                bundle_id.to_owned(),
                "data".into(),
            ],
            deadline,
            MAX_SHORT_OUTPUT_BYTES,
        )?;
        require_success(&output, "simctl get_app_container", false)?;
        if output.stdout_truncated {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "truncated app container path",
            ));
        }
        let raw = String::from_utf8(output.stdout).map_err(|_| {
            DriverError::new(
                DriverErrorCode::ContainerViolation,
                "simctl get_app_container returned non-UTF-8 path",
            )
        })?;
        normalize_container_path(raw.trim_end_matches(['\r', '\n']))
    }

    fn quiesce_container(
        &self,
        xcrun: &Path,
        udid: &str,
        bundle_id: &str,
        timeout: Duration,
        deadline: Instant,
    ) -> DriverResult<(PathBuf, Container)> {
        let path = self.get_app_container(xcrun, udid, bundle_id, deadline)?;
        // Exclude launch_app from termination through the caller's copy or swap.
        let container = self.lock_container(&path)?;
        let quiesce_deadline = Instant::now()
            .checked_add(timeout)
            .map_or(deadline, |end| end.min(deadline));
        self.terminate_udid(xcrun, udid, bundle_id, quiesce_deadline)?;
        Ok((path, container))
    }

    fn lock_container(&self, path: &Path) -> DriverResult<Container> {
        let root = cow::directory(path, false).map_err(|e| DriverError {
            source: Some(Box::new(e)),
            ..DriverError::new(DriverErrorCode::ContainerViolation, "unsafe app container")
        })?;
        root.try_lock().map_err(io::Error::from)?;
        let meta = root.metadata()?;
        let container = Container {
            root,
            journal: self.lease_directory(true)?,
            record: format!("restore-{}-{}.json", meta.dev(), meta.ino()),
        };
        container.recover().map_err(unconfirmed)?;
        Ok(container)
    }

    fn staging_parent(&self) -> DriverResult<PathBuf> {
        if let Some(root) = &self.staging_root {
            let _ = cow::directory(root, true)?;
            return Ok(root.clone());
        }
        let base = if let Some(home) = std::env::var_os("SIMBOX_HOME") {
            PathBuf::from(home).join("staging")
        } else {
            std::env::temp_dir().join("simbox-mac-native-staging")
        };
        let _ = cow::directory(&base, true)?;
        Ok(base)
    }

    fn screenshot_tmp_dir(&self) -> PathBuf {
        if let Some(dir) = &self.screenshot_tmp_dir {
            return dir.clone();
        }
        if cfg!(target_os = "macos") {
            PathBuf::from("/private/tmp")
        } else {
            std::env::temp_dir()
        }
    }
}

/// The data swap succeeded. Only the outstanding privacy actions need attention.
#[derive(Debug, thiserror::Error, serde::Serialize)]
#[error("container restored with incomplete privacy updates")]
pub struct PartialRestore {
    pub container_committed: bool,
    pub identity: DeviceIdentity,
    pub permissions: PermissionsReport,
    pub warnings: Vec<String>,
}

impl WorldDriver for MacNativeDriver {
    fn backend(&self) -> BackendKind {
        BackendKind::MacNative
    }

    fn node_id(&self) -> &SafeSegment {
        &self.id
    }

    fn check_tools(&self, deadline: Instant) -> DriverResult<()> {
        if self.host_os != "darwin" {
            return Err(DriverError::new(
                DriverErrorCode::UnsupportedHost,
                "mac-native requires macOS",
            ));
        }
        self.require_ready_xcrun(deadline).map(|_| ())
    }

    fn probe(&self, deadline: Instant) -> CapabilityReport {
        let mut report = CapabilityReport::unavailable(
            self,
            self.host_os == "darwin",
            "mac-native driver unavailable",
        );
        report.host_os = self.host_os.clone();
        report.host_arch = self.host_arch.clone();

        // Non-Darwin hosts MUST return Unsupported with zero subprocesses.
        if self.host_os != "darwin" {
            report.readiness = DriverReadiness::Unsupported;
            report.limitations = vec![format!(
                "mac-native driver requires macOS (Darwin), found '{}'",
                self.host_os
            )];
            return report;
        }

        // Provenance gate runs first, fail-closed.
        let hw = DarwinHardwareCheck::probe(
            self.runner.as_ref(),
            &self.host_os,
            &self.host_arch,
            deadline,
        );
        report.node.provenance = hw.provenance;
        if !hw.verified() {
            report.readiness = DriverReadiness::Unsupported;
            report.provenance_verified = false;
            report.node.ready = false;
            report.node.supported_steps = vec![];
            report.limitations = vec![format!(
                "genuine Apple hardware not verified (provenance: {:?})",
                hw.provenance
            )];
            return report;
        }

        report.provenance_verified = true;
        report.gpu_available = true;
        if hw.is_apple_virtual_mac {
            report
                .warnings
                .push("Running inside verified Apple VirtualMac guest".into());
        }

        let Some(xcrun) = self.runner.which("xcrun") else {
            report.readiness = DriverReadiness::Offline;
            report.node.ready = false;
            report.node.supported_steps = vec![];
            report.limitations = vec!["Missing required tool: xcrun".into()];
            return report;
        };

        // Probe xcodebuild (optional for degraded simctl-only mode).
        let mut has_xcodebuild = false;
        if let Some(xcodebuild) = self.runner.which("xcodebuild") {
            let probe_deadline = deadline.min(Instant::now() + DEFAULT_PROBE_CAP);
            if let Ok(out) = self.run_cmd(
                &xcodebuild,
                vec!["-version".into()],
                probe_deadline,
                MAX_SHORT_OUTPUT_BYTES,
            ) && out.status_code == Some(0)
                && !out.stdout_truncated
                && let Ok(text) = String::from_utf8(out.stdout)
            {
                let version = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ");
                if !version.is_empty() {
                    report.engine_version = Some(version);
                    has_xcodebuild = true;
                }
            }
        }

        // Probe CoreSimulator runtimes.
        let mut runtimes = Vec::new();
        let mut platforms = BTreeSet::new();
        let rt_deadline = deadline.min(Instant::now() + DEFAULT_PROBE_CAP);
        if let Ok(out) = self.run_cmd(
            &xcrun,
            vec![
                "simctl".into(),
                "list".into(),
                "runtimes".into(),
                "--json".into(),
            ],
            rt_deadline,
            MAX_JSON_OUTPUT_BYTES,
        ) && out.status_code == Some(0)
            && !out.stdout_truncated
            && let Ok(parsed) = parse_simctl_runtimes(&out.stdout)
        {
            for rt in parsed {
                if rt.is_available {
                    if let Some(plat) = rt.platform {
                        platforms.insert(plat);
                    }
                    runtimes.push(rt.identifier);
                }
            }
        }

        let has_runtimes = !runtimes.is_empty();
        report.supported_runtimes = runtimes;
        report.supported_platforms = platforms.into_iter().collect();
        report.limitations = vec![
            "simctl privacy updates are non-transactional".into(),
            "no native simctl accessibility tree dump".into(),
        ];

        match (has_xcodebuild, has_runtimes) {
            (true, true) => {
                report.readiness = DriverReadiness::Ready;
                report.node.ready = true;
                report.node.supported_steps = ALL_STEPS.to_vec();
                report.capture_boundaries = vec![ConsistencyBoundary::QuiescentAppContainer];
            }
            (false, true) => {
                report.readiness = DriverReadiness::Degraded;
                report.node.ready = true;
                report.node.supported_steps = SIMCTL_STEPS.to_vec();
                report.capture_boundaries = vec![ConsistencyBoundary::QuiescentAppContainer];
                report
                    .warnings
                    .push("xcodebuild unavailable; simctl-only steps enabled".into());
            }
            (true, false) => {
                report.readiness = DriverReadiness::Degraded;
                report.node.ready = true;
                report.node.supported_steps = XCODEBUILD_STEPS.to_vec();
                report.warnings.push(
                    "no available CoreSimulator runtimes; Xcode build/sign steps only".into(),
                );
            }
            (false, false) => {
                report.readiness = DriverReadiness::Offline;
                report.node.ready = false;
                report.node.supported_steps = vec![];
                report.limitations.push(
                    "neither xcodebuild nor available CoreSimulator runtimes were detected".into(),
                );
            }
        }

        report
    }

    fn list_devices(&self, deadline: Instant) -> DriverResult<Vec<DeviceRecord>> {
        let xcrun = self.require_ready_xcrun(deadline)?;
        let devices = self.list_sim_devices(&xcrun, deadline)?;
        Ok(devices
            .into_iter()
            .map(|dev| {
                let device_name = dev.safe_name();
                let state = dev.normalized_state().to_owned();
                DeviceRecord {
                    identity: DeviceIdentity::CoreSimulator {
                        device_name,
                        udid: dev.udid,
                    },
                    state,
                    runtime: dev.runtime,
                    ownership_unconfirmed: false,
                    identity_ambiguous: false,
                }
            })
            .collect())
    }

    fn boot(&self, req: &BootRequest) -> DriverResult<BootOutcome> {
        let started = Instant::now();
        let deadline = start_deadline(req.timeout)?;
        let xcrun = self.require_ready_xcrun(deadline)?;
        let resolved = self.resolve_device(&xcrun, &req.selector, deadline)?;
        let identity = resolved.identity(&req.selector);

        let (transition, ownership_confirmed) = if resolved.state.eq_ignore_ascii_case("Booted") {
            (LifecycleTransition::AlreadyRunning, false)
        } else {
            let output = self
                .run_cmd(
                    &xcrun,
                    vec!["simctl".into(), "boot".into(), resolved.udid.clone()],
                    deadline,
                    MAX_SHORT_OUTPUT_BYTES,
                )
                .map_err(|e| DriverError {
                    ownership_unconfirmed: true,
                    ..e
                })?;
            if output.status_code == Some(0) {
                (LifecycleTransition::Booted, true)
            } else {
                let combined = format!(
                    "{} {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
                .to_ascii_lowercase();
                if combined.contains("unable to boot device in current state: booted") {
                    (LifecycleTransition::AlreadyRunning, false)
                } else {
                    return Err(DriverError {
                        ownership_unconfirmed: true,
                        ..DriverError::new(
                            DriverErrorCode::CommandFailed,
                            format!(
                                "simctl boot failed for {}: {}",
                                resolved.udid,
                                combined.trim()
                            ),
                        )
                    });
                }
            }
        };

        // Unconditionally wait for bootstatus -b so BackBoard/DataMigration/SpringBoard settle.
        let status_out = self
            .run_cmd(
                &xcrun,
                vec![
                    "simctl".into(),
                    "bootstatus".into(),
                    resolved.udid.clone(),
                    "-b".into(),
                ],
                deadline,
                MAX_SHORT_OUTPUT_BYTES,
            )
            .map_err(|e| DriverError {
                ownership_unconfirmed: true,
                ..e
            })?;
        require_success(&status_out, "simctl bootstatus -b", true)?;

        Ok(BootOutcome {
            identity,
            transition,
            ownership_confirmed,
            duration_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
            warnings: vec![],
        })
    }

    fn install_app(
        &self,
        selector: &DeviceSelector,
        artifact_path: &Path,
        expected_bundle_id: Option<&str>,
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity> {
        let deadline = start_deadline(timeout)?;
        if let Some(bid) = expected_bundle_id {
            validate_ios_bundle_id(bid)?;
        }
        let resolved_app = validate_app_bundle(artifact_path)?;
        let xcrun = self.require_ready_xcrun(deadline)?;
        if let Some(expected) = expected_bundle_id {
            self.verify_bundle_id(&resolved_app, expected, deadline)?;
        }
        let resolved = self.resolve_device(&xcrun, selector, deadline)?;
        let output = self.run_cmd(
            &xcrun,
            vec![
                "simctl".into(),
                "install".into(),
                resolved.udid.clone(),
                resolved_app.to_string_lossy().into_owned(),
            ],
            deadline,
            MAX_SHORT_OUTPUT_BYTES,
        )?;
        require_success(&output, "simctl install", false)?;
        Ok(resolved.identity(selector))
    }

    fn capture(&self, store: &WorldStore, req: &CaptureRequest) -> DriverResult<CaptureOutcome> {
        let deadline = start_deadline(req.timeout)?;
        if req.device_snapshot_tag.is_some() {
            return Err(DriverError::new(
                DriverErrorCode::CapabilityUnsupported,
                "mac-native driver does not support Android Quick Boot device_snapshot_tag",
            ));
        }
        validate_ios_bundle_id(&req.bundle_id)?;
        let xcrun = self.require_ready_xcrun(deadline)?;
        let resolved = self.resolve_device(&xcrun, &req.selector, deadline)?;

        let (container_path, container) = self.quiesce_container(
            &xcrun,
            &resolved.udid,
            &req.bundle_id,
            req.quiesce_timeout,
            deadline,
        )?;

        let mut warnings = Vec::new();
        let defaults = read_preferences_plist(
            &container.root,
            &req.bundle_id,
            self.runner.as_ref(),
            deadline,
        )?;

        let mut manifest = DriverCaptureManifest::new(BackendKind::MacNative, &req.bundle_id);
        manifest.defaults = defaults;
        manifest
            .limitations
            .push("simctl privacy updates are non-transactional".into());

        let staging_parent = self.staging_parent()?;
        let stage_dir = staging_parent.join(format!("mac-capture-{:032x}", rand::random::<u128>()));
        let _stage_guard = TempDirGuard::new(stage_dir.clone());

        let stage_stats = stage_container(
            &container_path,
            &stage_dir,
            &mut manifest,
            store.copy_mode(),
        )?;
        let metadata = manifest.metadata()?;
        let (snap, mut copy_stats) =
            store.snap_with_metadata_and_stats(&stage_dir, req.epoch_ms, metadata)?;
        copy_stats.reflink_files += stage_stats.copy_stats.reflink_files;
        copy_stats.copy_files += stage_stats.copy_stats.copy_files;

        let snapshot_digest = snap.digest.parse::<Sha256Digest>().map_err(|_| {
            DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "WorldStore returned an invalid snapshot digest",
            )
        })?;
        if !manifest.excluded_paths.is_empty() {
            warnings.push(format!(
                "excluded {} Keychain artifact(s) from capture",
                manifest.excluded_paths.len()
            ));
        }

        Ok(CaptureOutcome {
            snapshot_digest,
            epoch_ms: req.epoch_ms,
            manifest_entries: snap.manifest.entries.len(),
            snapshot: Some(snap),
            identity: resolved.identity(&req.selector),
            consistency: ConsistencyBoundary::QuiescentAppContainer,
            files_captured: stage_stats.files,
            total_bytes: stage_stats.bytes,
            copy_stats,
            copy_strategy: copy_stats.strategy(),
            excluded_paths: manifest.excluded_paths,
            limitations: manifest.limitations,
            warnings,
        })
    }

    fn restore(&self, store: &WorldStore, req: &RestoreRequest) -> DriverResult<RestoreOutcome> {
        let deadline = start_deadline(req.timeout)?;
        validate_ios_bundle_id(&req.bundle_id)?;
        let xcrun = self.require_ready_xcrun(deadline)?;

        // Pre-validate snapshot & decode into private staging BEFORE invoking simctl or mutating.
        let staging_parent = self.staging_parent()?;
        let decoded_dir =
            staging_parent.join(format!("mac-restore-{:032x}", rand::random::<u128>()));
        let _decoded_guard = TempDirGuard::new(decoded_dir.clone());

        let (manifest, restore_stats) = restore_container(
            store,
            req.snapshot_digest,
            &decoded_dir,
            BackendKind::MacNative,
            &req.bundle_id,
        )?;

        // Pre-serialize XML plist if defaults are present and the plist file is absent.
        let serialized_plist = if let Some(defaults) = &manifest.defaults {
            let plist_rel =
                Path::new("Library/Preferences").join(format!("{}.plist", req.bundle_id));
            if decoded_dir.join(&plist_rel).exists() {
                None
            } else {
                let json = serde_json::to_vec(defaults).map_err(io::Error::other)?;
                Some((
                    plist_rel,
                    convert_plist(self.runner.as_ref(), json, "xml1", deadline)?,
                ))
            }
        } else {
            None
        };

        let resolved = self.resolve_device(&xcrun, &req.selector, deadline)?;
        let (_, container) = self.quiesce_container(
            &xcrun,
            &resolved.udid,
            &req.bundle_id,
            req.quiesce_timeout,
            deadline,
        )?;

        let swap_stats = container.replace_roots(
            &decoded_dir,
            serialized_plist
                .as_ref()
                .map(|(p, b)| (p.as_path(), b.as_slice())),
            store.copy_mode(),
        )?;

        let mut copy_stats = restore_stats.copy_stats;
        copy_stats.reflink_files += swap_stats.reflink_files;
        copy_stats.copy_files += swap_stats.copy_files;

        // Apply TCC permissions AFTER container commit (non-transactional).
        let mut warnings = Vec::new();
        let mut permissions = PermissionsReport {
            requested: manifest.permissions.clone(),
            ..PermissionsReport::default()
        };
        if !manifest.permissions.is_empty() {
            warnings.push(
                "simctl privacy updates are non-transactional and applied after container commit"
                    .into(),
            );
            let mut unconfirmed = None;
            for (service, action) in &manifest.permissions {
                if !matches!(action.as_str(), "grant" | "revoke" | "reset")
                    || !is_safe_tcc_service(service)
                {
                    permissions
                        .failed
                        .insert(service.clone(), format!("invalid privacy spec: {action}"));
                    continue;
                }
                let res = self.run_cmd(
                    &xcrun,
                    vec![
                        "simctl".into(),
                        "privacy".into(),
                        resolved.udid.clone(),
                        action.clone(),
                        service.clone(),
                        req.bundle_id.clone(),
                    ],
                    deadline,
                    MAX_SHORT_OUTPUT_BYTES,
                );
                match res {
                    Ok(out) if out.status_code == Some(0) => {
                        permissions.applied.insert(service.clone(), action.clone());
                    }
                    Ok(out) => {
                        let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                        permissions.failed.insert(
                            service.clone(),
                            if msg.is_empty() {
                                format!("exit {:?}", out.status_code)
                            } else {
                                msg
                            },
                        );
                    }
                    Err(err) => {
                        permissions
                            .failed
                            .insert(service.clone(), err.message.clone());
                        // An already dispatched command may still take effect.
                        // Stop here and retain the lease even in best-effort mode.
                        if err.requires_reconciliation() {
                            unconfirmed = Some(err);
                            break;
                        }
                    }
                }
            }
            let failure = unconfirmed.or_else(|| {
                (req.strict_permissions && !permissions.failed.is_empty()).then(|| {
                    DriverError::new(
                        DriverErrorCode::CommandFailed,
                        format!(
                            "strict_permissions enabled and {} TCC service(s) failed",
                            permissions.failed.len()
                        ),
                    )
                })
            });
            if let Some(err) = failure {
                return Err(DriverError {
                    ownership_unconfirmed: true,
                    hint: Some("Container committed. Reconcile failed privacy actions without replaying the restore.".into()),
                    source: Some(Box::new(PartialRestore {
                        container_committed: true,
                        identity: resolved.identity(&req.selector),
                        permissions,
                        warnings,
                    })),
                    ..err
                });
            }
        }

        Ok(RestoreOutcome {
            identity: resolved.identity(&req.selector),
            files_restored: restore_stats.files,
            total_bytes: restore_stats.bytes,
            copy_stats,
            copy_strategy: copy_stats.strategy(),
            defaults_written: manifest.defaults.is_some(),
            permissions,
            warnings,
        })
    }

    fn teardown(&self, req: &TeardownRequest) -> DriverResult<TeardownOutcome> {
        let deadline = start_deadline(req.timeout)?;
        if req.mode == TeardownMode::Freeze {
            return Err(DriverError::new(
                DriverErrorCode::CapabilityUnsupported,
                "mac-native CoreSimulator does not support cgroup/Quick Boot freeze",
            ));
        }
        let xcrun = self.require_ready_xcrun(deadline)?;

        // Identity-safe teardown gate: never shut down or delete an unconfirmed simulator.
        if req.require_confirmed_identity || req.mode == TeardownMode::DestroyDisposable {
            if req.mode == TeardownMode::DestroyDisposable && !req.require_confirmed_identity {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidInput,
                    "DestroyDisposable requires require_confirmed_identity == true",
                ));
            }
            match &req.selector.expected_identity {
                Some(DeviceIdentity::CoreSimulator { device_name, udid })
                    if device_name == &req.selector.name && is_canonical_uuid(udid) => {}
                _ => {
                    return Err(DriverError {
                        hint: Some(
                            "Provide the exact confirmed CoreSimulator UDID in selector.expected_identity.".into(),
                        ),
                        ..DriverError::new(
                            DriverErrorCode::IdentityMismatch,
                            "refusing teardown without confirmed canonical CoreSimulator UDID",
                        )
                    });
                }
            }
        }

        let destroy = if req.mode == TeardownMode::DestroyDisposable {
            let dir = self.cooling_binding.as_ref().ok_or_else(|| {
                DriverError::new(
                    DriverErrorCode::LeaseFenced,
                    "destroy requires a registered clone and a cooling grant",
                )
            })?;
            let Some(identity @ DeviceIdentity::CoreSimulator { udid, .. }) =
                &req.selector.expected_identity
            else {
                return Err(DriverError::new(
                    DriverErrorCode::IdentityMismatch,
                    "missing clone identity",
                ));
            };
            let record = self.verify_clone_record(dir, identity)?;
            if record != CloneRecord::Active {
                self.confirm_deletion(dir, record, &xcrun, udid, deadline)?;
                return Ok(deleted_outcome(identity.clone()));
            }
            Some(dir)
        } else {
            None
        };
        let resolved = self.resolve_device(&xcrun, &req.selector, deadline)?;
        let identity = resolved.identity(&req.selector);
        if destroy.is_some()
            && (resolved.name != req.selector.name.as_str()
                || req.selector.expected_identity.as_ref() != Some(&identity))
        {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "clone identity changed",
            ));
        }

        // Shutdown step.
        let shutdown_out = self
            .run_cmd(
                &xcrun,
                vec!["simctl".into(), "shutdown".into(), resolved.udid.clone()],
                deadline,
                MAX_SHORT_OUTPUT_BYTES,
            )
            .map_err(|e| DriverError {
                ownership_unconfirmed: true,
                ..e
            })?;
        let was_already_stopped = if shutdown_out.status_code == Some(0) {
            false
        } else {
            let combined = format!(
                "{} {}",
                String::from_utf8_lossy(&shutdown_out.stdout),
                String::from_utf8_lossy(&shutdown_out.stderr)
            )
            .to_ascii_lowercase();
            if combined.contains("current state: shutdown") {
                true
            } else {
                return Err(DriverError {
                    ownership_unconfirmed: true,
                    ..DriverError::new(
                        DriverErrorCode::CommandFailed,
                        format!(
                            "simctl shutdown failed for {}: {}",
                            resolved.udid,
                            combined.trim()
                        ),
                    )
                });
            }
        };

        match destroy {
            None => {
                let post_devices = self
                    .list_sim_devices(&xcrun, deadline)
                    .map_err(unconfirmed)?;
                if !post_devices.iter().any(|d| {
                    d.udid.eq_ignore_ascii_case(&resolved.udid)
                        && d.name == resolved.name
                        && d.runtime == resolved.runtime
                        && d.state.eq_ignore_ascii_case("Shutdown")
                }) {
                    return Err(unconfirmed(DriverError::new(
                        DriverErrorCode::UnconfirmedEffect,
                        "inventory did not confirm Shutdown for the selected simulator",
                    )));
                }
                Ok(TeardownOutcome {
                    transition: if was_already_stopped {
                        LifecycleTransition::AlreadyStopped
                    } else {
                        LifecycleTransition::Stopped
                    },
                    identity: Some(identity),
                    observation: Observation::AllEffectsCleared,
                    ownership_unconfirmed: false,
                    warnings: vec![],
                })
            }
            Some(dir) => {
                CloneRecord::Active
                    .advance(dir, CloneRecord::Deleting)
                    .map_err(|e| unconfirmed(e.into()))?;
                let del_out = self
                    .run_cmd(
                        &xcrun,
                        vec!["simctl".into(), "delete".into(), resolved.udid.clone()],
                        deadline,
                        MAX_SHORT_OUTPUT_BYTES,
                    )
                    .map_err(|e| DriverError {
                        ownership_unconfirmed: true,
                        ..e
                    })?;
                require_success(&del_out, "simctl delete", true)?;

                self.confirm_deletion(
                    dir,
                    CloneRecord::Deleting,
                    &xcrun,
                    &resolved.udid,
                    deadline,
                )?;
                Ok(deleted_outcome(identity))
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
        let xcrun = self.require_ready_xcrun(deadline)?;
        let observation = match &selector.expected_identity {
            Some(identity @ DeviceIdentity::CoreSimulator { device_name, udid }) => {
                if device_name != &selector.name || !is_canonical_uuid(udid) {
                    return Err(DriverError::new(
                        DriverErrorCode::IdentityMismatch,
                        "selector expected_identity does not match selector name or canonical UDID",
                    ));
                }
                if slot.as_str() == udid.to_ascii_uppercase() {
                    let dir = cow::subdir(&self.lease_directory(false)?, slot.as_str().as_ref())?;
                    let record = self.verify_clone_record(&dir, identity)?;
                    if record != CloneRecord::Active {
                        let observation =
                            self.confirm_deletion(&dir, record, &xcrun, udid, deadline)?;
                        return Ok(Evidence {
                            slot: slot.clone(),
                            revision,
                            observation,
                        });
                    }
                }
                let devices = self.list_sim_devices(&xcrun, deadline)?;
                match devices.iter().find(|d| d.udid.eq_ignore_ascii_case(udid)) {
                    Some(dev) if &dev.safe_name() == device_name => {
                        state_to_observation(&dev.state)
                    }
                    _ => Observation::Unknown,
                }
            }
            Some(_) => {
                return Err(DriverError::new(
                    DriverErrorCode::IdentityMismatch,
                    "non-CoreSimulator expected_identity passed to mac-native driver",
                ));
            }
            None => {
                let devices = self.list_sim_devices(&xcrun, deadline)?;
                let matches: Vec<&SimDevice> = devices
                    .iter()
                    .filter(|d| d.safe_name() == selector.name)
                    .collect();
                match matches.as_slice() {
                    [dev] => state_to_observation(&dev.state),
                    _ => Observation::Unknown,
                }
            }
        };

        Ok(Evidence {
            slot: slot.clone(),
            revision,
            observation,
        })
    }
}

// ---------------------------------------------------------------------------
// Internal parsing, validation, and atomic container helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SimDevice {
    udid: String,
    name: String,
    state: String,
    runtime: Option<String>,
    is_available: bool,
}

impl SimDevice {
    fn safe_name(&self) -> SafeSegment {
        if let Ok(seg) = SafeSegment::new(&self.name) {
            return seg;
        }
        let sanitized: String = self
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let trimmed = sanitized.trim_matches(|c| c == '-' || c == '.');
        let clipped: String = trimmed.chars().take(128).collect();
        if let Ok(seg) = SafeSegment::new(&clipped) {
            return seg;
        }
        if let Ok(seg) = SafeSegment::new(&self.udid) {
            return seg;
        }
        let Ok(fallback) = SafeSegment::new("simulator") else {
            unreachable!("fixed ASCII fallback is valid")
        };
        fallback
    }

    fn normalized_state(&self) -> &'static str {
        if !self.is_available {
            return "offline";
        }
        if self.state.eq_ignore_ascii_case("Booted") || self.state.eq_ignore_ascii_case("Booting") {
            "running"
        } else if self.state.eq_ignore_ascii_case("Shutdown")
            || self.state.eq_ignore_ascii_case("Shutting Down")
        {
            "stopped"
        } else {
            "offline"
        }
    }

    fn identity(&self, selector: &DeviceSelector) -> DeviceIdentity {
        DeviceIdentity::CoreSimulator {
            device_name: selector.name.clone(),
            udid: self.udid.clone(),
        }
    }
}

#[derive(Debug)]
struct SimRuntime {
    identifier: String,
    platform: Option<String>,
    is_available: bool,
}

fn parse_simctl_runtimes(stdout: &[u8]) -> DriverResult<Vec<SimRuntime>> {
    let value: serde_json::Value = serde_json::from_slice(stdout).map_err(|_| {
        DriverError::new(
            DriverErrorCode::CommandFailed,
            "failed to parse simctl list runtimes --json",
        )
    })?;
    let arr = value
        .get("runtimes")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::CommandFailed,
                "simctl list runtimes --json missing 'runtimes' array",
            )
        })?;
    let mut out = Vec::new();
    for item in arr {
        let Some(identifier) = item.get("identifier").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let is_available = item
            .get("isAvailable")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let platform = item
            .get("platform")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .or_else(|| infer_platform_from_runtime(identifier));
        out.push(SimRuntime {
            identifier: identifier.to_owned(),
            platform,
            is_available,
        });
    }
    Ok(out)
}

fn infer_platform_from_runtime(identifier: &str) -> Option<String> {
    let lower = identifier.to_ascii_lowercase();
    if lower.contains("ios") {
        Some("iOS".into())
    } else if lower.contains("watchos") {
        Some("watchOS".into())
    } else if lower.contains("tvos") {
        Some("tvOS".into())
    } else if lower.contains("xros") || lower.contains("visionos") {
        Some("visionOS".into())
    } else {
        None
    }
}

fn unconfirmed(error: DriverError) -> DriverError {
    DriverError {
        ownership_unconfirmed: true,
        ..error
    }
}

// Deserialize the map directly. Going through Value would silently overwrite a
// repeated runtime, devices field or UDID field before checking for duplicates.
#[derive(Deserialize)]
struct Inventory {
    #[serde(deserialize_with = "runtime_groups")]
    devices: Vec<SimDevice>,
    #[serde(flatten)]
    _extra: BTreeMap<String, de::IgnoredAny>,
}

#[derive(Deserialize)]
struct InventoryRow {
    udid: String,
    name: String,
    state: String,
    #[serde(rename = "isAvailable")]
    is_available: bool,
    #[serde(flatten)]
    _extra: BTreeMap<String, de::IgnoredAny>,
}

fn runtime_groups<'de, D: de::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<SimDevice>, D::Error> {
    struct Groups;
    impl<'de> Visitor<'de> for Groups {
        type Value = Vec<SimDevice>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("runtime groups of unique simulator devices")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut runtimes = BTreeSet::new();
            let mut ids = BTreeSet::new();
            let mut devices = Vec::new();
            while let Some(runtime) = map.next_key::<String>()? {
                if runtime.trim().is_empty()
                    || runtime.len() > 256
                    || !runtimes.insert(runtime.clone())
                {
                    return Err(de::Error::custom("invalid or duplicate runtime"));
                }
                for row in map.next_value::<Vec<InventoryRow>>()? {
                    if !is_canonical_uuid(&row.udid)
                        || !ids.insert(row.udid.to_ascii_uppercase())
                        || row.name.trim().is_empty()
                        || row.state.trim().is_empty()
                    {
                        return Err(de::Error::custom("invalid or duplicate simulator row"));
                    }
                    devices.push(SimDevice {
                        udid: row.udid,
                        name: row.name,
                        state: row.state,
                        runtime: Some(runtime.clone()),
                        is_available: row.is_available,
                    });
                }
            }
            Ok(devices)
        }
    }
    deserializer.deserialize_map(Groups)
}

fn parse_simctl_devices(stdout: &[u8]) -> DriverResult<Vec<SimDevice>> {
    serde_json::from_slice::<Inventory>(stdout)
        .map(|inventory| inventory.devices)
        .map_err(|e| {
            unconfirmed(DriverError::new(
                DriverErrorCode::CommandFailed,
                format!("invalid simctl device inventory: {e}"),
            ))
        })
}

fn resolve_device_from_list(
    devices: &[SimDevice],
    selector: &DeviceSelector,
) -> DriverResult<SimDevice> {
    if let Some(expected) = &selector.expected_identity {
        let DeviceIdentity::CoreSimulator { device_name, udid } = expected else {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "expected_identity is not a CoreSimulator identity",
            ));
        };
        if device_name != &selector.name || !is_canonical_uuid(udid) {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "selector name or expected CoreSimulator UDID is invalid",
            ));
        }
        if let Some(found) = devices.iter().find(|d| d.udid.eq_ignore_ascii_case(udid)) {
            if found.safe_name() != selector.name {
                return Err(DriverError::new(
                    DriverErrorCode::IdentityMismatch,
                    format!(
                        "simulator UDID {} belongs to '{}', not '{}'",
                        found.udid, found.name, selector.name
                    ),
                ));
            }
            return Ok(found.clone());
        }
        if devices.iter().any(|d| d.safe_name() == selector.name) {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                format!(
                    "simulator '{}' exists under a different UDID than expected '{}'",
                    selector.name, udid
                ),
            ));
        }
        return Err(DriverError::new(
            DriverErrorCode::DeviceNotFound,
            format!("simulator '{}' ({udid}) not found", selector.name),
        ));
    }

    let matches: Vec<&SimDevice> = devices
        .iter()
        .filter(|d| d.is_available && d.safe_name() == selector.name)
        .collect();
    match matches.as_slice() {
        [] => Err(DriverError::new(
            DriverErrorCode::DeviceNotFound,
            format!("simulator '{}' not found", selector.name),
        )),
        [single] => Ok((*single).clone()),
        _ => Err(DriverError {
            hint: Some("Specify the exact canonical UDID via selector.expected_identity.".into()),
            ..DriverError::new(
                DriverErrorCode::IdentityAmbiguous,
                format!(
                    "multiple simulators match '{}' ({} candidates)",
                    selector.name,
                    matches.len()
                ),
            )
        }),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CloneRecord {
    Active,
    Deleting,
    Deleted,
}

impl CloneRecord {
    fn name(self) -> &'static str {
        match self {
            Self::Active => "binding.json",
            Self::Deleting => "deleting.json",
            Self::Deleted => "deleted.json",
        }
    }

    fn advance(self, dir: &File, next: Self) -> io::Result<()> {
        rfs::renameat_with(
            dir,
            self.name(),
            dir,
            next.name(),
            rfs::RenameFlags::NOREPLACE,
        )?;
        dir.sync_all()
    }
}

fn deleted_outcome(identity: DeviceIdentity) -> TeardownOutcome {
    TeardownOutcome {
        transition: LifecycleTransition::Deleted,
        identity: Some(identity),
        observation: Observation::AllEffectsCleared,
        ownership_unconfirmed: false,
        warnings: vec![],
    }
}

fn state_to_observation(state: &str) -> Observation {
    if state.eq_ignore_ascii_case("Shutdown") {
        Observation::AllEffectsCleared
    } else if state.eq_ignore_ascii_case("Booted") || state.eq_ignore_ascii_case("Booting") {
        Observation::RunningAndUnfrozen
    } else {
        Observation::Unknown
    }
}

fn is_canonical_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn validate_ios_bundle_id(bundle_id: &str) -> DriverResult<()> {
    let valid = (2..=255).contains(&bundle_id.len())
        && bundle_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && bundle_id.split('.').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        });
    if !valid {
        return Err(DriverError::new(
            DriverErrorCode::InvalidInput,
            format!("invalid iOS bundle identifier '{bundle_id}'"),
        ));
    }
    Ok(())
}

fn is_safe_tcc_service(service: &str) -> bool {
    !service.is_empty()
        && service.len() <= 64
        && service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn start_deadline(timeout: Duration) -> DriverResult<Instant> {
    if timeout.is_zero() {
        return Err(DriverError::new(
            DriverErrorCode::Timeout,
            "operation timeout must be non-zero",
        ));
    }
    Instant::now().checked_add(timeout).ok_or_else(|| {
        DriverError::new(
            DriverErrorCode::Timeout,
            "operation timeout exceeds host clock range",
        )
    })
}

fn remaining(deadline: Instant) -> DriverResult<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| DriverError::new(DriverErrorCode::Timeout, "operation deadline expired"))
}

fn require_success(
    output: &CommandOutput,
    label: &str,
    ownership_unconfirmed: bool,
) -> DriverResult<()> {
    if output.status_code == Some(0) {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if !stderr.trim().is_empty() {
        stderr.trim()
    } else {
        stdout.trim()
    };
    Err(DriverError {
        ownership_unconfirmed,
        ..DriverError::new(
            DriverErrorCode::CommandFailed,
            format!("{label} failed (exit {:?}): {detail}", output.status_code),
        )
    })
}

fn validate_host_path(path: &Path, label: &str) -> DriverResult<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || bytes.iter().any(|&b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(DriverError::new(
            DriverErrorCode::InvalidInput,
            format!("{label} contains empty or control characters"),
        ));
    }
    Ok(())
}

fn normalize_container_path(raw: &str) -> DriverResult<PathBuf> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "container path is empty or contains control characters",
        ));
    }
    let path = Path::new(raw);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            format!("container path '{raw}' must be absolute without '..'"),
        ));
    }
    // Rewrite macOS /var -> /private/var and /tmp -> /private/tmp so O_NOFOLLOW traversal succeeds.
    let rewritten = if cfg!(target_os = "macos") {
        rewrite_darwin_alias(path)
    } else {
        path.to_path_buf()
    };
    Ok(rewritten)
}

fn rewrite_darwin_alias(path: &Path) -> PathBuf {
    for prefix in ["/var", "/tmp"] {
        if let Ok(tail) = path.strip_prefix(prefix) {
            return PathBuf::from(format!("/private{prefix}")).join(tail);
        }
    }
    path.to_path_buf()
}

fn validate_app_bundle(artifact_path: &Path) -> DriverResult<PathBuf> {
    validate_host_path(artifact_path, "app bundle path")?;
    let ext = artifact_path
        .extension()
        .and_then(OsStr::to_str)
        .unwrap_or("");
    if !ext.eq_ignore_ascii_case("app") {
        return Err(DriverError {
            hint: Some("Unpack the .ipa and pass the extracted .app directory.".into()),
            ..DriverError::new(
                DriverErrorCode::InvalidArtifact,
                format!(
                    "simctl install requires an unpacked .app bundle, got '{}'",
                    artifact_path.display()
                ),
            )
        });
    }
    let canonical = fs::canonicalize(artifact_path).map_err(|e| DriverError {
        source: Some(Box::new(e)),
        ..DriverError::new(
            DriverErrorCode::InvalidArtifact,
            format!(
                "app bundle '{}' could not be resolved",
                artifact_path.display()
            ),
        )
    })?;
    if !canonical.is_dir() {
        return Err(DriverError::new(
            DriverErrorCode::InvalidArtifact,
            "app bundle path is not a directory",
        ));
    }
    // Verify no internal symlinks escape the canonical .app bundle root.
    verify_bundle_containment(&canonical)?;

    Ok(canonical)
}

fn verify_bundle_containment(root: &Path) -> DriverResult<()> {
    let mut stack = vec![root.to_path_buf()];
    let mut budget = MAX_BUNDLE_SCAN_ENTRIES;
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| DriverError {
            source: Some(Box::new(e)),
            ..DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "could not read app bundle",
            )
        })?;
        for entry in entries {
            budget = budget.checked_sub(1).ok_or_else(|| {
                DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "app bundle exceeds maximum entry scan limit",
                )
            })?;
            let entry = entry.map_err(|e| DriverError {
                source: Some(Box::new(e)),
                ..DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "could not stat bundle entry",
                )
            })?;
            let path = entry.path();
            let ft = entry.file_type().map_err(|e| DriverError {
                source: Some(Box::new(e)),
                ..DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "could not inspect bundle entry type",
                )
            })?;
            if ft.is_symlink() {
                let target = fs::canonicalize(&path).map_err(|_| {
                    DriverError::new(
                        DriverErrorCode::InvalidArtifact,
                        "dangling or cyclic symlink inside .app bundle",
                    )
                })?;
                if !target.starts_with(root) {
                    return Err(DriverError::new(
                        DriverErrorCode::InvalidArtifact,
                        format!("symlink '{}' escapes .app bundle root", path.display()),
                    ));
                }
            } else if ft.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

type PlistDefaults = BTreeMap<String, serde_json::Value>;

fn read_preferences_plist(
    root: &File,
    bundle_id: &str,
    runner: &dyn ToolRunner,
    deadline: Instant,
) -> DriverResult<Option<PlistDefaults>> {
    let prefs_dir = match cow::descend(root, Path::new("Library/Preferences")) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(DriverError {
                source: Some(Box::new(e)),
                ..DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "unsafe Library/Preferences path in container",
                )
            });
        }
    };
    let target_name = format!("{bundle_id}.plist");
    let mut matched = Vec::new();
    for child in cow::names(&prefs_dir).map_err(|e| DriverError {
        source: Some(Box::new(e)),
        ..DriverError::new(
            DriverErrorCode::ContainerViolation,
            "could not list Library/Preferences",
        )
    })? {
        if let Some(s) = child.to_str()
            && s.eq_ignore_ascii_case(&target_name)
        {
            matched.push(child);
        }
    }
    if matched.len() > 1 {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            format!("case-colliding preferences plist files for '{bundle_id}'"),
        ));
    }
    let Some(plist_name) = matched.pop() else {
        return Ok(None);
    };
    let kind = cow::kind(&prefs_dir, &plist_name).map_err(|e| DriverError {
        source: Some(Box::new(e)),
        ..DriverError::new(
            DriverErrorCode::ContainerViolation,
            "could not inspect preferences plist",
        )
    })?;
    if kind != FileType::RegularFile {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "preferences plist is not a regular file",
        ));
    }
    let bytes = read_bounded_regular(&prefs_dir, &plist_name, super::MAX_SIMSTATE_JSON_BYTES)?;
    // Keep the original plist bytes in the staged container. The manifest must
    // contain the whole dictionary or capture fails, never a partial prefix.
    let json = convert_plist(runner, bytes, "json", deadline)?;
    serde_json::from_slice(&json).map(Some).map_err(|_| {
        DriverError::new(
            DriverErrorCode::ContainerViolation,
            "invalid preferences dictionary",
        )
    })
}

fn convert_plist(
    runner: &dyn ToolRunner,
    bytes: Vec<u8>,
    format: &str,
    deadline: Instant,
) -> DriverResult<Vec<u8>> {
    let limit = super::MAX_SIMSTATE_JSON_BYTES as usize;
    let output = runner.run(&CommandSpec {
        program: "/usr/bin/plutil".into(),
        args: ["-convert", format, "-o", "-", "-"]
            .map(String::from)
            .into(),
        env_overrides: BTreeMap::new(),
        stdin: Some(bytes),
        max_stdin_bytes: limit,
        timeout: remaining(deadline)?,
        max_stdout_bytes: limit,
        max_stderr_bytes: MAX_SHORT_OUTPUT_BYTES,
    })?;
    if output.status_code != Some(0)
        || output.stdout_truncated
        || output.stdout.is_empty()
        || output.stdout.len() > limit
    {
        return Err(DriverError::new(
            DriverErrorCode::InvalidArtifact,
            "preferences plist conversion failed or exceeded size limit",
        ));
    }
    Ok(output.stdout)
}

// Each exchange is atomic. The write-ahead record makes the group recoverable
// across a crash, including a second crash during rollback. Keep the decision
// outside the app's writable tree. The exclusive directory lock spans recovery
// and use of the live roots.
struct Container {
    root: File,
    journal: File,
    record: String,
}

const ROOTS: [(&str, &str); 3] = [
    ("Documents", "Documents"),
    ("Application Support", "Library/Application Support"),
    ("Preferences", "Library/Preferences"),
];

#[derive(Clone, Copy, Default, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwapSlot {
    original: Option<u64>,
    replacement: u64,
}

#[derive(serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwapRecord {
    nonce: u64,
    phase: SwapPhase,
}

#[derive(serde::Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SwapPhase {
    Creating,
    // No live changes outstanding. Only this staging inode may be removed.
    Cleanup { inode: u64 },
    Pending { inode: u64, slots: [SwapSlot; 3] },
}

impl SwapRecord {
    fn stage_name(&self) -> String {
        format!(".simbox-restore-{:016x}", self.nonce)
    }
}

fn directory_inode(parent: &File, name: &str) -> DriverResult<Option<u64>> {
    match cow::subdir(parent, name.as_ref()) {
        Ok(dir) => {
            let meta = dir.metadata()?;
            if meta.dev() != parent.metadata()?.dev() {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "cross-device restore root",
                ));
            }
            Ok(Some(meta.ino()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(DriverError {
            source: Some(Box::new(e)),
            ..DriverError::new(
                DriverErrorCode::ContainerViolation,
                format!("unsafe restore root '{name}'"),
            )
        }),
    }
}

fn move_root(from: &File, source: &str, to: &File, target: &str, exchange: bool) -> io::Result<()> {
    let flags = if exchange {
        rfs::RenameFlags::EXCHANGE
    } else {
        rfs::RenameFlags::NOREPLACE
    };
    rfs::renameat_with(from, source, to, target, flags)?;
    from.sync_all()?;
    to.sync_all()
}

// Stay relative to the pinned parent even if a path component is replaced.
// Refuse mounts and excessive nesting instead of traversing an unbounded tree.
const CLEANUP_DEPTH: u8 = 128;

#[derive(Clone, Copy)]
enum CleanupMode {
    Check,
    Remove,
}

fn walk_stage(
    parent: &File,
    name: &OsStr,
    inode: u64,
    depth: u8,
    mode: CleanupMode,
) -> io::Result<()> {
    let dir = cow::subdir(parent, name)?;
    let meta = dir.metadata()?;
    if depth == 0 || meta.ino() != inode || meta.dev() != parent.metadata()?.dev() {
        return Err(io::Error::other("unsafe restore cleanup directory"));
    }
    for child in cow::names(&dir)? {
        let stat = rfs::statat(&dir, &child, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            walk_stage(&dir, &child, stat.st_ino, depth - 1, mode)?;
        } else if matches!(mode, CleanupMode::Remove) {
            rfs::unlinkat(&dir, &child, AtFlags::empty())?;
        }
    }
    cow::ensure_owned(parent, name, &dir)?;
    if matches!(mode, CleanupMode::Remove) {
        rfs::unlinkat(parent, name, AtFlags::REMOVEDIR)?;
    }
    Ok(())
}

impl Container {
    fn persist(&self, record: &SwapRecord) -> DriverResult<()> {
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        publish_at(&self.journal, self.record.as_ref(), &bytes)
    }

    fn recover(&self) -> DriverResult<()> {
        match cow::kind(&self.journal, self.record.as_ref()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            result => {
                result?;
            }
        }
        // Retry a possibly interrupted commit fsync before discarding any backup.
        self.journal.sync_all()?;
        let bytes = read_bounded_regular(&self.journal, self.record.as_ref(), 4096)?;
        let mut record: SwapRecord = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let name = record.stage_name();
        if let SwapPhase::Pending { inode, slots } = record.phase {
            let stage = cow::subdir(&self.root, name.as_ref())?;
            if stage.metadata()?.ino() != inode {
                return Err(DriverError::new(
                    DriverErrorCode::UnconfirmedEffect,
                    "restore staging directory was replaced",
                ));
            }
            let library = cow::subdir(&self.root, "Library".as_ref())?;
            for (i, slot) in slots.iter().enumerate().rev() {
                let parent = if i == 0 { &self.root } else { &library };
                let leaf = ROOTS[i].0;
                let backup = format!("slot{i}");
                let live = directory_inode(parent, leaf)?;
                let staged = directory_inode(&stage, &backup)?;
                if live == slot.original && staged == Some(slot.replacement) {
                    continue;
                }
                if live != Some(slot.replacement) || staged != slot.original {
                    return Err(DriverError::new(
                        DriverErrorCode::UnconfirmedEffect,
                        format!("restore identities changed, preserving {name} for reconciliation"),
                    ));
                }
                move_root(parent, leaf, &stage, &backup, slot.original.is_some())?;
            }
            // Also sync roots already rolled back by a prior interrupted attempt.
            stage.sync_all()?;
            library.sync_all()?;
            self.root.sync_all()?;
            record.phase = SwapPhase::Cleanup { inode };
            self.persist(&record)?;
        }
        if directory_inode(&self.root, &name)?.is_some() {
            match record.phase {
                SwapPhase::Creating => {
                    // Nothing can have been staged before the inode was recorded.
                    rfs::unlinkat(&self.root, name.as_str(), AtFlags::REMOVEDIR)
                        .map_err(io::Error::from)?;
                }
                SwapPhase::Cleanup { inode } => walk_stage(
                    &self.root,
                    name.as_ref(),
                    inode,
                    CLEANUP_DEPTH,
                    CleanupMode::Remove,
                )?,
                SwapPhase::Pending { .. } => {
                    return Err(DriverError::new(
                        DriverErrorCode::UnconfirmedEffect,
                        "unresolved container restore",
                    ));
                }
            }
        }
        self.root.sync_all()?;
        rfs::unlinkat(&self.journal, self.record.as_str(), AtFlags::empty())
            .map_err(io::Error::from)?;
        self.journal.sync_all()?;
        Ok(())
    }

    fn replace_roots(
        &self,
        decoded_dir: &Path,
        extra_plist: Option<(&Path, &[u8])>,
        mode: CopyMode,
    ) -> DriverResult<CopyStats> {
        let decoded = cow::directory(decoded_dir, false)?;
        let library = match cow::subdir(&self.root, "Library".as_ref()) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let dir = cow::mkdir(&self.root, "Library".as_ref())?;
                self.root.sync_all()?;
                dir
            }
            Err(_) => {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "unsafe Library root",
                ));
            }
        };
        // A displaced root becomes a child of the stage. Reserve one level
        // for that stage and pin the checked inodes through the exchanges.
        let mut originals = [None; 3];
        for (i, &(leaf, _)) in ROOTS.iter().enumerate() {
            let parent = if i == 0 { &self.root } else { &library };
            originals[i] = directory_inode(parent, leaf)?;
            if let Some(inode) = originals[i] {
                walk_stage(
                    parent,
                    leaf.as_ref(),
                    inode,
                    CLEANUP_DEPTH - 1,
                    CleanupMode::Check,
                )
                .map_err(|e| DriverError {
                    source: Some(Box::new(e)),
                    ..DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "displaced restore root cannot be cleaned safely",
                    )
                })?;
            }
        }
        let mut record = SwapRecord {
            nonce: rand::random(),
            phase: SwapPhase::Creating,
        };
        let name = record.stage_name();
        if directory_inode(&self.root, &name)?.is_some() {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "restore staging name collision",
            ));
        }
        self.persist(&record)?;
        let result = (|| -> DriverResult<CopyStats> {
            let stage = cow::mkdir(&self.root, name.as_ref())?;
            let inode = stage.metadata()?.ino();
            record.phase = SwapPhase::Cleanup { inode };
            self.persist(&record)?;
            let mut stats = CopyStats::default();
            let mut slots = [SwapSlot::default(); 3];
            for (i, &(leaf, relative)) in ROOTS.iter().enumerate() {
                let dest = cow::mkdir(&stage, format!("slot{i}").as_ref())?;
                slots[i] = SwapSlot {
                    original: originals[i],
                    replacement: dest.metadata()?.ino(),
                };
                match cow::descend(&decoded, Path::new(relative)) {
                    Ok(src) => copy_tree_cow(&src, &dest, mode, &mut stats)?,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                if leaf == "Preferences"
                    && let Some((path, bytes)) = extra_plist
                    && let Some(file_name) = path.file_name()
                {
                    let mut file = cow::create_file(&dest, file_name)?;
                    file.write_all(bytes)?;
                    file.sync_all()?;
                }
                dest.sync_all()?;
            }
            stage.sync_all()?;
            self.root.sync_all()?;
            record.phase = SwapPhase::Pending { inode, slots };
            self.persist(&record)?;
            for (i, slot) in slots.iter().enumerate() {
                let parent = if i == 0 { &self.root } else { &library };
                let leaf = ROOTS[i].0;
                let staged = format!("slot{i}");
                cow::ensure_owned(&self.root, "Library".as_ref(), &library)?;
                cow::ensure_owned(&self.root, name.as_ref(), &stage)?;
                if directory_inode(parent, leaf)? != slot.original
                    || directory_inode(&stage, &staged)? != Some(slot.replacement)
                {
                    return Err(DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        "restore root replaced during staging",
                    ));
                }
                move_root(&stage, &staged, parent, leaf, slot.original.is_some())?;
            }
            record.phase = SwapPhase::Cleanup { inode };
            self.persist(&record).map_err(unconfirmed)?;
            Ok(stats)
        })();
        // A pending record rolls back. A committed one only needs cleanup.
        self.recover().map_err(unconfirmed)?;
        result
    }
}

fn copy_tree_cow(
    src_dir: &File,
    dst_dir: &File,
    mode: CopyMode,
    stats: &mut CopyStats,
) -> DriverResult<()> {
    for name in cow::names(src_dir)? {
        match cow::kind(src_dir, &name)? {
            FileType::Directory => {
                let sub_src = cow::subdir(src_dir, &name)?;
                let sub_dst = cow::mkdir(dst_dir, &name)?;
                copy_tree_cow(&sub_src, &sub_dst, mode, stats)?;
                sub_dst.sync_all()?;
            }
            FileType::RegularFile => {
                let src_file = cow::regular(src_dir, &name)?;
                let (out_file, method) = cow::clone_into(&src_file, dst_dir, &name, mode)?;
                cow::set_mode(&out_file, 0o600)?;
                stats.record(method);
            }
            _ => {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "unexpected symlink or special file during container restore",
                ));
            }
        }
    }
    Ok(())
}

fn read_bounded_regular(dir: &File, name: &OsStr, max_bytes: u64) -> DriverResult<Vec<u8>> {
    let file = cow::regular(dir, name).map_err(|e| DriverError {
        source: Some(Box::new(e)),
        ..DriverError::new(
            DriverErrorCode::InvalidArtifact,
            "expected a regular non-symlink file",
        )
    })?;
    let len = file.metadata()?.len();
    if len > max_bytes {
        return Err(DriverError::new(
            DriverErrorCode::InvalidArtifact,
            format!("file exceeds maximum allowed size ({len} > {max_bytes} bytes)"),
        ));
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(DriverError::new(
            DriverErrorCode::InvalidArtifact,
            "file grew beyond maximum allowed size while reading",
        ));
    }
    Ok(buf)
}

fn invalid_pixels() -> DriverError {
    DriverError::new(
        DriverErrorCode::InvalidArtifact,
        "invalid or oversized PNG scanline data",
    )
}

// (bytes per scanline including filter byte, scanline count) for each nonempty pass.
fn png_passes(
    width: u32,
    height: u32,
    depth: u8,
    color: u8,
    interlace: u8,
) -> DriverResult<Vec<(usize, usize)>> {
    const ADAM7: [(u32, u32, u32, u32); 7] = [
        (0, 0, 8, 8),
        (4, 0, 8, 8),
        (0, 4, 4, 8),
        (2, 0, 4, 4),
        (0, 2, 2, 4),
        (1, 0, 2, 2),
        (0, 1, 1, 2),
    ];
    let channels = match color {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return Err(invalid_pixels()),
    };
    let layout = if interlace == 1 {
        &ADAM7[..]
    } else {
        &[(0, 0, 1, 1)]
    };
    let mut passes = Vec::new();
    let mut budget = 128 * 1024 * 1024_u64;
    for &(x, y, dx, dy) in layout {
        let columns = width.saturating_sub(x).div_ceil(dx);
        let rows = height.saturating_sub(y).div_ceil(dy);
        if columns == 0 || rows == 0 {
            continue;
        }
        let stride = 1 + (u64::from(columns) * u64::from(depth) * channels).div_ceil(8);
        let size = stride
            .checked_mul(u64::from(rows))
            .ok_or_else(invalid_pixels)?;
        budget = budget.checked_sub(size).ok_or_else(invalid_pixels)?;
        passes.push((stride as usize, rows as usize));
    }
    Ok(passes)
}

// Use the low-level decoder to distinguish a verified zlib stream end from
// merely running out of input. Never allocate a full decoded screenshot.
fn validate_scanlines(compressed: &[u8], passes: &[(usize, usize)]) -> DriverResult<()> {
    let mut strides = passes
        .iter()
        .flat_map(|&(stride, rows)| std::iter::repeat_n(stride, rows));
    let mut next_filter = 0;
    let mut decoder = flate2::Decompress::new(true);
    let mut buffer = [0; 16 * 1024];
    loop {
        let input = decoder.total_in() as usize;
        let start = decoder.total_out() as usize;
        let status = decoder
            .decompress(
                &compressed[input..],
                &mut buffer,
                flate2::FlushDecompress::None,
            )
            .map_err(|_| invalid_pixels())?;
        let end = decoder.total_out() as usize;
        while next_filter < end {
            if buffer[next_filter - start] > 4 {
                return Err(invalid_pixels());
            }
            next_filter += strides.next().ok_or_else(invalid_pixels)?;
        }
        if status == flate2::Status::StreamEnd {
            if decoder.total_in() as usize != compressed.len()
                || end != next_filter
                || strides.next().is_some()
            {
                return Err(invalid_pixels());
            }
            return Ok(());
        }
        if start == end && decoder.total_in() as usize == input {
            return Err(invalid_pixels());
        }
    }
}

/// Validate chunk framing, CRCs and the complete filtered pixel stream before publication.
fn validate_png_rfc2083(data: &[u8]) -> DriverResult<()> {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if data.len() < 8 + 12 + 13 + 12 || &data[..8] != SIG {
        return Err(DriverError::new(
            DriverErrorCode::InvalidArtifact,
            "screenshot is not a valid PNG (bad signature or truncated)",
        ));
    }
    let mut pos = 8usize;
    let mut passes = Vec::new();
    let mut compressed = Vec::new();
    let mut header = None;
    let mut seen_plte = false;
    let mut seen_idat = false;
    let mut idat_finished = false;
    let mut seen_iend = false;

    while pos < data.len() {
        if pos + 12 > data.len() {
            return Err(DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "truncated PNG chunk header",
            ));
        }
        let len =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let chunk_type = &data[pos + 4..pos + 8];
        if !chunk_type.iter().all(u8::is_ascii_alphabetic) {
            return Err(DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "PNG contains non-ASCII chunk type",
            ));
        }
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(len) else {
            return Err(DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "PNG chunk length overflow",
            ));
        };
        let Some(crc_end) = data_end.checked_add(4) else {
            return Err(DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "PNG chunk CRC offset overflow",
            ));
        };
        if crc_end > data.len() {
            return Err(DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "truncated PNG chunk payload",
            ));
        }
        let mut crc = flate2::Crc::new();
        crc.update(&data[pos + 4..data_end]);
        if data[data_end..crc_end] != crc.sum().to_be_bytes() {
            return Err(DriverError::new(
                DriverErrorCode::InvalidArtifact,
                "PNG chunk CRC mismatch",
            ));
        }
        let payload = &data[data_start..data_end];

        if header.is_none() {
            if chunk_type != b"IHDR" || len != 13 {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "PNG must begin with 13-byte IHDR chunk",
                ));
            }
            let width = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let height = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let bit_depth = payload[8];
            let color_type = payload[9];
            let compression = payload[10];
            let filter = payload[11];
            let interlace = payload[12];
            let valid_depth = match color_type {
                0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
                2 | 4 | 6 => matches!(bit_depth, 8 | 16),
                3 => matches!(bit_depth, 1 | 2 | 4 | 8),
                _ => false,
            };
            if width == 0
                || height == 0
                || !valid_depth
                || compression != 0
                || filter != 0
                || interlace > 1
            {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "PNG IHDR contains invalid image parameters",
                ));
            }
            passes = png_passes(width, height, bit_depth, color_type, interlace)?;
            header = Some((color_type, bit_depth));
        } else if chunk_type == b"PLTE" {
            if seen_plte
                || seen_idat
                || matches!(header, Some((0 | 4, _)))
                || len == 0
                || !len.is_multiple_of(3)
                || len > 768
                || matches!(header, Some((3, depth)) if len > 3 * (1usize << depth))
            {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "invalid or misplaced PNG palette",
                ));
            }
            seen_plte = true;
        } else if chunk_type == b"IDAT" {
            if matches!(header, Some((3, _))) && !seen_plte {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "indexed PNG requires a palette before IDAT",
                ));
            }
            if idat_finished {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "PNG IDAT chunks must be consecutive",
                ));
            }
            compressed.extend_from_slice(payload);
            seen_idat = true;
        } else if chunk_type == b"IEND" {
            if len != 0 || crc_end != data.len() {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "PNG IEND chunk must be empty and terminate the file",
                ));
            }
            seen_iend = true;
        } else {
            if seen_idat {
                idat_finished = true;
            }
            // Reject unknown critical chunks (uppercase first byte / bit 5 clear).
            let is_critical = (chunk_type[0] & 0x20) == 0;
            if is_critical {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "PNG contains unknown critical chunk",
                ));
            }
        }
        pos = crc_end;
    }

    if header.is_none() || !seen_idat || !seen_iend {
        return Err(DriverError::new(
            DriverErrorCode::InvalidArtifact,
            "PNG missing required IHDR, IDAT, or IEND chunk",
        ));
    }
    validate_scanlines(&compressed, &passes)
}

fn publish_atomic_file(parent: &Path, name: &OsStr, bytes: &[u8]) -> DriverResult<()> {
    let dir = cow::directory(parent, true)?;
    publish_at(&dir, name, bytes)
}

fn publish_at(dir: &File, name: &OsStr, bytes: &[u8]) -> DriverResult<()> {
    let tmp_name = format!(".simbox-{:032x}.tmp", rand::random::<u128>());
    let mut file = cow::create_file(dir, OsStr::new(&tmp_name))?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.sync_all()?;
        rfs::renameat(dir, OsStr::new(&tmp_name), dir, name)?;
        dir.sync_all()
    })();
    if let Err(err) = write_res {
        let _ = rfs::unlinkat(dir, OsStr::new(&tmp_name), AtFlags::empty());
        return Err(err.into());
    }
    Ok(())
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

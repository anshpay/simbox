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
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustix::fs::{self as rfs, AtFlags, FileType};
use simbox_kernel::{
    MonotonicGen, SafeSegment, Sha256Digest,
    lease::{Evidence, Observation},
    provenance::{BackendKind, StepKind},
};

use crate::{WorldStore, cow};

use super::{
    BootOutcome, BootRequest, CapabilityReport, CaptureOutcome, CaptureRequest, CommandOutput,
    CommandSpec, ConsistencyBoundary, CopyMode, CopyStats, DarwinHardwareCheck, DefaultToolRunner,
    DeviceIdentity, DeviceRecord, DeviceSelector, DriverCaptureManifest, DriverError,
    DriverErrorCode, DriverReadiness, DriverResult, LifecycleTransition, PermissionsReport,
    RestoreOutcome, RestoreRequest, TeardownMode, TeardownOutcome, TeardownRequest, ToolRunner,
    WorldDriver, restore_container, stage_container,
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
    owned_disposables: Mutex<BTreeSet<String>>,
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
            owned_disposables: Mutex::new(BTreeSet::new()),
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

    /// Clone an existing simulator into a new Simbox-owned disposable simulator via
    /// `xcrun simctl clone` (APFS CoW) and record its canonical UDID for identity-safe cleanup.
    pub fn clone_simulator(
        &self,
        selector: &DeviceSelector,
        disposable_name: &SafeSegment,
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity> {
        let deadline = start_deadline(timeout)?;
        let xcrun = self.require_ready_xcrun(deadline)?;
        let resolved = self.resolve_device(&xcrun, selector, deadline)?;
        let argv = vec![
            "simctl".to_owned(),
            "clone".to_owned(),
            resolved.udid,
            disposable_name.as_str().to_owned(),
        ];
        let output = self.run_cmd(&xcrun, argv, deadline, MAX_SHORT_OUTPUT_BYTES)?;
        require_success(&output, "simctl clone", true)?;
        let cloned_udid = String::from_utf8(output.stdout)
            .map_err(|_| DriverError {
                ownership_unconfirmed: true,
                ..DriverError::new(
                    DriverErrorCode::CommandFailed,
                    "simctl clone output was not valid UTF-8",
                )
            })?
            .trim()
            .to_owned();
        if !is_canonical_uuid(&cloned_udid) {
            return Err(DriverError {
                ownership_unconfirmed: true,
                ..DriverError::new(
                    DriverErrorCode::CommandFailed,
                    format!("simctl clone returned invalid UDID '{cloned_udid}'"),
                )
            });
        }
        self.owned_disposables
            .lock()
            .map_err(|_| DriverError {
                ownership_unconfirmed: true,
                ..DriverError::new(
                    DriverErrorCode::UnconfirmedEffect,
                    "could not register cloned simulator",
                )
            })?
            .insert(cloned_udid.to_ascii_uppercase());
        Ok(DeviceIdentity::CoreSimulator {
            device_name: disposable_name.clone(),
            udid: cloned_udid,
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
        if output.stdout_truncated {
            return Err(DriverError::new(
                DriverErrorCode::CommandFailed,
                "simctl list devices --json output exceeded size limit",
            ));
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
        let raw = String::from_utf8(output.stdout).map_err(|_| {
            DriverError::new(
                DriverErrorCode::ContainerViolation,
                "simctl get_app_container returned non-UTF-8 path",
            )
        })?;
        normalize_container_path(raw.trim_end_matches(['\r', '\n']))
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

impl WorldDriver for MacNativeDriver {
    fn backend(&self) -> BackendKind {
        BackendKind::MacNative
    }

    fn node_id(&self) -> &SafeSegment {
        &self.id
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

        let quiesce_deadline = deadline.min(Instant::now() + req.quiesce_timeout);
        self.terminate_udid(&xcrun, &resolved.udid, &req.bundle_id, quiesce_deadline)?;

        let container_path =
            self.get_app_container(&xcrun, &resolved.udid, &req.bundle_id, deadline)?;
        let (defaults, mut warnings) = read_preferences_plist(&container_path, &req.bundle_id)?;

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
                Some((plist_rel, serialize_xml_plist(defaults)?))
            }
        } else {
            None
        };

        let resolved = self.resolve_device(&xcrun, &req.selector, deadline)?;
        let quiesce_deadline = deadline.min(Instant::now() + req.quiesce_timeout);
        self.terminate_udid(&xcrun, &resolved.udid, &req.bundle_id, quiesce_deadline)?;

        let container_path =
            self.get_app_container(&xcrun, &resolved.udid, &req.bundle_id, deadline)?;

        let swap_stats = swap_container_roots(
            &decoded_dir,
            &container_path,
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
                        permissions.failed.insert(service.clone(), err.message);
                    }
                }
            }
            if req.strict_permissions && !permissions.failed.is_empty() {
                return Err(DriverError {
                    ownership_unconfirmed: true,
                    hint: Some(
                        "One or more simctl privacy updates failed after container restore.".into(),
                    ),
                    ..DriverError::new(
                        DriverErrorCode::CommandFailed,
                        format!(
                            "strict_permissions enabled and {} TCC service(s) failed",
                            permissions.failed.len()
                        ),
                    )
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

        let resolved = self.resolve_device(&xcrun, &req.selector, deadline)?;
        let identity = resolved.identity(&req.selector);

        if req.mode == TeardownMode::DestroyDisposable
            && !self
                .owned_disposables
                .lock()
                .is_ok_and(|owned| owned.contains(&resolved.udid.to_ascii_uppercase()))
        {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "refusing to destroy a simulator without registered clone ownership",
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

        match req.mode {
            TeardownMode::Stop => {
                let post_devices =
                    self.list_sim_devices(&xcrun, deadline)
                        .map_err(|e| DriverError {
                            ownership_unconfirmed: true,
                            ..e
                        })?;
                let still_running = post_devices
                    .iter()
                    .find(|d| d.udid.eq_ignore_ascii_case(&resolved.udid))
                    .is_some_and(|d| !d.state.eq_ignore_ascii_case("Shutdown"));
                if still_running {
                    return Ok(TeardownOutcome {
                        transition: LifecycleTransition::Noop,
                        identity: Some(identity),
                        observation: Observation::RunningAndUnfrozen,
                        ownership_unconfirmed: true,
                        warnings: vec![format!(
                            "simulator {} did not reach Shutdown state after simctl shutdown",
                            resolved.udid
                        )],
                    });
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
            TeardownMode::DestroyDisposable => {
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

                let post_devices =
                    self.list_sim_devices(&xcrun, deadline)
                        .map_err(|e| DriverError {
                            ownership_unconfirmed: true,
                            ..e
                        })?;
                let still_present = post_devices
                    .iter()
                    .any(|d| d.udid.eq_ignore_ascii_case(&resolved.udid));
                if still_present {
                    return Err(DriverError {
                        ownership_unconfirmed: true,
                        ..DriverError::new(
                            DriverErrorCode::UnconfirmedEffect,
                            format!(
                                "simulator {} still present in simctl inventory after delete",
                                resolved.udid
                            ),
                        )
                    });
                }
                if let Ok(mut owned) = self.owned_disposables.lock() {
                    owned.remove(&resolved.udid.to_ascii_uppercase());
                }
                Ok(TeardownOutcome {
                    transition: LifecycleTransition::Deleted,
                    identity: Some(identity),
                    observation: Observation::AllEffectsCleared,
                    ownership_unconfirmed: false,
                    warnings: vec![],
                })
            }
            TeardownMode::Freeze => unreachable!("Freeze rejected above"),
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
        let devices = self.list_sim_devices(&xcrun, deadline)?;

        let observation = match &selector.expected_identity {
            Some(DeviceIdentity::CoreSimulator { device_name, udid }) => {
                if device_name != &selector.name || !is_canonical_uuid(udid) {
                    return Err(DriverError::new(
                        DriverErrorCode::IdentityMismatch,
                        "selector expected_identity does not match selector name or canonical UDID",
                    ));
                }
                match devices.iter().find(|d| d.udid.eq_ignore_ascii_case(udid)) {
                    None => Observation::AllEffectsCleared,
                    Some(dev) => state_to_observation(&dev.state),
                }
            }
            Some(_) => {
                return Err(DriverError::new(
                    DriverErrorCode::IdentityMismatch,
                    "non-CoreSimulator expected_identity passed to mac-native driver",
                ));
            }
            None => {
                let matches: Vec<&SimDevice> = devices
                    .iter()
                    .filter(|d| matches_selector_name(&d.name, selector.name.as_str()))
                    .collect();
                match matches.as_slice() {
                    [] => Observation::AllEffectsCleared,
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

fn parse_simctl_devices(stdout: &[u8]) -> DriverResult<Vec<SimDevice>> {
    let value: serde_json::Value = serde_json::from_slice(stdout).map_err(|_| {
        DriverError::new(
            DriverErrorCode::CommandFailed,
            "failed to parse simctl list devices --json",
        )
    })?;
    let devices_map = value
        .get("devices")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::CommandFailed,
                "simctl list devices --json missing 'devices' map",
            )
        })?;
    let mut out = Vec::new();
    for (runtime, entries) in devices_map {
        let Some(arr) = entries.as_array() else {
            continue;
        };
        for item in arr {
            let Some(udid) = item.get("udid").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if !is_canonical_uuid(udid) {
                continue;
            }
            let name = item
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let state = item
                .get("state")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Unknown")
                .to_owned();
            let is_available = item
                .get("isAvailable")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            out.push(SimDevice {
                udid: udid.to_owned(),
                name,
                state,
                runtime: Some(runtime.clone()),
                is_available,
            });
        }
    }
    Ok(out)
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
            if !matches_selector_name(&found.name, selector.name.as_str()) {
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
        if devices
            .iter()
            .any(|d| matches_selector_name(&d.name, selector.name.as_str()))
        {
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
        .filter(|d| d.is_available && matches_selector_name(&d.name, selector.name.as_str()))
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

fn matches_selector_name(live_name: &str, selector_name: &str) -> bool {
    if live_name == selector_name {
        return true;
    }
    let sanitized: String = live_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    sanitized.trim_matches(|c| c == '-' || c == '.') == selector_name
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
    Ok(Instant::now() + timeout)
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
    container_path: &Path,
    bundle_id: &str,
) -> DriverResult<(Option<PlistDefaults>, Vec<String>)> {
    let root = cow::directory(container_path, false).map_err(|e| DriverError {
        source: Some(Box::new(e)),
        ..DriverError::new(
            DriverErrorCode::ContainerViolation,
            "unsafe or inaccessible app container root",
        )
    })?;
    let prefs_dir = match cow::descend(&root, Path::new("Library/Preferences")) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((None, vec![])),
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
        return Ok((None, vec![]));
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
    if bytes.starts_with(b"bplist00") {
        return Ok((
            None,
            vec![
                "binary plist preserved verbatim in snapshot; XML defaults extraction skipped"
                    .into(),
            ],
        ));
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "preferences plist is neither valid binary plist nor UTF-8 XML",
        ));
    };
    let parsed = parse_simple_xml_plist_dict(text)?;
    Ok((Some(parsed), vec![]))
}

fn parse_simple_xml_plist_dict(xml: &str) -> DriverResult<BTreeMap<String, serde_json::Value>> {
    let mut map = BTreeMap::new();
    let Some(dict_start) = xml.find("<dict") else {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "XML preferences plist missing <dict> element",
        ));
    };
    let rest = &xml[dict_start..];
    if rest.starts_with("<dict/>") {
        return Ok(map);
    }
    let Some(body_start) = rest.find('>') else {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "malformed <dict> tag in XML preferences plist",
        ));
    };
    let body = &rest[body_start + 1..];
    let Some(dict_end) = body.rfind("</dict>") else {
        return Err(DriverError::new(
            DriverErrorCode::ContainerViolation,
            "unclosed <dict> in XML preferences plist",
        ));
    };
    let mut cursor = &body[..dict_end];
    while let Some(k_start) = cursor.find("<key>") {
        let after_k = &cursor[k_start + 5..];
        let Some(k_end) = after_k.find("</key>") else {
            return Err(DriverError::new(
                DriverErrorCode::ContainerViolation,
                "unclosed <key> in XML preferences plist",
            ));
        };
        let key = unescape_xml(&after_k[..k_end]);
        let val_str = after_k[k_end + 6..].trim_start();
        let (val, consumed) = if let Some(after) = val_str.strip_prefix("<string>") {
            let Some(end) = after.find("</string>") else {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "unclosed <string> in XML preferences plist",
                ));
            };
            (
                serde_json::Value::String(unescape_xml(&after[..end])),
                end + 9 + 8,
            )
        } else if val_str.starts_with("<true/>") {
            (serde_json::Value::Bool(true), 7)
        } else if val_str.starts_with("<false/>") {
            (serde_json::Value::Bool(false), 8)
        } else if let Some(after) = val_str.strip_prefix("<integer>") {
            let Some(end) = after.find("</integer>") else {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "unclosed <integer> in XML preferences plist",
                ));
            };
            let n = after[..end].trim().parse::<i64>().map_err(|_| {
                DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "invalid <integer> in XML preferences plist",
                )
            })?;
            (serde_json::Value::Number(n.into()), end + 10 + 9)
        } else {
            break;
        };
        map.insert(key, val);
        cursor = &val_str[consumed.min(val_str.len())..];
    }
    Ok(map)
}

fn serialize_xml_plist(defaults: &BTreeMap<String, serde_json::Value>) -> DriverResult<Vec<u8>> {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n",
    );
    for (k, v) in defaults {
        out.push_str(&format!("  <key>{}</key>\n", escape_xml(k)));
        match v {
            serde_json::Value::String(s) => {
                out.push_str(&format!("  <string>{}</string>\n", escape_xml(s)));
            }
            serde_json::Value::Bool(true) => out.push_str("  <true/>\n"),
            serde_json::Value::Bool(false) => out.push_str("  <false/>\n"),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    out.push_str(&format!("  <integer>{i}</integer>\n"));
                } else if let Some(f) = n.as_f64() {
                    out.push_str(&format!("  <real>{f}</real>\n"));
                } else {
                    return Err(DriverError::new(
                        DriverErrorCode::InvalidArtifact,
                        "unsupported numeric value in defaults plist",
                    ));
                }
            }
            _ => {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    format!("unsupported value type in defaults plist for key '{k}'"),
                ));
            }
        }
    }
    out.push_str("</dict>\n</plist>\n");
    Ok(out.into_bytes())
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Atomically swaps `Documents`, `Library/Application Support`, and `Library/Preferences`
/// inside `container_path` from `decoded_dir`, with full rollback on error.
/// Never leaves a partial swap; preserves backups if rollback itself fails.
fn swap_container_roots(
    decoded_dir: &Path,
    container_path: &Path,
    extra_plist: Option<(&Path, &[u8])>,
    mode: CopyMode,
) -> DriverResult<CopyStats> {
    let container_root = cow::directory(container_path, false).map_err(|e| DriverError {
        source: Some(Box::new(e)),
        ..DriverError::new(
            DriverErrorCode::ContainerViolation,
            "unsafe or inaccessible live app container",
        )
    })?;
    let decoded_root = cow::directory(decoded_dir, false)?;

    // Ensure Library exists and is not a symlink.
    let library_dir = match cow::subdir(&container_root, OsStr::new("Library")) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let created = cow::mkdir(&container_root, OsStr::new("Library"))?;
            container_root.sync_all()?;
            created
        }
        Err(e) => {
            return Err(DriverError {
                source: Some(Box::new(e)),
                ..DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    "Library inside app container is unsafe or not a directory",
                )
            });
        }
    };

    // Pre-check that no existing live allowlisted root is a symlink or special file.
    let slot_specs: [(&File, &str, &str); 3] = [
        (&container_root, "Documents", "Documents"),
        (
            &library_dir,
            "Application Support",
            "Library/Application Support",
        ),
        (&library_dir, "Preferences", "Library/Preferences"),
    ];
    for &(parent_fd, leaf, rel_path) in &slot_specs {
        match cow::kind(parent_fd, OsStr::new(leaf)) {
            Ok(FileType::Directory) => {}
            Ok(_) => {
                return Err(DriverError::new(
                    DriverErrorCode::ContainerViolation,
                    format!("live container root '{rel_path}' is a symlink or non-directory"),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(DriverError {
                    source: Some(Box::new(e)),
                    ..DriverError::new(
                        DriverErrorCode::ContainerViolation,
                        format!("could not inspect live container root '{rel_path}'"),
                    )
                });
            }
        }
    }

    // Create private same-FS staging and backup directories inside the container.
    let nonce = format!("{:032x}", rand::random::<u128>());
    let stage_name = format!(".simbox-stage-{nonce}");
    let backup_name = format!(".simbox-bak-{nonce}");
    let stage_dir = cow::mkdir(&container_root, OsStr::new(&stage_name))?;
    let backup_dir = match cow::mkdir(&container_root, OsStr::new(&backup_name)) {
        Ok(d) => d,
        Err(e) => {
            let _ = fs::remove_dir_all(container_path.join(&stage_name));
            return Err(e.into());
        }
    };

    let mut copy_stats = CopyStats::default();
    let slot_names = ["slot0", "slot1", "slot2"];

    // Populate all 3 staged roots before touching any live root.
    let stage_result: DriverResult<()> = (|| {
        for (idx, &(_, _, rel_path)) in slot_specs.iter().enumerate() {
            let slot_dir = cow::mkdir(&stage_dir, OsStr::new(slot_names[idx]))?;
            match cow::descend(&decoded_root, Path::new(rel_path)) {
                Ok(src_dir) => {
                    copy_tree_cow(&src_dir, &slot_dir, mode, &mut copy_stats)?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            if let Some((plist_rel, plist_bytes)) = extra_plist
                && rel_path == "Library/Preferences"
                && let Some(file_name) = plist_rel.file_name()
            {
                let mut f = cow::create_file(&slot_dir, file_name)?;
                f.write_all(plist_bytes)?;
                f.sync_all()?;
            }
            slot_dir.sync_all()?;
        }
        stage_dir.sync_all()?;
        Ok(())
    })();

    if let Err(err) = stage_result {
        let _ = fs::remove_dir_all(container_path.join(&stage_name));
        let _ = fs::remove_dir_all(container_path.join(&backup_name));
        return Err(err);
    }

    // Transactionally swap each root with full rollback on error.
    let mut backed_up = [false; 3];
    let mut swapped = [false; 3];
    let swap_result: io::Result<()> = (|| {
        for (idx, &(parent_fd, leaf, _)) in slot_specs.iter().enumerate() {
            let slot_os = OsStr::new(slot_names[idx]);
            match cow::kind(parent_fd, OsStr::new(leaf)) {
                Ok(FileType::Directory) => {
                    rfs::renameat(parent_fd, leaf, &backup_dir, slot_os)?;
                    backed_up[idx] = true;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "live root changed to non-directory",
                    ));
                }
                Err(e) => return Err(e),
            }
            rfs::renameat(&stage_dir, slot_os, parent_fd, leaf)?;
            swapped[idx] = true;
        }
        library_dir.sync_all()?;
        container_root.sync_all()?;
        Ok(())
    })();

    if let Err(swap_err) = swap_result {
        let mut rollback_failed = false;
        for idx in (0..slot_specs.len()).rev() {
            let (parent_fd, leaf, _) = slot_specs[idx];
            let slot_os = OsStr::new(slot_names[idx]);
            if swapped[idx] && rfs::renameat(parent_fd, leaf, &stage_dir, slot_os).is_err() {
                rollback_failed = true;
            }
            if backed_up[idx] && rfs::renameat(&backup_dir, slot_os, parent_fd, leaf).is_err() {
                rollback_failed = true;
            }
        }
        let _ = library_dir.sync_all();
        let _ = container_root.sync_all();
        if rollback_failed {
            // Preserve backup directory on rollback failure per COMMON_ISSUES.md §5.
            return Err(DriverError {
                ownership_unconfirmed: true,
                hint: Some(format!(
                    "Backup preserved at {}; inspect and recover manually.",
                    container_path.join(&backup_name).display()
                )),
                ..DriverError::new(
                    DriverErrorCode::UnconfirmedEffect,
                    format!("container swap and rollback failed: {swap_err}"),
                )
            });
        }
        let _ = fs::remove_dir_all(container_path.join(&stage_name));
        let _ = fs::remove_dir_all(container_path.join(&backup_name));
        return Err(swap_err.into());
    }

    // Commit succeeded: remove backup and staging directories.
    let _ = fs::remove_dir_all(container_path.join(&backup_name));
    let _ = fs::remove_dir_all(container_path.join(&stage_name));
    let _ = container_root.sync_all();
    Ok(copy_stats)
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

/// Structural RFC 2083 PNG validator: checks 8-byte signature, valid IHDR,
/// valid ASCII chunk types, consecutive IDAT chunks, and zero-length IEND at exact EOF.
fn validate_png_rfc2083(data: &[u8]) -> DriverResult<()> {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if data.len() < 8 + 12 + 13 + 12 || &data[..8] != SIG {
        return Err(DriverError::new(
            DriverErrorCode::InvalidArtifact,
            "screenshot is not a valid PNG (bad signature or truncated)",
        ));
    }
    let mut pos = 8usize;
    let mut seen_ihdr = false;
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

        if !seen_ihdr {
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
            seen_ihdr = true;
        } else if chunk_type == b"IDAT" {
            if idat_finished {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "PNG IDAT chunks must be consecutive",
                ));
            }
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
            if is_critical && chunk_type != b"PLTE" {
                return Err(DriverError::new(
                    DriverErrorCode::InvalidArtifact,
                    "PNG contains unknown critical chunk",
                ));
            }
        }
        pos = crc_end;
    }

    if !seen_ihdr || !seen_idat || !seen_iend {
        return Err(DriverError::new(
            DriverErrorCode::InvalidArtifact,
            "PNG missing required IHDR, IDAT, or IEND chunk",
        ));
    }
    Ok(())
}

fn publish_atomic_file(parent: &Path, name: &OsStr, bytes: &[u8]) -> DriverResult<()> {
    let dir = cow::directory(parent, true)?;
    let tmp_name = format!(".simbox-{:032x}.tmp", rand::random::<u128>());
    let mut file = cow::create_file(&dir, OsStr::new(&tmp_name))?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.sync_all()?;
        rfs::renameat(&dir, OsStr::new(&tmp_name), &dir, name)?;
        dir.sync_all()
    })();
    if let Err(err) = write_res {
        let _ = rfs::unlinkat(&dir, OsStr::new(&tmp_name), AtFlags::empty());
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

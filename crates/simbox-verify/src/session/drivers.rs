//! Tier 1 is opt-in. Only explicit discovery and mobile requests create a registry.
use serde::Serialize;
pub use simbox_world::drivers::{
    BackendKind, CapabilityReport, DeviceIdentity, DriverError, DriverErrorCode, PlayOutcome,
    PolicyConfig, Sha256Digest, StepKind, mac_native::PartialRestore,
};
use simbox_world::{
    CopyMode, WorldStore,
    drivers::{
        CaptureOutcome, CaptureRequest, DeviceRecord, DriverRegistry, DriverResult,
        LeaseCoordinator, Motion, Platform, PlayRequest, RestoreOutcome, RestoreRequest, RunId,
        TeardownLeaseError, TeardownMode, TeardownOutcome, TeardownRequest,
    },
};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

const BUDGET: Duration = Duration::from_secs(30);

pub struct Drivers {
    registry: DriverRegistry,
    home: Option<PathBuf>,
    copy_mode: CopyMode,
}

pub enum Operation {
    Capture {
        bundle_id: String,
        epoch_ms: i64,
        device_snapshot_tag: Option<String>,
    },
    Restore {
        bundle_id: String,
        snapshot_digest: Sha256Digest,
        strict_permissions: bool,
    },
    Play(Motion),
    Teardown,
    Reconcile,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Capture(CaptureOutcome),
    Restore(RestoreOutcome),
    Play(PlayOutcome),
    Teardown(TeardownOutcome),
    Reconcile(DeviceIdentity),
}

#[derive(Debug, Serialize)]
pub struct DeviceResult {
    pub driver: CapabilityReport,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Debug, Serialize)]
pub struct Inventory {
    pub driver: CapabilityReport,
    pub devices: Vec<DeviceRecord>,
}

/// Both results survive a failed release, including a committed snapshot
/// handle or the original operation error and its source chain.
#[derive(Debug, thiserror::Error)]
#[error("lease release failed: {release}")]
pub struct ReleaseFailure {
    pub operation: DriverResult<Outcome>,
    #[source]
    pub release: DriverError,
}

fn finish(
    operation: DriverResult<Outcome>,
    release: impl FnOnce() -> DriverResult<()>,
) -> DriverResult<Outcome> {
    if operation
        .as_ref()
        .is_err_and(DriverError::requires_reconciliation)
    {
        return operation;
    }
    if let Err(release) = release() {
        let message = match &operation {
            Ok(_) => format!("device operation committed but lease release failed: {release}"),
            Err(error) => format!("{error}, lease release also failed: {release}"),
        };
        return Err(DriverError {
            code: release.code,
            message,
            hint: release.hint.clone(),
            ownership_unconfirmed: release.ownership_unconfirmed,
            source: Some(Box::new(ReleaseFailure { operation, release })),
        });
    }
    operation
}

fn remaining(deadline: Instant) -> DriverResult<Duration> {
    // A probe may translate a failed optional command into a degraded
    // capability. Never turn that into a fresh lease or a new mutation
    // after cancellation. Existing grants still go through finish().
    if simbox_world::cancellation::is_cancelled() {
        return Err(DriverError::new(
            DriverErrorCode::CommandFailed,
            "request cancelled before dispatch",
        ));
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or_else(|| DriverError::new(DriverErrorCode::Timeout, "driver deadline expired"))
}

fn pick(
    mut rows: Vec<DeviceRecord>,
    platform: Platform,
    wanted: Option<&str>,
) -> DriverResult<DeviceIdentity> {
    if platform == Platform::Ios {
        // Stopped ones are listed too, and a paused one is "frozen".
        rows.retain(|row| row.state == "running" || row.state == "frozen");
        // A watch or TV cannot play movement, so it does not compete with a phone, not even a paused one.
        let is_phone = |row: &DeviceRecord| {
            let os = row.runtime.as_deref();
            os.is_some_and(|os| os.starts_with("iOS "))
        };
        if wanted.is_none() && rows.iter().any(is_phone) {
            rows.retain(is_phone);
        }
    }
    let (kind, (rows, unnamed)): (_, (Vec<_>, Vec<_>)) = match platform {
        // One that is still starting, or whose console is locked, has no name to choose by.
        Platform::Android => (
            "Android emulator",
            rows.into_iter().partition(|row| !row.ownership_unconfirmed),
        ),
        Platform::Ios => (
            "Apple simulator",
            rows.into_iter().partition(|row| row.state == "running"),
        ),
    };
    let name = |row: &DeviceRecord| row.identity.selector().name;
    let mut matches = rows
        .iter()
        .filter(|row| wanted.is_none_or(|wanted| name(row).as_str() == wanted));
    let running = || {
        let names: Vec<_> = rows.iter().map(|row| name(row).to_string()).collect();
        format!(
            "Running: {}. Choose one with --device NAME.",
            names.join(", ")
        )
    };
    let Some(row) = matches.next() else {
        let paused = unnamed.iter().find(|row| {
            row.state == "frozen" && wanted.is_none_or(|wanted| name(row).as_str() == wanted)
        });
        if let Some(row) = paused {
            let mut error = DriverError::new(
                DriverErrorCode::DeviceNotFound,
                format!("{} is paused", name(row)),
            );
            error.hint = Some("Resume it where it was paused and try again.".into());
            return Err(error);
        }
        unnamed
            .iter()
            .try_for_each(DeviceRecord::check_console_access)?;
        let mut error = DriverError::new(
            DriverErrorCode::DeviceNotFound,
            wanted.map_or(format!("no {kind} is running"), |wanted| {
                format!("no running {kind} is named {wanted}")
            }),
        );
        error.hint = Some(if !rows.is_empty() {
            running()
        } else if unnamed.is_empty() || platform == Platform::Ios {
            format!("Start an {kind} and try again.")
        } else {
            "An emulator is starting or not responding. Wait for it and try again.".into()
        });
        return Err(error);
    };
    // Another emulator that has no name yet could be the one that was meant.
    let unclear = platform == Platform::Android && wanted.is_none() && !unnamed.is_empty();
    if matches.next().is_some() || unclear {
        let mut error = DriverError::new(
            DriverErrorCode::IdentityAmbiguous,
            wanted.map_or(format!("several {kind}s are running"), |wanted| {
                format!("several running {kind}s are named {wanted}")
            }),
        );
        error.hint = Some(if wanted.is_some() {
            "Stop all but one of them and try again.".into()
        } else {
            running()
        });
        return Err(error);
    }
    Ok(row.identity.clone())
}

impl Drivers {
    pub fn local() -> Self {
        let home = crate::world::home();
        Self::new(
            DriverRegistry::local_at(home.clone()),
            home,
            CopyMode::from_env(),
        )
    }

    pub fn new(registry: DriverRegistry, home: Option<PathBuf>, copy_mode: CopyMode) -> Self {
        Self {
            registry,
            home,
            copy_mode,
        }
    }

    pub fn probe(&self) -> Vec<CapabilityReport> {
        self.registry.probe_all(Instant::now() + BUDGET)
    }

    pub fn route(
        self,
        step: StepKind,
        backend: Option<BackendKind>,
        policy: &PolicyConfig,
    ) -> DriverResult<CapabilityReport> {
        let registry = match backend {
            Some(backend) => self.registry.only(backend),
            None => self.registry,
        };
        registry
            .route_checked(step, policy, Instant::now() + BUDGET)
            .map(|(_, report)| report)
    }

    pub fn devices(self, backend: BackendKind) -> DriverResult<Inventory> {
        let deadline = Instant::now() + BUDGET;
        let registry = self.registry.only(backend);
        let (driver, report) = registry.route_device(&PolicyConfig::default(), deadline)?;
        Ok(Inventory {
            driver: report,
            devices: driver.list_devices(deadline)?,
        })
    }

    /// Play recorded movement into the named running emulator, or the only one running.
    pub fn play(self, motion: Motion, device: Option<&str>) -> DriverResult<DeviceResult> {
        let platform = motion.platform();
        let registry = self.registry.only(match platform {
            Platform::Android => BackendKind::Android,
            Platform::Ios => BackendKind::LinuxX86Sim,
        });
        let policy = PolicyConfig::default();
        let deadline = Instant::now() + BUDGET;
        let (driver, _) = registry.route_device(&policy, deadline)?;
        let identity = pick(driver.list_devices(deadline)?, platform, device)?;
        Self { registry, ..self }.run(identity, &policy, Operation::Play(motion))
    }

    pub fn run(
        self,
        identity: DeviceIdentity,
        policy: &PolicyConfig,
        op: Operation,
    ) -> DriverResult<DeviceResult> {
        let deadline = Instant::now() + BUDGET;
        let registry = self.registry.only(identity.backend());
        let (driver, report) = match op {
            Operation::Reconcile => registry.route_recovery(policy, deadline)?,
            _ => registry.route_device(policy, deadline)?,
        };
        remaining(deadline)?;
        let home = self.home.ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::InvalidInput,
                "set SIMBOX_HOME for device leases",
            )
        })?;
        let selector = identity.selector();
        let mut coordinator =
            LeaseCoordinator::open_local(&home.join("driver-leases"), driver, &identity)?;
        let preflight = || {
            // Match the complete live binding, including the current Android transport.
            let inventory = driver.list_devices(deadline)?;
            remaining(deadline)?;
            let stable = identity.lease_identity();
            let mut matches = inventory
                .iter()
                .filter(|row| row.identity.lease_identity() == stable);
            let row = matches.next();
            if matches.next().is_some() {
                return Err(DriverError::new(
                    DriverErrorCode::IdentityAmbiguous,
                    "multiple inventory rows claim the same device",
                ));
            }
            if let Some(row) = row {
                row.check_console_access()?;
            }
            let row = row.filter(|row| row.identity == identity).ok_or_else(|| {
                DriverError::new(
                    DriverErrorCode::IdentityMismatch,
                    "device identity is absent or has changed",
                )
            })?;
            if row.identity_ambiguous {
                return Err(DriverError::new(
                    DriverErrorCode::IdentityAmbiguous,
                    "device identity is ambiguous in the authoritative inventory",
                ));
            }
            if row.ownership_unconfirmed {
                return Err(DriverError {
                    ownership_unconfirmed: true,
                    ..DriverError::new(
                        DriverErrorCode::UnconfirmedEffect,
                        "device ownership is unconfirmed, inspect outstanding effects before retrying",
                    )
                });
            }
            RunId::new(format!("local-{}", std::process::id()))
                .map_err(|_| DriverError::new(DriverErrorCode::InvalidInput, "invalid lease owner"))
        };
        let container = || WorldStore::open_with_copy_mode(home.join("worlds"), self.copy_mode);
        let outcome = match op {
            Operation::Reconcile => {
                coordinator.reconcile_recovering(driver, &selector, deadline)?;
                Ok(Outcome::Reconcile(identity))
            }
            Operation::Teardown => {
                let grant =
                    coordinator.acquire_leased(driver, &selector, preflight()?, deadline)?;
                match remaining(deadline) {
                    Err(error) => finish(Err(error), || coordinator.release_leased(grant)),
                    Ok(timeout) => match coordinator.cool_and_teardown(
                        driver,
                        grant,
                        &TeardownRequest {
                            selector,
                            mode: TeardownMode::Stop,
                            require_confirmed_identity: true,
                            timeout,
                        },
                    ) {
                        Ok(outcome) => Ok(Outcome::Teardown(outcome)),
                        // Refused before anything was stopped, so give the lease back.
                        Err(TeardownLeaseError::RetainedActive { grant, error }) => {
                            finish(Err(error), || coordinator.release_leased(grant))
                        }
                        Err(error) => Err(error.into_one_shot_error()),
                    },
                }
            }
            Operation::Capture {
                bundle_id,
                epoch_ms,
                device_snapshot_tag,
            } => {
                let store = container()?;
                let grant =
                    coordinator.acquire_leased(driver, &selector, preflight()?, deadline)?;
                let result = remaining(deadline).and_then(|timeout| {
                    coordinator.capture_leased(
                        driver,
                        &grant,
                        &store,
                        &CaptureRequest {
                            selector,
                            bundle_id,
                            epoch_ms,
                            device_snapshot_tag,
                            quiesce_timeout: timeout.min(Duration::from_secs(10)),
                            timeout,
                        },
                    )
                });
                finish(result.map(Outcome::Capture), || {
                    coordinator.release_leased(grant)
                })
            }
            Operation::Play(motion) => {
                let grant =
                    coordinator.acquire_leased(driver, &selector, preflight()?, deadline)?;
                let result = remaining(deadline).and_then(|timeout| {
                    coordinator.play_leased(
                        driver,
                        &grant,
                        &PlayRequest {
                            selector,
                            motion,
                            timeout,
                        },
                    )
                });
                finish(result.map(Outcome::Play), || {
                    coordinator.release_leased(grant)
                })
            }
            Operation::Restore {
                bundle_id,
                snapshot_digest,
                strict_permissions,
            } => {
                let store = container()?;
                let mut lease =
                    coordinator.acquire_for_restore(driver, &selector, preflight()?, deadline)?;
                let result = remaining(deadline).and_then(|timeout| {
                    lease.restore(
                        &store,
                        &RestoreRequest {
                            selector,
                            bundle_id,
                            snapshot_digest,
                            strict_permissions,
                            quiesce_timeout: timeout.min(Duration::from_secs(10)),
                            timeout,
                        },
                    )
                });
                finish(result.map(Outcome::Restore), || lease.release())
            }
        }?;
        Ok(DeviceResult {
            driver: report,
            outcome,
        })
    }
}

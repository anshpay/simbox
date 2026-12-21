//! Tier 1 is opt-in. Only explicit discovery and mobile requests create a registry.
use serde::Serialize;
pub use simbox_world::drivers::{
    BackendKind, CapabilityReport, DeviceIdentity, DriverError, DriverErrorCode, PolicyConfig,
    Sha256Digest, StepKind, mac_native::PartialRestore,
};
use simbox_world::{
    CopyMode, WorldStore,
    drivers::{
        CaptureOutcome, CaptureRequest, DeviceRecord, DriverRegistry, DriverResult,
        LeaseCoordinator, RestoreOutcome, RestoreRequest, RunId, TeardownLeaseError, TeardownMode,
        TeardownOutcome, TeardownRequest,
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
    Teardown,
    Reconcile,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Capture(CaptureOutcome),
    Restore(RestoreOutcome),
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

    pub fn run(
        self,
        identity: DeviceIdentity,
        policy: &PolicyConfig,
        op: Operation,
    ) -> DriverResult<DeviceResult> {
        let deadline = Instant::now() + BUDGET;
        let registry = self.registry.only(identity.backend());
        let (driver, report) = registry.route_device(policy, deadline)?;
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
                    Ok(timeout) => coordinator
                        .cool_and_teardown(
                            driver,
                            grant,
                            &TeardownRequest {
                                selector,
                                mode: TeardownMode::Stop,
                                require_confirmed_identity: true,
                                timeout,
                            },
                        )
                        .map(Outcome::Teardown)
                        .map_err(TeardownLeaseError::into_one_shot_error),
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

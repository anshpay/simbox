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

fn teardown_error(error: TeardownLeaseError) -> DriverError {
    // A one-shot caller cannot retain a move-only grant. Leave the durable
    // phase intact. The next open fences interrupted cooling for reconciliation.
    match error {
        TeardownLeaseError::RetainedActive { error, .. }
        | TeardownLeaseError::RetainedReleased { error, .. }
        | TeardownLeaseError::RetainedCooling { error, .. }
        | TeardownLeaseError::Uncertain(error) => error,
    }
}

fn remaining(deadline: Instant) -> DriverResult<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|t| !t.is_zero())
        .ok_or_else(|| DriverError::new(DriverErrorCode::Timeout, "driver deadline expired"))
}

impl Drivers {
    pub fn local() -> Self {
        Self::new(
            DriverRegistry::default_local(),
            crate::world::home(),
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
            .route(step, policy, Instant::now() + BUDGET)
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
        let home = self.home.ok_or_else(|| {
            DriverError::new(
                DriverErrorCode::InvalidInput,
                "set SIMBOX_HOME for device leases",
            )
        })?;
        let selector = identity.selector();
        let coordinator =
            LeaseCoordinator::open_local(&home.join("driver-leases"), driver, &identity)?;
        let acquire = || {
            // Match the exact inventory representation, including Android transport
            // and canonical device directory. Never select by a display name.
            let inventory = driver.list_devices(deadline)?;
            let mut matches = inventory.iter().filter(|row| row.identity == identity);
            let row = matches.next().ok_or_else(|| {
                DriverError::new(
                    DriverErrorCode::IdentityMismatch,
                    "device identity is absent or has changed",
                )
            })?;
            if matches.next().is_some() || row.ownership_unconfirmed {
                return Err(DriverError::new(
                    DriverErrorCode::IdentityAmbiguous,
                    "device identity is ambiguous or unconfirmed",
                ));
            }
            let owner = RunId::new(format!("local-{}", std::process::id())).map_err(|_| {
                DriverError::new(DriverErrorCode::InvalidInput, "invalid lease owner")
            })?;
            let grant = coordinator.acquire_leased(driver, &selector, owner, deadline)?;
            let timeout = match remaining(deadline) {
                Ok(timeout) => timeout,
                Err(error) => {
                    coordinator.release_leased(grant)?;
                    return Err(error);
                }
            };
            Ok((grant, timeout))
        };
        let container = || {
            let store = WorldStore::open_with_copy_mode(home.join("worlds"), self.copy_mode)?;
            let (grant, timeout) = acquire()?;
            Ok::<_, DriverError>((store, grant, timeout, timeout.min(Duration::from_secs(10))))
        };

        let (grant, outcome) = match op {
            Operation::Reconcile => {
                coordinator.reconcile_recovering(driver, &selector, deadline)?;
                return Ok(DeviceResult {
                    driver: report,
                    outcome: Outcome::Reconcile(identity),
                });
            }
            Operation::Teardown => {
                let (grant, timeout) = acquire()?;
                let req = TeardownRequest {
                    selector,
                    mode: TeardownMode::Stop,
                    require_confirmed_identity: true,
                    timeout,
                };
                let stopped = coordinator
                    .cool_and_teardown(driver, grant, &req)
                    .map_err(teardown_error)?;
                return Ok(DeviceResult {
                    driver: report,
                    outcome: Outcome::Teardown(stopped),
                });
            }
            Operation::Capture {
                bundle_id,
                epoch_ms,
                device_snapshot_tag,
            } => {
                let (store, grant, timeout, quiesce_timeout) = container()?;
                let req = CaptureRequest {
                    selector,
                    bundle_id,
                    epoch_ms,
                    device_snapshot_tag,
                    quiesce_timeout,
                    timeout,
                };
                let outcome = coordinator
                    .capture_leased(driver, &grant, &store, &req)
                    .map(Outcome::Capture);
                (grant, outcome)
            }
            Operation::Restore {
                bundle_id,
                snapshot_digest,
                strict_permissions,
            } => {
                let (store, grant, timeout, quiesce_timeout) = container()?;
                let req = RestoreRequest {
                    selector,
                    bundle_id,
                    snapshot_digest,
                    strict_permissions,
                    quiesce_timeout,
                    timeout,
                };
                let outcome = coordinator
                    .restore_leased(driver, &grant, &store, &req)
                    .map(Outcome::Restore);
                (grant, outcome)
            }
        };
        if !outcome
            .as_ref()
            .is_err_and(DriverError::requires_reconciliation)
        {
            coordinator.release_leased(grant)?;
        }
        Ok(DeviceResult {
            driver: report,
            outcome: outcome?,
        })
    }
}

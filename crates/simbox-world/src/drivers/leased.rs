//! Persistent leases for already identified, operator-selected devices.
use super::*;
use crate::cow;
use rustix::fs::{Mode, OFlags, openat};
use simbox_kernel::lease::FileJournal;
use std::{fs::File, io, os::unix::fs::MetadataExt};

/// Tag verified on the same console throughout this restore. Keep this
/// type private to the driver implementation and out of serialized outcomes.
pub struct VerifiedQuickBoot(pub(super) SafeSegment);

impl DeviceIdentity {
    /// Names, paths and transport IDs can change without creating a new device.
    pub fn lease_identity(&self) -> (&'static str, String) {
        match self {
            Self::CoreSimulator { udid, .. } => ("core_simulator", udid.to_ascii_uppercase()),
            Self::X86Sim { uuid, .. } => ("x86_sim", uuid.to_ascii_uppercase()),
            Self::Android { serial, .. } => ("android", serial.clone()),
        }
    }

    pub fn selector(&self) -> DeviceSelector {
        let name = match self {
            Self::Android { avd_name, .. } => avd_name,
            Self::CoreSimulator { device_name, .. } | Self::X86Sim { device_name, .. } => {
                device_name
            }
        };
        DeviceSelector {
            name: name.clone(),
            expected_identity: Some(self.clone()),
        }
    }

    pub fn backend(&self) -> BackendKind {
        match self {
            Self::Android { .. } => BackendKind::Android,
            Self::CoreSimulator { .. } => BackendKind::MacNative,
            Self::X86Sim { .. } => BackendKind::LinuxX86Sim,
        }
    }
}

impl LeaseCoordinator<FileJournal> {
    /// Keep a single locked inode across processes. A rename cannot mint a
    /// second lease for the same UUID. An Android transport is a live
    /// execution binding, never a new durable slot for the same serial.
    pub fn open_local(
        root: &Path,
        driver: &dyn WorldDriver,
        device: &DeviceIdentity,
    ) -> DriverResult<Self> {
        if !device.valid_for(driver.backend()) {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "invalid device identity",
            ));
        }
        if matches!(
            device,
            DeviceIdentity::Android {
                transport_id: None,
                ..
            }
        ) {
            return Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                "Android requires a transport_id",
            ));
        }
        let (namespace, stable_id) = device.lease_identity();
        let key = |bytes: &[u8]| Sha256Digest::of(bytes).to_string();
        let name = key(format!("{namespace}/{stable_id}").as_bytes());
        let binding = SlotBinding {
            node_id: driver.node_id().clone(),
            backend: driver.backend(),
            device: device.clone(),
        };
        // Replay follows the same stable identifier as the locked file. The
        // full live binding above is still checked on every dispatch.
        let bytes =
            serde_json::to_vec(&(&binding.node_id, binding.backend, stable_id)).map_err(|_| {
                DriverError::new(
                    DriverErrorCode::InvalidInput,
                    "cannot encode device identity",
                )
            })?;
        let slot =
            SafeSegment::new(key(&bytes)).map_err(|_| map_lease_err(&LeaseError::InvalidLog))?;
        let dir = cow::directory(root, true)?;
        if dir.metadata()?.mode() & 0o077 != 0 {
            return Err(DriverError::new(
                DriverErrorCode::LeaseFenced,
                "lease directory must be private",
            ));
        }
        let file: File = openat(
            &dir,
            &name,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(io::Error::from)?
        .into();
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
            return Err(DriverError::new(
                DriverErrorCode::LeaseFenced,
                "unsafe device journal",
            ));
        }
        dir.sync_all()?;
        // FileJournal maps both lock failure and uncertain journal I/O to
        // Uncertain. On Unix, take the same flock on the same open file
        // description first, without an unlock gap before journal replay.
        if binding.backend == BackendKind::Android {
            match file.try_lock() {
                Ok(()) => {}
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(DriverError {
                        hint: Some("Retry when the current operation finishes.".into()),
                        ..DriverError::new(
                            DriverErrorCode::LeaseBusy,
                            "Android device lease is busy",
                        )
                    });
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        let journal =
            FileJournal::lock(file, MAX_SIMSTATE_JSON_BYTES).map_err(|e| map_lease_err(&e))?;
        let table = LeaseFencingTable::open(slot, journal).map_err(|e| map_lease_err(&e))?;
        Ok(Self::new(binding, table))
    }
}

/// A stopped-device grant must never be used for boot, capture or teardown.
pub struct RestoreLease<'a, J: Journal> {
    coordinator: &'a mut LeaseCoordinator<J>,
    driver: &'a dyn WorldDriver,
    grant: LeaseGrant,
}

impl<J: Journal> RestoreLease<'_, J> {
    pub fn restore(
        &mut self,
        store: &WorldStore,
        request: &RestoreRequest,
    ) -> DriverResult<RestoreOutcome> {
        self.coordinator
            .restore_leased(self.driver, &self.grant, store, request)
    }

    pub fn release(self) -> DriverResult<()> {
        self.coordinator.release_leased(self.grant)
    }
}

impl<J: Journal> LeaseCoordinator<J> {
    pub fn acquire_for_restore<'a>(
        &'a mut self,
        driver: &'a dyn WorldDriver,
        selector: &DeviceSelector,
        owner: RunId,
        deadline: Instant,
    ) -> DriverResult<RestoreLease<'a, J>> {
        let grant = if self.binding.backend == BackendKind::LinuxX86Sim {
            let evidence = self.lease_evidence(driver, selector, deadline)?;
            // A recovering slot still needs reconciliation even if the host
            // has since restarted the device.
            if evidence.observation == Observation::RunningAndUnfrozen
                && matches!(
                    self.snapshot()?.state,
                    SlotState::Idle | SlotState::Released(_)
                )
            {
                return Err(DriverError::new(
                    DriverErrorCode::QuiescenceFailed,
                    "restore needs a stopped x86sim device, and real x86Sim phones do not support it yet",
                ));
            }
            self.lock_table()?
                .acquire_stopped_restore(owner, &evidence)
                .map_err(|e| map_lease_err(&e))?
        } else {
            self.acquire_leased(driver, selector, owner, deadline)?
        };
        Ok(RestoreLease {
            coordinator: self,
            driver,
            grant,
        })
    }

    fn confirm_outcome(&self, identity: &DeviceIdentity) -> DriverResult<()> {
        if identity != &self.binding.device {
            return Err(DriverError {
                ownership_unconfirmed: true,
                ..DriverError::new(
                    DriverErrorCode::IdentityMismatch,
                    "driver returned an identity outside the lease",
                )
            });
        }
        Ok(())
    }

    /// End a confirmed operation without stopping an operator's running device.
    pub fn release_leased(&self, grant: LeaseGrant) -> DriverResult<()> {
        self.lock_table()?
            .release(grant)
            .map(|_| ())
            .map_err(|e| map_lease_err(e.error()))
    }

    pub fn boot_leased(
        &self,
        driver: &dyn WorldDriver,
        grant: &LeaseGrant,
        request: &BootRequest,
    ) -> DriverResult<BootOutcome> {
        self.run_leased(driver, grant, &request.selector, |bound| {
            let outcome = bound.boot(request)?;
            self.confirm_outcome(&outcome.identity)?;
            Ok(outcome)
        })
    }

    pub fn install_leased(
        &self,
        driver: &dyn WorldDriver,
        grant: &LeaseGrant,
        selector: &DeviceSelector,
        artifact: &Path,
        bundle: Option<&str>,
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity> {
        self.run_leased(driver, grant, selector, |bound| {
            let outcome = bound.install_app(selector, artifact, bundle, timeout)?;
            self.confirm_outcome(&outcome)?;
            Ok(outcome)
        })
    }

    pub fn capture_leased(
        &self,
        driver: &dyn WorldDriver,
        grant: &LeaseGrant,
        store: &WorldStore,
        request: &CaptureRequest,
    ) -> DriverResult<CaptureOutcome> {
        self.run_leased(driver, grant, &request.selector, |bound| {
            let outcome = bound.capture(store, request)?;
            self.confirm_outcome(&outcome.identity)?;
            Ok(outcome)
        })
    }

    pub fn play_leased(
        &self,
        driver: &dyn WorldDriver,
        grant: &LeaseGrant,
        request: &PlayRequest,
    ) -> DriverResult<PlayOutcome> {
        self.run_leased(driver, grant, &request.selector, |bound| {
            let outcome = bound.play(request)?;
            self.confirm_outcome(&outcome.identity)?;
            Ok(outcome)
        })
    }

    /// A verified Quick Boot restore may restart adbd. Exclusive access
    /// prevents dispatch with the old transport during the handoff. Use
    /// the returned identity's selector with the same grant from now on.
    pub fn restore_leased(
        &mut self,
        driver: &dyn WorldDriver,
        grant: &LeaseGrant,
        store: &WorldStore,
        request: &RestoreRequest,
    ) -> DriverResult<RestoreOutcome> {
        let (outcome, verified) = self.run_leased(driver, grant, &request.selector, |bound| {
            bound.restore_for_lease(store, request)
        })?;
        self.confirm_restore_identity(store, request, &outcome.identity, verified)?;
        Ok(outcome)
    }

    fn confirm_restore_identity(
        &mut self,
        store: &WorldStore,
        request: &RestoreRequest,
        identity: &DeviceIdentity,
        verified: Option<VerifiedQuickBoot>,
    ) -> DriverResult<()> {
        if identity == &self.binding.device {
            return Ok(());
        }
        // Require live continuity evidence for the exact digest-bound tag.
        if let (
            Some(VerifiedQuickBoot(tag)),
            DeviceIdentity::Android {
                avd_name,
                serial,
                transport_id: Some(_),
            },
            DeviceIdentity::Android {
                avd_name: restored_avd,
                serial: restored_serial,
                transport_id: Some(_),
            },
        ) = (verified, &self.binding.device, identity)
            && avd_name == restored_avd
            && serial == restored_serial
            && identity.valid_for(self.binding.backend)
            && store
                .inspect(&request.snapshot_digest.to_string())
                .is_ok_and(|manifest| {
                    manifest
                        .metadata
                        .get("simbox.driver.android.qb_tag")
                        .is_some_and(|value| value == tag.as_str())
                })
        {
            self.binding.device = identity.clone();
            return Ok(());
        }
        self.confirm_outcome(identity)
    }
}

//! Offline placeholder. No host inventory or lifecycle effects.
use super::*;

pub struct X86SimDriver {
    id: SafeSegment,
}

impl X86SimDriver {
    pub fn new_default() -> Self {
        let Ok(id) = SafeSegment::new("local-x86sim") else {
            unreachable!("fixed ASCII node ID is a valid segment")
        };
        Self { id }
    }
}

fn unsupported<T>() -> DriverResult<T> {
    Err(DriverError::new(
        DriverErrorCode::CapabilityUnsupported,
        "X86SimDriver is not implemented",
    ))
}

impl WorldDriver for X86SimDriver {
    fn backend(&self) -> BackendKind {
        BackendKind::LinuxX86Sim
    }
    fn node_id(&self) -> &SafeSegment {
        &self.id
    }
    fn probe(&self, _: Instant) -> CapabilityReport {
        CapabilityReport::unavailable(
            self,
            cfg!(all(target_os = "linux", target_arch = "x86_64")),
            "X86SimDriver is not implemented",
        )
    }
    fn list_devices(&self, _: Instant) -> DriverResult<Vec<DeviceRecord>> {
        unsupported()
    }
    fn boot(&self, _: &BootRequest) -> DriverResult<BootOutcome> {
        unsupported()
    }
    fn install_app(
        &self,
        _: &DeviceSelector,
        _: &Path,
        _: Option<&str>,
        _: Duration,
    ) -> DriverResult<DeviceIdentity> {
        unsupported()
    }
    fn capture(&self, _: &WorldStore, _: &CaptureRequest) -> DriverResult<CaptureOutcome> {
        unsupported()
    }
    fn restore(&self, _: &WorldStore, _: &RestoreRequest) -> DriverResult<RestoreOutcome> {
        unsupported()
    }
    fn teardown(&self, _: &TeardownRequest) -> DriverResult<TeardownOutcome> {
        unsupported()
    }
    fn observe_lease_state(
        &self,
        _: &DeviceSelector,
        _: &SafeSegment,
        _: MonotonicGen,
        _: Instant,
    ) -> DriverResult<Evidence> {
        unsupported()
    }
}

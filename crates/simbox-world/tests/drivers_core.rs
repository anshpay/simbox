#![cfg(test)]

mod common;

use simbox_kernel::{
    MonotonicGen, RunId, SafeSegment,
    lease::{
        Evidence, Journal, LeaseError, LeaseFencingTable, LeaseGrant, Observation, SlotState,
        Transition,
    },
    provenance::{
        BackendKind::{self, *},
        HardwareProvenance::*,
        PolicyConfig,
        StepKind::{self, *},
    },
};
use simbox_world::{WorldStore, drivers::*};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const STEPS: [StepKind; 13] = [
    Preflight, DevRun, Build, Test, XcTest, KmpLink, XcodeAsset, Sign, Archive, Release, Verify,
    Sweep, Boot,
];
const BUNDLE: &str = "com.example.demo";
const TIMEOUT: Duration = Duration::from_secs(5);

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}
fn id(name: &str) -> SafeSegment {
    SafeSegment::new(name).unwrap()
}
fn selector(name: &str) -> DeviceSelector {
    DeviceSelector {
        name: id(name),
        expected_identity: Some(DeviceIdentity::X86Sim {
            device_name: id(name),
            uuid: format!("00000000-0000-4000-8000-00000000000{name}"),
            device_dir: Path::new("/devices").join(name),
        }),
    }
}
fn teardown(name: &str) -> TeardownRequest {
    TeardownRequest {
        selector: selector(name),
        mode: TeardownMode::Stop,
        require_confirmed_identity: true,
        timeout: TIMEOUT,
    }
}

type Check = Box<dyn FnMut() -> DriverResult<()> + Send>;

struct Mock {
    id: SafeSegment,
    backend: BackendKind,
    report_id: SafeSegment,
    report_backend: BackendKind,
    verified: bool,
    offline: bool,
    root: PathBuf,
    restore_identity: Option<DeviceIdentity>,
    calls: AtomicUsize,
    failure: Mutex<Option<DriverError>>,
    time_given: Mutex<Duration>,
    check: Mutex<Option<Check>>,
    observation: Mutex<Observation>,
    scan: Option<Arc<Barrier>>,
}

impl Mock {
    fn new(name: &str, backend: BackendKind) -> Self {
        Self {
            id: id(name),
            backend,
            report_id: id(name),
            report_backend: backend,
            verified: true,
            offline: false,
            root: PathBuf::new(),
            restore_identity: None,
            calls: AtomicUsize::new(0),
            failure: Mutex::new(None),
            time_given: Mutex::new(Duration::ZERO),
            check: Mutex::new(None),
            observation: Mutex::new(Observation::RunningAndUnfrozen),
            scan: None,
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl WorldDriver for Mock {
    fn backend(&self) -> BackendKind {
        self.backend
    }
    fn node_id(&self) -> &SafeSegment {
        &self.id
    }
    fn probe(&self, _: Instant) -> CapabilityReport {
        let mut r = CapabilityReport::unavailable(self, true, "fixture");
        if self.offline {
            return r;
        }
        r.node.id = self.report_id.clone();
        r.node.backend = self.report_backend;
        r.node.ready = true;
        r.readiness = DriverReadiness::Ready;
        r.provenance_verified = self.verified;
        if self.backend == MacNative {
            r.host_os = "darwin".into();
            r.node.provenance = AppleHardware;
        }
        r.node.supported_steps = match self.backend {
            Android => vec![Preflight, Boot, DevRun, Verify, Sweep],
            LinuxX86Sim => vec![Preflight, Boot, DevRun, Build, Test, XcTest, Verify, Sweep],
            MacNative => STEPS.to_vec(),
            _ => unreachable!(),
        };
        r
    }
    fn check_teardown(&self, _: &TeardownRequest) -> DriverResult<()> {
        self.check.lock().unwrap().as_mut().map_or(Ok(()), |f| f())
    }
    fn list_devices(&self, _: Instant) -> DriverResult<Vec<DeviceRecord>> {
        unreachable!()
    }
    fn boot(&self, _: &BootRequest) -> DriverResult<BootOutcome> {
        unreachable!()
    }
    fn install_app(
        &self,
        _: &DeviceSelector,
        _: &Path,
        _: Option<&str>,
        _: Duration,
    ) -> DriverResult<DeviceIdentity> {
        unreachable!()
    }
    fn capture(&self, store: &WorldStore, req: &CaptureRequest) -> DriverResult<CaptureOutcome> {
        let mut manifest = DriverCaptureManifest::new(self.backend, &req.bundle_id);
        manifest.defaults = Some(BTreeMap::new());
        if let Some(tag) = &req.device_snapshot_tag {
            manifest.quick_boot = Some(QuickBootPin {
                qb_tag: id(tag),
                qb_image_sha256: Sha256Digest::of(b"image"),
                qb_payload_sha256: Sha256Digest::of(b"payload"),
                payloads: BTreeMap::new(),
            });
        }
        let stage = self.root.join("capture");
        let stats = stage_container(
            &self.root.join("app"),
            &stage,
            &mut manifest,
            store.copy_mode(),
        )?;
        let (snap, mut copy_stats) =
            store.snap_with_metadata_and_stats(&stage, req.epoch_ms, manifest.metadata()?)?;
        assert_eq!(
            snap,
            store.snap_with_metadata(&stage, req.epoch_ms, manifest.metadata()?)?
        );
        assert_eq!(
            copy_stats.copy_files + copy_stats.reflink_files,
            stats.files + 1
        );
        copy_stats.reflink_files += stats.copy_stats.reflink_files;
        copy_stats.copy_files += stats.copy_stats.copy_files;
        Ok(CaptureOutcome {
            snapshot_digest: snap.digest.parse().unwrap(),
            epoch_ms: req.epoch_ms,
            manifest_entries: snap.manifest.entries.len(),
            snapshot: Some(snap),
            identity: req.selector.expected_identity.clone().unwrap(),
            consistency: ConsistencyBoundary::QuiescentAppContainer,
            files_captured: stats.files,
            total_bytes: stats.bytes,
            copy_stats,
            copy_strategy: copy_stats.strategy(),
            excluded_paths: manifest.excluded_paths,
            limitations: vec![],
            warnings: vec![],
        })
    }
    fn restore(&self, store: &WorldStore, req: &RestoreRequest) -> DriverResult<RestoreOutcome> {
        let (manifest, stats) = restore_container(
            store,
            req.snapshot_digest,
            &self.root.join("restored"),
            self.backend,
            &req.bundle_id,
        )?;
        Ok(RestoreOutcome {
            identity: self
                .restore_identity
                .clone()
                .unwrap_or_else(|| req.selector.expected_identity.clone().unwrap()),
            files_restored: stats.files,
            total_bytes: stats.bytes,
            copy_stats: stats.copy_stats,
            copy_strategy: stats.copy_stats.strategy(),
            defaults_written: manifest.defaults.is_some(),
            permissions: PermissionsReport::default(),
            warnings: vec![],
        })
    }
    fn teardown(&self, req: &TeardownRequest) -> DriverResult<TeardownOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.time_given.lock().unwrap() = req.timeout;
        if let Some(error) = self.failure.lock().unwrap().take() {
            return Err(error);
        }
        Ok(TeardownOutcome {
            transition: LifecycleTransition::Stopped,
            identity: req.selector.expected_identity.clone(),
            observation: Observation::AllEffectsCleared,
            ownership_unconfirmed: false,
            warnings: vec![],
        })
    }
    fn observe_lease_state(
        &self,
        _: &DeviceSelector,
        slot: &SafeSegment,
        revision: MonotonicGen,
        _: Instant,
    ) -> DriverResult<Evidence> {
        if let Some(scan) = &self.scan {
            scan.wait();
            scan.wait();
        }
        Ok(Evidence {
            slot: slot.clone(),
            revision,
            observation: *self.observation.lock().unwrap(),
        })
    }
}

fn route(
    registry: &DriverRegistry,
    step: StepKind,
    policy: &PolicyConfig,
) -> Result<BackendKind, DriverErrorCode> {
    registry
        .route(step, policy, deadline())
        .map(|(driver, report)| {
            assert_eq!(driver.node_id(), &report.node.id);
            assert_eq!(driver.backend(), report.node.backend);
            driver.backend()
        })
        .map_err(|e| e.code)
}

#[test]
fn routing_binds_the_admitted_index_and_rejects_collisions_and_spoofing() {
    let collision = DriverRegistry::from_drivers(vec![
        Box::new(Mock::new("same", Android)),
        Box::new(Mock::new("same", MacNative)),
    ]);
    assert!(matches!(
        collision,
        Err(DriverError {
            code: DriverErrorCode::IdentityAmbiguous,
            ..
        })
    ));
    let registry = DriverRegistry::from_drivers(vec![
        Box::new(Mock::new("first", Android)),
        Box::new(Mock::new("second", MacNative)),
    ])
    .unwrap();
    assert_eq!(
        route(&registry, Sign, &PolicyConfig::default()),
        Ok(MacNative)
    );
    for mismatch_id in [true, false] {
        let mut liar = Mock::new("android", Android);
        if mismatch_id {
            liar.report_id = id("mac");
        } else {
            liar.report_backend = MacNative;
        }
        let registry = DriverRegistry::from_drivers(vec![Box::new(liar)]).unwrap();
        assert_eq!(
            route(&registry, Sign, &PolicyConfig::default()),
            Err(DriverErrorCode::IdentityMismatch)
        );
    }
}

#[test]
fn all_backends_steps_and_policies_distinguish_absence_from_refusal() {
    let empty = DriverRegistry::from_drivers(vec![]).unwrap();
    let mut spoofed = Mock::new("fake", MacNative);
    spoofed.verified = false;
    let spoofed = DriverRegistry::from_drivers(vec![Box::new(spoofed)]).unwrap();
    assert_eq!(
        route(&spoofed, Sign, &PolicyConfig::default()),
        Err(DriverErrorCode::ProvenanceRefused)
    );
    for backend in [Android, LinuxX86Sim, MacNative] {
        let registry =
            DriverRegistry::from_drivers(vec![Box::new(Mock::new("local", backend))]).unwrap();
        for step in STEPS {
            let missing = Err(DriverErrorCode::MissingCapability);
            assert_eq!(route(&empty, step, &PolicyConfig::default()), missing);
            let advertised = backend == MacNative
                || matches!(step, Preflight | Boot | DevRun | Verify | Sweep)
                || (backend == LinuxX86Sim && matches!(step, Build | Test | XcTest));
            assert_eq!(
                route(&registry, step, &PolicyConfig::default()),
                if advertised { Ok(backend) } else { missing }
            );
            let mut policy = PolicyConfig {
                require_apple_hardware_for: vec![step],
                deny: vec![],
            };
            assert_eq!(
                route(&registry, step, &policy),
                if !advertised {
                    missing
                } else if backend == MacNative {
                    Ok(backend)
                } else {
                    Err(DriverErrorCode::ProvenanceRefused)
                }
            );
            policy.deny.push(step);
            assert_eq!(
                route(&registry, step, &policy),
                Err(DriverErrorCode::PolicyDenied)
            );
        }
    }
}

#[test]
fn android_rejects_teardown_for_x86sim_identity() {
    let driver = android::AndroidDriver::new_default();
    assert_eq!(
        driver.teardown(&teardown("a")).unwrap_err().code,
        DriverErrorCode::IdentityMismatch
    );
}

#[test]
fn unavailable_driver_has_no_steps_and_cannot_route_boot() {
    let mut driver = Mock::new("offline", LinuxX86Sim);
    driver.offline = true;
    let registry = DriverRegistry::from_drivers(vec![Box::new(driver)]).unwrap();
    let reports = registry.probe_all(deadline());
    assert_eq!(reports.len(), 1);
    let report = &reports[0];
    assert_eq!(report.node.backend, LinuxX86Sim);
    assert!(!report.node.ready && report.node.supported_steps.is_empty());
    assert_eq!(report.readiness, DriverReadiness::Offline);
    assert!(report.licensing_notice.is_some());
    assert_eq!(
        route(&registry, Boot, &PolicyConfig::default()),
        Err(DriverErrorCode::MissingCapability)
    );
}

#[test]
fn x86sim_teardown_rejects_device_outside_configured_root() {
    // The implemented driver must reject /devices/a outside its configured root.
    let driver = x86sim::X86SimDriver::with_config(x86sim::X86SimConfig {
        host_os: "linux".into(),
        host_arch: "x86_64".into(),
        x86sim_binary: Some("/unused/x86sim".into()),
        x86sim_data_dir: "/fixture/x86sim".into(),
        ..x86sim::X86SimConfig::default_host()
    });
    assert_eq!(
        driver.teardown(&teardown("a")).unwrap_err().code,
        DriverErrorCode::IdentityMismatch
    );
}

#[derive(Default)]
struct Log(Vec<Transition>);
impl Journal for Log {
    fn load(&self) -> Result<Vec<Transition>, LeaseError> {
        Ok(self.0.clone())
    }
    fn append(&mut self, entry: &Transition) -> Result<(), LeaseError> {
        self.0.push(entry.clone());
        Ok(())
    }
}
fn coordinator(driver: &dyn WorldDriver, name: &str) -> LeaseCoordinator<Log> {
    LeaseCoordinator::new(
        SlotBinding {
            node_id: driver.node_id().clone(),
            backend: driver.backend(),
            device: selector(name).expected_identity.unwrap(),
        },
        LeaseFencingTable::open(id(name), Log::default()).unwrap(),
    )
}
fn acquire(c: &LeaseCoordinator<Log>, driver: &dyn WorldDriver, name: &str) -> LeaseGrant {
    c.acquire_leased(
        driver,
        &selector(name),
        RunId::new("owner").unwrap(),
        deadline(),
    )
    .unwrap()
}

#[test]
fn unlocked_scan_fences_regrant_and_stale_mutation() {
    let driver = Mock::new("linux", LinuxX86Sim);
    let mut c = coordinator(&driver, "a");
    let mut slow = Mock::new("linux", LinuxX86Sim);
    let scan = Arc::new(Barrier::new(2));
    slow.scan = Some(scan.clone());
    std::thread::scope(|scope| {
        let pending = scope.spawn(|| {
            c.acquire_leased(
                &slow,
                &selector("a"),
                RunId::new("slow").unwrap(),
                deadline(),
            )
        });
        scan.wait();
        let grant = acquire(&c, &driver, "a");
        c.cool_and_teardown(&driver, grant, &teardown("a")).unwrap();
        scan.wait();
        assert_eq!(
            pending.join().unwrap().unwrap_err().code,
            DriverErrorCode::LeaseFenced
        );
    });
    let grant = acquire(&c, &driver, "a");
    let stale = acquire(&coordinator(&driver, "a"), &driver, "a");
    assert_ne!(stale.generation(), grant.generation());
    let root = tempfile::tempdir().unwrap();
    let store = WorldStore::open(root.path()).unwrap();
    let mut request = RestoreRequest {
        selector: selector("a"),
        bundle_id: BUNDLE.into(),
        snapshot_digest: simbox_kernel::Sha256Digest::of(b"missing"),
        strict_permissions: true,
        quiesce_timeout: TIMEOUT,
        timeout: TIMEOUT,
    };
    assert_eq!(
        c.restore_leased(&driver, &stale, &store, &request)
            .unwrap_err()
            .code,
        DriverErrorCode::LeaseFenced
    );
    request.selector = selector("b");
    assert_eq!(
        c.restore_leased(&driver, &grant, &store, &request)
            .unwrap_err()
            .code,
        DriverErrorCode::IdentityMismatch
    );
    c.release_leased(grant).unwrap();
}

#[test]
fn android_active_grants_and_selectors_cannot_cross_slots() {
    let driver = Mock::new("android", Android);
    let device = |serial: &str, transport: &str| DeviceIdentity::Android {
        avd_name: id("pixel"),
        serial: serial.into(),
        transport_id: Some(transport.into()),
    };
    let a = device("emulator-5554", "5");
    let b = device("emulator-5556", "6");
    let slot = |device: &DeviceIdentity, name: &str| {
        let c = LeaseCoordinator::new(
            SlotBinding {
                node_id: driver.id.clone(),
                backend: Android,
                device: device.clone(),
            },
            LeaseFencingTable::open(id(name), Log::default()).unwrap(),
        );
        let grant = c
            .acquire_leased(
                &driver,
                &device.selector(),
                RunId::new("owner").unwrap(),
                deadline(),
            )
            .unwrap();
        (c, grant)
    };
    let (mut ca, ga) = slot(&a, "a");
    let (cb, gb) = slot(&b, "b");
    let tmp = tempfile::tempdir().unwrap();
    let store = WorldStore::open(tmp.path()).unwrap();
    for (target, grant) in [(&a, &gb), (&b, &ga), (&device("emulator-5554", "6"), &ga)] {
        let req = RestoreRequest {
            selector: target.selector(),
            bundle_id: BUNDLE.into(),
            snapshot_digest: Sha256Digest::of(b"missing"),
            strict_permissions: false,
            quiesce_timeout: TIMEOUT,
            timeout: TIMEOUT,
        };
        assert_eq!(
            ca.restore_leased(&driver, grant, &store, &req)
                .unwrap_err()
                .code,
            DriverErrorCode::IdentityMismatch
        );
        assert_eq!(ca.binding().device, a);
    }
    let stop = |device: &DeviceIdentity| TeardownRequest {
        selector: device.selector(),
        ..teardown("a")
    };
    let Err(TeardownLeaseError::RetainedActive { grant: gb, error }) =
        ca.cool_and_teardown(&driver, gb, &stop(&a))
    else {
        panic!("lost foreign grant")
    };
    assert_eq!(error.code, DriverErrorCode::IdentityMismatch);
    assert_eq!(driver.calls(), 0);
    cb.cool_and_teardown(&driver, gb, &stop(&b)).unwrap();
    ca.cool_and_teardown(&driver, ga, &stop(&a)).unwrap();
    assert_eq!(driver.calls(), 2);
}

#[test]
fn an_app_restore_cannot_refresh_the_android_transport() {
    assert_unverified_rotation_rejected(None);
}

#[test]
fn quick_boot_metadata_without_console_verification_cannot_refresh_the_android_transport() {
    assert_unverified_rotation_rejected(Some("checkpoint"));
}

fn assert_unverified_rotation_rejected(tag: Option<&str>) {
    let tmp = tempfile::tempdir().unwrap();
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    let mut driver = Mock::new("android", Android);
    driver.root = tmp.path().into();
    fs::create_dir(driver.root.join("app")).unwrap();
    let device = |transport: &str| DeviceIdentity::Android {
        avd_name: id("pixel"),
        serial: "emulator-5554".into(),
        transport_id: Some(transport.into()),
    };
    driver.restore_identity = Some(device("6"));
    let original = device("5");
    let mut coord =
        LeaseCoordinator::open_local(&tmp.path().join("leases"), &driver, &original).unwrap();
    let grant = coord
        .acquire_leased(
            &driver,
            &original.selector(),
            RunId::new("owner").unwrap(),
            deadline(),
        )
        .unwrap();
    let capture = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: original.selector(),
                bundle_id: BUNDLE.into(),
                epoch_ms: 1,
                device_snapshot_tag: tag.map(str::to_owned),
                timeout: TIMEOUT,
                quiesce_timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(
        store
            .inspect(&capture.snapshot_digest.to_string())
            .unwrap()
            .metadata
            .get("simbox.driver.android.qb_tag")
            .map(String::as_str),
        tag
    );
    let req = RestoreRequest {
        selector: original.selector(),
        bundle_id: BUNDLE.into(),
        snapshot_digest: capture.snapshot_digest,
        strict_permissions: false,
        quiesce_timeout: TIMEOUT,
        timeout: TIMEOUT,
    };
    let error = coord
        .restore_leased(&driver, &grant, &store, &req)
        .unwrap_err();
    assert_eq!(error.code, DriverErrorCode::IdentityMismatch);
    assert!(error.ownership_unconfirmed);
    assert_eq!(coord.binding().device, original);
}

#[test]
fn wrong_active_target_and_unconfirmed_request_retain_the_grant() {
    let driver = Mock::new("linux", LinuxX86Sim);
    let c = coordinator(&driver, "a");
    let grant = acquire(&c, &driver, "a");
    let mut unconfirmed = teardown("a");
    unconfirmed.require_confirmed_identity = false;
    let Err(TeardownLeaseError::RetainedActive { grant, error }) =
        c.cool_and_teardown(&driver, grant, &unconfirmed)
    else {
        panic!()
    };
    assert_eq!(error.code, DriverErrorCode::InvalidInput);
    let Err(TeardownLeaseError::RetainedActive { grant, error }) =
        c.cool_and_teardown(&driver, grant, &teardown("b"))
    else {
        panic!()
    };
    assert_eq!(error.code, DriverErrorCode::IdentityMismatch);
    assert_eq!(driver.calls(), 0);
    c.cool_and_teardown(&driver, grant, &teardown("a")).unwrap();
    assert_eq!(driver.calls(), 1);
    assert_eq!(c.snapshot().unwrap().state, SlotState::Idle);
}

#[test]
fn a_teardown_the_driver_refuses_never_starts_cooling() {
    let driver = Mock::new("linux", LinuxX86Sim);
    let c = coordinator(&driver, "a");
    let mut grant = acquire(&c, &driver, "a");
    let mut short = teardown("a");
    short.timeout = Duration::from_nanos(1);
    let refusal = || {
        Err(DriverError::new(
            DriverErrorCode::CapabilityUnsupported,
            "no",
        ))
    };
    let checks: [(Check, _, _); 2] = [
        (
            Box::new(refusal),
            teardown("a"),
            DriverErrorCode::CapabilityUnsupported,
        ),
        // The check used up all the time there was.
        (Box::new(|| Ok(())), short, DriverErrorCode::Timeout),
    ];
    for (check, request, code) in checks {
        *driver.check.lock().unwrap() = Some(check);
        let Err(TeardownLeaseError::RetainedActive { grant: kept, error }) =
            c.cool_and_teardown(&driver, grant, &request)
        else {
            panic!()
        };
        assert_eq!(error.code, code);
        assert_eq!(driver.calls(), 0);
        assert!(matches!(c.snapshot().unwrap().state, SlotState::Leased(_)));
        grant = kept;
    }
    // The lease can be given back and taken again.
    c.release_leased(grant).unwrap();
    *driver.check.lock().unwrap() = None;
    let grant = acquire(&c, &driver, "a");
    c.cool_and_teardown(&driver, grant, &teardown("a")).unwrap();
    assert_eq!(driver.calls(), 1);
}

/// A journal on a disk that is busy until the given moment.
struct BusyLog(Log, Arc<Mutex<Instant>>);
impl Journal for BusyLog {
    fn load(&self) -> Result<Vec<Transition>, LeaseError> {
        self.0.load()
    }
    fn append(&mut self, entry: &Transition) -> Result<(), LeaseError> {
        let until = *self.1.lock().unwrap();
        while Instant::now() < until {
            std::thread::yield_now();
        }
        self.0.append(entry)
    }
}

#[test]
fn time_spent_on_the_lease_counts_against_a_teardown() {
    let busy = Duration::from_millis(500);
    for timeout in [TIMEOUT, busy] {
        let driver = Mock::new("linux", LinuxX86Sim);
        let until = Arc::new(Mutex::new(Instant::now()));
        let c = LeaseCoordinator::new(
            SlotBinding {
                node_id: driver.node_id().clone(),
                backend: driver.backend(),
                device: selector("a").expected_identity.unwrap(),
            },
            LeaseFencingTable::open(id("a"), BusyLog(Log::default(), until.clone())).unwrap(),
        );
        let owner = RunId::new("owner").unwrap();
        let grant = c
            .acquire_leased(&driver, &selector("a"), owner, deadline())
            .unwrap();
        *driver.check.lock().unwrap() = Some(Box::new(move || {
            *until.lock().unwrap() = Instant::now() + busy;
            Ok(())
        }));
        let request = TeardownRequest {
            timeout,
            ..teardown("a")
        };
        let result = c.cool_and_teardown(&driver, grant, &request);
        if timeout > busy {
            result.unwrap();
            assert!(*driver.time_given.lock().unwrap() <= timeout - busy);
        } else {
            let Err(TeardownLeaseError::RetainedCooling { grant, error }) = result else {
                panic!()
            };
            assert_eq!(error.code, DriverErrorCode::Timeout);
            assert_eq!(driver.calls(), 0);
            c.finish_cooling_teardown(&driver, grant, &request).unwrap();
        }
        assert_eq!(driver.calls(), 1);
        assert_eq!(c.snapshot().unwrap().state, SlotState::Idle);
    }
}

#[test]
fn cooling_grant_cannot_dispatch_to_another_slot_and_can_retry() {
    let a = Mock::new("first", LinuxX86Sim);
    let b = Mock::new("second", LinuxX86Sim);
    let ca = coordinator(&a, "a");
    let cb = coordinator(&b, "b");
    let ga = acquire(&ca, &a, "a");
    let _gb = acquire(&cb, &b, "b");
    *a.failure.lock().unwrap() = Some(DriverError::new(
        DriverErrorCode::CommandFailed,
        "recoverable",
    ));
    let Err(TeardownLeaseError::RetainedCooling { grant, error }) =
        ca.cool_and_teardown(&a, ga, &teardown("a"))
    else {
        panic!()
    };
    assert_eq!(error.code, DriverErrorCode::CommandFailed);
    let mut unconfirmed = teardown("a");
    unconfirmed.require_confirmed_identity = false;
    let Err(TeardownLeaseError::RetainedCooling { grant, error }) =
        ca.finish_cooling_teardown(&a, grant, &unconfirmed)
    else {
        panic!()
    };
    assert_eq!(error.code, DriverErrorCode::InvalidInput);
    assert_eq!(a.calls(), 1);
    let Err(TeardownLeaseError::RetainedCooling { grant, error }) =
        cb.finish_cooling_teardown(&b, grant, &teardown("b"))
    else {
        panic!()
    };
    assert_eq!(error.code, DriverErrorCode::LeaseFenced);
    assert_eq!(b.calls(), 0);
    assert!(matches!(cb.snapshot().unwrap().state, SlotState::Leased(_)));
    ca.finish_cooling_teardown(&a, grant, &teardown("a"))
        .unwrap();
    assert_eq!(a.calls(), 2);
    assert_eq!(ca.snapshot().unwrap().state, SlotState::Idle);
}

#[derive(Default)]
struct FailFirstBeginCoolLog {
    entries: Vec<Transition>,
    failed_begin_cool: bool,
}

impl Journal for FailFirstBeginCoolLog {
    fn load(&self) -> Result<Vec<Transition>, LeaseError> {
        Ok(self.entries.clone())
    }
    fn append(&mut self, entry: &Transition) -> Result<(), LeaseError> {
        // Entry 0 is Acquire, entry 1 is Release; fail the first BeginCool (index 2).
        if self.entries.len() == 2 && !self.failed_begin_cool {
            self.failed_begin_cool = true;
            return Err(LeaseError::Exhausted);
        }
        self.entries.push(entry.clone());
        Ok(())
    }
}

#[test]
fn local_lease_survives_renames_after_release_and_during_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    let uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    for backend in [LinuxX86Sim, MacNative] {
        let root = tempfile::tempdir()?;
        let driver = Mock::new("local", backend);
        let device = |name: &str| {
            if backend == MacNative {
                DeviceIdentity::CoreSimulator {
                    device_name: id(name),
                    udid: uuid.into(),
                }
            } else {
                DeviceIdentity::X86Sim {
                    device_name: id(name),
                    uuid: uuid.into(),
                    device_dir: Path::new("/devices").join(name),
                }
            }
        };
        let open = |dev| LeaseCoordinator::open_local(&root.path().join("leases"), &driver, dev);
        let owner = RunId::new("owner")?;
        let old = device("before");
        let renamed = device("after");
        let initial = open(&old)?;
        let grant = initial.acquire_leased(&driver, &old.selector(), owner.clone(), deadline())?;
        initial.release_leased(grant)?;
        let released = initial.snapshot()?;
        drop(initial);

        let next = open(&renamed)?;
        assert_eq!(next.snapshot()?, released);
        assert!(matches!(
            next.acquire_leased(&driver, &old.selector(), owner.clone(), deadline()),
            Err(e) if e.code == DriverErrorCode::IdentityMismatch
        ));
        let grant = next.acquire_leased(&driver, &renamed.selector(), owner.clone(), deadline())?;
        assert!(grant.generation() > released.generation);
        drop(next);

        // The writer disappeared with a live grant, then the device was renamed again.
        let current = device("latest");
        let recovery = open(&current)?;
        assert!(matches!(
            recovery.snapshot()?.state,
            SlotState::Recovering(_)
        ));
        assert!(matches!(
            recovery.acquire_leased(&driver, &current.selector(), owner.clone(), deadline()),
            Err(e) if e.code == DriverErrorCode::LeaseFenced
        ));
        assert!(
            recovery
                .reconcile_recovering(&driver, &current.selector(), deadline())
                .is_err()
        );
        *driver.observation.lock().unwrap() = Observation::AllEffectsCleared;
        recovery.reconcile_recovering(&driver, &current.selector(), deadline())?;
        *driver.observation.lock().unwrap() = Observation::RunningAndUnfrozen;
        let fresh = recovery.acquire_leased(&driver, &current.selector(), owner, deadline())?;
        assert!(fresh.generation() > grant.generation());
        recovery.release_leased(fresh)?;
    }
    Ok(())
}

#[test]
fn released_begin_cool_refusal_needs_no_one_shot_reconciliation()
-> Result<(), Box<dyn std::error::Error>> {
    let driver = Mock::new("local", LinuxX86Sim);
    let coordinator = LeaseCoordinator::new(
        SlotBinding {
            node_id: driver.node_id().clone(),
            backend: driver.backend(),
            device: selector("a").expected_identity.unwrap(),
        },
        LeaseFencingTable::open(id("a"), FailFirstBeginCoolLog::default())?,
    );
    let acquire = || {
        coordinator.acquire_leased(
            &driver,
            &selector("a"),
            RunId::new("owner").unwrap(),
            deadline(),
        )
    };
    let failure = coordinator
        .cool_and_teardown(&driver, acquire()?, &teardown("a"))
        .unwrap_err();
    assert!(matches!(
        failure,
        TeardownLeaseError::RetainedReleased { .. }
    ));
    let error = failure.into_one_shot_error();
    assert_eq!(error.code, DriverErrorCode::LeaseFenced);
    assert!(!error.ownership_unconfirmed && !error.requires_reconciliation());
    assert!(!error.hint.unwrap().contains("reconcile"));
    assert_eq!(driver.calls(), 0);
    assert!(matches!(
        coordinator.snapshot()?.state,
        SlotState::Released(_)
    ));
    coordinator.release_leased(acquire()?)?;
    Ok(())
}

#[test]
fn released_grant_retries_begin_cool_and_completes_teardown() {
    let a = Mock::new("first", LinuxX86Sim);
    let b = Mock::new("second", LinuxX86Sim);
    let ca = LeaseCoordinator::new(
        SlotBinding {
            node_id: a.node_id().clone(),
            backend: a.backend(),
            device: selector("a").expected_identity.unwrap(),
        },
        LeaseFencingTable::open(id("a"), FailFirstBeginCoolLog::default()).unwrap(),
    );
    let cb = coordinator(&b, "b");
    let ga = ca
        .acquire_leased(&a, &selector("a"), RunId::new("owner").unwrap(), deadline())
        .unwrap();
    let _gb = acquire(&cb, &b, "b");
    let Err(TeardownLeaseError::RetainedReleased { grant, error }) =
        ca.cool_and_teardown(&a, ga, &teardown("a"))
    else {
        panic!("expected RetainedReleased after pre-write begin_cool refusal");
    };
    assert_eq!(error.code, DriverErrorCode::LeaseFenced);
    assert_eq!(a.calls(), 0);
    assert!(matches!(
        ca.snapshot().unwrap().state,
        SlotState::Released(_)
    ));

    let mut unconfirmed = teardown("a");
    unconfirmed.require_confirmed_identity = false;
    let Err(TeardownLeaseError::RetainedReleased { grant, error }) =
        ca.cool_released_and_teardown(&a, grant, &unconfirmed)
    else {
        panic!("expected RetainedReleased on unconfirmed identity request");
    };
    assert_eq!(error.code, DriverErrorCode::InvalidInput);
    assert_eq!(a.calls(), 0);

    let Err(TeardownLeaseError::RetainedReleased { grant, error }) =
        cb.cool_released_and_teardown(&b, grant, &teardown("b"))
    else {
        panic!("expected RetainedReleased on foreign coordinator");
    };
    assert_eq!(error.code, DriverErrorCode::LeaseFenced);
    assert_eq!(b.calls(), 0);
    assert!(matches!(cb.snapshot().unwrap().state, SlotState::Leased(_)));

    *a.check.lock().unwrap() = Some(Box::new(|| {
        Err(DriverError::new(
            DriverErrorCode::CapabilityUnsupported,
            "no",
        ))
    }));
    let Err(TeardownLeaseError::RetainedReleased { grant, error }) =
        ca.cool_released_and_teardown(&a, grant, &teardown("a"))
    else {
        panic!("expected RetainedReleased when the driver refuses");
    };
    assert_eq!(error.code, DriverErrorCode::CapabilityUnsupported);
    assert_eq!(a.calls(), 0);
    *a.check.lock().unwrap() = None;

    let mut short = teardown("a");
    short.timeout = Duration::from_nanos(1);
    let Err(TeardownLeaseError::RetainedReleased { grant, error }) =
        ca.cool_released_and_teardown(&a, grant, &short)
    else {
        panic!("expected RetainedReleased when no time is left");
    };
    assert_eq!(error.code, DriverErrorCode::Timeout);
    assert_eq!(a.calls(), 0);

    ca.cool_released_and_teardown(&a, grant, &teardown("a"))
        .unwrap();
    assert_eq!(a.calls(), 1);
    assert_eq!(ca.snapshot().unwrap().state, SlotState::Idle);
}

#[test]
fn lost_teardown_reply_requires_replay_and_fresh_affirmative_reconciliation() {
    let driver = Mock::new("linux", LinuxX86Sim);
    let c = coordinator(&driver, "a");
    let grant = acquire(&c, &driver, "a");
    *driver.failure.lock().unwrap() = Some(DriverError {
        ownership_unconfirmed: true,
        ..DriverError::new(DriverErrorCode::UnconfirmedEffect, "lost reply")
    });
    assert!(matches!(
        c.cool_and_teardown(&driver, grant, &teardown("a")),
        Err(TeardownLeaseError::Uncertain(_))
    ));
    let c = c.recover(id("a")).unwrap();
    assert!(matches!(
        c.snapshot().unwrap().state,
        SlotState::Recovering(_)
    ));
    assert!(
        c.reconcile_recovering(&driver, &selector("a"), deadline())
            .is_err()
    );
    *driver.observation.lock().unwrap() = Observation::AllEffectsCleared;
    c.reconcile_recovering(&driver, &selector("a"), deadline())
        .unwrap();
    assert_eq!(c.snapshot().unwrap().state, SlotState::Idle);
}

#[test]
fn stable_wire_errors_and_lease_observations() {
    use DriverErrorCode::*;
    for code in [
        MissingTool,
        MissingCapability,
        UnsupportedHost,
        ProvenanceRefused,
        PolicyDenied,
        CapabilityUnsupported,
        DeviceNotFound,
        IdentityMismatch,
        IdentityAmbiguous,
        LeaseFenced,
        UnconfirmedEffect,
        QuiescenceFailed,
        ContainerViolation,
        InvalidArtifact,
        Timeout,
        CommandFailed,
        IoError,
        InvalidInput,
    ] {
        let json = serde_json::to_string(&code).unwrap();
        assert_eq!(
            serde_json::from_str::<DriverErrorCode>(&json).unwrap(),
            code
        );
    }
    assert_eq!(
        serde_json::to_value(ProvenanceRefused).unwrap(),
        "provenance_refused"
    );
    for (observation, label) in [
        (Observation::Unknown, "unknown"),
        (Observation::AllEffectsCleared, "all_effects_cleared"),
        (Observation::RunningAndUnfrozen, "running_and_unfrozen"),
    ] {
        let mut outcome = Mock::new("host", LinuxX86Sim)
            .teardown(&teardown("a"))
            .unwrap();
        outcome.observation = observation;
        let json = serde_json::to_value(outcome).unwrap();
        assert_eq!(json["observation"], label);
        assert_eq!(
            serde_json::from_value::<TeardownOutcome>(json)
                .unwrap()
                .observation,
            observation
        );
    }
}

#[test]
fn darwin_evidence_requires_matching_model_architecture_vendor_and_hypervisor() {
    for (arch, hv, model, brand, expected) in [
        (
            "arm64",
            "0",
            "MacBookPro18,1",
            "Apple M1 Pro",
            AppleHardware,
        ),
        ("x86_64", "0", "iMacPro1,1", "Intel(R) Xeon", AppleHardware),
        ("aarch64", "1", "VirtualMac2,1", "Apple M3", AppleHardware),
        ("x86_64", "1", "VirtualMac2,1", "Intel", ExternalProvider),
        ("arm64", "0", "VirtualMac2,1", "Apple M3", ExternalProvider),
        ("arm64", "1", "Mac14,6", "Apple M3", ExternalProvider),
        ("arm64", "2", "Mac14,6", "Apple M3", ExternalProvider),
        ("arm64", "0", "Mac14,", "Apple M3", ExternalProvider),
        ("arm64", "0", "Mac14,6", "Apple Intel", ExternalProvider),
        ("x86_64", "0", "MacPro7,1", "Apple M1", ExternalProvider),
        (
            "x86_64",
            "0",
            "MacPro7,1",
            "Intel AMD Ryzen",
            ExternalProvider,
        ),
        ("arm64", "1", "VirtualMac", "Apple VMware", ExternalProvider),
        ("arm64", "0", "Macmini", "Apple Xen", ExternalProvider),
        ("arm64", "1", "VirtualMac", "Apple QEMU", LinuxKvm),
        ("arm64", "0", "MacBookAir", "Apple reims", LinuxKvm),
        ("x86_64", "0", "MacPro7,1", "Common KVM processor", LinuxKvm),
    ] {
        let result = DarwinHardwareCheck::parse(arch, Some(hv), Some(model), Some(brand));
        assert_eq!(result.provenance, expected, "{arch} {hv} {model} {brand}");
        assert_eq!(result.is_apple_virtual_mac, result.verified() && hv == "1");
    }
    assert!(!DarwinHardwareCheck::parse("arm64", None, Some("Mac"), Some("Apple")).verified());
}

struct Sysctl {
    available: bool,
    truncated: bool,
    calls: AtomicUsize,
}
impl ToolRunner for Sysctl {
    fn which(&self, name: &str) -> Option<PathBuf> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(name, "sysctl");
        self.available.then(|| PathBuf::from("/fake/sysctl"))
    }
    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput> {
        assert_eq!(spec.program, Path::new("/fake/sysctl"));
        assert_eq!(spec.args[0], "-n");
        assert!(spec.timeout <= TIMEOUT);
        assert_eq!(spec.max_stdout_bytes, 256 * 1024);
        let value = match spec.args[1].as_str() {
            "kern.hv_vmm_present" => "0\n",
            "hw.model" => "Mac15,3\n",
            "machdep.cpu.brand_string" => "Apple M3\n",
            _ => unreachable!(),
        };
        Ok(CommandOutput {
            status_code: Some(0),
            stdout: value.into(),
            stderr: vec![],
            stdout_truncated: self.truncated,
            stderr_truncated: false,
        })
    }
}

#[test]
fn no_sysctl_on_linux_and_no_trust_in_absent_or_truncated_output() {
    let mut runner = Sysctl {
        available: false,
        truncated: false,
        calls: AtomicUsize::new(0),
    };
    assert!(!DarwinHardwareCheck::probe(&runner, "linux", "arm64", deadline()).verified());
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0);
    assert!(!DarwinHardwareCheck::probe(&runner, "darwin", "arm64", deadline()).verified());
    runner.available = true;
    runner.truncated = true;
    assert!(!DarwinHardwareCheck::probe(&runner, "darwin", "arm64", deadline()).verified());
    runner.truncated = false;
    assert!(DarwinHardwareCheck::probe(&runner, "darwin", "arm64", deadline()).verified());
}

fn script(root: &Path, body: &str) -> CommandSpec {
    // A concurrent spawn can inherit the writer until exec. Read the script
    // through sh so executing a still-open file cannot fail with ETXTBSY.
    let script = root.join("tool with space");
    fs::write(&script, body).unwrap();
    let mut env_overrides = BTreeMap::new();
    for name in [
        "HOME",
        "PATH",
        "SIMBOX_HOME",
        "XDG_CONFIG_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
    ] {
        env_overrides.insert(name.into(), root.to_str().unwrap().into());
    }
    env_overrides.insert("LC_ALL".into(), "POSIX".into());
    CommandSpec {
        program: "/bin/sh".into(),
        args: vec!["-eu".into(), script.to_str().unwrap().into()],
        env_overrides,
        stdin: None,
        max_stdin_bytes: 0,
        timeout: TIMEOUT,
        max_stdout_bytes: 0,
        max_stderr_bytes: 0,
    }
}

#[test]
fn concurrent_binary_pipes_are_bounded_and_oversize_input_never_spawns() {
    let tmp = tempfile::tempdir().unwrap();
    let mut spec = script(
        tmp.path(),
        r#"
        : > "$HOME/started"
        printf '%s' "$LC_ALL" >&2
        /bin/cat "$HOME/large" >&2
        /bin/cat
    "#,
    );
    let data: Vec<u8> = (0..=255).cycle().take(1024 * 1024).collect();
    fs::write(tmp.path().join("large"), &data).unwrap();
    spec.max_stdin_bytes = data.len() - 1;
    spec.max_stdout_bytes = data.len();
    spec.max_stderr_bytes = 1;
    spec.stdin = Some(data.clone());
    assert_eq!(
        DefaultToolRunner.run(&spec).unwrap_err().code,
        DriverErrorCode::InvalidInput
    );
    assert!(!tmp.path().join("started").exists());
    spec.max_stdin_bytes = data.len();
    let out = DefaultToolRunner.run(&spec).unwrap();
    assert_eq!(out.status_code, Some(0));
    assert_eq!(out.stdout, data);
    assert_eq!(out.stderr, b"C");
    assert!(!out.stdout_truncated && out.stderr_truncated);
    spec.max_stdout_bytes = 3;
    let out = DefaultToolRunner.run(&spec).unwrap();
    assert_eq!(out.stdout, [0, 1, 2]);
    assert!(out.stdout_truncated);
}

#[test]
fn cancelled_tool_requires_reconciliation_only_after_dispatch() {
    use simbox_world::cancellation::with_cancellation;
    use std::sync::atomic::AtomicBool;
    let tmp = tempfile::tempdir().unwrap();
    let marker = tmp.path().join("started");
    let spec = script(tmp.path(), r#": > "$HOME/started"; exec /bin/sleep 10"#);
    let flag = Arc::new(AtomicBool::new(true));
    let run = || with_cancellation(flag.clone(), || DefaultToolRunner.run(&spec)).unwrap_err();
    assert!(!run().requires_reconciliation());
    assert!(!marker.exists());

    flag.store(false, Ordering::Relaxed);
    let error = std::thread::scope(|scope| {
        scope.spawn(|| {
            let end = deadline();
            while !marker.exists() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(marker.exists());
            flag.store(true, Ordering::Relaxed);
        });
        run()
    });
    assert_eq!(error.code, DriverErrorCode::UnconfirmedEffect);
    assert!(error.requires_reconciliation());
    // The next request (including recovery) has an independent scope.
    assert!(!simbox_world::cancellation::is_cancelled());
}

#[test]
fn timeout_kills_pipe_holding_descendant_even_after_leader_exit() {
    use std::{
        io::{ErrorKind, Read},
        os::unix::fs::OpenOptionsExt,
    };
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("ready");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let mut reader = fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(&fifo)
        .unwrap();
    let mut spec = script(
        tmp.path(),
        r#"
        (trap '' TERM; exec 3>"$HOME/ready"; printf x >&3; exec /bin/sleep 10) &
        exit 0
    "#,
    );
    spec.timeout = Duration::from_millis(500);
    let start = Instant::now();
    let error = DefaultToolRunner.run(&spec).unwrap_err();
    assert_eq!(error.code, DriverErrorCode::Timeout);
    assert!(error.ownership_unconfirmed && start.elapsed() < TIMEOUT);
    // A readiness byte proves the descendant started. EOF proves it released
    // the additional pipe too, even on systems where it remains a zombie.
    let mut buf = [0];
    reader.read_exact(&mut buf).unwrap();
    assert_eq!(buf, *b"x");
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Err(e) if e.kind() == ErrorKind::WouldBlock && start.elapsed() < TIMEOUT => {
                std::thread::sleep(Duration::from_millis(5))
            }
            other => panic!("descendant still holds the pipe: {other:?}"),
        }
    }
}

#[test]
fn broken_pipe_preserves_nonzero_diagnostics_and_fails_closed_on_zero_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let payload = vec![b'x'; 512 * 1024];

    let mut fail_spec = script(
        tmp.path(),
        r#"
        exec <&-
        printf 'out-diag'
        printf 'err-diag' >&2
        exit 7
    "#,
    );
    fail_spec.stdin = Some(payload.clone());
    fail_spec.max_stdin_bytes = payload.len();
    fail_spec.max_stdout_bytes = 1024;
    fail_spec.max_stderr_bytes = 1024;
    let out = DefaultToolRunner.run(&fail_spec).unwrap();
    assert_eq!(out.status_code, Some(7));
    assert_eq!(out.stdout, b"out-diag");
    assert_eq!(out.stderr, b"err-diag");

    let mut zero_spec = script(
        tmp.path(),
        r#"
        exec <&-
        printf 'ok-but-unread'
        exit 0
    "#,
    );
    zero_spec.stdin = Some(payload.clone());
    zero_spec.max_stdin_bytes = payload.len();
    zero_spec.max_stdout_bytes = 1024;
    zero_spec.max_stderr_bytes = 1024;
    let err = DefaultToolRunner.run(&zero_spec).unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IoError);
    assert!(err.ownership_unconfirmed);
}

#[test]
fn leased_capture_fork_restore_preserves_wal_and_escaped_names() {
    let tmp = common::Fixture::new();
    let root = tmp.path();
    let app = root.join("app");
    for dir in [
        "Documents",
        "Library/Application Support",
        "Library/Preferences",
    ] {
        fs::create_dir_all(app.join(dir)).unwrap();
    }
    let db = "Library/Application Support/app.db";
    common::wal_batch(
        app.join(db),
        "PRAGMA journal_mode=WAL; CREATE TABLE demo(x); INSERT INTO demo VALUES(42);",
    );
    for name in [
        "Documents/.hidden",
        "Documents/two words",
        "Library/Preferences/demo.plist",
        "Documents/keychain-2.db-wal",
    ] {
        fs::write(app.join(name), name).unwrap();
    }
    let mut mock = Mock::new("linux", LinuxX86Sim);
    mock.root = root.into();
    let registry = DriverRegistry::from_drivers(vec![Box::new(mock)]).unwrap();
    let (driver, _) = registry
        .route(Verify, &PolicyConfig::default(), deadline())
        .unwrap();
    let mut c = coordinator(driver, "a");
    let grant = acquire(&c, driver, "a");
    let store = WorldStore::open_with_copy_mode(root.join("store"), CopyMode::ForceCopy).unwrap();
    let sel = selector("a");
    let capture = c
        .capture_leased(
            driver,
            &grant,
            &store,
            &CaptureRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE.into(),
                epoch_ms: 5,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(capture.excluded_paths, ["Documents/keychain-2.db-wal"]);
    let fork = store
        .fork_world(&capture.snapshot_digest.to_string(), "child")
        .unwrap();
    assert!(
        fork.path()
            .join("state/application_support/app.db-wal")
            .is_file()
    );
    fs::write(fork.path().join("state/preferences/demo.plist"), "changed").unwrap();
    let child = store
        .snap_fork_with_metadata(&fork, 5, capture.snapshot.unwrap().manifest.metadata)
        .unwrap();
    let restored = c
        .restore_leased(
            driver,
            &grant,
            &store,
            &RestoreRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE.into(),
                snapshot_digest: child.digest.parse().unwrap(),
                strict_permissions: true,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    for stats in [capture.copy_stats, fork.copy_stats, restored.copy_stats] {
        assert_eq!(stats.strategy(), Some(CopyStrategy::Copy));
        assert_eq!(stats.reflink_files, 0);
        assert!(stats.copy_files > 0);
    }
    let out = root.join("restored");
    assert!(!out.join("Documents/keychain-2.db-wal").exists());
    for name in ["Documents/.hidden", "Documents/two words"] {
        assert_eq!(fs::read_to_string(out.join(name)).unwrap(), name);
    }
    assert_eq!(
        fs::read_to_string(out.join("Library/Preferences/demo.plist")).unwrap(),
        "changed"
    );
    let conn = rusqlite::Connection::open(out.join(db)).unwrap();
    assert_eq!(
        conn.query_row("SELECT x FROM demo", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        42
    );
    c.cool_and_teardown(driver, grant, &teardown("a")).unwrap();
}

#[test]
fn staging_rejects_links_traversal_and_oversized_preferences_atomically() {
    let tmp = common::Fixture::new();
    let root = tmp.path();
    let src = root.join("app");
    let dest = root.join("stage");
    let mut m = DriverCaptureManifest::new(Android, BUNDLE);
    for bad in [
        "files/../secret",
        "files/a..b",
        "files//x",
        "files/./x",
        "files/a\0b",
        "files/x\n",
        "/files/a",
        "files/keychains/x",
        "Documents/x",
    ] {
        assert_eq!(
            m.encode_path(bad).unwrap_err().code,
            DriverErrorCode::ContainerViolation
        );
    }
    fs::create_dir(&src).unwrap();
    let files = src.join("files");
    symlink(root, &files).unwrap();
    let mut refuse = || {
        assert_eq!(
            stage_container(&src, &dest, &mut m, CopyMode::ForceCopy)
                .unwrap_err()
                .code,
            DriverErrorCode::ContainerViolation
        );
        assert!(!dest.exists());
    };
    refuse();
    fs::remove_file(&files).unwrap();
    fs::create_dir(&files).unwrap();
    let leaf = files.join("a.json");
    symlink(root.join("missing"), &leaf).unwrap();
    refuse();
    fs::remove_file(&leaf).unwrap();
    let hard_target = root.join("hardlink_outside.txt");
    fs::write(&hard_target, "linked").unwrap();
    fs::hard_link(&hard_target, &leaf).unwrap();
    refuse();
    fs::remove_file(&leaf).unwrap();
    fs::File::create(&leaf).unwrap().set_len(4194305).unwrap();
    refuse();
    fs::remove_file(&leaf).unwrap();

    // A destination inside the live container is refused before any
    // private stage is created there, leaving the container untouched.
    let inside = files.join("stage");
    let before: Vec<_> = fs::read_dir(&files)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        stage_container(&src, &inside, &mut m, CopyMode::ForceCopy)
            .unwrap_err()
            .code,
        DriverErrorCode::ContainerViolation
    );
    let after: Vec<_> = fs::read_dir(&files)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before, after);
}

#[test]
fn bundle_id_validation_allows_underscores_for_non_android_only() {
    for backend in [LinuxX86Sim, MacNative] {
        for ok in [
            "com.example.my_app",
            "com.example.my_app-1",
            "com.example_org.demo-app_2",
            "a1",
        ] {
            assert!(
                DriverCaptureManifest::new(backend, ok).metadata().is_ok(),
                "{backend:?} should accept {ok}"
            );
        }
        for bad in [
            "_leading.app",
            "-leading.app",
            "a",
            "com..app",
            "com.bad/app",
        ] {
            assert_eq!(
                DriverCaptureManifest::new(backend, bad)
                    .metadata()
                    .unwrap_err()
                    .code,
                DriverErrorCode::ContainerViolation,
                "{backend:?} should reject {bad}"
            );
        }
    }
    assert!(
        DriverCaptureManifest::new(Android, "com.example.my_app")
            .metadata()
            .is_ok()
    );
    for bad in ["com.example.my-app", "com.1bad", "nodot", "_com.example"] {
        assert_eq!(
            DriverCaptureManifest::new(Android, bad)
                .metadata()
                .unwrap_err()
                .code,
            DriverErrorCode::ContainerViolation,
            "Android should reject {bad}"
        );
    }
}

#[test]
fn restore_container_maps_missing_driver_manifest_to_invalid_artifact() {
    let tmp = common::Fixture::new();
    let root = tmp.path();
    let raw = root.join("raw");
    fs::create_dir_all(&raw).unwrap();
    fs::write(raw.join("plain.txt"), "no manifest").unwrap();
    let store = WorldStore::open_with_copy_mode(root.join("store"), CopyMode::ForceCopy).unwrap();
    let snap = store.snap_with_metadata(&raw, 1, BTreeMap::new()).unwrap();
    let err = restore_container(
        &store,
        snap.digest.parse().unwrap(),
        &root.join("restored"),
        LinuxX86Sim,
        BUNDLE,
    )
    .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::InvalidArtifact);
}

#[test]
fn mismatched_or_malformed_selectors_never_acquire() {
    let driver = Mock::new("linux", LinuxX86Sim);
    for device in [
        None,
        Some(DeviceIdentity::CoreSimulator {
            device_name: id("a"),
            udid: "00000000-0000-4000-8000-00000000000a".into(),
        }),
        Some(DeviceIdentity::X86Sim {
            device_name: id("a"),
            uuid: "bad".into(),
            device_dir: "../devices".into(),
        }),
    ] {
        let mut binding = coordinator(&driver, "a").binding().clone();
        if let Some(ref value) = device {
            binding.device = value.clone();
        }
        let c = LeaseCoordinator::new(
            binding,
            LeaseFencingTable::open(id("a"), Log::default()).unwrap(),
        );
        let sel = DeviceSelector {
            name: id("a"),
            expected_identity: device,
        };
        assert_eq!(
            c.acquire_leased(&driver, &sel, RunId::new("owner").unwrap(), deadline())
                .unwrap_err()
                .code,
            DriverErrorCode::IdentityMismatch
        );
        assert_eq!(c.snapshot().unwrap().state, SlotState::Idle);
    }
}

#[test]
fn one_shot_teardown_reconciles_only_abandoned_active_and_cooling_grants()
-> Result<(), Box<dyn std::error::Error>> {
    let mut table = LeaseFencingTable::open(id("phone"), Log::default())?;
    let owner = RunId::new("test")?;
    let acquire = |table: &mut LeaseFencingTable<Log>| {
        let snapshot = table.snapshot()?;
        let evidence = Evidence {
            slot: snapshot.slot.clone(),
            revision: snapshot.revision,
            observation: Observation::RunningAndUnfrozen,
        };
        table.acquire(owner.clone(), &evidence)
    };
    let refusal = || DriverError {
        hint: Some("check identity".into()),
        source: Some(Box::new(std::io::Error::other("inventory"))),
        ..DriverError::new(DriverErrorCode::IdentityMismatch, "refused")
    };
    let check = |failure: TeardownLeaseError, expected| {
        let error = failure.into_one_shot_error();
        assert_eq!(error.requires_reconciliation(), expected);
        assert!(!error.ownership_unconfirmed);
        assert_eq!(error.code, DriverErrorCode::IdentityMismatch);
        assert_eq!(error.message, "refused");
        assert_eq!(error.hint.as_deref(), Some("check identity"));
        let mut cause = error.source.as_deref().map(|e| e as &dyn std::error::Error);
        while let Some(next) = cause.and_then(|e| e.source()) {
            cause = Some(next);
        }
        assert_eq!(cause.map(ToString::to_string).as_deref(), Some("inventory"));
    };
    check(
        TeardownLeaseError::RetainedActive {
            grant: acquire(&mut table)?,
            error: refusal(),
        },
        true,
    );
    let mut table = LeaseFencingTable::open(id("phone"), Log::default())?;
    let grant = acquire(&mut table)?;
    let released = table.release(grant).map_err(|_| "release")?;
    check(
        TeardownLeaseError::RetainedReleased {
            grant: released,
            error: refusal(),
        },
        false,
    );
    let grant = acquire(&mut table)?;
    let released = table.release(grant).map_err(|_| "release")?;
    let cooling = table.begin_cool(released).map_err(|_| "cool")?;
    check(
        TeardownLeaseError::RetainedCooling {
            grant: cooling,
            error: refusal(),
        },
        true,
    );
    Ok(())
}

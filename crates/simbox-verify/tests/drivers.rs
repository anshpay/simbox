#![cfg(test)]

//! Exercise the real Mac adapter and its store, with no host tools or devices.
use serde_json::json;
use simbox_verify::session::drivers::{Drivers, Operation, Outcome};
use simbox_world::{
    CopyMode, CopyStrategy, WorldStore,
    drivers::{mac_native::MacNativeDriver, *},
};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const UDID: &str = "11111111-2222-4333-8444-555555555555";
const BUNDLE: &str = "com.example.app";

struct Host {
    root: tempfile::TempDir,
    genuine: bool,
    missing: bool,
    stopped: AtomicBool,
    lose_ack: AtomicBool,
}

impl Host {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            genuine: true,
            missing: false,
            stopped: AtomicBool::new(false),
            lose_ack: AtomicBool::new(false),
        }
    }

    fn session(self: &Arc<Self>) -> Drivers {
        let driver = MacNativeDriver::new("mock-mac".parse().unwrap(), self.clone())
            .with_host("darwin", "aarch64")
            .with_staging_root(self.root.path().join("staging"));
        Drivers::new(
            DriverRegistry::from_drivers(vec![Box::new(driver)]).unwrap(),
            Some(self.root.path().into()),
            CopyMode::ForceCopy,
        )
    }

    fn identity(self: &Arc<Self>) -> DeviceIdentity {
        self.session()
            .devices(BackendKind::MacNative)
            .unwrap()
            .devices
            .remove(0)
            .identity
    }
}

impl ToolRunner for Host {
    fn which(&self, name: &str) -> Option<PathBuf> {
        (!(self.missing && name == "xcrun")).then(|| name.into())
    }

    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput> {
        let args: Vec<_> = spec.args.iter().map(String::as_str).collect();
        let stdout = match args.as_slice() {
            ["-n", "kern.hv_vmm_present"] => "0".into(),
            ["-n", "hw.model"] => "Mac15,6".into(),
            ["-n", "machdep.cpu.brand_string"] => if self.genuine { "Apple M3" } else { "QEMU" }.into(),
            ["-version"] => "Xcode 27.2".into(),
            ["simctl","list","runtimes","--json"] => json!({"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2","platform":"iOS","isAvailable":true}]}).to_string(),
            ["simctl","list","devices","--json"] => {
                let state = if self.stopped.load(Ordering::SeqCst) { "Shutdown" } else { "Booted" };
                json!({"devices":{"com.apple.CoreSimulator.SimRuntime.iOS-27-2":[{"name":"Phone","udid":UDID,"state":state,"isAvailable":true}]}}).to_string()
            }
            ["simctl","terminate",UDID,BUNDLE] => String::new(),
            ["simctl","get_app_container",UDID,BUNDLE,"data"] => self.root.path().join("app").display().to_string(),
            ["simctl","shutdown",UDID] => {
                assert!(!self.stopped.swap(true, Ordering::SeqCst), "repeated shutdown");
                if self.lose_ack.load(Ordering::SeqCst) {
                    return Err(DriverError::new(DriverErrorCode::UnconfirmedEffect, "reply lost"));
                }
                String::new()
            }
            _ => panic!("unexpected tool call: {args:?}"),
        };
        Ok(CommandOutput {
            status_code: Some(0),
            stdout: stdout.into_bytes(),
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }
}

#[test]
fn missing_tools_and_failed_hardware_are_distinct() {
    let host = Arc::new(Host {
        missing: true,
        ..Host::new()
    });
    let policy = PolicyConfig::default();
    assert_eq!(
        host.session()
            .route(StepKind::Sign, None, &policy)
            .unwrap_err()
            .code,
        DriverErrorCode::MissingCapability
    );
    assert_eq!(
        host.session()
            .devices(BackendKind::MacNative)
            .unwrap_err()
            .code,
        DriverErrorCode::MissingTool
    );
    let host = Arc::new(Host {
        genuine: false,
        ..Host::new()
    });
    assert_eq!(
        host.session()
            .route(StepKind::Sign, None, &policy)
            .unwrap_err()
            .code,
        DriverErrorCode::ProvenanceRefused
    );
    assert_eq!(
        host.session()
            .devices(BackendKind::MacNative)
            .unwrap_err()
            .code,
        DriverErrorCode::ProvenanceRefused
    );
    assert!(
        Arc::new(Host::new())
            .session()
            .route(StepKind::Sign, None, &policy)
            .unwrap()
            .provenance_verified
    );
}

#[test]
fn capture_restore_and_explicit_stop_reopen_the_same_lease() {
    let host = Arc::new(Host::new());
    let root = host.root.path();
    fs::create_dir_all(root.join("app/Documents")).unwrap();
    fs::create_dir_all(root.join("app/Library/Preferences")).unwrap();
    let data = root.join("app/Documents/test.json");
    fs::write(&data, b"{}").unwrap();
    let policy = PolicyConfig::default();
    let id = host.identity();
    let captured = host
        .session()
        .run(
            id.clone(),
            &policy,
            Operation::Capture {
                bundle_id: BUNDLE.into(),
                epoch_ms: 7,
                device_snapshot_tag: None,
            },
        )
        .unwrap();
    assert_eq!(json!(captured)["capture"]["copy_strategy"], "copy");
    let Outcome::Capture(capture) = captured.outcome else {
        panic!()
    };
    let store = WorldStore::open_with_copy_mode(root.join("worlds"), CopyMode::ForceCopy).unwrap();
    let fork = store
        .fork_world(&capture.snapshot_digest.to_string(), "control")
        .unwrap();
    assert_eq!(
        fs::read(fork.path().join("state/documents/test.json")).unwrap(),
        b"{}"
    );
    fs::write(&data, b"changed").unwrap();
    let restored = host
        .session()
        .run(
            id.clone(),
            &policy,
            Operation::Restore {
                bundle_id: BUNDLE.into(),
                snapshot_digest: capture.snapshot_digest,
                strict_permissions: true,
            },
        )
        .unwrap();
    let Outcome::Restore(restore) = restored.outcome else {
        panic!()
    };
    assert_eq!(restore.copy_strategy, Some(CopyStrategy::Copy));
    assert_eq!(fs::read(data).unwrap(), b"{}");
    assert!(!host.stopped.load(Ordering::SeqCst));
    let mut stale = id.clone();
    if let DeviceIdentity::CoreSimulator { udid, .. } = &mut stale {
        udid.replace_range(0..1, "9");
    }
    assert_eq!(
        host.session()
            .run(stale, &policy, Operation::Teardown)
            .unwrap_err()
            .code,
        DriverErrorCode::IdentityMismatch
    );
    let outcome = host
        .session()
        .run(id, &policy, Operation::Teardown)
        .unwrap();
    assert_eq!(
        json!(outcome)["teardown"]["observation"],
        "all_effects_cleared"
    );
    assert!(host.stopped.load(Ordering::SeqCst));
}

#[test]
fn lost_shutdown_ack_fences_new_mutations_until_reconciled() {
    let host = Arc::new(Host::new());
    let id = host.identity();
    host.lose_ack.store(true, Ordering::SeqCst);
    let run = |op| host.session().run(id.clone(), &PolicyConfig::default(), op);
    assert!(run(Operation::Teardown).unwrap_err().ownership_unconfirmed);
    host.stopped.store(false, Ordering::SeqCst);
    assert_eq!(
        run(Operation::Teardown).unwrap_err().code,
        DriverErrorCode::LeaseFenced
    );
    assert_eq!(
        run(Operation::Reconcile).unwrap_err().code,
        DriverErrorCode::LeaseFenced
    );
    host.stopped.store(true, Ordering::SeqCst);
    run(Operation::Reconcile).unwrap();
    host.stopped.store(false, Ordering::SeqCst);
    host.lose_ack.store(false, Ordering::SeqCst);
    run(Operation::Teardown).unwrap();
}

#[test]
fn a_second_writer_and_symlinked_journal_cannot_stop_the_device() {
    use std::os::unix::fs::symlink;

    let host = Arc::new(Host::new());
    let id = host.identity();
    let driver = MacNativeDriver::new("mock-mac".parse().unwrap(), host.clone());
    let root = host.root.path().join("driver-leases");
    let first = LeaseCoordinator::open_local(&root, &driver, &id).unwrap();
    let stop = || {
        host.session()
            .run(id.clone(), &PolicyConfig::default(), Operation::Teardown)
    };
    assert!(stop().unwrap_err().requires_reconciliation());
    drop(first);
    let journal = fs::read_dir(&root).unwrap().next().unwrap().unwrap().path();
    let saved = host.root.path().join("original");
    fs::rename(&journal, &saved).unwrap();
    symlink(&saved, &journal).unwrap();
    assert!(stop().is_err());
    assert!(!host.stopped.load(Ordering::SeqCst));
    assert!(fs::read(&saved).unwrap().is_empty());
    fs::remove_file(&journal).unwrap();
    fs::rename(&saved, &journal).unwrap();
    stop().unwrap();
}

#[test]
fn a_snapshot_pin_cannot_attest_to_hardware() {
    use simbox_verify::{
        session,
        spec::{PinnedSpec, init_spec},
    };
    use simbox_world::EvidenceTier;
    let root = tempfile::tempdir().unwrap();
    let starter = init_spec(&root.path().join("fixture.simspec")).unwrap();
    let spec = PinnedSpec::load(&starter.spec, None).unwrap();
    let result = session::verify(&spec, &starter.world, None).unwrap();
    assert_eq!(result.receipt.evidence_tier, "snapshot");
    result
        .kernel_receipt
        .verify(result.kernel_pin, EvidenceTier::DeterministicSim)
        .unwrap();
    assert!(
        result
            .kernel_receipt
            .verify(result.kernel_pin, EvidenceTier::LiveHardware)
            .is_err()
    );
}

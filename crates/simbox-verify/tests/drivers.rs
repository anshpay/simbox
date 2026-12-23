#![cfg(test)]

//! Exercise real driver adapters and their stores, with no host tools or devices.
use serde_json::json;
use simbox_verify::session::drivers::{Drivers, Operation, Outcome, ReleaseFailure};
use simbox_world::{
    CopyMode, CopyStrategy, WorldStore,
    drivers::{
        mac_native::MacNativeDriver,
        x86sim::{X86SimConfig, X86SimDriver},
        *,
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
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
    fail_release: AtomicBool,
}

impl Host {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            genuine: true,
            missing: false,
            stopped: AtomicBool::new(false),
            lose_ack: AtomicBool::new(false),
            fail_release: AtomicBool::new(false),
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
            ["simctl","get_app_container",UDID,BUNDLE,"data"] => {
                if self.fail_release.load(Ordering::SeqCst) {
                    // Simulate a torn write after acquisition. The next append
                    // observes the unexpected file length and refuses release.
                    use std::io::Write;
                    let journal = fs::read_dir(self.root.path().join("driver-leases"))?
                        .next().ok_or_else(|| std::io::Error::other("missing journal"))??;
                    fs::OpenOptions::new().append(true).open(journal.path())?.write_all(b"!")?;
                }
                self.root.path().join("app").display().to_string()
            },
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
        DriverErrorCode::MissingTool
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
fn cancelled_admission_never_takes_a_lease_or_stops_the_device() {
    let host = Arc::new(Host::new());
    let id = host.identity();
    let stop = || {
        host.session()
            .run(id.clone(), &PolicyConfig::default(), Operation::Teardown)
    };
    let error =
        simbox_verify::with_cancellation(Arc::new(AtomicBool::new(true)), stop).unwrap_err();
    assert!(!error.requires_reconciliation());
    assert!(!host.root.path().join("driver-leases").exists());
    assert!(!host.stopped.load(Ordering::SeqCst));
    stop().unwrap();
    assert!(host.stopped.load(Ordering::SeqCst));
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
fn failed_release_keeps_the_committed_capture_restore_or_original_error()
-> Result<(), Box<dyn std::error::Error>> {
    for case in ["capture", "restore", "missing container"] {
        let host = Arc::new(Host::new());
        let id = host.identity();
        let run = |op| host.session().run(id.clone(), &PolicyConfig::default(), op);
        let capture = || Operation::Capture {
            bundle_id: BUNDLE.into(),
            epoch_ms: 7,
            device_snapshot_tag: None,
        };
        let data = host.root.path().join("app/Documents/data");
        if case != "missing container" {
            fs::create_dir_all(host.root.path().join("app/Documents"))?;
            fs::create_dir_all(host.root.path().join("app/Library/Preferences"))?;
            fs::write(&data, "saved")?;
        }
        let operation = if case == "restore" {
            let Outcome::Capture(saved) = run(capture())?.outcome else {
                return Err("expected capture".into());
            };
            fs::write(&data, "changed")?;
            Operation::Restore {
                bundle_id: BUNDLE.into(),
                snapshot_digest: saved.snapshot_digest,
                strict_permissions: true,
            }
        } else {
            capture()
        };
        host.fail_release.store(true, Ordering::SeqCst);
        let error = run(operation).err().ok_or("expected release failure")?;
        assert!(error.requires_reconciliation());
        let failure = error
            .source
            .as_deref()
            .and_then(|e| e.downcast_ref::<ReleaseFailure>())
            .ok_or("missing release failure")?;
        assert_eq!(failure.release.code, DriverErrorCode::UnconfirmedEffect);
        match (case, &failure.operation) {
            ("capture", Ok(Outcome::Capture(saved))) => {
                let snapshot = saved.snapshot.as_ref().ok_or("missing snapshot handle")?;
                assert_eq!(snapshot.digest, saved.snapshot_digest.to_string());
                assert_eq!(saved.files_captured, 1);
            }
            ("restore", Ok(Outcome::Restore(restored))) => {
                assert_eq!(restored.identity, id);
                assert_eq!(fs::read_to_string(data)?, "saved");
            }
            ("missing container", Err(original)) => {
                assert_eq!(original.code, DriverErrorCode::ContainerViolation);
                assert!(error.message.contains(&original.message));
                assert!(original.source.is_some());
            }
            _ => return Err(format!("unexpected {case} result: {failure:?}").into()),
        }
    }
    Ok(())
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

struct Inventory {
    path: PathBuf,
    stopped: AtomicBool,
}
impl ToolRunner for Inventory {
    fn which(&self, _: &str) -> Option<PathBuf> {
        None
    }

    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput> {
        let args: Vec<_> = spec.args.iter().map(String::as_str).collect();
        let response = match args.as_slice() {
            ["check", "--no-aot", "--json"] => json!({"schema":1,"ready":true,"checks":[]}),
            ["runtime", "list", "--json"] => json!({"schema":1,"runtimes":[
                {"name":"iOS 27.2","build":"24A","platform":"ios","downloaded":true}
            ]}),
            ["gpu", ..] => json!({}),
            ["device", "list", "--json"] => {
                let state = if self.stopped.load(Ordering::SeqCst) {
                    "off"
                } else {
                    "running"
                };
                json!({"schema":1,"phones":[{"id":"device-a64-phone","name":"phone","path":self.path,"state":state}]})
            }
            _ => {
                return Err(DriverError::new(
                    DriverErrorCode::CommandFailed,
                    "unexpected x86sim command",
                ));
            }
        };
        Ok(CommandOutput {
            status_code: Some(0),
            stdout: response.to_string().into_bytes(),
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }
}

fn x86sim_session(host: &Arc<Inventory>, root: &Path) -> DriverResult<Drivers> {
    let driver = X86SimDriver::with_config(X86SimConfig {
        runner: host.clone(),
        simbox_home: root.into(),
        x86sim_data_dir: root.into(),
        proc_root: root.join("proc"),
        x86sim_binary: Some(root.join("x86sim-bin")),
        host_os: "linux".into(),
        host_arch: "x86_64".into(),
        ..X86SimConfig::default_host()
    });
    Ok(Drivers::new(
        DriverRegistry::from_drivers(vec![Box::new(driver)])?,
        Some(root.into()),
        CopyMode::ForceCopy,
    ))
}

#[test]
fn a_refused_x86sim_stop_gives_the_lease_back() -> Result<(), Box<dyn std::error::Error>> {
    for (case, code) in [
        ("paired", DriverErrorCode::CapabilityUnsupported),
        ("unverified process", DriverErrorCode::CapabilityUnsupported),
        ("no process", DriverErrorCode::QuiescenceFailed),
    ] {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let host = Arc::new(Inventory {
            path: root.join("var/device-a64-phone"),
            stopped: AtomicBool::new(false),
        });
        fs::create_dir_all(&host.path)?;
        let marks = format!("SIMULATOR_UDID={UDID}\n");
        fs::write(host.path.join("sim.env"), &marks)?;
        fs::create_dir(root.join("proc"))?;
        fs::write(root.join("x86sim-bin"), "fixture")?;
        let guest = root.join("proc/46009");
        match case {
            "paired" => fs::write(
                root.join("var/device_pairs.json"),
                format!(
                    r#"{{"pairs":{{"P":{{"companion":"{UDID}","gizmo":"W","active":true}}}}}}"#
                ),
            )?,
            "unverified process" => {
                fs::create_dir(&guest)?;
                fs::write(
                    guest.join("stat"),
                    "46009 (app) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0\n",
                )?;
                fs::write(guest.join("cmdline"), "app")?;
                fs::write(guest.join("environ"), marks.trim_end())?;
            }
            _ => {}
        }
        let session = || x86sim_session(&host, &root);
        let id = session()?
            .devices(BackendKind::LinuxX86Sim)?
            .devices
            .remove(0)
            .identity;
        let stop = || session()?.run(id.clone(), &PolicyConfig::default(), Operation::Teardown);
        // This x86Sim fails on any command that is not a question.
        let mut refusals = Vec::new();
        for _ in 0..2 {
            let Err(err) = stop() else {
                return Err(format!("{case}: not refused").into());
            };
            assert_eq!(err.code, code, "{case}: {err}");
            assert!(!err.requires_reconciliation(), "{case}: {err}");
            refusals.push(err.to_string());
        }
        // A lease that is still held would give a lease error the second time.
        assert_eq!(refusals[0], refusals[1], "{case}");
    }
    Ok(())
}

#[test]
fn leased_x86sim_restore_requires_a_stopped_device_and_releases_the_slot()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let host = Arc::new(Inventory {
        path: root.join("var/device-a64-phone"),
        stopped: AtomicBool::new(false),
    });
    let app = host.path.join("app-state").join(BUNDLE);
    fs::create_dir_all(app.join("Documents"))?;
    fs::write(
        host.path.join("sim.env"),
        format!("SIMULATOR_UDID={UDID}\n"),
    )?;
    let file = app.join("Documents/data");
    fs::write(&file, "snapshot")?;
    let mut manifest = DriverCaptureManifest::new(BackendKind::LinuxX86Sim, BUNDLE);
    let stage = root.join("stage");
    stage_container(&app, &stage, &mut manifest, CopyMode::ForceCopy)?;
    let store = WorldStore::open_with_copy_mode(root.join("worlds"), CopyMode::ForceCopy)?;
    let snapshot = store.snap_with_metadata(&stage, 0, manifest.metadata()?)?;
    let snapshot_digest = snapshot.digest.parse()?;
    fs::write(&file, "live")?;
    fs::create_dir(root.join("proc"))?;
    fs::write(root.join("x86sim-bin"), "fixture")?;
    let session = || x86sim_session(&host, &root);
    let id = session()?
        .devices(BackendKind::LinuxX86Sim)?
        .devices
        .remove(0)
        .identity;
    let restore = || {
        session()?.run(
            id.clone(),
            &PolicyConfig::default(),
            Operation::Restore {
                bundle_id: BUNDLE.into(),
                snapshot_digest,
                strict_permissions: false,
            },
        )
    };
    assert!(matches!(restore(), Err(e) if e.code == DriverErrorCode::QuiescenceFailed));
    assert_eq!(fs::read_to_string(&file)?, "live");
    host.stopped.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        fs::write(&file, "changed")?;
        assert!(matches!(restore()?.outcome, Outcome::Restore(r) if r.identity == id));
        assert_eq!(fs::read_to_string(&file)?, "snapshot");
    }
    Ok(())
}

#[test]
fn android_preflight_reports_missing_token_only_for_the_selected_serial() {
    struct MixedInventory;
    impl ToolRunner for MixedInventory {
        fn which(&self, name: &str) -> Option<PathBuf> {
            Some(name.into())
        }

        fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput> {
            let args: Vec<_> = spec.args.iter().map(String::as_str).collect();
            let stdout = match args.as_slice() {
                ["version"] => "Android Debug Bridge version 1.0.41\n",
                ["-accel-check"] => "accel:\n0\nKVM is installed and usable.\naccel\n",
                ["-list-avds"] => "pixel\n",
                ["devices", "-l"] => {
                    "emulator-5554 device transport_id:1\nemulator-5556 device transport_id:2\n"
                }
                ["-s", "emulator-5554", "emu", "avd", "name"] => {
                    "KO: unknown command, try 'help'\n"
                }
                ["-s", "emulator-5556", "emu", "avd", "name"] => "pixel\nOK\n",
                _ => panic!("unexpected dispatch {args:?}"),
            };
            Ok(CommandOutput {
                status_code: Some(0),
                stdout: stdout.into(),
                stderr: vec![],
                stdout_truncated: false,
                stderr_truncated: false,
            })
        }
    }
    let root = tempfile::tempdir().unwrap();
    let image = "system-images/android-35/google_apis/x86_64";
    let files = root.path().join(image);
    fs::create_dir_all(&files).unwrap();
    for file in ["kernel-ranchu", "ramdisk.img", "system.img"] {
        fs::write(files.join(file), b"image").unwrap();
    }
    let avd = root.path().join("pixel.avd");
    fs::create_dir(&avd).unwrap();
    fs::write(
        avd.join("config.ini"),
        format!("abi.type=x86_64\nimage.sysdir.1={image}/\n"),
    )
    .unwrap();
    let run = |serial: &str, transport: &str| {
        let driver = android::AndroidDriver::with_config(
            "android".parse().unwrap(),
            Arc::new(MixedInventory),
            android::AndroidDriverConfig {
                host_os: "linux".into(),
                host_arch: "x86_64".into(),
                sdk_roots: Some(vec![root.path().into()]),
                avd_home_dirs: Some(vec![root.path().into()]),
                simbox_home: Some(root.path().into()),
                console_auth_token_paths: Some(vec![]),
                kvm_override: Some(true),
                gpu_override: Some(None),
                ..Default::default()
            },
        );
        let session = Drivers::new(
            DriverRegistry::from_drivers(vec![Box::new(driver)]).unwrap(),
            Some(root.path().into()),
            CopyMode::ForceCopy,
        );
        session
            .run(
                DeviceIdentity::Android {
                    avd_name: "pixel".parse().unwrap(),
                    serial: serial.into(),
                    transport_id: Some(transport.into()),
                },
                &PolicyConfig::default(),
                Operation::Capture {
                    bundle_id: BUNDLE.into(),
                    epoch_ms: 0,
                    device_snapshot_tag: Some("123".into()),
                },
            )
            .unwrap_err()
    };
    let missing = run("emulator-5554", "1");
    assert_eq!(missing.code, DriverErrorCode::MissingCapability);
    assert!(missing.message.contains(".emulator_console_auth_token"));
    assert!(!missing.requires_reconciliation());
    // The verified peer reaches the driver's numeric-tag guard.
    assert_eq!(
        run("emulator-5556", "2").code,
        DriverErrorCode::InvalidInput
    );
    assert_eq!(
        run("emulator-5556", "3").code,
        DriverErrorCode::IdentityMismatch
    );
}

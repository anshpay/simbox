#![cfg(test)]
#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::{MetadataExt, symlink},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use simbox_kernel::{
    MonotonicGen, RunId, SafeSegment,
    lease::{Observation, SlotState},
    provenance::{BackendKind, HardwareProvenance, PolicyConfig, StepKind},
};
use simbox_world::{
    CopyMode, CopyStrategy, WorldStore,
    drivers::{
        BootRequest, CaptureRequest, CommandOutput, CommandSpec, ConsistencyBoundary,
        DeviceIdentity, DeviceSelector, DriverCaptureManifest, DriverErrorCode, DriverReadiness,
        DriverRegistry, LifecycleTransition, RestoreRequest, TeardownLeaseError, TeardownMode,
        TeardownRequest, ToolRunner, WorldDriver, mac_native::MacNativeDriver, restore_container,
        stage_container,
    },
};
use tempfile::TempDir;

const UDID_PRIMARY: &str = "11111111-2222-4333-8444-555555555555";
const UDID_OTHER: &str = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE";
const UDID_CLONE: &str = "99999999-8888-4777-8666-555555555555";
const BUNDLE_UNDERSCORE: &str = "com.example.my_app_v2";
const TIMEOUT: Duration = Duration::from_secs(5);

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}

fn seg(s: &str) -> SafeSegment {
    SafeSegment::new(s).expect("valid SafeSegment")
}

/// Minimal valid 1x1 RGB RFC 2083 PNG (signature + IHDR + IDAT + IEND).
fn valid_png_bytes() -> Vec<u8> {
    vec![
        137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 2,
        0, 0, 0, 144, 119, 83, 222, 0, 0, 0, 12, 73, 68, 65, 84, 120, 156, 99, 96, 96, 96, 0, 0, 0,
        4, 0, 1, 246, 23, 56, 85, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
    ]
}

// Binary plist containing only CFBundleIdentifier = com.example.my_app_v2.
const BINARY_PLIST: &[u8] = &[
    98, 112, 108, 105, 115, 116, 48, 48, 209, 1, 2, 95, 16, 18, 67, 70, 66, 117, 110, 100, 108,
    101, 73, 100, 101, 110, 116, 105, 102, 105, 101, 114, 95, 16, 21, 99, 111, 109, 46, 101, 120,
    97, 109, 112, 108, 101, 46, 109, 121, 95, 97, 112, 112, 95, 118, 50, 8, 11, 32, 0, 0, 0, 0, 0,
    0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 56,
];

const COMPLEX_XML: &[u8] = b"<plist><dict><key>items</key><array><string>red</string><dict><key>active</key><true/></dict></array><key>count</key><integer>42</integer></dict></plist>";
// Same dictionary encoded with plistlib.FMT_BINARY, retaining key order.
const COMPLEX_BINARY: &[u8] = &[
    98, 112, 108, 105, 115, 116, 48, 48, 210, 1, 2, 3, 8, 85, 105, 116, 101, 109, 115, 85, 99, 111,
    117, 110, 116, 162, 4, 5, 83, 114, 101, 100, 209, 6, 7, 86, 97, 99, 116, 105, 118, 101, 9, 16,
    42, 8, 13, 19, 25, 28, 32, 35, 42, 43, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 45,
];

#[derive(Clone, Debug)]
struct FakeDevice {
    udid: String,
    name: String,
    state: String,
    runtime: String,
    is_available: bool,
}

struct MockState {
    tools: BTreeSet<String>,
    sysctl: BTreeMap<String, String>,
    xcodebuild_version: Option<String>,
    runtimes_json: String,
    devices: Vec<FakeDevice>,
    inventory_override: Option<(&'static str, String, bool)>,
    clone_name_override: Option<String>,
    truncate_plist: bool,
    container_path: Option<PathBuf>,
    terminate_not_running: bool,
    screenshot_bytes: Option<Vec<u8>>,
    failing_privacy_services: BTreeSet<String>,
    unconfirmed_privacy_service: Option<String>,
    clone_returns_udid: String,
    calls: Vec<(String, Vec<String>)>,
    which_calls: Vec<String>,
}

impl MockState {
    fn genuine_apple_silicon() -> Self {
        let mut tools = BTreeSet::new();
        tools.insert("sysctl".into());
        tools.insert("xcrun".into());
        tools.insert("xcodebuild".into());

        let mut sysctl = BTreeMap::new();
        sysctl.insert("kern.hv_vmm_present".into(), "0\n".into());
        sysctl.insert("hw.model".into(), "Mac15,6\n".into());
        sysctl.insert("machdep.cpu.brand_string".into(), "Apple M3 Pro\n".into());

        Self {
            tools,
            sysctl,
            xcodebuild_version: Some("Xcode 27.2\nBuild version 27B50\n".into()),
            runtimes_json: r#"{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-2","platform":"iOS","isAvailable":true}]}"#.into(),
            inventory_override: None,
            clone_name_override: None,
            truncate_plist: false,
            devices: vec![FakeDevice {
                udid: UDID_PRIMARY.into(),
                name: "iPhone-16-Pro".into(),
                state: "Shutdown".into(),
                runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-2".into(),
                is_available: true,
            }],
            container_path: None,
            terminate_not_running: false,
            screenshot_bytes: Some(valid_png_bytes()),
            failing_privacy_services: BTreeSet::new(),
            unconfirmed_privacy_service: None,
            clone_returns_udid: UDID_CLONE.into(),
            calls: Vec::new(),
            which_calls: Vec::new(),
        }
    }

    fn devices_json(&self) -> String {
        let mut by_rt: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
        for d in &self.devices {
            by_rt
                .entry(d.runtime.clone())
                .or_default()
                .push(serde_json::json!({
                    "udid": d.udid,
                    "name": d.name,
                    "state": d.state,
                    "isAvailable": d.is_available,
                }));
        }
        serde_json::json!({ "devices": by_rt }).to_string()
    }
}

type CommandHook = Arc<dyn Fn(&CommandSpec) + Send + Sync>;

#[derive(Clone)]
struct MockRunner {
    before_command: Option<CommandHook>,
    state: Arc<Mutex<MockState>>,
}

impl MockRunner {
    fn new(state: MockState) -> Self {
        Self {
            before_command: None,
            state: Arc::new(Mutex::new(state)),
        }
    }

    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.state.lock().unwrap().calls.clone()
    }

    fn which_calls(&self) -> Vec<String> {
        self.state.lock().unwrap().which_calls.clone()
    }
}

impl ToolRunner for MockRunner {
    fn which(&self, name: &str) -> Option<PathBuf> {
        let mut st = self.state.lock().unwrap();
        st.which_calls.push(name.to_owned());
        st.tools
            .contains(name)
            .then(|| PathBuf::from(format!("/usr/bin/{name}")))
    }

    fn run(&self, spec: &CommandSpec) -> simbox_world::drivers::DriverResult<CommandOutput> {
        if let Some(hook) = &self.before_command {
            hook(spec);
        }
        let prog = spec
            .program
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        let mut st = self.state.lock().unwrap();
        st.calls.push((prog.clone(), spec.args.clone()));

        let ok = |stdout: String| CommandOutput {
            status_code: Some(0),
            stdout: stdout.into_bytes(),
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
        };
        let fail = |code: i32, stderr: &str| CommandOutput {
            status_code: Some(code),
            stdout: vec![],
            stderr: stderr.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
        };

        match prog.as_str() {
            "plutil" if spec.args.first().is_some_and(|a| a == "-convert") => {
                assert_eq!(spec.program, Path::new("/usr/bin/plutil"));
                if spec.args == ["-convert", "xml1", "-o", "-", "-"] {
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(spec.stdin.as_deref().unwrap())
                            .unwrap(),
                        serde_json::json!({"items":["red",{"active":true}],"count":42})
                    );
                    return Ok(ok(String::from_utf8(COMPLEX_XML.to_vec()).unwrap()));
                }
                assert_eq!(spec.args, ["-convert", "json", "-o", "-", "-"]);
                assert_eq!(
                    spec.max_stdout_bytes,
                    simbox_world::drivers::MAX_SIMSTATE_JSON_BYTES as usize
                );
                assert_eq!(spec.max_stdin_bytes, spec.max_stdout_bytes);
                assert!(spec.timeout <= TIMEOUT);
                let json = match spec.stdin.as_deref() {
                    Some(COMPLEX_XML | COMPLEX_BINARY) => {
                        r#"{"items":["red",{"active":true}],"count":42}"#
                    }
                    Some(bytes) if bytes.starts_with(b"<?xml") => r#"{"theme":"dark","count":42}"#,
                    _ => return Ok(fail(1, "invalid plist")),
                };
                Ok(CommandOutput {
                    stdout_truncated: st.truncate_plist,
                    ..ok(json.into())
                })
            }
            "plutil" => {
                assert_eq!(
                    spec.args,
                    [
                        "-extract",
                        "CFBundleIdentifier",
                        "raw",
                        "-expect",
                        "string",
                        "-n",
                        "-o",
                        "-",
                        "-"
                    ]
                );
                let xml = format!(
                    "<plist><dict><key>CFBundleIdentifier</key><string>{BUNDLE_UNDERSCORE}</string></dict></plist>"
                );
                match spec.stdin.as_deref() {
                    Some(bytes) if bytes == BINARY_PLIST || bytes == xml.as_bytes() => {
                        Ok(ok(BUNDLE_UNDERSCORE.into()))
                    }
                    _ => Ok(fail(1, "missing or invalid CFBundleIdentifier")),
                }
            }
            "sysctl" => {
                let key = spec.args.get(1).map(String::as_str).unwrap_or("");
                if let Some(val) = st.sysctl.get(key) {
                    Ok(ok(val.clone()))
                } else {
                    Ok(fail(1, "sysctl: unknown oid"))
                }
            }
            "xcodebuild" => {
                if let Some(ver) = &st.xcodebuild_version {
                    Ok(ok(ver.clone()))
                } else {
                    Ok(fail(1, "xcodebuild unavailable"))
                }
            }
            "xcrun" => {
                assert!(spec.timeout <= TIMEOUT);
                let args: Vec<&str> = spec.args.iter().map(String::as_str).collect();
                match args.as_slice() {
                    ["simctl", "list", "runtimes", "--json"] => Ok(ok(st.runtimes_json.clone())),
                    ["simctl", "list", "devices", "--json"] => {
                        if let Some((command, data, truncated)) = &st.inventory_override
                            && st
                                .calls
                                .iter()
                                .any(|(_, args)| args.get(1).is_some_and(|arg| arg == *command))
                        {
                            return Ok(CommandOutput {
                                stdout_truncated: *truncated,
                                ..ok(data.clone())
                            });
                        }
                        Ok(ok(st.devices_json()))
                    }
                    ["simctl", "boot", udid] => {
                        if let Some(dev) = st.devices.iter_mut().find(|d| d.udid == *udid) {
                            if dev.state == "Booted" {
                                Ok(fail(149, "Unable to boot device in current state: Booted"))
                            } else {
                                dev.state = "Booted".into();
                                Ok(ok(String::new()))
                            }
                        } else {
                            Ok(fail(1, "Invalid device"))
                        }
                    }
                    ["simctl", "bootstatus", _udid, "-b"] => Ok(ok(String::new())),
                    ["simctl", "install", _udid, _app] => Ok(ok(String::new())),
                    ["simctl", "launch", _udid, _bundle, ..] => {
                        Ok(ok("com.example: 12345\n".into()))
                    }
                    ["simctl", "terminate", _udid, _bundle] => {
                        if st.terminate_not_running {
                            Ok(fail(1, "found nothing to terminate"))
                        } else {
                            Ok(ok(String::new()))
                        }
                    }
                    ["simctl", "get_app_container", _udid, _bundle, "data"] => {
                        if let Some(path) = &st.container_path {
                            Ok(ok(format!("{}\n", path.display())))
                        } else {
                            Ok(fail(2, "No such container"))
                        }
                    }
                    ["simctl", "io", _udid, "screenshot", dest] => {
                        assert_ne!(*dest, "-", "must never pass '-' to simctl io screenshot");
                        if let Some(bytes) = &st.screenshot_bytes {
                            fs::write(dest, bytes).expect("write mock screenshot");
                            Ok(ok(String::new()))
                        } else {
                            Ok(fail(1, "screenshot failed"))
                        }
                    }
                    ["simctl", "privacy", _udid, _action, service, _bundle] => {
                        if st.unconfirmed_privacy_service.as_deref() == Some(*service) {
                            return Err(simbox_world::drivers::DriverError::new(
                                DriverErrorCode::UnconfirmedEffect,
                                "cancelled after dispatch",
                            ));
                        }
                        if st.failing_privacy_services.contains(*service) {
                            Ok(fail(1, "tcc failed"))
                        } else {
                            Ok(ok(String::new()))
                        }
                    }
                    ["simctl", "clone", _udid, new_name] => {
                        let cloned_udid = st.clone_returns_udid.clone();
                        let name = st
                            .clone_name_override
                            .clone()
                            .unwrap_or_else(|| (*new_name).to_owned());
                        st.devices.push(FakeDevice {
                            udid: cloned_udid.clone(),
                            name,
                            state: "Shutdown".into(),
                            runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-2".into(),
                            is_available: true,
                        });
                        Ok(ok(format!("{cloned_udid}\n")))
                    }
                    ["simctl", "shutdown", udid] => {
                        if let Some(dev) = st.devices.iter_mut().find(|d| d.udid == *udid) {
                            if dev.state == "Shutdown" {
                                Ok(fail(
                                    149,
                                    "Unable to shutdown device in current state: Shutdown",
                                ))
                            } else {
                                dev.state = "Shutdown".into();
                                Ok(ok(String::new()))
                            }
                        } else {
                            Ok(fail(1, "Invalid device"))
                        }
                    }
                    ["simctl", "delete", udid] => {
                        st.devices.retain(|d| d.udid != *udid);
                        Ok(ok(String::new()))
                    }
                    _ => Ok(fail(1, &format!("unexpected xcrun args: {args:?}"))),
                }
            }
            _ => Ok(fail(127, "unknown program")),
        }
    }
}

fn darwin_driver(runner: MockRunner, staging: &Path) -> MacNativeDriver {
    MacNativeDriver::new(seg("local-mac-native"), Arc::new(runner))
        .with_host("darwin", "arm64")
        .with_staging_root(staging)
        .with_lease_root(staging.join("leases"))
}

fn primary_selector() -> DeviceSelector {
    DeviceSelector {
        name: seg("iPhone-16-Pro"),
        expected_identity: Some(DeviceIdentity::CoreSimulator {
            device_name: seg("iPhone-16-Pro"),
            udid: UDID_PRIMARY.into(),
        }),
    }
}

#[test]
fn non_macos_host_returns_unsupported_with_zero_subprocesses() {
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver = MacNativeDriver::new(seg("local-mac-native"), Arc::new(runner.clone()))
        .with_host("linux", "x86_64");

    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Unsupported);
    assert!(!report.node.ready);
    assert!(!report.provenance_verified);
    assert!(report.node.supported_steps.is_empty());
    assert!(
        runner.which_calls().is_empty(),
        "must not probe PATH on Linux"
    );
    assert!(
        runner.calls().is_empty(),
        "must not spawn subprocesses on Linux"
    );

    let err = driver.list_devices(deadline()).unwrap_err();
    assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported);
    assert!(runner.calls().is_empty());
}

#[test]
fn missing_xcrun_and_degraded_tool_modes_behave_honestly() {
    let tmp = TempDir::new().unwrap();

    // 1. Missing xcrun -> Offline
    let mut st = MockState::genuine_apple_silicon();
    st.tools.remove("xcrun");
    let driver = darwin_driver(MockRunner::new(st), tmp.path());
    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Offline);
    assert!(!report.node.ready);
    assert!(report.provenance_verified);
    assert!(report.node.supported_steps.is_empty());

    // 2. xcrun + runtimes, no xcodebuild -> Degraded (simctl steps only)
    let mut st = MockState::genuine_apple_silicon();
    st.tools.remove("xcodebuild");
    let driver = darwin_driver(MockRunner::new(st), tmp.path());
    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Degraded);
    assert!(report.node.ready);
    assert!(report.node.supported_steps.contains(&StepKind::Boot));
    assert!(!report.node.supported_steps.contains(&StepKind::Sign));

    // 3. xcrun + xcodebuild, no runtimes -> Degraded (xcodebuild steps only)
    let mut st = MockState::genuine_apple_silicon();
    st.runtimes_json = r#"{"runtimes":[]}"#.into();
    let driver = darwin_driver(MockRunner::new(st), tmp.path());
    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Degraded);
    assert!(report.node.ready);
    assert!(report.node.supported_steps.contains(&StepKind::Sign));
    assert!(!report.node.supported_steps.contains(&StepKind::Boot));
}

#[test]
fn provenance_gating_allows_genuine_apple_and_refuses_virtualized_kvm() {
    let tmp = TempDir::new().unwrap();

    // Genuine Apple Silicon allows Sign & Archive via DriverRegistry::route.
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver = darwin_driver(runner, tmp.path());
    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Ready);
    assert!(report.provenance_verified);
    assert_eq!(report.node.provenance, HardwareProvenance::AppleHardware);
    assert_eq!(report.node.supported_steps.len(), 13);

    let registry = DriverRegistry::from_drivers(vec![Box::new(driver)]).unwrap();
    let policy = PolicyConfig::default();
    let (admitted, _) = registry.route(StepKind::Sign, &policy, deadline()).unwrap();
    assert_eq!(admitted.backend(), BackendKind::MacNative);
    let (admitted, _) = registry
        .route(StepKind::Archive, &policy, deadline())
        .unwrap();
    assert_eq!(admitted.backend(), BackendKind::MacNative);

    // Verified Apple Silicon VirtualMac is also accepted with warning.
    let mut vm_state = MockState::genuine_apple_silicon();
    vm_state
        .sysctl
        .insert("kern.hv_vmm_present".into(), "1\n".into());
    vm_state
        .sysctl
        .insert("hw.model".into(), "VirtualMac2,1\n".into());
    let vm_driver = darwin_driver(MockRunner::new(vm_state), tmp.path());
    let vm_report = vm_driver.probe(deadline());
    assert_eq!(vm_report.readiness, DriverReadiness::Ready);
    assert!(vm_report.provenance_verified);
    assert!(vm_report.warnings.iter().any(|w| w.contains("VirtualMac")));

    // KVM / QEMU spoofed Darwin host fails closed with ProvenanceRefused!
    let mut kvm_state = MockState::genuine_apple_silicon();
    kvm_state
        .sysctl
        .insert("kern.hv_vmm_present".into(), "1\n".into());
    kvm_state
        .sysctl
        .insert("hw.model".into(), "MacPro7,1\n".into());
    kvm_state.sysctl.insert(
        "machdep.cpu.brand_string".into(),
        "QEMU Virtual CPU\n".into(),
    );
    let kvm_driver = darwin_driver(MockRunner::new(kvm_state), tmp.path());
    let kvm_report = kvm_driver.probe(deadline());
    assert_eq!(kvm_report.readiness, DriverReadiness::Unsupported);
    assert!(!kvm_report.provenance_verified);
    assert!(!kvm_report.node.ready);
    assert_eq!(kvm_report.node.provenance, HardwareProvenance::LinuxKvm);

    let boot_err = kvm_driver
        .boot(&BootRequest {
            selector: primary_selector(),
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(boot_err.code, DriverErrorCode::ProvenanceRefused);

    let kvm_registry = DriverRegistry::from_drivers(vec![Box::new(kvm_driver)]).unwrap();
    let route_err = kvm_registry
        .route(StepKind::Sign, &policy, deadline())
        .err()
        .expect("expected ProvenanceRefused");
    assert_eq!(route_err.code, DriverErrorCode::ProvenanceRefused);
}

#[test]
fn boot_install_launch_terminate_and_screenshot_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver = darwin_driver(runner.clone(), tmp.path())
        .with_screenshot_tmp_dir(tmp.path().join("shot-tmp"));

    // Boot shutdown simulator -> Booted + bootstatus -b
    let outcome = driver
        .boot(&BootRequest {
            selector: primary_selector(),
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(outcome.transition, LifecycleTransition::Booted);
    assert!(outcome.ownership_confirmed);

    // Second boot -> AlreadyRunning (ownership_confirmed == false), still runs bootstatus -b
    let outcome2 = driver
        .boot(&BootRequest {
            selector: primary_selector(),
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(outcome2.transition, LifecycleTransition::AlreadyRunning);
    assert!(!outcome2.ownership_confirmed);

    // Create valid .app bundle with Info.plist matching BUNDLE_UNDERSCORE
    let app_dir = tmp.path().join("MyApp.app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(
        app_dir.join("Info.plist"),
        format!(
            "<plist><dict><key>CFBundleIdentifier</key><string>{BUNDLE_UNDERSCORE}</string></dict></plist>"
        ),
    )
    .unwrap();
    let installed = driver
        .install_app(
            &primary_selector(),
            &app_dir,
            Some(BUNDLE_UNDERSCORE),
            TIMEOUT,
        )
        .unwrap();
    assert_eq!(installed, primary_selector().expected_identity.unwrap());

    // Reject raw .ipa
    let ipa_path = tmp.path().join("MyApp.ipa");
    fs::write(&ipa_path, b"PK").unwrap();
    let ipa_err = driver
        .install_app(&primary_selector(), &ipa_path, None, TIMEOUT)
        .unwrap_err();
    assert_eq!(ipa_err.code, DriverErrorCode::InvalidArtifact);

    // Reject mismatched CFBundleIdentifier
    let mismatch_err = driver
        .install_app(
            &primary_selector(),
            &app_dir,
            Some("com.other.app"),
            TIMEOUT,
        )
        .unwrap_err();
    assert_eq!(mismatch_err.code, DriverErrorCode::InvalidArtifact);

    // Reject .app containing escaping symlink
    let outside = tmp.path().join("secret.txt");
    fs::write(&outside, b"secret").unwrap();
    symlink(&outside, app_dir.join("escape.link")).unwrap();
    let sym_err = driver
        .install_app(
            &primary_selector(),
            &app_dir,
            Some(BUNDLE_UNDERSCORE),
            TIMEOUT,
        )
        .unwrap_err();
    assert_eq!(sym_err.code, DriverErrorCode::InvalidArtifact);

    runner.state.lock().unwrap().container_path = Some(tmp.path().to_owned());
    // Launch & terminate with underscore bundle ID
    driver
        .launch_app(
            &primary_selector(),
            BUNDLE_UNDERSCORE,
            &["--demo".into()],
            TIMEOUT,
        )
        .unwrap();
    runner.state.lock().unwrap().terminate_not_running = true;
    driver
        .terminate_app(&primary_selector(), BUNDLE_UNDERSCORE, TIMEOUT)
        .unwrap();

    // Screenshot captures to unique temp PNG, validates RFC 2083, publishes atomically
    let shot_dest = tmp.path().join("out/screen.png");
    driver
        .screenshot(&primary_selector(), &shot_dest, TIMEOUT)
        .unwrap();
    assert_eq!(fs::read(&shot_dest).unwrap(), valid_png_bytes());

    // Invalid PNG bytes are rejected before publishing
    runner.state.lock().unwrap().screenshot_bytes = Some(b"NOT_A_PNG".to_vec());
    let bad_shot = tmp.path().join("out/bad.png");
    let shot_err = driver
        .screenshot(&primary_selector(), &bad_shot, TIMEOUT)
        .unwrap_err();
    assert_eq!(shot_err.code, DriverErrorCode::InvalidArtifact);
    assert!(!bad_shot.exists());
}

#[test]
fn capture_and_atomic_restore_round_trip_excludes_keychain_and_wipes_stale_wal() {
    let tmp = TempDir::new().unwrap();
    let store_dir = tmp.path().join("store");
    let container = tmp.path().join("container");
    let staging = tmp.path().join("staging");

    // Populate app container with Documents, Application Support, Preferences, escaped filename, and Keychain files.
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::create_dir_all(container.join("Library/Application Support/sub")).unwrap();
    fs::create_dir_all(container.join("Library/Preferences")).unwrap();

    fs::write(container.join("Documents/app.db"), b"sqlite-v1-bytes").unwrap();
    fs::write(
        container.join("Documents/notes with space.txt"),
        b"spaced-ok",
    )
    .unwrap();
    fs::write(
        container.join("Library/Application Support/sub/state.json"),
        b"{\"level\":7}",
    )
    .unwrap();
    fs::write(
        container.join(format!("Library/Preferences/{BUNDLE_UNDERSCORE}.plist")),
        "<?xml version=\"1.0\"?><plist><dict><key>theme</key><string>dark</string><key>count</key><integer>42</integer></dict></plist>",
    )
    .unwrap();
    // Keychain artifacts MUST be excluded from snapshot!
    fs::write(
        container.join("Library/Preferences/keychain-2.db"),
        b"secret-kc",
    )
    .unwrap();
    fs::write(
        container.join("Library/Preferences/keychain-2.db-wal"),
        b"secret-wal",
    )
    .unwrap();
    fs::write(
        container.join("Documents/login.keychain-db"),
        b"secret-login",
    )
    .unwrap();

    let mut st = MockState::genuine_apple_silicon();
    st.container_path = Some(container.clone());
    let runner = MockRunner::new(st);
    let driver = darwin_driver(runner.clone(), &staging);
    let store = WorldStore::open_with_copy_mode(&store_dir, CopyMode::ForceCopy).unwrap();

    // Capture
    let cap = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                epoch_ms: 1_700_000_000_000,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(2),
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(cap.consistency, ConsistencyBoundary::QuiescentAppContainer);
    assert_eq!(cap.files_captured, 4);
    assert_eq!(cap.excluded_paths.len(), 3);
    assert_eq!(cap.copy_strategy, Some(CopyStrategy::Copy));
    assert_eq!(cap.copy_stats.reflink_files, 0);
    assert!(cap.copy_stats.copy_files > 0);

    // Resolve the lock target before quiescing the app.
    let calls = runner.calls();
    let term_pos = calls
        .iter()
        .position(|(p, a)| p == "xcrun" && a.get(1).map(String::as_str) == Some("terminate"))
        .expect("terminate must be called");
    let cont_pos = calls
        .iter()
        .position(|(p, a)| {
            p == "xcrun" && a.get(1).map(String::as_str) == Some("get_app_container")
        })
        .expect("get_app_container must be called");
    assert!(
        cont_pos < term_pos,
        "container lookup must precede termination"
    );

    // Mutate live container: corrupt DB, plant stale WAL, delete state.json.
    fs::write(container.join("Documents/app.db"), b"MUTATED").unwrap();
    fs::write(container.join("Documents/app.db-wal"), b"STALE-WAL").unwrap();
    fs::remove_file(container.join("Library/Application Support/sub/state.json")).unwrap();

    // Restore
    let restored = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                snapshot_digest: cap.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: Duration::from_secs(2),
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(restored.files_restored, 4);
    assert!(restored.defaults_written);
    assert_eq!(restored.copy_strategy, Some(CopyStrategy::Copy));

    // Byte-exact round trip + stale WAL wiped + Keychain never restored.
    assert_eq!(
        fs::read(container.join("Documents/app.db")).unwrap(),
        b"sqlite-v1-bytes"
    );
    assert_eq!(
        fs::read(container.join("Documents/notes with space.txt")).unwrap(),
        b"spaced-ok"
    );
    assert_eq!(
        fs::read(container.join("Library/Application Support/sub/state.json")).unwrap(),
        b"{\"level\":7}"
    );
    assert!(!container.join("Documents/app.db-wal").exists());
    assert!(!container.join("Library/Preferences/keychain-2.db").exists());
    assert!(!container.join("Documents/login.keychain-db").exists());
}

#[test]
fn restore_applies_tcc_permissions_and_enforces_strict_mode() {
    let tmp = TempDir::new().unwrap();
    let store =
        WorldStore::open_with_copy_mode(tmp.path().join("store"), CopyMode::ForceCopy).unwrap();
    let container = tmp.path().join("container");
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(container.join("Documents/a.txt"), b"hello").unwrap();

    // Build a snapshot whose DriverCaptureManifest specifies TCC permissions.
    let mut manifest = DriverCaptureManifest::new(BackendKind::MacNative, BUNDLE_UNDERSCORE);
    manifest.permissions.insert("photos".into(), "grant".into());
    manifest
        .permissions
        .insert("camera".into(), "revoke".into());
    let stage = tmp.path().join("manual-stage");
    stage_container(&container, &stage, &mut manifest, CopyMode::ForceCopy).unwrap();
    let snap = store
        .snap_with_metadata(&stage, 1_700_000_000_001, manifest.metadata().unwrap())
        .unwrap();
    let digest = snap.digest.parse().unwrap();

    let mut st = MockState::genuine_apple_silicon();
    st.container_path = Some(container.clone());
    st.failing_privacy_services.insert("camera".into());
    let driver = darwin_driver(MockRunner::new(st), &tmp.path().join("staging"));

    // Non-strict mode succeeds, reports applied + failed, and warns about non-transactional TCC.
    let res = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                snapshot_digest: digest,
                strict_permissions: false,
                quiesce_timeout: Duration::from_secs(2),
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(
        res.permissions.applied.get("photos").map(String::as_str),
        Some("grant")
    );
    assert!(res.permissions.failed.contains_key("camera"));
    assert!(res.warnings.iter().any(|w| w.contains("non-transactional")));

    fs::write(container.join("Documents/a.txt"), b"changed").unwrap();
    // Strict mode fails closed with CommandFailed when any TCC service fails.
    let err = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                snapshot_digest: digest,
                strict_permissions: true,
                quiesce_timeout: Duration::from_secs(2),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::CommandFailed);
    let partial = err
        .source
        .as_ref()
        .unwrap()
        .downcast_ref::<simbox_world::drivers::mac_native::PartialRestore>()
        .unwrap();
    assert!(partial.container_committed);
    assert_eq!(partial.identity, res.identity);
    assert_eq!(partial.permissions, res.permissions);
    assert_eq!(partial.warnings, res.warnings);
    assert!(err.ownership_unconfirmed);
    assert_eq!(
        fs::read(container.join("Documents/a.txt")).unwrap(),
        b"hello"
    );

    // Cancellation after dispatch is ambiguous even for best-effort TCC.
    let mut st = MockState::genuine_apple_silicon();
    st.container_path = Some(container.clone());
    st.unconfirmed_privacy_service = Some("photos".into());
    let driver = darwin_driver(MockRunner::new(st), &tmp.path().join("staging"));
    for strict_permissions in [false, true] {
        let err = driver
            .restore(
                &store,
                &RestoreRequest {
                    selector: primary_selector(),
                    bundle_id: BUNDLE_UNDERSCORE.into(),
                    snapshot_digest: digest,
                    strict_permissions,
                    quiesce_timeout: Duration::from_secs(2),
                    timeout: TIMEOUT,
                },
            )
            .unwrap_err();
        assert!(err.requires_reconciliation() && err.ownership_unconfirmed);
        assert_eq!(err.code, DriverErrorCode::UnconfirmedEffect);
        let partial = err
            .source
            .as_ref()
            .unwrap()
            .downcast_ref::<simbox_world::drivers::mac_native::PartialRestore>()
            .unwrap();
        assert!(partial.container_committed);
        assert_eq!(partial.identity, res.identity);
        assert_eq!(partial.permissions.requested, manifest.permissions);
        assert_eq!(partial.permissions.applied["camera"], "revoke");
        assert_eq!(
            partial.permissions.failed["photos"],
            "cancelled after dispatch"
        );
        assert_eq!(partial.warnings, res.warnings);
    }
}

#[test]
fn container_security_rejects_symlinks_hardlinks_traversal_and_udid_mismatch() {
    let tmp = TempDir::new().unwrap();
    let store =
        WorldStore::open_with_copy_mode(tmp.path().join("store"), CopyMode::ForceCopy).unwrap();
    let staging = tmp.path().join("staging");

    // 1. Symlink inside container Documents -> ContainerViolation
    let sym_container = tmp.path().join("sym-container");
    fs::create_dir_all(sym_container.join("Documents")).unwrap();
    let outside = tmp.path().join("outside.txt");
    fs::write(&outside, b"outside").unwrap();
    symlink(&outside, sym_container.join("Documents/evil.txt")).unwrap();
    let mut st = MockState::genuine_apple_silicon();
    st.container_path = Some(sym_container);
    let driver = darwin_driver(MockRunner::new(st), &staging);
    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(2),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::ContainerViolation);

    // 2. Hard link inside container Documents -> ContainerViolation
    let hl_container = tmp.path().join("hl-container");
    fs::create_dir_all(hl_container.join("Documents")).unwrap();
    let target = tmp.path().join("shared-target.txt");
    fs::write(&target, b"shared").unwrap();
    fs::hard_link(&target, hl_container.join("Documents/hard.txt")).unwrap();
    let mut st = MockState::genuine_apple_silicon();
    st.container_path = Some(hl_container);
    let driver = darwin_driver(MockRunner::new(st), &staging);
    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                epoch_ms: 2,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(2),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::ContainerViolation);

    // 3. Traversal path from simctl get_app_container -> ContainerViolation
    let mut st = MockState::genuine_apple_silicon();
    st.container_path = Some(PathBuf::from("/tmp/../etc/passwd"));
    let driver = darwin_driver(MockRunner::new(st), &staging);
    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                epoch_ms: 3,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(2),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::ContainerViolation);

    // 4. Mismatched UDID -> IdentityMismatch
    let mut st = MockState::genuine_apple_silicon();
    st.container_path = Some(tmp.path().join("unused"));
    let driver = darwin_driver(MockRunner::new(st), &staging);
    let bad_selector = DeviceSelector {
        name: seg("iPhone-16-Pro"),
        expected_identity: Some(DeviceIdentity::CoreSimulator {
            device_name: seg("iPhone-16-Pro"),
            udid: UDID_OTHER.into(),
        }),
    };
    let err = driver
        .boot(&BootRequest {
            selector: bad_selector,
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IdentityMismatch);
}

#[test]
fn identity_safe_teardown_and_lease_coordinator_cooling_grant() {
    let tmp = TempDir::new().unwrap();
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver = darwin_driver(runner.clone(), tmp.path());

    // 1. Refuse teardown without confirmed UDID when require_confirmed_identity == true
    let unconfirmed_sel = DeviceSelector {
        name: seg("iPhone-16-Pro"),
        expected_identity: None,
    };
    let err = driver
        .teardown(&TeardownRequest {
            selector: unconfirmed_sel,
            mode: TeardownMode::Stop,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IdentityMismatch);
    assert!(
        !runner
            .calls()
            .iter()
            .any(|(p, a)| p == "xcrun" && a.get(1).map(String::as_str) == Some("shutdown")),
        "must never invoke simctl shutdown on unconfirmed identity"
    );

    // 2. Refuse Freeze (unsupported on CoreSimulator)
    let freeze_err = driver
        .teardown(&TeardownRequest {
            selector: primary_selector(),
            mode: TeardownMode::Freeze,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(freeze_err.code, DriverErrorCode::CapabilityUnsupported);

    // 3. Clone disposable simulator, acquire lease, boot, and destroy via LeaseCoordinator cooling grant!
    let disposable_name = seg("simbox-disposable-1");
    let cloned_id = driver
        .clone_simulator(&primary_selector(), &disposable_name, TIMEOUT)
        .unwrap();
    assert_eq!(
        cloned_id,
        DeviceIdentity::CoreSimulator {
            device_name: disposable_name.clone(),
            udid: UDID_CLONE.into(),
        }
    );
    let cloned_sel = DeviceSelector {
        name: disposable_name,
        expected_identity: Some(cloned_id.clone()),
    };

    // Boot the cloned simulator before acquiring the lease (kernel requires RunningAndUnfrozen).
    let boot_out = driver
        .boot(&BootRequest {
            selector: cloned_sel.clone(),
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(boot_out.transition, LifecycleTransition::Booted);
    assert!(boot_out.ownership_confirmed);

    // Recreate the driver from disk. Neither its new instance nor a caller with
    // the correct UDID may bypass the journal and cooling grant.
    drop(driver);
    let driver = darwin_driver(runner.clone(), tmp.path());
    let lease = driver.open_clone_lease(&cloned_id).unwrap();
    assert!(
        driver.open_clone_lease(&cloned_id).is_err(),
        "exclusive journal"
    );
    let coordinator = lease.coordinator();
    let slot = seg(UDID_CLONE);
    assert_eq!(coordinator.snapshot().unwrap().slot, slot);
    let run_id = RunId::new("run-mac-native-test").unwrap();
    let grant = coordinator
        .acquire_leased(&driver, &cloned_sel, run_id, deadline())
        .unwrap();

    // Run leased operation (idempotent boot returns AlreadyRunning)
    let leased_boot = coordinator
        .boot_leased(
            &driver,
            &grant,
            &BootRequest {
                selector: cloned_sel.clone(),
                preset: None,
                quick_boot: false,
                gpu_mode: None,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(leased_boot.transition, LifecycleTransition::AlreadyRunning);

    // Verify observe_lease_state pins exact (slot, revision) and sees RunningAndUnfrozen
    let ev = driver
        .observe_lease_state(&cloned_sel, &slot, MonotonicGen::new(7), deadline())
        .unwrap();
    assert_eq!(ev.slot, slot);
    assert_eq!(ev.revision, MonotonicGen::new(7));
    assert_eq!(ev.observation, Observation::RunningAndUnfrozen);

    let direct = driver
        .teardown(&destroy_request(cloned_sel.clone()))
        .unwrap_err();
    assert_eq!(direct.code, DriverErrorCode::LeaseFenced);
    assert_no_cleanup(&runner);
    let td = lease
        .cool_and_teardown(
            grant,
            &TeardownRequest {
                selector: cloned_sel,
                mode: TeardownMode::DestroyDisposable,
                require_confirmed_identity: true,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(td.transition, LifecycleTransition::Deleted);
    assert_eq!(td.observation, Observation::AllEffectsCleared);
    assert_eq!(coordinator.snapshot().unwrap().state, SlotState::Idle);

    drop(lease);
    assert!(
        driver.open_clone_lease(&cloned_id).is_err(),
        "retired clone cannot be reclaimed"
    );

    // Pre-existing operator simulator UDID_PRIMARY MUST remain untouched!
    let remaining = driver.list_devices(deadline()).unwrap();
    assert_eq!(remaining.len(), 1);
    assert!(matches!(
        &remaining[0].identity,
        DeviceIdentity::CoreSimulator { udid, .. } if udid == UDID_PRIMARY
    ));
}

#[test]
fn ambiguous_display_name_and_live_symlink_restore_are_refused() {
    let tmp = TempDir::new().unwrap();
    let store =
        WorldStore::open_with_copy_mode(tmp.path().join("store"), CopyMode::ForceCopy).unwrap();
    let staging = tmp.path().join("staging");

    // 1. Ambiguous display name without expected_identity -> IdentityAmbiguous
    let mut st = MockState::genuine_apple_silicon();
    st.devices.push(FakeDevice {
        udid: UDID_OTHER.into(),
        name: "iPhone-16-Pro".into(),
        state: "Shutdown".into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-2".into(),
        is_available: true,
    });
    let driver = darwin_driver(MockRunner::new(st), &staging);
    let ambig_err = driver
        .boot(&BootRequest {
            selector: DeviceSelector {
                name: seg("iPhone-16-Pro"),
                expected_identity: None,
            },
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(ambig_err.code, DriverErrorCode::IdentityAmbiguous);

    // 2. Live container root replaced by symlink before restore -> ContainerViolation
    let container = tmp.path().join("live-sym-container");
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(container.join("Documents/a.txt"), b"ok").unwrap();
    let mut st = MockState::genuine_apple_silicon();
    st.container_path = Some(container.clone());
    let driver = darwin_driver(MockRunner::new(st), &staging);
    let cap = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                epoch_ms: 10,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(2),
                timeout: TIMEOUT,
            },
        )
        .unwrap();

    // Replace Documents with a symlink pointing outside
    fs::remove_dir_all(container.join("Documents")).unwrap();
    let outside_dir = tmp.path().join("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();
    symlink(&outside_dir, container.join("Documents")).unwrap();

    let sym_restore_err = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                snapshot_digest: cap.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: Duration::from_secs(2),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(sym_restore_err.code, DriverErrorCode::ContainerViolation);
    // Outside dir was never modified
    assert!(fs::read_dir(&outside_dir).unwrap().next().is_none());
}

#[test]
fn install_requires_a_verified_bundle_identifier() {
    let tmp = TempDir::new().unwrap();
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver = darwin_driver(runner.clone(), tmp.path());
    let app = tmp.path().join("Test.app");
    fs::create_dir(&app).unwrap();
    let info = app.join("Info.plist");
    let install = |expected| driver.install_app(&primary_selector(), &app, Some(expected), TIMEOUT);
    let reject = || {
        assert_eq!(
            install(BUNDLE_UNDERSCORE).unwrap_err().code,
            DriverErrorCode::InvalidArtifact
        )
    };
    reject();
    fs::write(&info, "<plist><dict/></plist>").unwrap();
    reject();
    fs::File::create(&info)
        .unwrap()
        .set_len(simbox_world::drivers::MAX_SIMSTATE_JSON_BYTES + 1)
        .unwrap();
    reject();
    fs::write(&info, BINARY_PLIST).unwrap();
    assert_eq!(
        install("com.other.app").unwrap_err().code,
        DriverErrorCode::InvalidArtifact
    );
    assert!(
        !runner
            .calls()
            .iter()
            .any(|(_, args)| args.get(1).is_some_and(|arg| arg == "install"))
    );
    install(BUNDLE_UNDERSCORE).unwrap();
}

#[test]
fn corrupt_chunk_crcs_preserve_the_previous_screenshot() {
    let tmp = TempDir::new().unwrap();
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver =
        darwin_driver(runner.clone(), tmp.path()).with_screenshot_tmp_dir(tmp.path().join("shots"));
    let dest = tmp.path().join("screen.png");
    fs::write(&dest, b"previous").unwrap();
    let png = valid_png_bytes();
    // Last CRC byte of IHDR, IDAT and IEND respectively.
    for index in [32, png.len() - 13, png.len() - 1] {
        let mut corrupt = png.clone();
        corrupt[index] ^= 1;
        runner.state.lock().unwrap().screenshot_bytes = Some(corrupt);
        let err = driver
            .screenshot(&primary_selector(), &dest, TIMEOUT)
            .unwrap_err();
        assert_eq!(err.code, DriverErrorCode::InvalidArtifact);
        assert_eq!(fs::read(&dest).unwrap(), b"previous");
    }
}

#[test]
fn confirmed_operator_device_cannot_be_destroyed() {
    let tmp = TempDir::new().unwrap();
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver = darwin_driver(runner.clone(), tmp.path());
    let err = driver
        .teardown(&TeardownRequest {
            selector: primary_selector(),
            mode: TeardownMode::DestroyDisposable,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::LeaseFenced);
    assert!(
        driver
            .open_clone_lease(&primary_selector().expected_identity.unwrap())
            .is_err()
    );
    assert!(!err.ownership_unconfirmed);
    assert!(
        !runner.calls().iter().any(|(_, args)| matches!(
            args.get(1).map(String::as_str),
            Some("shutdown" | "delete")
        ))
    );
}

fn destroy_request(selector: DeviceSelector) -> TeardownRequest {
    TeardownRequest {
        selector,
        mode: TeardownMode::DestroyDisposable,
        require_confirmed_identity: true,
        timeout: TIMEOUT,
    }
}

fn assert_no_cleanup(runner: &MockRunner) {
    assert!(
        !runner.calls().iter().any(|(_, args)| matches!(
            args.get(1).map(String::as_str),
            Some("shutdown" | "delete")
        ))
    );
}

#[test]
fn clone_requires_fresh_udid_and_exact_post_clone_inventory() {
    for (response, wrong_name, bad_inventory) in [
        (UDID_PRIMARY, false, false),
        (UDID_OTHER, false, false),
        (UDID_CLONE, true, false),
        (UDID_CLONE, false, true),
    ] {
        let tmp = TempDir::new().unwrap();
        let mut state = MockState::genuine_apple_silicon();
        state.devices.push(FakeDevice {
            name: "operator".into(),
            udid: UDID_OTHER.to_ascii_lowercase(),
            ..state.devices[0].clone()
        });
        state.clone_returns_udid = response.into();
        state.clone_name_override = wrong_name.then(|| "unrelated".into());
        if bad_inventory {
            state.inventory_override = Some(("clone", r#"{"devices":{}}"#.into(), false));
        }
        let runner = MockRunner::new(state);
        let driver = darwin_driver(runner.clone(), tmp.path());
        let err = driver
            .clone_simulator(&primary_selector(), &seg("disposable"), TIMEOUT)
            .unwrap_err();
        assert!(err.ownership_unconfirmed);
        assert!(
            fs::read_dir(tmp.path().join("leases/local-mac-native"))
                .unwrap()
                .next()
                .is_none()
        );
        assert_no_cleanup(&runner);
    }
}

#[test]
fn clone_journal_replays_active_lease_and_rejects_changed_binding() {
    let tmp = TempDir::new().unwrap();
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver = darwin_driver(runner.clone(), tmp.path());
    let name = seg("disposable");
    let identity = driver
        .clone_simulator(&primary_selector(), &name, TIMEOUT)
        .unwrap();
    let selector = DeviceSelector {
        name,
        expected_identity: Some(identity.clone()),
    };
    runner.state.lock().unwrap().devices[1].state = "Booted".into();
    let lease = driver.open_clone_lease(&identity).unwrap();
    let owner = RunId::new("lost-owner").unwrap();
    let grant = lease
        .coordinator()
        .acquire_leased(&driver, &selector, owner.clone(), deadline())
        .unwrap();
    drop(lease);
    let restarted = darwin_driver(runner.clone(), tmp.path());
    let reopened = restarted.open_clone_lease(&identity).unwrap();
    assert_eq!(
        reopened.coordinator().snapshot().unwrap().state,
        SlotState::Recovering(owner)
    );
    assert!(matches!(
        reopened.cool_and_teardown(grant, &destroy_request(selector)),
        Err(TeardownLeaseError::RetainedActive { .. })
    ));
    drop(reopened);
    fs::write(
        tmp.path()
            .join("leases/local-mac-native")
            .join(UDID_CLONE)
            .join("binding.json"),
        b"{}",
    )
    .unwrap();
    assert!(restarted.open_clone_lease(&identity).is_err());
    assert_no_cleanup(&runner);
}

#[test]
fn malformed_inventory_never_confirms_stop_or_delete() {
    let row = format!(
        r#"{{"udid":"{UDID_PRIMARY}","name":"iPhone-16-Pro","state":"Shutdown","isAvailable":true}}"#
    );
    let cases = [
        ("invalid JSON".into(), false),
        (r#"{"devices":{"runtime":null}}"#.into(), false),
        (r#"{"devices":{"runtime":[{"udid":"bad","name":"dev","state":"Shutdown","isAvailable":true}]}}"#.into(), false),
        (r#"{"devices":{"runtime":[{}]}}"#.into(), false),
        (r#"{"devices":{"runtime":[],"runtime":[]}}"#.into(), false),
        (r#"{"devices":{},"devices":{}}"#.into(), false),
        (format!(r#"{{"devices":{{"runtime":[{row},{row}]}}}}"#), false),
        (r#"{"devices":{}}"#.into(), true),
    ];
    for (data, truncated) in cases {
        for after in ["list", "shutdown", "delete"] {
            let tmp = TempDir::new().unwrap();
            let mut state = MockState::genuine_apple_silicon();
            state.inventory_override = Some((after, data.clone(), truncated));
            let runner = MockRunner::new(state);
            let driver = darwin_driver(runner.clone(), tmp.path());
            let error = if after == "delete" {
                let name = seg("disposable");
                let id = driver
                    .clone_simulator(&primary_selector(), &name, TIMEOUT)
                    .unwrap();
                let lease = driver.open_clone_lease(&id).unwrap();
                let selector = DeviceSelector {
                    name,
                    expected_identity: Some(id),
                };
                runner.state.lock().unwrap().devices[1].state = "Booted".into();
                let grant = lease
                    .coordinator()
                    .acquire_leased(&driver, &selector, RunId::new("owner").unwrap(), deadline())
                    .unwrap();
                let result = lease.cool_and_teardown(grant, &destroy_request(selector));
                assert!(matches!(
                    lease.coordinator().snapshot().unwrap().state,
                    SlotState::Cooling(_)
                ));
                let Err(TeardownLeaseError::Uncertain(error)) = result else {
                    panic!("unconfirmed delete must fence the lease")
                };
                error
            } else {
                let error = driver
                    .teardown(&TeardownRequest {
                        mode: TeardownMode::Stop,
                        ..destroy_request(primary_selector())
                    })
                    .unwrap_err();
                if after == "list" {
                    assert_no_cleanup(&runner);
                }
                error
            };
            assert_eq!(
                error.code,
                DriverErrorCode::CommandFailed,
                "{after}: {data}"
            );
            assert!(error.ownership_unconfirmed, "{after}: {data}");
        }
    }
}

#[test]
fn stop_requires_an_explicit_matching_shutdown_row() {
    for post in [Some(r#"{"devices":{}}"#), None] {
        let tmp = TempDir::new().unwrap();
        let mut state = MockState::genuine_apple_silicon();
        state.inventory_override = post.map(|data| ("shutdown", data.into(), false));
        let driver = darwin_driver(MockRunner::new(state), tmp.path());
        let result = driver.teardown(&TeardownRequest {
            mode: TeardownMode::Stop,
            ..destroy_request(primary_selector())
        });
        if post.is_some() {
            assert!(result.unwrap_err().ownership_unconfirmed);
            assert_eq!(
                driver
                    .observe_lease_state(
                        &primary_selector(),
                        &seg("slot"),
                        MonotonicGen::ZERO,
                        deadline()
                    )
                    .unwrap()
                    .observation,
                Observation::Unknown
            );
        } else {
            assert_eq!(result.unwrap().observation, Observation::AllEffectsCleared);
        }
    }
}

fn capture_request() -> CaptureRequest {
    CaptureRequest {
        selector: primary_selector(),
        bundle_id: BUNDLE_UNDERSCORE.into(),
        epoch_ms: 123,
        device_snapshot_tag: None,
        quiesce_timeout: TIMEOUT,
        timeout: TIMEOUT,
    }
}

fn container_fixture(tmp: &TempDir) -> (PathBuf, WorldStore, MockRunner, MacNativeDriver) {
    let container = tmp.path().join("container");
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(container.join("Documents/item"), "old").unwrap();
    let store =
        WorldStore::open_with_copy_mode(tmp.path().join("store"), CopyMode::ForceCopy).unwrap();
    let mut state = MockState::genuine_apple_silicon();
    state.container_path = Some(container.clone());
    let runner = MockRunner::new(state);
    let driver = darwin_driver(runner.clone(), tmp.path());
    (container, store, runner, driver)
}

#[test]
fn capture_and_restore_exclude_launch_at_termination() {
    let tmp = TempDir::new().unwrap();
    let (_, store, mut runner, launcher) = container_fixture(&tmp);
    let competing = darwin_driver(runner.clone(), tmp.path());
    runner.before_command = Some(Arc::new(move |spec| {
        if spec.args.get(1).is_some_and(|arg| arg == "terminate") {
            let error = competing
                .launch_app(&primary_selector(), BUNDLE_UNDERSCORE, &[], TIMEOUT)
                .unwrap_err();
            assert_eq!(error.code, DriverErrorCode::IoError);
            assert_eq!(
                error
                    .source
                    .as_ref()
                    .unwrap()
                    .downcast_ref::<std::io::Error>()
                    .unwrap()
                    .kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }));
    let driver = darwin_driver(runner.clone(), tmp.path());
    let cap = driver.capture(&store, &capture_request()).unwrap();
    launcher
        .launch_app(&primary_selector(), BUNDLE_UNDERSCORE, &[], TIMEOUT)
        .unwrap();
    driver
        .restore(
            &store,
            &RestoreRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                snapshot_digest: cap.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    launcher
        .launch_app(&primary_selector(), BUNDLE_UNDERSCORE, &[], TIMEOUT)
        .unwrap();
    let calls = runner.calls();
    let effects: Vec<_> = calls
        .iter()
        .filter_map(|(_, args)| args.get(1).map(String::as_str))
        .filter(|arg| matches!(*arg, "terminate" | "launch"))
        .collect();
    assert_eq!(effects, ["terminate", "launch", "terminate", "launch"]);
}

#[test]
fn oversized_operation_and_quiescence_timeouts_do_not_panic() {
    let tmp = TempDir::new().unwrap();
    let (_, store, runner, driver) = container_fixture(&tmp);
    for timeout in [Duration::MAX, Duration::from_secs(u64::MAX)] {
        assert_eq!(
            driver
                .capture(
                    &store,
                    &CaptureRequest {
                        timeout,
                        ..capture_request()
                    }
                )
                .unwrap_err()
                .code,
            DriverErrorCode::Timeout
        );
    }
    assert!(runner.calls().is_empty());
    let cap = driver
        .capture(
            &store,
            &CaptureRequest {
                quiesce_timeout: Duration::MAX,
                ..capture_request()
            },
        )
        .unwrap();
    driver
        .restore(
            &store,
            &RestoreRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                snapshot_digest: cap.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: Duration::MAX,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
}

#[test]
fn binary_and_complex_xml_capture_nested_defaults_and_following_scalar() {
    for input in [COMPLEX_BINARY, COMPLEX_XML] {
        let tmp = TempDir::new().unwrap();
        let (container, store, runner, driver) = container_fixture(&tmp);
        let rel = format!("Library/Preferences/{BUNDLE_UNDERSCORE}.plist");
        fs::create_dir_all(container.join("Library/Preferences")).unwrap();
        fs::write(container.join(&rel), input).unwrap();
        let cap = driver.capture(&store, &capture_request()).unwrap();
        let decoded = tmp.path().join("decoded");
        let (manifest, _) = restore_container(
            &store,
            cap.snapshot_digest,
            &decoded,
            BackendKind::MacNative,
            BUNDLE_UNDERSCORE,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(manifest.defaults).unwrap(),
            serde_json::json!({
                "items": ["red", {"active":true}], "count":42
            })
        );
        assert_eq!(fs::read(decoded.join(&rel)).unwrap(), input);
        runner.state.lock().unwrap().truncate_plist = true;
        assert_eq!(
            driver.capture(&store, &capture_request()).unwrap_err().code,
            DriverErrorCode::InvalidArtifact
        );
    }
}

#[test]
fn interrupted_restore_recovers_every_exchange_prefix_and_committed_cleanup() {
    use rustix::fs::{RenameFlags, renameat_with};

    // Recreate the exact on-disk states left by process death between renames.
    // A subsequent capture must recover before it can snapshot a mixed generation.
    for (prefix, committed) in [(0, false), (1, false), (2, false), (3, false), (3, true)] {
        for middle_present in [true, false] {
            let tmp = TempDir::new().unwrap();
            let (root, store, runner, driver) = container_fixture(&tmp);
            drop(driver);
            let roots = [
                "Documents",
                "Library/Application Support",
                "Library/Preferences",
            ];
            let stage = root.join(".simbox-restore-0000000000000001");
            fs::create_dir(&stage).unwrap();
            let mut slots = Vec::new();
            let root_fd = fs::File::open(&root).unwrap();
            let stage_fd = fs::File::open(&stage).unwrap();
            for (i, path) in roots.iter().enumerate() {
                let present = i != 1 || middle_present;
                let live = root.join(path);
                let slot = format!("slot{i}");
                let staged = stage.join(&slot);
                fs::create_dir(&staged).unwrap();
                fs::write(staged.join("item"), "new").unwrap();
                let original = present.then(|| {
                    fs::create_dir_all(&live).unwrap();
                    fs::write(live.join("item"), "old").unwrap();
                    fs::metadata(&live).unwrap().ino()
                });
                slots.push(serde_json::json!({"original":original,"replacement":fs::metadata(&staged).unwrap().ino()}));
                fs::create_dir_all(live.parent().unwrap()).unwrap();
                if i < prefix {
                    let flags = if present {
                        RenameFlags::EXCHANGE
                    } else {
                        RenameFlags::NOREPLACE
                    };
                    renameat_with(&stage_fd, slot.as_str(), &root_fd, *path, flags).unwrap();
                }
                if present {
                    assert!(live.is_dir());
                }
            }
            let meta = root_fd.metadata().unwrap();
            let leases = tmp.path().join("leases/local-mac-native");
            fs::create_dir_all(&leases).unwrap();
            fs::set_permissions(&leases, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
            let record = leases.join(format!("restore-{}-{}.json", meta.dev(), meta.ino()));
            fs::write(
                &record,
                serde_json::to_vec(&serde_json::json!({
                    "nonce": 1, "phase": if committed {
                        serde_json::json!({"cleanup": {"inode":stage_fd.metadata().unwrap().ino()}})
                    } else {
                        serde_json::json!({"pending":{"inode":stage_fd.metadata().unwrap().ino(), "slots":slots}})
                    }
                }))
                .unwrap(),
            )
            .unwrap();
            let restarted = darwin_driver(runner, tmp.path());
            restarted.capture(&store, &capture_request()).unwrap();
            for (i, path) in roots.iter().enumerate() {
                let live = root.join(path);
                if !committed && i == 1 && !middle_present {
                    assert!(!live.exists());
                } else {
                    assert_eq!(
                        fs::read_to_string(live.join("item")).unwrap(),
                        if committed { "new" } else { "old" }
                    );
                }
            }
            assert!(!stage.exists() && !record.exists());
        }
    }
}

#[test]
fn recovery_preserves_replaced_staging_directory() {
    let tmp = TempDir::new().unwrap();
    let (root, store, _, driver) = container_fixture(&tmp);
    let meta = fs::metadata(&root).unwrap();
    let leases = tmp.path().join("leases/local-mac-native");
    fs::create_dir_all(&leases).unwrap();
    fs::set_permissions(&leases, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let record = leases.join(format!("restore-{}-{}.json", meta.dev(), meta.ino()));
    let stage = root.join(".simbox-restore-0000000000000001");
    fs::create_dir(&stage).unwrap();
    let inode = fs::metadata(&stage).unwrap().ino();
    fs::write(
        &record,
        serde_json::json!({"nonce":1,"phase":{"cleanup":{"inode":inode}}}).to_string(),
    )
    .unwrap();
    fs::rename(&stage, root.join("original-stage")).unwrap();
    fs::create_dir(&stage).unwrap();
    fs::write(stage.join("keep"), "foreign").unwrap();
    assert!(
        driver
            .capture(&store, &capture_request())
            .unwrap_err()
            .ownership_unconfirmed
    );
    assert!(record.exists());
    assert_eq!(fs::read_to_string(stage.join("keep")).unwrap(), "foreign");
    assert_eq!(
        fs::read_to_string(root.join("Documents/item")).unwrap(),
        "old"
    );
}

#[test]
fn manifest_only_restore_reconstructs_nested_preferences() {
    let tmp = TempDir::new().unwrap();
    let (root, store, _, driver) = container_fixture(&tmp);
    let mut manifest = DriverCaptureManifest::new(BackendKind::MacNative, BUNDLE_UNDERSCORE);
    manifest.defaults = Some(BTreeMap::from([
        ("items".into(), serde_json::json!(["red",{"active":true}])),
        ("count".into(), serde_json::json!(42)),
    ]));
    let stage = tmp.path().join("manual-stage");
    stage_container(&root, &stage, &mut manifest, CopyMode::ForceCopy).unwrap();
    let snap = store
        .snap_with_metadata(&stage, 123, manifest.metadata().unwrap())
        .unwrap();
    driver
        .restore(
            &store,
            &RestoreRequest {
                selector: primary_selector(),
                bundle_id: BUNDLE_UNDERSCORE.into(),
                snapshot_digest: snap.digest.parse().unwrap(),
                strict_permissions: false,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(
        fs::read(root.join(format!("Library/Preferences/{BUNDLE_UNDERSCORE}.plist"))).unwrap(),
        COMPLEX_XML
    );
}

#[test]
fn listed_fallback_and_clipped_names_resolve_without_weakening_identity() {
    let tmp = TempDir::new().unwrap();
    let mut state = MockState::genuine_apple_silicon();
    state.devices[0].name = "手机".into();
    for (id, suffix) in [(UDID_OTHER, "a"), (UDID_CLONE, "b")] {
        state.devices.push(FakeDevice {
            udid: id.into(),
            name: format!("{}{suffix}", "x".repeat(128)),
            ..state.devices[0].clone()
        });
    }
    let runner = MockRunner::new(state);
    let driver = darwin_driver(runner, tmp.path());
    let devices = driver.list_devices(deadline()).unwrap();
    assert_eq!(devices.len(), 3);
    for record in devices {
        let DeviceIdentity::CoreSimulator { device_name, udid } = &record.identity else {
            panic!("expected simulator")
        };
        let mut selector = DeviceSelector {
            name: device_name.clone(),
            expected_identity: Some(record.identity.clone()),
        };
        let terminate =
            |sel: &DeviceSelector| driver.terminate_app(sel, BUNDLE_UNDERSCORE, TIMEOUT);
        assert_eq!(terminate(&selector).unwrap(), record.identity);
        if udid == UDID_PRIMARY {
            assert_eq!(device_name.as_str(), UDID_PRIMARY);
            selector.expected_identity = Some(DeviceIdentity::CoreSimulator {
                device_name: device_name.clone(),
                udid: UDID_OTHER.into(),
            });
            assert_eq!(
                terminate(&selector).unwrap_err().code,
                DriverErrorCode::IdentityMismatch
            );
        } else {
            assert_eq!(device_name.as_str(), "x".repeat(128));
            selector.expected_identity = None;
            assert_eq!(
                terminate(&selector).unwrap_err().code,
                DriverErrorCode::IdentityAmbiguous
            );
        }
    }
}

fn zlib(raw: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(raw).unwrap();
    encoder.finish().unwrap()
}

fn chunk(png: &mut Vec<u8>, kind: &[u8; 4], bytes: &[u8]) {
    let mut crc = flate2::Crc::new();
    crc.update(kind);
    crc.update(bytes);
    png.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    png.extend_from_slice(kind);
    png.extend_from_slice(bytes);
    png.extend_from_slice(&crc.sum().to_be_bytes());
}

fn png_with_idat(width: u32, height: u32, adam7: bool, compressed: &[u8]) -> Vec<u8> {
    let mut png = valid_png_bytes()[..8].to_vec();
    let mut header = width.to_be_bytes().to_vec();
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, u8::from(adam7)]);
    chunk(&mut png, b"IHDR", &header);
    let (a, b) = compressed.split_at(compressed.len() / 2);
    chunk(&mut png, b"IDAT", a);
    chunk(&mut png, b"IDAT", b);
    chunk(&mut png, b"IEND", &[]);
    png
}

#[test]
fn screenshot_requires_exact_zlib_stream_and_valid_adam7_scanlines() {
    let tmp = TempDir::new().unwrap();
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver =
        darwin_driver(runner.clone(), tmp.path()).with_screenshot_tmp_dir(tmp.path().join("shots"));
    let dest = tmp.path().join("screen.png");
    let publish = |png| {
        runner.state.lock().unwrap().screenshot_bytes = Some(png);
        driver.screenshot(&primary_selector(), &dest, TIMEOUT)
    };
    // All seven Adam7 passes are nonempty, with 1+1+1+2+2+4+4 filter bytes.
    let mut raw = vec![0; 8 * 8 * 3 + 15];
    let valid = zlib(&raw);
    let previous = png_with_idat(8, 8, true, &valid);
    publish(previous.clone()).unwrap();
    raw[207 - 25] = 5; // invalid filter on final 8-pixel scanline
    for bad in [
        vec![],
        valid[..valid.len() - 1].to_vec(),
        [valid.as_slice(), &[0]].concat(),
        zlib(&[0; 206]),
        zlib(&[0; 208]),
        zlib(&raw),
    ] {
        assert_eq!(
            publish(png_with_idat(8, 8, true, &bad)).unwrap_err().code,
            DriverErrorCode::InvalidArtifact
        );
        assert_eq!(fs::read(&dest).unwrap(), previous);
    }
    // Exercise an ordinary scanline spanning multiple decoder buffers.
    publish(png_with_idat(6000, 2, false, &zlib(&vec![0; 36002]))).unwrap();
    assert_eq!(
        publish(png_with_idat(u32::MAX, u32::MAX, false, &valid))
            .unwrap_err()
            .code,
        DriverErrorCode::InvalidArtifact
    );
}

#[test]
fn lost_delete_ack_retires_only_after_reopen_and_confirmed_absence() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("leases/local-mac-native").join(UDID_CLONE);
    let intent = dir.join("deleting.json");
    let mut runner = MockRunner::new(MockState::genuine_apple_silicon());
    runner.before_command = Some(Arc::new(move |spec| {
        if spec.args.get(1).is_some_and(|arg| arg == "delete") {
            assert!(intent.is_file());
        }
    }));
    let driver = darwin_driver(runner.clone(), tmp.path());
    let name = seg("disposable");
    let id = driver
        .clone_simulator(&primary_selector(), &name, TIMEOUT)
        .unwrap();
    let selector = DeviceSelector {
        name,
        expected_identity: Some(id.clone()),
    };
    let clone = {
        let mut state = runner.state.lock().unwrap();
        state.inventory_override = Some(("delete", String::new(), true));
        state.devices[1].state = "Booted".into();
        state.devices[1].clone()
    };
    let lease = driver.open_clone_lease(&id).unwrap();
    let owner = RunId::new("owner").unwrap();
    let grant = lease
        .coordinator()
        .acquire_leased(&driver, &selector, owner.clone(), deadline())
        .unwrap();
    // Delete succeeds, but the first post-delete scan fails before retirement.
    assert!(matches!(
        lease.cool_and_teardown(grant, &destroy_request(selector.clone())),
        Err(TeardownLeaseError::Uncertain(_))
    ));
    drop(lease);
    assert!(dir.join("deleting.json").is_file());
    assert!(!dir.join("deleted.json").exists());
    let recovered = driver.open_clone_lease(&id).unwrap();
    let coordinator = recovered.coordinator();
    assert_eq!(
        coordinator.snapshot().unwrap().state,
        SlotState::Recovering(owner)
    );
    {
        let mut state = runner.state.lock().unwrap();
        state.inventory_override = None;
        let mut reappeared = clone.clone();
        reappeared.state = "Shutdown".into();
        state.devices.push(reappeared);
    }
    assert!(
        coordinator
            .reconcile_recovering(&driver, &selector, deadline())
            .is_err()
    );
    assert!(dir.join("deleting.json").is_file());
    runner.state.lock().unwrap().devices.pop();
    coordinator
        .reconcile_recovering(&driver, &selector, deadline())
        .unwrap();
    assert_eq!(coordinator.snapshot().unwrap().state, SlotState::Idle);
    assert!(dir.join("deleted.json").is_file());
    assert!(!dir.join("deleting.json").exists());
    let observe = || {
        driver.observe_lease_state(
            &selector,
            &seg(UDID_CLONE),
            MonotonicGen::new(7),
            deadline(),
        )
    };
    assert_eq!(
        observe().unwrap().observation,
        Observation::AllEffectsCleared
    );
    runner.state.lock().unwrap().devices.push(clone);
    assert_eq!(observe().unwrap_err().code, DriverErrorCode::LeaseFenced);
    assert_eq!(
        runner
            .calls()
            .iter()
            .filter(|(_, args)| args.get(1).is_some_and(|arg| arg == "delete"))
            .count(),
        1
    );
    drop(recovered);
    assert!(driver.open_clone_lease(&id).is_err());
}

#[test]
fn interrupted_clone_deletion_reconciles_only_with_absent_retired_udid() {
    let tmp = TempDir::new().unwrap();
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver = darwin_driver(runner.clone(), tmp.path());
    let name = seg("disposable");
    let id = driver
        .clone_simulator(&primary_selector(), &name, TIMEOUT)
        .unwrap();
    let selector = DeviceSelector {
        name,
        expected_identity: Some(id.clone()),
    };
    let clone = {
        let mut state = runner.state.lock().unwrap();
        state.devices[1].state = "Booted".into();
        state.devices[1].clone()
    };
    let lease = driver.open_clone_lease(&id).unwrap();
    let owner = RunId::new("owner").unwrap();
    let grant = lease
        .coordinator()
        .acquire_leased(&driver, &selector, owner.clone(), deadline())
        .unwrap();
    lease
        .cool_and_teardown(grant, &destroy_request(selector.clone()))
        .unwrap();
    drop(lease);

    // Reconstruct the durable prefix immediately before FinishCool.
    let dir = tmp.path().join("leases/local-mac-native").join(UDID_CLONE);
    let log = dir.join("transitions");
    let records = fs::read_to_string(&log).unwrap();
    let (prefix, last) = records.trim_end().rsplit_once('\n').unwrap();
    assert!(last.contains("finish_cool"));
    fs::write(&log, format!("{prefix}\n")).unwrap();
    let recovered = driver.open_clone_lease(&id).unwrap();
    assert_eq!(
        recovered.coordinator().snapshot().unwrap().state,
        SlotState::Recovering(owner.clone())
    );
    drop(recovered);
    let recovered = driver.open_clone_lease(&id).unwrap();
    let coordinator = recovered.coordinator();
    runner.state.lock().unwrap().devices.push(clone.clone());
    assert!(
        coordinator
            .reconcile_recovering(&driver, &selector, deadline())
            .is_err()
    );
    runner.state.lock().unwrap().devices.pop();
    coordinator
        .reconcile_recovering(&driver, &selector, deadline())
        .unwrap();
    assert_eq!(coordinator.snapshot().unwrap().state, SlotState::Idle);
    runner.state.lock().unwrap().devices.push(clone);
    assert!(
        coordinator
            .acquire_leased(&driver, &selector, owner, deadline())
            .is_err()
    );
    drop(recovered);
    assert!(dir.join("deleted.json").exists());
    assert!(driver.open_clone_lease(&id).is_err());
}

#[test]
fn restore_refuses_overdeep_displaced_tree_before_exchange_and_can_retry() {
    let tmp = TempDir::new().unwrap();
    let (root, store, _, driver) = container_fixture(&tmp);
    let capture = driver.capture(&store, &capture_request()).unwrap();
    let request = RestoreRequest {
        selector: primary_selector(),
        bundle_id: BUNDLE_UNDERSCORE.into(),
        snapshot_digest: capture.snapshot_digest,
        strict_permissions: false,
        quiesce_timeout: TIMEOUT,
        timeout: TIMEOUT,
    };
    let docs = root.join("Documents");
    let original = docs.metadata().unwrap().ino();
    fs::write(docs.join("item"), "live").unwrap();
    // The stage and Documents consume two of the 128 cleanup levels.
    let deepest = docs.join("d/".repeat(127));
    fs::create_dir_all(&deepest).unwrap();
    assert_eq!(
        driver.restore(&store, &request).unwrap_err().code,
        DriverErrorCode::ContainerViolation
    );
    assert_eq!(docs.metadata().unwrap().ino(), original);
    assert_eq!(fs::read(docs.join("item")).unwrap(), b"live");
    fs::remove_dir(deepest).unwrap();
    driver.restore(&store, &request).unwrap();
    assert_eq!(fs::read(docs.join("item")).unwrap(), b"old");
}

#[test]
fn screenshot_enforces_palette_size_order_and_color_type_before_publication() {
    let tmp = TempDir::new().unwrap();
    let runner = MockRunner::new(MockState::genuine_apple_silicon());
    let driver =
        darwin_driver(runner.clone(), tmp.path()).with_screenshot_tmp_dir(tmp.path().join("shots"));
    let dest = tmp.path().join("screen.png");
    let publish = |color: u8, depth: u8, palettes: &[usize], late: bool| {
        let mut png = valid_png_bytes()[..8].to_vec();
        chunk(
            &mut png,
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, depth, color, 0, 0, 0],
        );
        for &size in palettes {
            chunk(&mut png, b"PLTE", &vec![0; size]);
        }
        let bytes = match color {
            2 => 3,
            4 => 2,
            6 => 4,
            _ => 1,
        };
        chunk(&mut png, b"IDAT", &zlib(&vec![0; bytes + 1]));
        if late {
            chunk(&mut png, b"PLTE", &[0; 3]);
        }
        chunk(&mut png, b"IEND", &[]);
        runner.state.lock().unwrap().screenshot_bytes = Some(png);
        driver.screenshot(&primary_selector(), &dest, TIMEOUT)
    };
    publish(2, 8, &[768], false).unwrap();
    publish(3, 1, &[6], false).unwrap();
    let previous = fs::read(&dest).unwrap();
    for (color, depth, sizes, late) in [
        (3, 1, &[][..], false),
        (3, 1, &[0], false),
        (3, 1, &[4], false),
        (3, 1, &[9], false),
        (2, 8, &[771], false),
        (3, 1, &[3, 3], false),
        (2, 8, &[], true),
        (0, 8, &[3], false),
        (4, 8, &[3], false),
    ] {
        assert_eq!(
            publish(color, depth, sizes, late).unwrap_err().code,
            DriverErrorCode::InvalidArtifact
        );
        assert_eq!(fs::read(&dest).unwrap(), previous);
    }
}

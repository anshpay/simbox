#![cfg(test)]
#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, VecDeque},
    ffi::OsStr,
    fs, io,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt, symlink},
    },
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::json;
use simbox_kernel::{
    MonotonicGen, RunId, SafeSegment,
    lease::{Journal, LeaseError, LeaseFencingTable, Observation, SlotState, Transition},
    provenance::{BackendKind, HardwareProvenance, PolicyConfig, StepKind::*},
};
use simbox_world::{
    CopyMode, CopyStrategy, WorldStore,
    drivers::{
        BootRequest, CaptureRequest, CommandOutput, CommandSpec, ConsistencyBoundary,
        DeviceIdentity, DeviceSelector, DriverCaptureManifest, DriverErrorCode, DriverReadiness,
        DriverRegistry, LeaseCoordinator, LifecycleTransition, MAX_SIMSTATE_JSON_BYTES,
        RestoreRequest, SlotBinding, TeardownMode, TeardownRequest, ToolRunner, WorldDriver,
        x86sim::{
            ContainerIo, PinnedProcess, ProcessSignal, ProcessSignaler, X86SimConfig, X86SimDriver,
        },
    },
};

const UUID_A: &str = "11111111-2222-4333-8444-555555555555";
const UUID_B: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const BUNDLE_ID: &str = "com.example.demo";
const TIMEOUT: Duration = Duration::from_secs(20);
/// For tests that wait for a limit to pass. Simbox first syncs up to 14 small
/// files, which can take over a second on a busy disk.
const SLOW_DISK: Duration = Duration::from_secs(2);

fn seg(name: &str) -> SafeSegment {
    SafeSegment::new(name).unwrap()
}

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}

// ---------------------------------------------------------------------------
// Scripted mock ToolRunner & ProcessSignaler (zero host leakage)
// ---------------------------------------------------------------------------

type Handler = Box<dyn Fn(&CommandSpec) -> Result<CommandOutput, DriverErrorCode> + Send + Sync>;

struct MockRunner {
    x86sim_bin: Option<PathBuf>,
    calls: Mutex<Vec<Vec<String>>>,
    handler: Handler,
    interrupt_on_record: Option<PathBuf>,
    /// Runs each time the driver looks x86Sim up, as every process scan does.
    on_which: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

impl MockRunner {
    fn new(
        x86sim_bin: Option<PathBuf>,
        handler: impl Fn(&CommandSpec) -> Result<CommandOutput, DriverErrorCode> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            x86sim_bin,
            calls: Mutex::new(Vec::new()),
            handler: Box::new(handler),
            interrupt_on_record: None,
            on_which: Mutex::new(None),
        })
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

impl ToolRunner for MockRunner {
    fn which(&self, name: &str) -> Option<PathBuf> {
        if name == "x86sim" {
            if self
                .interrupt_on_record
                .as_ref()
                .is_some_and(|path| path.exists())
            {
                panic_any("interrupted during cgroup membership check");
            }
            if let Some(hook) = self.on_which.lock().unwrap().as_mut() {
                hook();
            }
            self.x86sim_bin.clone()
        } else {
            None
        }
    }

    fn run(&self, spec: &CommandSpec) -> simbox_world::drivers::DriverResult<CommandOutput> {
        assert_eq!(
            spec.env_overrides.get("LC_ALL").map(String::as_str),
            Some("C"),
            "every x86sim subprocess must enforce LC_ALL=C"
        );
        self.calls.lock().unwrap().push(spec.args.clone());
        (self.handler)(spec)
            .map_err(|code| simbox_world::drivers::DriverError::new(code, "mock runner error"))
    }
}

fn ok_json(value: serde_json::Value) -> Result<CommandOutput, DriverErrorCode> {
    Ok(CommandOutput {
        status_code: Some(0),
        stdout: serde_json::to_vec(&value).unwrap(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    })
}

fn ok_text(text: &str) -> Result<CommandOutput, DriverErrorCode> {
    Ok(CommandOutput {
        status_code: Some(0),
        stdout: text.as_bytes().to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
    })
}

struct MockSignaler {
    proc_root: PathBuf,
    recorded: Mutex<Vec<(u32, ProcessSignal)>>,
    honor_stop: AtomicBool,
    fail_resume: AtomicBool,
    reparenting: AtomicBool,
    deny_kill: AtomicU32,
    deny_pin: AtomicBool,
    reuse_on_pin: AtomicBool,
    fork_before_stop: AtomicBool,
    exit_before_stop: AtomicU32,
    interrupt_before_stop: AtomicU32,
    on_stop: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl MockSignaler {
    fn new(proc_root: PathBuf, honor_stop: bool) -> Arc<Self> {
        Arc::new(Self {
            proc_root,
            recorded: Mutex::new(Vec::new()),
            honor_stop: AtomicBool::new(honor_stop),
            fail_resume: AtomicBool::new(false),
            reparenting: AtomicBool::new(false),
            deny_kill: AtomicU32::new(0),
            deny_pin: AtomicBool::new(false),
            reuse_on_pin: AtomicBool::new(false),
            fork_before_stop: AtomicBool::new(false),
            exit_before_stop: AtomicU32::new(0),
            interrupt_before_stop: AtomicU32::new(0),
            on_stop: Mutex::new(None),
        })
    }

    // Arm before dispatch so even a worker descheduled before its first
    // filesystem operation owns the fake process tree until it publishes it.
    fn begin_reparenting(self: &Arc<Self>) -> Arc<Self> {
        self.reparenting.store(true, Ordering::SeqCst);
        self.clone()
    }

    fn finish_reparenting(&self) {
        self.reparenting.store(false, Ordering::SeqCst);
    }

    fn recorded(&self) -> Vec<(u32, ProcessSignal)> {
        self.recorded.lock().unwrap().clone()
    }
}

impl ProcessSignaler for MockSignaler {
    fn pin(&self, root: &Path, pid: u32) -> io::Result<Box<dyn PinnedProcess + '_>> {
        assert_eq!(root, self.proc_root);
        assert!(
            !self.deny_pin.load(Ordering::SeqCst),
            "must use the retained pin"
        );
        if !root.join(pid.to_string()).exists() {
            return Err(io::ErrorKind::NotFound.into());
        }
        if self.reuse_on_pin.swap(false, Ordering::SeqCst) {
            let stat = root.join(pid.to_string()).join("stat");
            let raw = fs::read_to_string(&stat)?;
            fs::write(stat, raw.replace(" 123 0 0", " 456 0 0"))?;
        }
        Ok(Box::new(MockPin(self, pid)))
    }
}

struct MockPin<'a>(&'a MockSignaler, u32);

impl PinnedProcess for MockPin<'_> {
    fn signal(&self, sig: ProcessSignal) -> io::Result<()> {
        let MockPin(signaler, pid) = *self;
        if sig == ProcessSignal::Kill && signaler.reparenting.load(Ordering::SeqCst) {
            // The driver can retry with its retained pins after command completion.
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if sig == ProcessSignal::Stop
            && signaler.interrupt_before_stop.load(Ordering::SeqCst) == pid
        {
            panic_any(pid);
        }
        if sig == ProcessSignal::Stop && signaler.exit_before_stop.load(Ordering::SeqCst) == pid {
            fs::remove_dir_all(signaler.proc_root.join(pid.to_string()))?;
            return Err(io::ErrorKind::NotFound.into());
        }
        signaler.recorded.lock().unwrap().push((pid, sig));
        let stat_path = signaler.proc_root.join(pid.to_string()).join("stat");
        if !stat_path.exists() {
            return Ok(());
        }
        match sig {
            ProcessSignal::Stop if signaler.honor_stop.load(Ordering::SeqCst) => {
                let raw = fs::read_to_string(&stat_path)?;
                if signaler.fork_before_stop.swap(false, Ordering::SeqCst) {
                    add_worker(&signaler.proc_root, pid, 46002);
                }
                let updated = replace_proc_stat_state(&raw, 'T');
                fs::write(&stat_path, updated)?;
                if let Some(change) = signaler.on_stop.lock().unwrap().take() {
                    change();
                }
            }
            ProcessSignal::Cont if signaler.fail_resume.load(Ordering::SeqCst) => {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            ProcessSignal::Cont => {
                let raw = fs::read_to_string(&stat_path)?;
                let updated = replace_proc_stat_state(&raw, 'R');
                fs::write(&stat_path, updated)?;
            }
            ProcessSignal::Term if fs::read_to_string(&stat_path)?.contains(") T ") => {}
            ProcessSignal::Kill if signaler.deny_kill.load(Ordering::SeqCst) == pid => {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            ProcessSignal::Term | ProcessSignal::Kill => {
                let _ = fs::remove_dir_all(signaler.proc_root.join(pid.to_string()));
            }
            _ => {}
        }
        Ok(())
    }
}

fn replace_proc_stat_state(raw: &str, new_state: char) -> String {
    let rparen = raw.rfind(')').unwrap();
    let prefix = &raw[..=rparen];
    let rest = raw[rparen + 1..].trim_start();
    let mut chars = rest.chars();
    let _old = chars.next().unwrap();
    format!("{prefix} {new_state}{}", chars.as_str())
}

fn write_fake_proc(
    proc_root: &Path,
    pid: u32,
    state: char,
    starttime_ticks: u64,
    cmdline: &str,
    environ: &str,
) {
    let dir = proc_root.join(pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    // Fields 3..=22 after "(x86sim)": state + 18 numeric fields + starttime_ticks
    let stat_line = format!(
        "{pid} (x86sim) {state} 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 {starttime_ticks} 0 0\n"
    );
    let exe = cmdline.split('\0').next().unwrap();
    symlink(proc_root.join("bin").join(exe), dir.join("exe")).unwrap();
    fs::write(dir.join("stat"), stat_line).unwrap();
    fs::write(dir.join("cmdline"), cmdline.as_bytes()).unwrap();
    fs::write(dir.join("environ"), environ.as_bytes()).unwrap();
}

fn add_worker(root: &Path, parent: u32, pid: u32) {
    write_fake_proc(root, pid, 'R', 456, "worker", "");
    let path = root.join(pid.to_string()).join("stat");
    let stat = fs::read_to_string(&path).unwrap();
    fs::write(path, stat.replace(") R 1 ", &format!(") R {parent} "))).unwrap();
}

fn setup_fake_cgroup(cg_root: &Path, uuid: &str, pids: &[u32], frozen: bool) -> PathBuf {
    let cg_dir = cg_root.join(format!("simbox-x86sim-{uuid}"));
    fs::create_dir_all(&cg_dir).unwrap();
    let procs = pids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(cg_dir.join("cgroup.procs"), format!("{procs}\n")).unwrap();
    fs::write(
        cg_dir.join("cgroup.freeze"),
        if frozen { "1\n" } else { "0\n" },
    )
    .unwrap();
    fs::write(
        cg_dir.join("cgroup.events"),
        if frozen {
            "populated 1\nfrozen 1\n"
        } else {
            "populated 1\nfrozen 0\n"
        },
    )
    .unwrap();
    cg_dir
}

/// Spawns a deterministic fake kernel cgroup v2 controller that mirrors
/// `cgroup.freeze` transitions into `cgroup.events` after `delay`.
struct FakeCgroupController {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    freeze_observed_count: Arc<AtomicUsize>,
}

impl FakeCgroupController {
    fn spawn(cg_dir: PathBuf, delay: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let freeze_observed_count = Arc::new(AtomicUsize::new(0));
        let freeze_count_clone = Arc::clone(&freeze_observed_count);
        let handle = thread::spawn(move || {
            let mut last = String::from("0");
            while !stop_clone.load(Ordering::SeqCst) {
                if let Ok(val) = fs::read_to_string(cg_dir.join("cgroup.freeze")) {
                    let trimmed = val.trim().to_owned();
                    if trimmed != last && matches!(trimmed.as_str(), "0" | "1") {
                        if !delay.is_zero() {
                            thread::sleep(delay);
                        }
                        if trimmed == "1" {
                            freeze_count_clone.fetch_add(1, Ordering::SeqCst);
                            let _ =
                                fs::write(cg_dir.join("cgroup.events"), "populated 1\nfrozen 1\n");
                        } else {
                            let _ =
                                fs::write(cg_dir.join("cgroup.events"), "populated 1\nfrozen 0\n");
                        }
                        last = trimmed;
                    }
                }
                thread::sleep(Duration::from_millis(2));
            }
        });
        Self {
            stop,
            handle: Some(handle),
            freeze_observed_count,
        }
    }
}

impl Drop for FakeCgroupController {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct TestEnv {
    _tmp: tempfile::TempDir,
    simbox_home: PathBuf,
    x86sim_data_dir: PathBuf,
    cg_root: PathBuf,
    proc_root: PathBuf,
    store_dir: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let simbox_home = root.join("simbox_home");
        let x86sim_data_dir = root.join("x86sim_data");
        let cg_root = root.join("cgroup");
        let proc_root = root.join("proc");
        let store_dir = root.join("store");
        fs::create_dir_all(&simbox_home).unwrap();
        fs::create_dir_all(x86sim_data_dir.join("var")).unwrap();
        fs::create_dir_all(&cg_root).unwrap();
        fs::create_dir_all(proc_root.join("bin")).unwrap();
        fs::write(proc_root.join("bin/x86sim"), "fixture").unwrap();
        Self {
            _tmp: tmp,
            simbox_home,
            x86sim_data_dir,
            cg_root,
            proc_root,
            store_dir,
        }
    }

    /// A phone's folder and `sim.env`, laid out as x86Sim does it.
    fn device_dir(&self, name: &str) -> PathBuf {
        let dir = self.x86sim_data_dir.join(format!("var/device-a64-{name}"));
        fs::create_dir_all(&dir).unwrap();
        if !dir.join("sim.env").exists() {
            set_uuid(&dir, UUID_A);
        }
        dir
    }

    fn base_config(
        &self,
        runner: Arc<dyn ToolRunner>,
        signaler: Arc<dyn ProcessSignaler>,
        with_cgroup: bool,
    ) -> X86SimConfig {
        X86SimConfig {
            x86sim_binary: runner
                .which("x86sim")
                .map(|_| self.proc_root.join("bin/x86sim")),
            node_id: seg("local-x86sim"),
            runner,
            signaler,
            host_os: "linux".into(),
            host_arch: "x86_64".into(),
            simbox_home: self.simbox_home.clone(),
            setup_home: self.simbox_home.join("setup"),
            x86sim_data_dir: self.x86sim_data_dir.clone(),
            cgroup_user_root: with_cgroup.then(|| self.cg_root.clone()),
            proc_root: self.proc_root.clone(),
            freeze_poll_interval: Duration::from_millis(5),
            env_overrides: BTreeMap::from([("X86SIM_SCRATCH".into(), "/scratch".into())]),
        }
    }
}

fn set_uuid(dir: &Path, uuid: &str) {
    let env = format!("HOME=/var/mobile\nSIMULATOR_UDID={uuid}\nSIMULATOR_RUNTIME_VERSION=27.2\n");
    fs::write(dir.join("sim.env"), env).unwrap();
}

/// One row as x86Sim 0.18.0 lists it. It has a folder and no UUID.
fn phone_row(dir: &Path, state: &str) -> serde_json::Value {
    let id = dir.file_name().unwrap().to_str().unwrap();
    let running = state == "running";
    json!({
        "id": id,
        "name": id.strip_prefix("device-a64-").unwrap_or("iPhone"),
        "model": "iPhone 17 Pro",
        "os": "iOS 27.2",
        "installed": true,
        "state": if state == "stopped" { "off" } else { state },
        "home": running,
        "memory_mb": 0.0,
        "gpu_memory_mb": null,
        "gpu_shared_by": null,
        "cpu_pct": 0.0,
        "processes": 0,
        "uptime_ms": running.then_some(60_000),
        "path": dir,
        "responsive": running.then_some(true),
        "hung": false
    })
}

fn inventory(dir: &Path, state: &str) -> serde_json::Value {
    json!({ "schema": 1, "phones": [phone_row(dir, state)] })
}

/// What x86Sim does to a phone's folder: `stop` keeps it, `device delete` removes it.
fn finish_teardown(dir: &Path, mode: TeardownMode) {
    if mode == TeardownMode::DestroyDisposable {
        fs::remove_dir_all(dir).unwrap();
    }
}

fn after_teardown(dir: &Path, mode: TeardownMode) -> serde_json::Value {
    if mode == TeardownMode::Stop {
        inventory(dir, "stopped")
    } else {
        json!({ "schema": 1, "phones": [] })
    }
}

fn ready_check_json(rootless_darling: bool, blockers: &[&str]) -> serde_json::Value {
    json!({
        "schema": 1,
        "ready": true,
        "version": "0.9.4",
        "checks": [
            {
                "name": "Darling",
                "level": "ok",
                "detail": if rootless_darling { "running without root (user namespace)" } else { "setuid mode" }
            },
            {
                "name": "GPU for phones",
                "level": "ok",
                "detail": "Vulkan available"
            }
        ],
        "limits": {
            "can_boot": blockers.is_empty(),
            "reasons": blockers
        }
    })
}

fn ready_runtimes_json() -> serde_json::Value {
    json!({
        "schema": 1,
        "runtimes": [
            {
                "build": "24A5264l",
                "name": "iOS 27.2",
                "version": "27.2",
                "platform": "ios",
                "gb": 6.4,
                "downloaded": true
            },
            {
                "build": "24W100",
                "name": "watchOS 14.0",
                "version": "14.0",
                "platform": "watchos",
                "gb": 3.1,
                "downloaded": false
            }
        ]
    })
}

fn hw_gpu_json() -> serde_json::Value {
    json!({
        "schema": 1,
        "gpus": [
            {
                "index": 0,
                "type": "discrete",
                "name": "AMD Radeon RX 7900 XT (RADV)",
                "usable": true
            }
        ]
    })
}

fn lavapipe_gpu_json() -> serde_json::Value {
    json!({
        "schema": 1,
        "gpus": [
            {
                "index": 0,
                "type": "cpu",
                "name": "llvmpipe (LLVM 19.1, 256 bits)",
                "usable": true
            }
        ]
    })
}

// ---------------------------------------------------------------------------
// 1. Missing-tool fallback, non-Linux/non-x86_64 host & cgroup/GPU degradation
// ---------------------------------------------------------------------------

#[test]
fn unsupported_host_emits_zero_subprocesses_and_refuses_mutations() {
    let env = TestEnv::new();
    for (os, arch) in [("darwin", "aarch64"), ("linux", "aarch64")] {
        let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), |_| {
            panic!("unsupported host must never invoke subprocesses")
        });
        let signaler = MockSignaler::new(env.proc_root.clone(), true);
        let mut cfg = env.base_config(runner.clone(), signaler, true);
        cfg.host_os = os.into();
        cfg.host_arch = arch.into();
        let driver = X86SimDriver::with_config(cfg);

        let report = driver.probe(deadline());
        assert_eq!(report.readiness, DriverReadiness::Unsupported);
        assert!(!report.node.ready);
        assert!(report.node.supported_steps.is_empty());
        assert_eq!(report.node.provenance, HardwareProvenance::LinuxEmulated);
        assert!(!report.provenance_verified);
        assert_eq!(
            report
                .licensing_notice
                .as_ref()
                .map(|n| n.notice_id.as_str()),
            Some("apple-non-apple-hardware")
        );
        assert!(runner.calls().is_empty());

        let sel = DeviceSelector {
            name: seg("phone1"),
            expected_identity: None,
        };
        assert_eq!(
            driver.list_devices(deadline()).unwrap_err().code,
            DriverErrorCode::UnsupportedHost
        );
        assert_eq!(
            driver
                .teardown(&TeardownRequest {
                    selector: sel,
                    mode: TeardownMode::Stop,
                    require_confirmed_identity: true,
                    timeout: TIMEOUT,
                })
                .unwrap_err()
                .code,
            DriverErrorCode::UnsupportedHost
        );
        assert!(runner.calls().is_empty());
    }
}

#[test]
fn missing_x86sim_binary_degrades_cleanly_without_affecting_tier0() {
    let env = TestEnv::new();
    let runner = MockRunner::new(None, |_| panic!("missing binary must not be executed"));
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner.clone(), signaler, false));

    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Offline);
    assert!(!report.node.ready);
    assert!(report.node.supported_steps.is_empty());
    assert_eq!(
        report
            .licensing_notice
            .as_ref()
            .map(|n| n.notice_id.as_str()),
        Some("apple-non-apple-hardware")
    );
    assert!(
        report
            .limitations
            .iter()
            .any(|l| l.contains("x86sim binary not found"))
    );

    assert_eq!(
        driver.list_devices(deadline()).unwrap_err().code,
        DriverErrorCode::MissingTool
    );
    assert_eq!(
        driver
            .boot(&BootRequest {
                selector: DeviceSelector {
                    name: seg("phone1"),
                    expected_identity: None,
                },
                preset: None,
                quick_boot: false,
                gpu_mode: None,
                timeout: TIMEOUT,
            })
            .unwrap_err()
            .code,
        DriverErrorCode::MissingTool
    );

    // Tier 0 WorldStore works completely unaffected without x86sim or cgroups.
    let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();
    let tier0_src = env.simbox_home.join("tier0-src");
    fs::create_dir_all(&tier0_src).unwrap();
    fs::write(tier0_src.join("hello.txt"), b"tier0-ok").unwrap();
    let snap = store.snap_dir(&tier0_src, 1000).unwrap();
    assert!(!snap.digest.is_empty());
}

fn executable(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "fixture").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn the_x86sim_that_setup_installs_is_found_after_any_other_copy() {
    let env = TestEnv::new();
    let phone = env.device_dir("phone");
    let on_path = PathBuf::from("/mock/x86sim");
    let programs = Arc::new(Mutex::new(Vec::new()));
    let used = |path: Option<PathBuf>| {
        let (phone, seen) = (phone.clone(), programs.clone());
        let data = env.x86sim_data_dir.to_str().unwrap().to_owned();
        let runner = MockRunner::new(path, move |spec| {
            // x86Sim uses the folder that Simbox reads, not its default one.
            assert_eq!(spec.env_overrides.get("X86SIM_DATA"), Some(&data));
            seen.lock().unwrap().push(spec.program.clone());
            ok_json(inventory(&phone, "running"))
        });
        let signaler = MockSignaler::new(env.proc_root.clone(), true);
        let mut config = env.base_config(runner.clone(), signaler, false);
        config.x86sim_binary = None;
        let devices = X86SimDriver::with_config(config).list_devices(deadline());
        assert_eq!(devices.unwrap().len(), 1);
        let program = programs.lock().unwrap().pop().unwrap();
        (program, runner.calls()[0][0].clone())
    };

    let engine = env.simbox_home.join("setup/engine/x86sim");
    executable(&engine.join("releases/v0.18.0/x86sim.AppImage"));
    symlink("releases/v0.18.0", engine.join("current")).unwrap();
    let installed = engine.join("current/x86sim.AppImage");
    // An AppImage needs `x86sim` before the command. A plain program does not.
    assert_eq!(used(None), (installed.clone(), "x86sim".into()));
    // Nor does its name have to show it: a link counts as the file it points to.
    let link = env.simbox_home.join("link/x86sim");
    fs::create_dir(link.parent().unwrap()).unwrap();
    symlink(installed, &link).unwrap();
    assert_eq!(used(Some(link.clone())), (link, "x86sim".into()));
    assert_eq!(
        used(Some(on_path.clone())),
        (on_path.clone(), "device".into())
    );
    for earlier in ["x86sim/x86sim", "bin/x86sim"] {
        let copy = env.simbox_home.join(earlier);
        executable(&copy);
        assert_eq!(used(Some(on_path.clone())), (copy, "device".into()));
    }
}

#[test]
fn an_appimage_is_unpacked_when_the_host_has_no_fuse() {
    const EXTRACT: &str = "APPIMAGE_EXTRACT_AND_RUN";
    let env = TestEnv::new();
    let phone = env.device_dir("phone");
    let run = |name: &str, status: i32, stdout: &'static str, stderr: &'static str| {
        let (phone, specs) = (phone.clone(), Arc::new(Mutex::new(Vec::new())));
        let seen = specs.clone();
        let runner = MockRunner::new(None, move |spec| {
            let mut seen = seen.lock().unwrap();
            seen.push(spec.clone());
            if seen.len() == 2 {
                return ok_json(inventory(&phone, "running"));
            }
            Ok(CommandOutput {
                status_code: Some(status),
                stdout: stdout.into(),
                stderr: stderr.into(),
                stdout_truncated: false,
                stderr_truncated: false,
            })
        });
        let signaler = MockSignaler::new(env.proc_root.clone(), true);
        let mut config = env.base_config(runner, signaler, false);
        config.x86sim_binary = Some(env.simbox_home.join(name));
        let found = X86SimDriver::with_config(config).list_devices(deadline());
        let specs = specs.lock().unwrap().clone();
        assert_eq!(found.is_ok(), specs.len() == 2);
        specs
    };
    let appimage = "x86sim.AppImage";
    // What two versions of the AppImage runtime write.
    let older = "dlopen(): error loading libfuse.so.2\n\nAppImages require FUSE to run. \n";
    let newer = "\nCannot mount AppImage, please check your FUSE setup.\nYou might still\n";
    for (stdout, stderr) in [("", older), (newer, "execv error: No such file\n")] {
        let tries = run(appimage, 127, stdout, stderr);
        assert_eq!(tries.len(), 2);
        assert_eq!(tries[0].env_overrides.get(EXTRACT), None);
        // The second try is the same command with one more setting and less time.
        assert!(tries[1].timeout < tries[0].timeout);
        let mut expected = tries[0].clone();
        expected.env_overrides.insert(EXTRACT.into(), "1".into());
        expected.timeout = tries[1].timeout;
        assert_eq!(format!("{:?}", tries[1]), format!("{expected:?}"));
        assert_eq!(run("x86sim", 127, stdout, stderr).len(), 1);
        // x86Sim ends with 1 and can print a phone's name, so running it again
        // could do the work twice.
        assert_eq!(run(appimage, 1, stdout, stderr).len(), 1);
    }
    for error in ["not found", "libfuse.so.2 did not start"] {
        assert_eq!(run(appimage, 127, error, error).len(), 1, "{error}");
    }
}

#[test]
fn a_data_folder_that_cannot_be_passed_to_x86sim_is_refused() {
    let env = TestEnv::new();
    let runner = MockRunner::new(None, |_| panic!("x86Sim must not start"));
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let mut config = env.base_config(runner, signaler, false);
    config.x86sim_binary = Some("/mock/x86sim".into());
    config.x86sim_data_dir = OsStr::from_bytes(b"/data-\xff").into();
    let error = X86SimDriver::with_config(config)
        .list_devices(deadline())
        .unwrap_err();
    assert_eq!(error.code, DriverErrorCode::InvalidInput);
}

#[test]
fn probe_reports_missing_cgroup_and_lavapipe_explicitly_without_failing() {
    let env = TestEnv::new();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), |spec| {
        match spec.args.first().map(String::as_str) {
            Some("check") => ok_json(ready_check_json(true, &[])),
            Some("runtime") => ok_json(ready_runtimes_json()),
            Some("gpu") => ok_json(lavapipe_gpu_json()),
            _ => Err(DriverErrorCode::CommandFailed),
        }
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    // cgroup_user_root = None -> delegated cgroup v2 absent
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, false));

    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Degraded);
    assert!(report.node.ready);
    assert!(!report.gpu_available);
    assert!(
        report
            .limitations
            .iter()
            .any(|l| l.contains("delegated cgroup v2 freezer unavailable"))
    );
    assert!(
        report
            .limitations
            .iter()
            .any(|l| l.contains("TCC privacy permissions"))
    );
    assert!(report.warnings.iter().any(|w| w.contains("lavapipe")));
    assert_eq!(report.supported_runtimes, vec!["iOS 27.2 (24A5264l)"]);
    assert!(report.supported_platforms.contains(&"ios".to_owned()));
    assert!(report.supported_platforms.contains(&"ipados".to_owned()));
}

#[test]
fn no_room_for_another_phone_only_refuses_to_start_one() {
    // What x86Sim 0.18.0 says on a 16 GB computer while a phone is running.
    let blocker = "1.3 GB of memory available, a boot needs 3.0 GB free (X86SIM_MIN_FREE_MEM)";
    for (blockers, runtimes, ready) in [
        (&[blocker][..], ready_runtimes_json(), true),
        (&[], json!({ "schema": 1, "runtimes": [] }), false),
        (&[blocker], json!({ "schema": 1, "runtimes": [] }), false),
    ] {
        let env = TestEnv::new();
        let check = ready_check_json(true, blockers);
        let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |spec| match spec
            .args
            .first()
            .map(String::as_str)
        {
            Some("check") => ok_json(check.clone()),
            Some("runtime") => ok_json(runtimes.clone()),
            Some("gpu") => ok_json(hw_gpu_json()),
            _ => Err(DriverErrorCode::CommandFailed),
        });
        let signaler = MockSignaler::new(env.proc_root.clone(), true);
        let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));

        let report = driver.probe(deadline());
        assert_eq!(report.node.ready, ready);
        let (readiness, steps) = if ready {
            (DriverReadiness::Degraded, vec![Verify])
        } else {
            (DriverReadiness::Offline, vec![])
        };
        assert_eq!(report.readiness, readiness);
        assert_eq!(report.node.supported_steps, steps);

        let registry = DriverRegistry::from_drivers(vec![Box::new(driver)]).unwrap();
        let policy = PolicyConfig::default();
        assert_eq!(registry.route_device(&policy, deadline()).is_ok(), ready);
        for step in [Preflight, Boot, DevRun, Build, Test, XcTest, Sweep] {
            let error = registry
                .route_checked(step, &policy, deadline())
                .map(|_| ())
                .unwrap_err();
            assert_eq!(error.code, DriverErrorCode::MissingCapability);
            assert_eq!(error.message.contains(blocker), !blockers.is_empty());
            // Freeing memory would not help without a runtime.
            assert_eq!(error.message.contains("Simulator runtime"), !ready);
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Provenance refusal (Apple-hardware-only steps fail-closed)
// ---------------------------------------------------------------------------

#[test]
fn provenance_refuses_apple_only_steps_and_honors_policy() {
    let env = TestEnv::new();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), |spec| {
        match spec.args.first().map(String::as_str) {
            Some("check") => ok_json(ready_check_json(true, &[])),
            Some("runtime") => ok_json(ready_runtimes_json()),
            Some("gpu") => ok_json(hw_gpu_json()),
            _ => Err(DriverErrorCode::CommandFailed),
        }
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));

    // Direct provenance gate MUST fail closed on all 5 Apple-only steps.
    for apple_step in [Sign, Archive, Release, KmpLink, XcodeAsset] {
        assert_eq!(
            X86SimDriver::check_step_provenance(apple_step)
                .unwrap_err()
                .code,
            DriverErrorCode::ProvenanceRefused
        );
    }
    for linux_step in [Preflight, Boot, DevRun, Build, Test, XcTest, Verify, Sweep] {
        X86SimDriver::check_step_provenance(linux_step).unwrap();
    }

    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Ready);
    assert!(report.node.ready);
    assert_eq!(report.node.provenance, HardwareProvenance::LinuxEmulated);
    for apple_step in [Sign, Archive, Release, KmpLink, XcodeAsset] {
        assert!(!report.node.supported_steps.contains(&apple_step));
    }

    // Through DriverRegistry::route:
    let registry = DriverRegistry::from_drivers(vec![Box::new(driver)]).unwrap();
    let (routed, _) = registry
        .route(Build, &PolicyConfig::default(), deadline())
        .unwrap();
    assert_eq!(routed.backend(), BackendKind::LinuxX86Sim);

    // Unadvertised Apple-only step on x86sim-only host -> MissingCapability (never admitted!).
    for apple_step in [Sign, Archive, Release, KmpLink, XcodeAsset] {
        assert_eq!(
            registry
                .route(apple_step, &PolicyConfig::default(), deadline())
                .map(|(d, _)| d.backend())
                .unwrap_err()
                .code,
            DriverErrorCode::MissingCapability
        );
    }

    // Tightened policy requiring Apple hardware for Build -> ProvenanceRefused!
    let strict_policy = PolicyConfig {
        require_apple_hardware_for: vec![Build],
        deny: vec![],
    };
    assert_eq!(
        registry
            .route(Build, &strict_policy, deadline())
            .map(|(d, _)| d.backend())
            .unwrap_err()
            .code,
        DriverErrorCode::ProvenanceRefused
    );

    // Denied policy -> PolicyDenied.
    let deny_policy = PolicyConfig {
        require_apple_hardware_for: vec![],
        deny: vec![Boot],
    };
    assert_eq!(
        registry
            .route(Boot, &deny_policy, deadline())
            .map(|(d, _)| d.backend())
            .unwrap_err()
            .code,
        DriverErrorCode::PolicyDenied
    );
}

// ---------------------------------------------------------------------------
// 3. Boot, install_app, delayed cgroup freeze -> capture -> thaw -> restore
// ---------------------------------------------------------------------------

#[test]
fn boot_install_freeze_capture_thaw_restore_roundtrip_and_keychain_exclusion() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let state = Arc::new(Mutex::new(String::from("stopped")));
    let state_clone = Arc::clone(&state);
    let dev_dir_clone = dev_dir.clone();

    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |spec| match spec
        .args
        .first()
        .map(String::as_str)
    {
        Some("device") if spec.args.get(1).map(String::as_str) == Some("list") => {
            let st = state_clone.lock().unwrap().clone();
            ok_json(inventory(&dev_dir_clone, &st))
        }
        Some("stop") => {
            *state_clone.lock().unwrap() = "stopped".into();
            ok_text("stopped")
        }
        Some("start") => {
            *state_clone.lock().unwrap() = "running".into();
            ok_text("started iphone18\n")
        }
        Some("--phone") if spec.args.get(2).map(String::as_str) == Some("install") => {
            ok_text("installed\n")
        }
        _ => Err(DriverErrorCode::CommandFailed),
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner.clone(), signaler, true));

    // 1. Boot stopped device -> affirmatively confirmed UUID + device_dir.
    let boot = driver
        .boot(&BootRequest {
            selector: DeviceSelector {
                name: seg("iphone18"),
                expected_identity: None,
            },
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(boot.transition, LifecycleTransition::Booted);
    assert!(boot.ownership_confirmed);
    assert_eq!(
        boot.identity,
        DeviceIdentity::X86Sim {
            device_name: seg("iphone18"),
            uuid: UUID_A.into(),
            device_dir: dev_dir.clone(),
        }
    );

    // Booting an already-running device returns AlreadyRunning + ownership_confirmed == false.
    let boot2 = driver
        .boot(&BootRequest {
            selector: DeviceSelector {
                name: seg("iphone18"),
                expected_identity: Some(boot.identity.clone()),
            },
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(boot2.transition, LifecycleTransition::AlreadyRunning);
    assert!(!boot2.ownership_confirmed);

    // 2. Install .app artifact validation (positive + negative .ipa + mismatched bundle_id).
    let good_app = env.simbox_home.join("Demo.app");
    fs::create_dir_all(&good_app).unwrap();
    fs::write(
        good_app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>com.example.demo</string>
</dict>
</plist>"#,
    )
    .unwrap();
    let sel = DeviceSelector {
        name: seg("iphone18"),
        expected_identity: Some(boot.identity.clone()),
    };
    let installed_id = driver
        .install_app(&sel, &good_app, Some(BUNDLE_ID), TIMEOUT)
        .unwrap();
    assert_eq!(installed_id, boot.identity);

    // Negative: mismatched CFBundleIdentifier -> InvalidArtifact BEFORE invoking x86sim.
    assert_eq!(
        driver
            .install_app(&sel, &good_app, Some("com.example.other"), TIMEOUT)
            .unwrap_err()
            .code,
        DriverErrorCode::InvalidArtifact
    );
    // Negative: raw .ipa -> InvalidArtifact.
    let raw_ipa = env.simbox_home.join("Demo.ipa");
    fs::write(&raw_ipa, b"zip").unwrap();
    assert_eq!(
        driver
            .install_app(&sel, &raw_ipa, Some(BUNDLE_ID), TIMEOUT)
            .unwrap_err()
            .code,
        DriverErrorCode::InvalidArtifact
    );

    // 3. Seed app container with SQLite + WAL + escaped filename + XML plist + Keychain files.
    let container = dev_dir.join("app-state").join(BUNDLE_ID);
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::create_dir_all(container.join("Library/Application Support")).unwrap();
    fs::create_dir_all(container.join("Library/Preferences")).unwrap();

    let db_bytes = b"SQLite format 3\0payload-v1";
    let wal_bytes = b"WAL-header-v1-quiescent";
    let escaped_bytes = b"spaced file content & unicode \xE2\x9C\x93";
    let app_support_bytes = br#"{"theme":"dark","count":42}"#;
    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>enabled</key>
  <true/>
  <key>items</key>
  <array><dict>
    <key>a&#13;b</key><string>x&#xD;&#10;y</string>
    <key>a&#10;b</key><string>second</string>
    <key>a&#10;b<!-- suffix --> </key><string>third<?pi?> </string>
  </dict></array>
  <key>retries</key>
  <integer>7</integer>
  <key>title</key>
  <string>Hello &amp; Welcome &lt;v1&gt;</string>
</dict>
</plist>
"#;

    fs::write(container.join("Documents/app.sqlite"), db_bytes).unwrap();
    fs::write(container.join("Documents/app.sqlite-wal"), wal_bytes).unwrap();
    fs::write(container.join("Documents/my notes.txt"), escaped_bytes).unwrap();
    fs::write(
        container.join("Library/Application Support/state.json"),
        app_support_bytes,
    )
    .unwrap();
    fs::write(
        container.join(format!("Library/Preferences/{BUNDLE_ID}.plist")),
        plist_xml,
    )
    .unwrap();
    // Keychain artifacts that MUST be excluded from capture.
    fs::write(
        container.join("Documents/login.keychain-db"),
        b"SECRET-KEYCHAIN-1",
    )
    .unwrap();
    fs::write(
        container.join("Documents/keychain-2.db-wal"),
        b"SECRET-KEYCHAIN-2",
    )
    .unwrap();
    fs::write(
        container.join("Library/Preferences/keychain"),
        b"SECRET-KEYCHAIN-3",
    )
    .unwrap();

    // Wire up fake procfs + delayed cgroup v2 controller (delays frozen 0 -> frozen 1 by 25ms).
    let sim_pid = 42424;
    write_fake_proc(
        &env.proc_root,
        sim_pid,
        'R',
        987_654,
        &format!("x86sim\0--uuid\0{UUID_A}\0--dir\0{}", dev_dir.display()),
        &format!("X86SIM_DEVICE_UUID={UUID_A}\0"),
    );
    let cg_dir = setup_fake_cgroup(&env.cg_root, UUID_A, &[sim_pid], false);
    let controller = FakeCgroupController::spawn(cg_dir.clone(), Duration::from_millis(25));

    // 4. Capture into WorldStore (ForceCopy asserts CopyStrategy::Copy).
    let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();
    let capture = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1_700_000_000_000,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();

    assert_eq!(
        capture.consistency,
        ConsistencyBoundary::QuiescentAppContainer
    );
    assert_eq!(capture.identity, boot.identity);
    assert_eq!(capture.files_captured, 5); // sqlite, wal, my notes.txt, state.json, plist
    assert_eq!(capture.copy_strategy, Some(CopyStrategy::Copy));
    assert_eq!(capture.copy_stats.reflink_files, 0);
    assert!(capture.copy_stats.copy_files >= 5);
    assert!(controller.freeze_observed_count.load(Ordering::SeqCst) >= 1);
    // Verify capture thawed the cgroup cleanly afterward.
    let cg_events_after = fs::read_to_string(cg_dir.join("cgroup.events")).unwrap();
    assert!(cg_events_after.contains("frozen 0"));

    // Verify all 3 Keychain artifacts were excluded.
    assert_eq!(capture.excluded_paths.len(), 3);
    assert!(
        capture
            .excluded_paths
            .iter()
            .any(|p| p.ends_with("login.keychain-db"))
    );
    assert!(
        capture
            .excluded_paths
            .iter()
            .any(|p| p.ends_with("keychain-2.db-wal"))
    );
    assert!(
        capture
            .excluded_paths
            .iter()
            .any(|p| p.ends_with("Preferences/keychain"))
    );

    // 5. Mutate live container & plant stale WAL.
    fs::write(container.join("Documents/app.sqlite"), b"CORRUPTED-V2").unwrap();
    fs::write(container.join("Documents/stale.sqlite-wal"), b"STALE-WAL").unwrap();
    fs::remove_file(container.join("Library/Application Support/state.json")).unwrap();
    fs::write(
        container.join(format!("Library/Preferences/{BUNDLE_ID}.plist")),
        "<plist version=\"1.0\"><dict><key>retries</key><integer>999</integer></dict></plist>",
    )
    .unwrap();

    // 6. Stop to release app handles, then restore the snapshot.
    let stopped = driver
        .teardown(&TeardownRequest {
            selector: sel.clone(),
            mode: TeardownMode::Stop,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(stopped.observation, Observation::AllEffectsCleared);
    let restore = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: sel,
                bundle_id: BUNDLE_ID.into(),
                snapshot_digest: capture.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();

    assert_eq!(restore.identity, boot.identity);
    assert!(restore.defaults_written);
    assert_eq!(restore.files_restored, 5);
    assert_eq!(restore.copy_strategy, Some(CopyStrategy::Copy));

    assert_eq!(
        fs::read(container.join("Documents/app.sqlite")).unwrap(),
        db_bytes
    );
    assert_eq!(
        fs::read(container.join("Documents/app.sqlite-wal")).unwrap(),
        wal_bytes
    );
    assert_eq!(
        fs::read(container.join("Documents/my notes.txt")).unwrap(),
        escaped_bytes
    );
    assert_eq!(
        fs::read(container.join("Library/Application Support/state.json")).unwrap(),
        app_support_bytes
    );
    assert!(!container.join("Documents/stale.sqlite-wal").exists());
    assert!(!container.join("Documents/login.keychain-db").exists());
    assert!(!container.join("Documents/keychain-2.db-wal").exists());
    assert!(!container.join("Library/Preferences/keychain").exists());

    let restored_plist =
        fs::read_to_string(container.join(format!("Library/Preferences/{BUNDLE_ID}.plist")))
            .unwrap();
    assert!(restored_plist.contains("<key>title</key>"));
    assert!(restored_plist.contains("<string>Hello &amp; Welcome &lt;v1&gt;</string>"));
    assert!(restored_plist.contains("<integer>7</integer>"));
    assert!(restored_plist.contains("<true/>"));
    assert!(restored_plist.contains(
        "<key>items</key>\n<array>\n<dict>\n\
         <key>a\nb</key>\n<string>second</string>\n\
         <key>a\nb </key>\n<string>third </string>\n\
         <key>a&#13;b</key>\n<string>x&#13;\ny</string>\n\
         </dict>\n</array>"
    ));

    drop(controller);
}

#[test]
fn cgroup_freeze_timeout_rolls_back_and_refuses_capture() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let container = dev_dir.join("app-state").join(BUNDLE_ID);
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(container.join("Documents/live.db"), b"mutating").unwrap();

    let sim_pid = 42501;
    write_fake_proc(
        &env.proc_root,
        sim_pid,
        'R',
        111_222,
        &format!("x86sim\0--uuid={UUID_A}"),
        "",
    );
    // No FakeCgroupController -> cgroup.events stays `frozen 0` forever!
    let cg_dir = setup_fake_cgroup(&env.cg_root, UUID_A, &[sim_pid], false);

    let dev_dir_clone = dev_dir.clone();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |_| {
        ok_json(inventory(&dev_dir_clone, "running"))
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));
    let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();

    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: DeviceSelector {
                    name: seg("iphone18"),
                    expected_identity: Some(DeviceIdentity::X86Sim {
                        device_name: seg("iphone18"),
                        uuid: UUID_A.into(),
                        device_dir: dev_dir,
                    }),
                },
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: SLOW_DISK,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::QuiescenceFailed);
    assert!(
        !env.simbox_home
            .join(format!("x86sim/freeze/{UUID_A}.json"))
            .exists()
    );
    // Rollback MUST write "0\n" back to cgroup.freeze.
    assert_eq!(
        fs::read_to_string(cg_dir.join("cgroup.freeze")).unwrap(),
        "0\n"
    );
}

#[test]
fn cgroup_with_foreign_host_pid_is_refused_without_freezing() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let container = dev_dir.join("app-state").join(BUNDLE_ID);
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(container.join("Documents/a.txt"), b"ok").unwrap();

    let sim_pid = 43001;
    let foreign_pid = 43002;
    write_fake_proc(
        &env.proc_root,
        sim_pid,
        'R',
        10_000,
        &format!("x86sim\0--uuid={UUID_A}"),
        "",
    );
    // Foreign host process sharing the same cgroup!
    write_fake_proc(
        &env.proc_root,
        foreign_pid,
        'S',
        20_000,
        "systemd-journald\0--host",
        "HOST=true\0",
    );
    let cg_dir = setup_fake_cgroup(&env.cg_root, UUID_A, &[sim_pid, foreign_pid], false);

    let dev_dir_clone = dev_dir.clone();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |_| {
        ok_json(inventory(&dev_dir_clone, "running"))
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));
    let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();

    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: DeviceSelector {
                    name: seg("iphone18"),
                    expected_identity: Some(DeviceIdentity::X86Sim {
                        device_name: seg("iphone18"),
                        uuid: UUID_A.into(),
                        device_dir: dev_dir,
                    }),
                },
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::QuiescenceFailed);
    // Must NEVER have written "1\n" to cgroup.freeze!
    assert_eq!(
        fs::read_to_string(cg_dir.join("cgroup.freeze")).unwrap(),
        "0\n"
    );
}

#[test]
fn sigstop_fallback_pauses_only_bound_pids_and_leaves_host_pids_untouched() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let container = dev_dir.join("app-state").join(BUNDLE_ID);
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(container.join("Documents/file.bin"), b"sigstop-roundtrip").unwrap();

    let sim_pid = 44001;
    let host_pid = 44002;
    let other_sim_pid = 44003;
    write_fake_proc(
        &env.proc_root,
        44004,
        'R',
        88_888,
        &format!("x86sim\0--dir={}-pro", dev_dir.display()),
        "",
    );
    write_fake_proc(
        &env.proc_root,
        44005,
        'R',
        99_999,
        "x86sim",
        &format!("X86SIM_DEVICE_UUID={UUID_A}-extra"),
    );
    write_fake_proc(
        &env.proc_root,
        sim_pid,
        'R',
        55_555,
        &format!("x86sim\0--uuid\0{UUID_A}"),
        "",
    );
    write_fake_proc(&env.proc_root, host_pid, 'S', 66_666, "sshd\0-D", "");
    write_fake_proc(
        &env.proc_root,
        other_sim_pid,
        'R',
        77_777,
        &format!("x86sim\0--uuid\0{UUID_B}"),
        "",
    );

    let dev_dir_clone = dev_dir.clone();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |_| {
        ok_json(inventory(&dev_dir_clone, "running"))
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    // with_cgroup = false forces SIGSTOP/SIGCONT fallback.
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler.clone(), false));
    let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();

    let capture = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: DeviceSelector {
                    name: seg("iphone18"),
                    expected_identity: Some(DeviceIdentity::X86Sim {
                        device_name: seg("iphone18"),
                        uuid: UUID_A.into(),
                        device_dir: dev_dir,
                    }),
                },
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 42,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();

    assert_eq!(capture.files_captured, 1);
    assert!(
        capture
            .limitations
            .iter()
            .any(|l| l.contains("SIGSTOP fallback"))
    );
    let signals = signaler.recorded();
    assert_eq!(
        signals,
        vec![
            (sim_pid, ProcessSignal::Stop),
            (sim_pid, ProcessSignal::Cont)
        ]
    );
    // Confirm neither host_pid nor other_sim_pid was ever signaled!
    assert!(
        !signals
            .iter()
            .any(|(p, _)| *p == host_pid || *p == other_sim_pid)
    );
}

// ---------------------------------------------------------------------------
// 4. Symlink, hard-link, traversal, case-collision, TCC & UUID-mismatch refusals
// ---------------------------------------------------------------------------

#[test]
fn symlink_hardlink_traversal_and_case_colliding_plist_are_refused() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let dev_dir_clone = dev_dir.clone();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |_| {
        ok_json(inventory(&dev_dir_clone, "stopped"))
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));
    let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();

    let sel = DeviceSelector {
        name: seg("iphone18"),
        expected_identity: Some(DeviceIdentity::X86Sim {
            device_name: seg("iphone18"),
            uuid: UUID_A.into(),
            device_dir: dev_dir.clone(),
        }),
    };

    // Case A: Path traversal in expected_identity.device_dir
    let traversal_sel = DeviceSelector {
        name: seg("iphone18"),
        expected_identity: Some(DeviceIdentity::X86Sim {
            device_name: seg("iphone18"),
            uuid: UUID_A.into(),
            device_dir: dev_dir.join("..").join("device-a64-iphone18"),
        }),
    };
    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: traversal_sel,
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::ContainerViolation);

    // Case B: Escaping device_dir outside x86sim_data_dir/var
    let outside_sel = DeviceSelector {
        name: seg("iphone18"),
        expected_identity: Some(DeviceIdentity::X86Sim {
            device_name: seg("iphone18"),
            uuid: UUID_A.into(),
            device_dir: env.simbox_home.join("escape"),
        }),
    };
    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: outside_sel,
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IdentityMismatch);

    // Case C: Mismatched UUID in expected_identity
    let wrong_uuid_sel = DeviceSelector {
        name: seg("iphone18"),
        expected_identity: Some(DeviceIdentity::X86Sim {
            device_name: seg("iphone18"),
            uuid: UUID_B.into(),
            device_dir: dev_dir.clone(),
        }),
    };
    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: wrong_uuid_sel,
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IdentityMismatch);

    // Case D: Symlink inside Documents/
    let container = dev_dir.join("app-state").join(BUNDLE_ID);
    fs::create_dir_all(container.join("Documents")).unwrap();
    let outside_secret = env.simbox_home.join("secret.txt");
    fs::write(&outside_secret, b"top-secret").unwrap();
    symlink(&outside_secret, container.join("Documents/leak.txt")).unwrap();
    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::ContainerViolation);
    fs::remove_file(container.join("Documents/leak.txt")).unwrap();

    // Case E: Hard link inside Documents/ (nlink == 2)
    fs::hard_link(&outside_secret, container.join("Documents/hard.txt")).unwrap();
    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::ContainerViolation);
    fs::remove_file(container.join("Documents/hard.txt")).unwrap();

    // Case F: Case-colliding preferences plists
    fs::create_dir_all(container.join("Library/Preferences")).unwrap();
    let prefs = container.join("Library/Preferences");
    let primary = prefs.join(format!("{BUNDLE_ID}.plist"));
    let alternate = prefs.join("Com.Example.Demo.plist");
    let xml = "<plist version=\"1.0\"><dict/></plist>";
    fs::write(&primary, xml).unwrap();
    let aliases_primary = alternate.try_exists().unwrap();
    if !aliases_primary {
        fs::write(&alternate, xml).unwrap();
    }
    let result = driver.capture(
        &store,
        &CaptureRequest {
            selector: sel.clone(),
            bundle_id: BUNDLE_ID.into(),
            epoch_ms: 1,
            device_snapshot_tag: None,
            quiesce_timeout: Duration::from_secs(1),
            timeout: TIMEOUT,
        },
    );
    if aliases_primary {
        assert_eq!(fs::read_to_string(&alternate).unwrap(), xml);
        result.unwrap();
    } else {
        assert_eq!(
            result.unwrap_err().code,
            DriverErrorCode::ContainerViolation
        );
    }

    // Case G: Symlinked app-state/<bundle_id> container root
    fs::remove_dir_all(&container).unwrap();
    symlink(&env.simbox_home, &container).unwrap();
    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel,
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::ContainerViolation);
}

#[test]
fn restore_enforces_strict_permissions_refusal_before_mutating_live_container() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let container = dev_dir.join("app-state").join(BUNDLE_ID);
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(
        container.join("Documents/original.txt"),
        b"must-stay-untouched",
    )
    .unwrap();

    // Build a valid snapshot whose DriverCaptureManifest requests a TCC permission.
    let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();
    let src_dir = env.simbox_home.join("tcc-src");
    fs::create_dir_all(src_dir.join("Documents")).unwrap();
    fs::write(src_dir.join("Documents/new.txt"), b"from-snapshot").unwrap();
    let stage_dir = env.simbox_home.join("tcc-stage");
    let mut manifest = DriverCaptureManifest::new(BackendKind::LinuxX86Sim, BUNDLE_ID);
    manifest.permissions.insert("camera".into(), "grant".into());
    simbox_world::drivers::stage_container(
        &src_dir,
        &stage_dir,
        &mut manifest,
        CopyMode::ForceCopy,
    )
    .unwrap();
    let snap = store
        .snap_with_metadata(&stage_dir, 99, manifest.metadata().unwrap())
        .unwrap();
    let digest = snap.digest.parse().unwrap();

    let dev_dir_clone = dev_dir.clone();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |_| {
        ok_json(inventory(&dev_dir_clone, "stopped"))
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));
    let sel = DeviceSelector {
        name: seg("iphone18"),
        expected_identity: Some(DeviceIdentity::X86Sim {
            device_name: seg("iphone18"),
            uuid: UUID_A.into(),
            device_dir: dev_dir,
        }),
    };

    // strict_permissions = true -> CapabilityUnsupported BEFORE live container mutation.
    let err = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE_ID.into(),
                snapshot_digest: digest,
                strict_permissions: true,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported);
    assert_eq!(
        fs::read(container.join("Documents/original.txt")).unwrap(),
        b"must-stay-untouched"
    );

    // strict_permissions = false -> succeeds and reports TCC under permissions.unsupported.
    let outcome = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: sel,
                bundle_id: BUNDLE_ID.into(),
                snapshot_digest: digest,
                strict_permissions: false,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(
        outcome
            .permissions
            .unsupported
            .get("camera")
            .map(String::as_str),
        Some("grant")
    );
    assert!(!outcome.warnings.is_empty());
    assert_eq!(
        fs::read(container.join("Documents/new.txt")).unwrap(),
        b"from-snapshot"
    );
}

// ---------------------------------------------------------------------------
// 5. Identity-safe teardown, frozen-cgroup reap & LeaseCoordinator integration
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemoryJournal(Vec<Transition>);

impl Journal for MemoryJournal {
    fn load(&self) -> Result<Vec<Transition>, LeaseError> {
        Ok(self.0.clone())
    }

    fn append(&mut self, entry: &Transition) -> Result<(), LeaseError> {
        self.0.push(entry.clone());
        Ok(())
    }
}

#[test]
fn teardown_refuses_unconfirmed_or_mismatched_identity_and_succeeds_with_lease_cooling_grant() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let sim_pid = 45001;
    write_fake_proc(
        &env.proc_root,
        sim_pid,
        'R',
        888_888,
        &format!("x86sim\0--uuid={UUID_A}"),
        "",
    );
    let cg_dir = setup_fake_cgroup(&env.cg_root, UUID_A, &[sim_pid], false);
    let controller = FakeCgroupController::spawn(cg_dir.clone(), Duration::from_millis(5));

    let state = Arc::new(Mutex::new(String::from("running")));
    let state_clone = Arc::clone(&state);
    let dev_dir_clone = dev_dir.clone();
    let proc_root_clone = env.proc_root.clone();

    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |spec| match spec
        .args
        .first()
        .map(String::as_str)
    {
        Some("device") if spec.args.get(1).map(String::as_str) == Some("list") => {
            let st = state_clone.lock().unwrap().clone();
            if st == "deleted" {
                ok_json(json!({ "schema": 1, "phones": [] }))
            } else {
                ok_json(inventory(&dev_dir_clone, &st))
            }
        }
        Some("stop") => {
            *state_clone.lock().unwrap() = "stopped".into();
            let _ = fs::remove_dir_all(proc_root_clone.join(sim_pid.to_string()));
            ok_text("stopped\n")
        }
        Some("device") if spec.args.get(1).map(String::as_str) == Some("delete") => {
            *state_clone.lock().unwrap() = "deleted".into();
            fs::remove_dir_all(&dev_dir_clone).unwrap();
            let _ = fs::remove_dir_all(proc_root_clone.join(sim_pid.to_string()));
            ok_json(json!({ "deleted": true }))
        }
        _ => Err(DriverErrorCode::CommandFailed),
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner.clone(), signaler, true));

    // A. Refuse teardown with require_confirmed_identity == true and no expected_identity.
    let err = driver
        .teardown(&TeardownRequest {
            selector: DeviceSelector {
                name: seg("iphone18"),
                expected_identity: None,
            },
            mode: TeardownMode::Stop,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IdentityMismatch);
    assert!(runner.calls().is_empty());

    // B. Refuse teardown with mismatched UUID (replacement simulator protection).
    let err = driver
        .teardown(&TeardownRequest {
            selector: DeviceSelector {
                name: seg("iphone18"),
                expected_identity: Some(DeviceIdentity::X86Sim {
                    device_name: seg("iphone18"),
                    uuid: UUID_B.into(),
                    device_dir: dev_dir.clone(),
                }),
            },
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
            .any(|args| args.first().map(String::as_str) == Some("stop"))
    );

    // C. Full LeaseCoordinator flow: acquire -> freeze -> observe Unknown -> stop -> Idle!
    let bound_identity = DeviceIdentity::X86Sim {
        device_name: seg("iphone18"),
        uuid: UUID_A.into(),
        device_dir: dev_dir.clone(),
    };
    let bound_selector = DeviceSelector {
        name: seg("iphone18"),
        expected_identity: Some(bound_identity.clone()),
    };
    let table = LeaseFencingTable::open(seg("slot-a"), MemoryJournal::default()).unwrap();
    let coordinator = LeaseCoordinator::new(
        SlotBinding {
            node_id: driver.node_id().clone(),
            backend: BackendKind::LinuxX86Sim,
            device: bound_identity.clone(),
        },
        table,
    );

    // Acquire lease: observe_lease_state reports RunningAndUnfrozen.
    let grant = coordinator
        .acquire_leased(
            &driver,
            &bound_selector,
            RunId::new("run-1").unwrap(),
            deadline(),
        )
        .unwrap();
    assert!(matches!(
        coordinator.snapshot().unwrap().state,
        SlotState::Leased(_)
    ));

    // Freeze device while leased, then verify observe_lease_state reports Unknown (surviving freeze record).
    let freeze_out = driver
        .teardown(&TeardownRequest {
            selector: bound_selector.clone(),
            mode: TeardownMode::Freeze,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(freeze_out.transition, LifecycleTransition::Frozen);
    assert_eq!(freeze_out.observation, Observation::Unknown);
    let repeated = driver
        .teardown(&TeardownRequest {
            selector: bound_selector.clone(),
            mode: TeardownMode::Freeze,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(repeated.transition, LifecycleTransition::Noop);
    assert_eq!(repeated.observation, Observation::Unknown);
    assert!(
        fs::read_to_string(cg_dir.join("cgroup.events"))
            .unwrap()
            .contains("frozen 1")
    );
    let freeze_ev = driver
        .observe_lease_state(
            &bound_selector,
            &seg("slot-a"),
            MonotonicGen::ZERO,
            deadline(),
        )
        .unwrap();
    assert_eq!(freeze_ev.observation, Observation::Unknown);

    // Complete leased cooling teardown (Stop): MUST thaw frozen cgroup first, stop x86sim,
    // clear freeze journal, confirm AllEffectsCleared, and return slot to Idle.
    let teardown_out = coordinator
        .cool_and_teardown(
            &driver,
            grant,
            &TeardownRequest {
                selector: bound_selector.clone(),
                mode: TeardownMode::Stop,
                require_confirmed_identity: true,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(teardown_out.transition, LifecycleTransition::Stopped);
    assert_eq!(teardown_out.identity, Some(bound_identity.clone()));
    assert_eq!(teardown_out.observation, Observation::AllEffectsCleared);
    assert!(!teardown_out.ownership_unconfirmed);
    assert_eq!(coordinator.snapshot().unwrap().state, SlotState::Idle);
    assert!(
        fs::read_to_string(cg_dir.join("cgroup.events"))
            .unwrap()
            .contains("frozen 0")
    );
    assert!(
        !env.simbox_home
            .join(format!("x86sim/freeze/{UUID_A}.json"))
            .exists()
    );

    // D. DestroyDisposable with confirmed identity removes simulator cleanly.
    let destroy_out = driver
        .teardown(&TeardownRequest {
            selector: bound_selector,
            mode: TeardownMode::DestroyDisposable,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(destroy_out.transition, LifecycleTransition::Deleted);
    assert_eq!(destroy_out.observation, Observation::AllEffectsCleared);

    drop(controller);
}

#[test]
fn duplicate_uuid_claims_in_inventory_fail_closed_with_identity_ambiguous() {
    let env = TestEnv::new();
    let d1 = env.device_dir("dev1");
    let d2 = env.device_dir("dev2");
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |_| {
        ok_json(json!({
            "schema": 1,
            "phones": [
                phone_row(&d1, "running"),
                phone_row(&d2, "running")
            ]
        }))
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));

    let err = driver
        .teardown(&TeardownRequest {
            selector: DeviceSelector {
                name: seg("dev1"),
                expected_identity: Some(DeviceIdentity::X86Sim {
                    device_name: seg("dev1"),
                    uuid: UUID_A.into(),
                    device_dir: env.device_dir("dev1"),
                }),
            },
            mode: TeardownMode::Stop,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IdentityAmbiguous);
}

#[test]
fn boot_thaws_frozen_simulator_and_clears_freeze_record() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let sim_pid = 46001;
    write_fake_proc(
        &env.proc_root,
        sim_pid,
        'R',
        333_333,
        &format!("x86sim\0--uuid={UUID_A}"),
        "",
    );
    let cg_dir = setup_fake_cgroup(&env.cg_root, UUID_A, &[sim_pid], false);
    let controller = FakeCgroupController::spawn(cg_dir.clone(), Duration::from_millis(5));

    let dev_dir_clone = dev_dir.clone();
    let responses = Arc::new(Mutex::new(VecDeque::from(["running", "running"])));
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |_| {
        let st = responses.lock().unwrap().pop_front().unwrap_or("running");
        ok_json(inventory(&dev_dir_clone, st))
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));
    let sel = DeviceSelector {
        name: seg("iphone18"),
        expected_identity: Some(DeviceIdentity::X86Sim {
            device_name: seg("iphone18"),
            uuid: UUID_A.into(),
            device_dir: dev_dir.clone(),
        }),
    };

    // Freeze via teardown(Freeze).
    let frozen = driver
        .teardown(&TeardownRequest {
            selector: sel.clone(),
            mode: TeardownMode::Freeze,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(frozen.transition, LifecycleTransition::Frozen);
    assert!(
        env.simbox_home
            .join(format!("x86sim/freeze/{UUID_A}.json"))
            .exists()
    );

    // Booting with a conflicting UUID while a freeze record exists for this name MUST fail closed.
    let conflict = driver
        .boot(&BootRequest {
            selector: DeviceSelector {
                name: seg("iphone18"),
                expected_identity: Some(DeviceIdentity::X86Sim {
                    device_name: seg("iphone18"),
                    uuid: UUID_B.into(),
                    device_dir: dev_dir,
                }),
            },
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(conflict.code, DriverErrorCode::IdentityMismatch);

    // Booting with the bound UUID thaws cleanly and removes the freeze record.
    let thawed = driver
        .boot(&BootRequest {
            selector: sel,
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(thawed.transition, LifecycleTransition::Thawed);
    assert!(thawed.ownership_confirmed);
    assert!(
        !env.simbox_home
            .join(format!("x86sim/freeze/{UUID_A}.json"))
            .exists()
    );
    assert!(
        fs::read_to_string(cg_dir.join("cgroup.events"))
            .unwrap()
            .contains("frozen 0")
    );

    drop(controller);
}

#[test]
fn sigstop_timeout_rolls_back_with_sigcont_and_refuses_capture() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let container = dev_dir.join("app-state").join(BUNDLE_ID);
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(container.join("Documents/a.db"), b"live").unwrap();

    let sim_pid = 47001;
    write_fake_proc(
        &env.proc_root,
        sim_pid,
        'R',
        444_444,
        &format!("x86sim\0--uuid={UUID_A}"),
        "",
    );
    let dev_dir_clone = dev_dir.clone();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |_| {
        ok_json(inventory(&dev_dir_clone, "running"))
    });
    // honor_stop = false -> process stays 'R' until quiesce_timeout expires!
    let signaler = MockSignaler::new(env.proc_root.clone(), false);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler.clone(), false));
    let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();

    let err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: DeviceSelector {
                    name: seg("iphone18"),
                    expected_identity: Some(DeviceIdentity::X86Sim {
                        device_name: seg("iphone18"),
                        uuid: UUID_A.into(),
                        device_dir: dev_dir,
                    }),
                },
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: SLOW_DISK,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::QuiescenceFailed);
    assert!(
        !env.simbox_home
            .join(format!("x86sim/freeze/{UUID_A}.json"))
            .exists()
    );
    assert_eq!(
        signaler.recorded(),
        vec![
            (sim_pid, ProcessSignal::Stop),
            (sim_pid, ProcessSignal::Cont)
        ]
    );
}

#[test]
fn empty_plist_dict_is_preserved_distinctly_from_absent_plist() {
    let env = TestEnv::new();
    let dev_dir = env.device_dir("iphone18");
    let container = dev_dir.join("app-state").join(BUNDLE_ID);
    fs::create_dir_all(container.join("Library/Preferences")).unwrap();
    fs::write(
        container.join(format!("Library/Preferences/{BUNDLE_ID}.plist")),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict/></plist>",
    )
    .unwrap();

    let dev_dir_clone = dev_dir.clone();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), move |_| {
        ok_json(inventory(&dev_dir_clone, "stopped"))
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));
    let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();
    let sel = DeviceSelector {
        name: seg("iphone18"),
        expected_identity: Some(DeviceIdentity::X86Sim {
            device_name: seg("iphone18"),
            uuid: UUID_A.into(),
            device_dir: dev_dir,
        }),
    };

    // Capture explicit empty <dict/> -> restore writes plist (`defaults_written == true`).
    let cap_empty = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 10,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    let res_empty = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE_ID.into(),
                snapshot_digest: cap_empty.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert!(res_empty.defaults_written);

    // Remove plist, add a Documents file -> capture has `defaults == None` -> `defaults_written == false`.
    fs::remove_file(container.join(format!("Library/Preferences/{BUNDLE_ID}.plist"))).unwrap();
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::write(container.join("Documents/only.txt"), b"no-plist").unwrap();
    let cap_absent = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE_ID.into(),
                epoch_ms: 11,
                device_snapshot_tag: None,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    let res_absent = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: sel,
                bundle_id: BUNDLE_ID.into(),
                snapshot_digest: cap_absent.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: Duration::from_secs(1),
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert!(!res_absent.defaults_written);
}

#[test]
fn probe_marks_offline_when_rootless_darling_check_fails() {
    let env = TestEnv::new();
    let runner = MockRunner::new(Some(PathBuf::from("/mock/x86sim")), |spec| {
        match spec.args.first().map(String::as_str) {
            Some("check") => ok_json(json!({
                "schema": 1,
                "ready": true,
                "checks": [
                    { "name": "Darling", "level": "fail", "detail": "user namespaces disabled" }
                ]
            })),
            Some("runtime") => ok_json(ready_runtimes_json()),
            Some("gpu") => ok_json(hw_gpu_json()),
            _ => Err(DriverErrorCode::CommandFailed),
        }
    });
    let signaler = MockSignaler::new(env.proc_root.clone(), true);
    let driver = X86SimDriver::with_config(env.base_config(runner, signaler, true));

    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Offline);
    assert!(!report.node.ready);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("Darling check failed"))
    );
}

struct Fixture {
    env: TestEnv,
    driver: X86SimDriver,
    signaler: Arc<MockSignaler>,
    store: WorldStore,
    request: CaptureRequest,
}

impl Fixture {
    fn new(state: &'static str) -> Self {
        let env = TestEnv::new();
        let device_dir = env.device_dir("phone");
        let docs = device_dir
            .join("app-state")
            .join(BUNDLE_ID)
            .join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("test"), "fixture").unwrap();
        if state == "absent" {
            fs::remove_dir_all(&device_dir).unwrap();
        }
        let path = device_dir.clone();
        let runner = MockRunner::new(Some("/mock/x86sim".into()), move |_| {
            let phones = if state == "absent" {
                vec![]
            } else {
                vec![phone_row(&path, state)]
            };
            ok_json(json!({"schema":1, "phones":phones}))
        });
        let signaler = MockSignaler::new(env.proc_root.clone(), true);
        let driver = X86SimDriver::with_config(env.base_config(runner, signaler.clone(), true));
        let store = WorldStore::open_with_copy_mode(&env.store_dir, CopyMode::ForceCopy).unwrap();
        let request = CaptureRequest {
            selector: DeviceSelector {
                name: seg("phone"),
                expected_identity: Some(DeviceIdentity::X86Sim {
                    device_name: seg("phone"),
                    uuid: UUID_A.into(),
                    device_dir,
                }),
            },
            bundle_id: BUNDLE_ID.into(),
            epoch_ms: 1,
            device_snapshot_tag: None,
            quiesce_timeout: TIMEOUT,
            timeout: TIMEOUT,
        };
        Self {
            env,
            driver,
            signaler,
            store,
            request,
        }
    }

    fn add_process(&self) {
        write_fake_proc(
            &self.env.proc_root,
            46001,
            'R',
            123,
            "x86sim",
            &format!("X86SIM_DEVICE_UUID={UUID_A}\0"),
        );
    }

    fn teardown(&self, mode: TeardownMode) -> TeardownRequest {
        TeardownRequest {
            selector: self.request.selector.clone(),
            mode,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        }
    }

    /// Freezes the phone through a new cgroup with these processes.
    fn freeze_group(&self, pids: &[u32]) -> PathBuf {
        let group = setup_fake_cgroup(&self.env.cg_root, UUID_A, pids, false);
        let _controller = FakeCgroupController::spawn(group.clone(), Duration::ZERO);
        self.driver
            .teardown(&self.teardown(TeardownMode::Freeze))
            .unwrap();
        group
    }

    fn boot(&self) -> BootRequest {
        BootRequest {
            selector: self.request.selector.clone(),
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        }
    }

    fn restore_request(&self) -> RestoreRequest {
        let snap = self.driver.capture(&self.store, &self.request).unwrap();
        RestoreRequest {
            selector: self.request.selector.clone(),
            bundle_id: self.request.bundle_id.clone(),
            snapshot_digest: snap.snapshot_digest,
            strict_permissions: false,
            quiesce_timeout: self.request.quiesce_timeout,
            timeout: TIMEOUT,
        }
    }

    fn record_path(&self) -> PathBuf {
        self.env
            .simbox_home
            .join(format!("x86sim/freeze/{UUID_A}.json"))
    }

    fn record(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(self.record_path()).unwrap()).unwrap()
    }

    fn check_pending_freeze(&self) {
        let record = self.record();
        assert_eq!(record["frozen"], false);
        assert_eq!(record["ownership_unconfirmed"], true);
        let evidence = self
            .driver
            .observe_lease_state(
                &self.request.selector,
                &seg("slot"),
                MonotonicGen::ZERO,
                deadline(),
            )
            .unwrap();
        assert_eq!(evidence.observation, Observation::Unknown);
        for err in [
            self.driver.capture(&self.store, &self.request).unwrap_err(),
            self.driver
                .teardown(&self.teardown(TeardownMode::Freeze))
                .unwrap_err(),
        ] {
            assert_eq!(err.code, DriverErrorCode::QuiescenceFailed);
            assert!(err.ownership_unconfirmed);
        }
        assert_eq!(self.record(), record);
    }

    fn check_recovery(&self) {
        let record = self.record();
        assert_eq!(record["ownership_unconfirmed"], true);
        assert_eq!(record["pids"][0]["pid"], 46001);
    }
}

#[test]
fn interrupted_cgroup_freeze_binds_members_before_request_and_cancels_pending_freeze() {
    let f = Fixture::new("running");
    f.add_process();
    let group = setup_fake_cgroup(&f.env.cg_root, UUID_A, &[46001], false);
    let control = group.join("cgroup.freeze");
    let meta = group.metadata().unwrap();
    // Resolve the binary through the mock during the last membership check.
    // Unwinding here skips returned-error rollback while releasing the journal lock.
    let phone = f.env.device_dir("phone");
    let mut runner = MockRunner::new(Some(f.env.proc_root.join("bin/x86sim")), move |_| {
        ok_json(inventory(&phone, "running"))
    });
    Arc::get_mut(&mut runner).unwrap().interrupt_on_record = Some(f.record_path());
    let mut config = f.env.base_config(runner, f.signaler.clone(), true);
    config.x86sim_binary = None;
    let driver = X86SimDriver::with_config(config);
    let interrupted = catch_unwind(AssertUnwindSafe(|| {
        driver.teardown(&f.teardown(TeardownMode::Freeze))
    }))
    .unwrap_err();
    assert_eq!(
        interrupted.downcast_ref::<&str>(),
        Some(&"interrupted during cgroup membership check")
    );
    assert_eq!(fs::read_to_string(&control).unwrap(), "0\n");
    let record = f.record();
    assert_eq!(record["mode"], "cgroup_v2");
    assert_eq!(record["cgroup_id"], json!([meta.dev(), meta.ino()]));
    assert_eq!(record["pids"], json!([{"pid":46001,"starttime_ticks":123}]));
    f.check_pending_freeze();

    // Same journal if interrupted after the write, before frozen 1 is acknowledged.
    fs::write(&control, "1\n").unwrap();
    fs::write(group.join("cgroup.procs"), "46001\n46002\n").unwrap();
    assert!(f.driver.boot(&f.boot()).unwrap_err().ownership_unconfirmed);
    assert_eq!(fs::read_to_string(&control).unwrap(), "1\n");
    f.check_pending_freeze();
    fs::write(group.join("cgroup.procs"), "46001\n").unwrap();
    let recovered = f.driver.boot(&f.boot()).unwrap();
    assert_eq!(recovered.transition, LifecycleTransition::Thawed);
    assert!(!recovered.ownership_confirmed);
    assert_eq!(fs::read_to_string(control).unwrap(), "0\n");
    assert!(!f.record_path().exists());
    assert!(!f.record_path().with_extension("thawing").exists());
}

#[test]
fn interrupted_sigstop_journals_each_generation_before_signaling() {
    for interrupt_at in [46001, 46002] {
        let f = Fixture::new("running");
        f.add_process();
        write_fake_proc(
            &f.env.proc_root,
            46002,
            'R',
            456,
            "x86sim",
            &format!("X86SIM_DEVICE_UUID={UUID_A}"),
        );
        f.signaler
            .interrupt_before_stop
            .store(interrupt_at, Ordering::SeqCst);
        let interrupted = catch_unwind(AssertUnwindSafe(|| {
            f.driver.teardown(&f.teardown(TeardownMode::Freeze))
        }))
        .unwrap_err();
        assert_eq!(interrupted.downcast_ref::<u32>(), Some(&interrupt_at));
        let mut expected = vec![json!({"pid":46001,"starttime_ticks":123})];
        if interrupt_at == 46002 {
            expected.push(json!({"pid":46002,"starttime_ticks":456}));
            assert_eq!(f.signaler.recorded(), [(46001, ProcessSignal::Stop)]);
        } else {
            assert!(f.signaler.recorded().is_empty());
        }
        assert_eq!(f.record()["pids"], json!(expected));
        f.check_pending_freeze();
        f.signaler.fail_resume.store(true, Ordering::SeqCst);
        assert!(f.driver.boot(&f.boot()).unwrap_err().ownership_unconfirmed);
        assert!(
            f.driver
                .teardown(&f.teardown(TeardownMode::Stop))
                .unwrap_err()
                .ownership_unconfirmed
        );
        f.check_pending_freeze();
        f.signaler.fail_resume.store(false, Ordering::SeqCst);
        let recovered = f.driver.boot(&f.boot()).unwrap();
        assert_eq!(recovered.transition, LifecycleTransition::Thawed);
        assert!(!recovered.ownership_confirmed);
        assert!(
            fs::read_to_string(f.env.proc_root.join("46001/stat"))
                .unwrap()
                .contains(") R ")
        );
        assert!(!f.record_path().exists());
        assert!(!f.record_path().with_extension("thawing").exists());
    }
}

#[test]
fn unreadable_events_roll_back_and_keep_unconfirmed_record() {
    let f = Fixture::new("running");
    f.add_process();
    let dir = setup_fake_cgroup(&f.env.cg_root, UUID_A, &[46001], false);
    let group = dir.clone();
    let controller = thread::spawn(move || {
        let until = deadline();
        while fs::read_to_string(group.join("cgroup.freeze")).unwrap() != "1\n" {
            assert!(Instant::now() < until);
            thread::yield_now();
        }
        fs::remove_file(group.join("cgroup.events")).unwrap();
    });
    let err = f.driver.capture(&f.store, &f.request).unwrap_err();
    controller.join().unwrap();
    assert!(err.ownership_unconfirmed);
    assert_eq!(
        fs::read_to_string(dir.join("cgroup.freeze")).unwrap(),
        "0\n"
    );
    f.check_recovery();
}

#[test]
fn a_group_that_someone_else_froze_is_never_written_to() {
    for case in ["frozen", "freezing", "thawing", "unreadable", "later"] {
        let f = Fixture::new("running");
        f.add_process();
        let group = setup_fake_cgroup(&f.env.cg_root, UUID_A, &[46001], case == "frozen");
        let control = group.join("cgroup.freeze");
        let events = group.join("cgroup.events");
        match case {
            "freezing" => fs::write(&control, "1\n").unwrap(),
            "thawing" => fs::write(&events, "populated 1\nfrozen 1\n").unwrap(),
            "unreadable" => fs::remove_file(&events).unwrap(),
            _ => {}
        }
        let phone = f.env.device_dir("phone");
        let runner = MockRunner::new(Some(f.env.proc_root.join("bin/x86sim")), move |_| {
            ok_json(inventory(&phone, "running"))
        });
        let recorded = Arc::new(AtomicBool::new(false));
        let (record, seen) = (f.record_path(), recorded.clone());
        let (freeze, frozen) = (control.clone(), events.clone());
        *runner.on_which.lock().unwrap() = Some(Box::new(move || {
            // Simbox has written its record, and has not frozen the group yet.
            if record.exists() {
                seen.store(true, Ordering::SeqCst);
                if case == "later" {
                    fs::write(&freeze, "1\n").unwrap();
                    fs::write(&frozen, "populated 1\nfrozen 1\n").unwrap();
                }
            }
        }));
        let mut config = f.env.base_config(runner, f.signaler.clone(), true);
        config.x86sim_binary = None;
        let driver = X86SimDriver::with_config(config);
        let untouched = std::time::SystemTime::UNIX_EPOCH;
        let file = fs::OpenOptions::new().write(true).open(&control).unwrap();
        file.set_modified(untouched).unwrap();
        let freeze = f.teardown(TeardownMode::Freeze);
        // Refused before the reservation is given up, unless it happens later.
        let check = driver.check_teardown(&freeze);
        let err = driver.teardown(&freeze).unwrap_err();
        if case == "later" {
            check.unwrap();
        } else {
            let check = check.unwrap_err();
            assert_eq!((check.code, &check.message), (err.code, &err.message));
        }
        assert!(!err.ownership_unconfirmed, "{case}: {err}");
        assert!(!f.record_path().exists(), "{case}");
        // A group that was frozen from the start is never recorded as Simbox's.
        assert_eq!(recorded.load(Ordering::SeqCst), case == "later", "{case}");
        if case != "unreadable" {
            assert_eq!(err.code, DriverErrorCode::QuiescenceFailed, "{case}: {err}");
            assert!(err.message.contains("did not freeze it"), "{case}: {err}");
        }
        if case == "later" {
            assert_eq!(fs::read_to_string(&control).unwrap(), "1\n");
        } else {
            let modified = fs::metadata(&control).unwrap().modified().unwrap();
            assert_eq!(modified, untouched, "{case}");
        }
    }
}

#[test]
fn failed_resume_after_stop_timeout_keeps_recovery_record() {
    let mut f = Fixture::new("running");
    f.request.quiesce_timeout = SLOW_DISK;
    f.add_process();
    f.signaler.honor_stop.store(false, Ordering::SeqCst);
    f.signaler.fail_resume.store(true, Ordering::SeqCst);
    let err = f.driver.capture(&f.store, &f.request).unwrap_err();
    assert!(err.ownership_unconfirmed);
    f.check_recovery();
}

#[test]
fn capture_surfaces_failed_temporary_thaw() {
    let f = Fixture::new("running");
    f.add_process();
    f.signaler.fail_resume.store(true, Ordering::SeqCst);
    let err = f.driver.capture(&f.store, &f.request).unwrap_err();
    assert_eq!(err.code, DriverErrorCode::QuiescenceFailed);
    assert!(err.ownership_unconfirmed);
    f.check_recovery();
    f.signaler.fail_resume.store(false, Ordering::SeqCst);
    let boot = f.driver.boot(&f.boot()).unwrap();
    assert_eq!(boot.transition, LifecycleTransition::Thawed);
    assert!(!f.record_path().exists());
}

#[test]
fn frozen_inventory_without_record_cannot_authorize_operations() {
    let f = Fixture::new("frozen");
    f.add_process();
    let source = Fixture::new("stopped");
    let snapshot = source
        .driver
        .capture(&source.store, &source.request)
        .unwrap();
    let restore = RestoreRequest {
        selector: f.request.selector.clone(),
        bundle_id: BUNDLE_ID.into(),
        snapshot_digest: snapshot.snapshot_digest,
        strict_permissions: false,
        quiesce_timeout: f.request.quiesce_timeout,
        timeout: TIMEOUT,
    };
    for err in [
        f.driver.capture(&f.store, &f.request).unwrap_err(),
        f.driver.restore(&source.store, &restore).unwrap_err(),
        f.driver.boot(&f.boot()).unwrap_err(),
        f.driver
            .teardown(&f.teardown(TeardownMode::Freeze))
            .unwrap_err(),
    ] {
        assert_eq!(err.code, DriverErrorCode::QuiescenceFailed);
        assert!(err.ownership_unconfirmed);
    }
    assert!(f.signaler.recorded().is_empty());
    assert!(!f.record_path().exists());
}

#[test]
fn verified_record_allows_frozen_inventory_to_reuse_quiescence() {
    for cgroup in [false, true] {
        let f = Fixture::new("running");
        f.add_process();
        let _controller = cgroup.then(|| {
            let group = setup_fake_cgroup(&f.env.cg_root, UUID_A, &[46001], false);
            FakeCgroupController::spawn(group, Duration::ZERO)
        });
        let freeze = f.teardown(TeardownMode::Freeze);
        let frozen = f.driver.teardown(&freeze).unwrap();
        assert_eq!(frozen.transition, LifecycleTransition::Frozen);
        assert_eq!(frozen.observation, Observation::Unknown);
        let record = f.record();
        assert_eq!(record["frozen"], true);
        assert_eq!(record["ownership_unconfirmed"], false);
        let phone = f.env.device_dir("phone");
        let runner = MockRunner::new(Some("/mock/x86sim".into()), move |_| {
            ok_json(inventory(&phone, "frozen"))
        });
        let driver = X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), true));
        let signals = f.signaler.recorded();
        let snapshot = driver.capture(&f.store, &f.request).unwrap();
        assert_eq!(snapshot.files_captured, 1);
        let repeated = driver.teardown(&freeze).unwrap();
        assert_eq!(repeated.transition, LifecycleTransition::Noop);
        assert_eq!(repeated.observation, Observation::Unknown);
        assert_eq!(f.signaler.recorded(), signals);
        assert_eq!(f.record(), record);
    }
}

#[test]
fn absent_inventory_cannot_clear_a_surviving_process() {
    let f = Fixture::new("absent");
    f.add_process();
    for expected in [Observation::Unknown, Observation::AllEffectsCleared] {
        let out = f.driver.teardown(&f.teardown(TeardownMode::Stop)).unwrap();
        assert_eq!(out.observation, expected);
        let ev = f
            .driver
            .observe_lease_state(
                &f.request.selector,
                &seg("slot"),
                MonotonicGen::ZERO,
                deadline(),
            )
            .unwrap();
        assert_eq!(ev.observation, expected);
        if expected == Observation::Unknown {
            fs::remove_dir_all(f.env.proc_root.join("46001")).unwrap();
        }
    }
}

#[test]
fn contended_journal_lock_respects_scan_and_mutation_deadlines() {
    let mut f = Fixture::new("stopped");
    let dir = f.env.simbox_home.join("x86sim/freeze");
    fs::create_dir_all(&dir).unwrap();
    let lock = fs::File::create(dir.join(".freeze.lock")).unwrap();
    lock.lock().unwrap();
    f.request.timeout = Duration::from_millis(25);
    let unlock = thread::spawn(move || {
        thread::sleep(Duration::from_millis(500));
        drop(lock);
    });
    assert_eq!(
        f.driver
            .list_devices(Instant::now() + f.request.timeout)
            .unwrap_err()
            .code,
        DriverErrorCode::Timeout
    );
    assert_eq!(
        f.driver.capture(&f.store, &f.request).unwrap_err().code,
        DriverErrorCode::Timeout
    );
    unlock.join().unwrap();
}

#[test]
fn inventory_failure_truncates_multibyte_stderr_safely() {
    let env = TestEnv::new();
    let runner = MockRunner::new(Some("/mock/x86sim".into()), |_| {
        let mut out = ok_text("")?;
        out.status_code = Some(1);
        out.stderr = format!("{}é!", "a".repeat(239)).into_bytes();
        Ok(out)
    });
    let driver = X86SimDriver::with_config(env.base_config(
        runner,
        MockSignaler::new(env.proc_root.clone(), true),
        false,
    ));
    let err = driver.list_devices(deadline()).unwrap_err();
    assert!(err.message.ends_with(&format!("{}...", "a".repeat(239))));
}

#[test]
fn keychain_filter_cannot_silently_drop_the_only_preferences_copy() {
    let mut f = Fixture::new("stopped");
    let bundle = "com.keychain.demo";
    f.request.bundle_id = bundle.into();
    let app = f.env.device_dir("phone").join("app-state").join(bundle);
    let prefs = app.join("Library/Preferences");
    fs::create_dir_all(&prefs).unwrap();
    fs::create_dir_all(app.join("Documents")).unwrap();
    let doc = app.join("Documents/file");
    fs::write(&doc, "saved").unwrap();
    let path = prefs.join("Com.KeyChain.Demo.PLIST");
    for raw in [
        "<plist><dict><key>d</key><data/></dict></plist>",
        "<plist><dict><key>x</key><dict><key>$serde_json::private::Number</key><string>7</string></dict></dict></plist>",
        "<plist><dict><key>x</key><string>&#13;</string></dict></plist>",
        "bplist00binary",
    ] {
        fs::write(&path, raw).unwrap();
        assert_eq!(
            f.driver.capture(&f.store, &f.request).unwrap_err().code,
            DriverErrorCode::ContainerViolation
        );
    }
    let snapshots = f.env.store_dir.join("snapshots");
    assert_eq!(fs::read_dir(snapshots).unwrap().count(), 0);

    let mut manifest = DriverCaptureManifest::new(BackendKind::LinuxX86Sim, bundle);
    let stage = f.env.simbox_home.join("old");
    simbox_world::drivers::stage_container(&app, &stage, &mut manifest, CopyMode::ForceCopy)
        .unwrap();
    let old = f
        .store
        .snap_with_metadata(&stage, 1, manifest.metadata().unwrap())
        .unwrap();

    fs::write(&path, "<plist><dict/></plist>").unwrap();
    let good = f.restore_request();
    let request = RestoreRequest {
        snapshot_digest: old.digest.parse().unwrap(),
        ..good.clone()
    };
    fs::write(&path, "live").unwrap();
    fs::write(&doc, "live").unwrap();
    assert_eq!(
        f.driver.restore(&f.store, &request).unwrap_err().code,
        DriverErrorCode::ContainerViolation
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), "live");
    assert_eq!(fs::read_to_string(&doc).unwrap(), "live");
    // With arbitrary_precision this legacy dictionary decodes successfully as 7.
    manifest.defaults = Some(BTreeMap::from([(
        "x".into(),
        json!({"$serde_json::private::Number": "7"}),
    )]));
    fs::write(
        stage.join("driver_manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let tagged = f
        .store
        .snap_with_metadata(&stage, 2, manifest.metadata().unwrap())
        .unwrap();
    let request = RestoreRequest {
        snapshot_digest: tagged.digest.parse().unwrap(),
        ..request
    };
    let canonical = prefs.join(format!("{bundle}.plist"));
    match f.driver.restore(&f.store, &request) {
        Ok(_) => assert!(
            fs::read_to_string(&canonical)
                .unwrap()
                .contains("<key>$serde_json::private::Number</key>")
        ),
        Err(err) => {
            assert_eq!(err.code, DriverErrorCode::ContainerViolation);
            assert_eq!(fs::read_to_string(&path).unwrap(), "live");
            assert_eq!(fs::read_to_string(&doc).unwrap(), "live");
        }
    }

    let restored = f.driver.restore(&f.store, &good).unwrap();
    assert!(restored.defaults_written);
    assert!(fs::read_to_string(canonical).unwrap().contains("<dict/>"));
    assert_eq!(fs::read_to_string(&doc).unwrap(), "saved");
}

#[test]
fn plist_round_trip_preserves_raw_types_and_enforces_xml_limits() {
    let f = Fixture::new("stopped");
    let prefs = f
        .env
        .device_dir("phone")
        .join("app-state")
        .join(BUNDLE_ID)
        .join("Library/Preferences");
    fs::create_dir_all(&prefs).unwrap();
    let raw_name = "Com.Example.Demo.PLIST";
    let path = prefs.join(raw_name);
    let xml = r#"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>values</key><array><date>2026-01-01T00:00:00Z</date><data>YQ==</data>
<string>&#x41;]]&gt;&amp;&lt;![CDATA[&lt;]]&gt;<!-- valid --></string></array></dict></plist>"#;
    let reserved = "<plist><dict><key>items</key><array><dict><key>$serde_json::private::Number</key><string>7</string></dict></array></dict></plist>";
    for raw in [
        "bplist00\0binary",
        reserved,
        &reserved.replace(">7<", ">abc<"),
        xml,
    ] {
        fs::write(&path, raw).unwrap();
        let request = f.restore_request();
        fs::remove_file(&path).unwrap();
        let restored = f.driver.restore(&f.store, &request).unwrap();
        assert!(!restored.defaults_written);
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
    }

    let capture = f.driver.capture(&f.store, &f.request).unwrap();
    let snapshot = capture.snapshot.unwrap();
    let fork = f.store.fork_world(&snapshot.digest, "legacy").unwrap();
    let staged = fork.path().join("state/preferences").join(raw_name);
    let mut request = f.restore_request();
    let mut reject_restore = |bad: &str| {
        fs::write(&staged, bad).unwrap();
        let legacy = f
            .store
            .snap_fork_with_metadata(&fork, 2, snapshot.manifest.metadata.clone())
            .unwrap();
        request.snapshot_digest = legacy.digest.parse().unwrap();
        assert_eq!(
            f.driver.restore(&f.store, &request).unwrap_err().code,
            DriverErrorCode::ContainerViolation
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), xml);
    };
    for bad in [
        format!("\u{feff}{xml}"),
        xml.replace("PropertyList", "Property>List"),
        xml.replace("&#x41;", "<![CDATA[A]]>"),
        xml.replace("<!-- valid -->", "<!-- valid -->more"),
        xml.replace("values", "&#0;"),
        xml.replace("&#x41;", "&#X41;"),
        xml.replace("]]&gt;", "]]>"),
        xml.replace("valid", "\0"),
        xml.replace("valid", "bad--comment"),
        xml.replace("<data>", "<data broken>"),
        xml.replace("<date>", "<!DOCTYPE plist><date>"),
        xml.replace("<dict>", "<?xml version='1.0'?><dict>"),
    ] {
        reject_restore(&bad);
    }

    let manifest = fork.path().join("driver_manifest.json");
    let original = fs::read_to_string(&manifest).unwrap();
    let forbidden = original.replace(r#""defaults":null"#, r#""defaults":{"key":"\u0000"}"#);
    fs::write(&manifest, forbidden).unwrap();
    reject_restore("<plist><dict/></plist>");

    let lines = r#""defaults":{"items":[{"a\rb":"c\r\nd\re"}]}"#;
    fs::write(&manifest, original.replace(r#""defaults":null"#, lines)).unwrap();
    reject_restore("<plist><dict><key>unrelated</key><string>x\ry</string></dict></plist>");
    let lf = "<key>k<!--c-->\n</key><string>v<?pi?>\n</string>";
    for (defaults, body, expected) in [
        (
            lines,
            "<key>a\rb</key><string>c\r\nd&#13;e</string>",
            "<key>a\nb</key>\n<string>c\nd&#13;e</string>",
        ),
        (
            r#""defaults":{"items":[{"k":"v"}]}"#,
            lf,
            "<key>k\n</key>\n<string>v\n</string>",
        ),
        (
            r#""defaults":{"items":[{"k":"edited"}]}"#,
            lf,
            "<key>k</key>\n<string>edited</string>",
        ),
    ] {
        fs::write(&manifest, original.replace(r#""defaults":null"#, defaults)).unwrap();
        let xml = format!(
            "<plist><dict><key>items</key><array><dict>{body}</dict></array></dict></plist>"
        );
        fs::write(&staged, xml).unwrap();
        let legacy = f
            .store
            .snap_fork_with_metadata(&fork, 3, snapshot.manifest.metadata.clone())
            .unwrap();
        request.snapshot_digest = legacy.digest.parse().unwrap();
        let restored = f.driver.restore(&f.store, &request).unwrap();
        assert!(restored.defaults_written);
        let canonical = prefs.join(format!("{BUNDLE_ID}.plist"));
        assert!(fs::read_to_string(&canonical).unwrap().contains(expected));
        fs::remove_file(canonical).unwrap();
    }

    // Old snapshots also recorded this dictionary in defaults. Under the CLI's
    // arbitrary_precision feature it decodes as a number.
    for (value, suffix) in [
        ("7", ""),
        ("abc", ""),
        ("7", "<!-- c --> "),
        ("abc", "<?pi?> "),
        ("a\rb", ""),
    ] {
        let raw = reserved.replace("</key><string>7", &format!("{suffix}</key><string>{value}"));
        fs::write(&staged, &raw).unwrap();
        let value = serde_json::to_string(value).unwrap();
        let defaults =
            format!(r#""defaults":{{"items":[{{"$serde_json::private::Number":{value}}}]}}"#);
        let json = original.replace(r#""defaults":null"#, &defaults);
        assert_ne!(json, original);
        fs::write(&manifest, json).unwrap();
        let legacy = f
            .store
            .snap_fork_with_metadata(&fork, 3, snapshot.manifest.metadata.clone())
            .unwrap();
        request.snapshot_digest = legacy.digest.parse().unwrap();
        fs::write(&path, "live").unwrap();
        let restored = f.driver.restore(&f.store, &request).unwrap();
        assert!(!restored.defaults_written);
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
    }
    fs::remove_file(&path).unwrap();
    let path = prefs.join(format!("{BUNDLE_ID}.plist"));
    let capture = |text: &str| {
        let xml =
            format!("<plist><dict><key>k\r\ny</key><string>x\ry{text}</string></dict></plist>");
        fs::write(&path, xml).unwrap();
        f.restore_request()
    };
    let mut text = "'".repeat(700_000);
    let request = capture(&text);
    let restored = f.driver.restore(&f.store, &request).unwrap();
    assert!(restored.defaults_written);
    f.driver.capture(&f.store, &f.request).unwrap();
    let restored = fs::read_to_string(&path).unwrap();
    assert!(restored.contains("<key>k\ny</key>\n<string>x\ny"));
    assert!(restored.contains(&text));

    // Entity text leaves room in the JSON manifest for its own metadata.
    let remaining = MAX_SIMSTATE_JSON_BYTES as usize - restored.len();
    text.push_str(&"&amp;".repeat(remaining / 5));
    text.push_str(&"x".repeat(remaining % 5));
    let exact = capture(&text);
    f.driver.restore(&f.store, &exact).unwrap();
    assert_eq!(path.metadata().unwrap().len(), MAX_SIMSTATE_JSON_BYTES);
    f.driver.capture(&f.store, &f.request).unwrap();

    text.push('x');
    let oversized = capture(&text);
    fs::write(&path, "live").unwrap();
    assert_eq!(
        f.driver.restore(&f.store, &oversized).unwrap_err().code,
        DriverErrorCode::ContainerViolation
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), "live");

    for value in [
        format!("{}<true/>{}", "<array>".repeat(64), "</array>".repeat(64)),
        "<string>&#0;</string>".into(),
        "<string>&#x1;</string>".into(),
        "<string>&#+65;</string>".into(),
        "<string>&#x+41;</string>".into(),
        "<dict><key>\u{ffff}</key><true/></dict>".into(),
    ] {
        let xml = format!("<plist><dict><key>a</key>{value}</dict></plist>");
        fs::write(&path, &xml).unwrap();
        assert_eq!(
            f.driver.capture(&f.store, &f.request).unwrap_err().code,
            DriverErrorCode::ContainerViolation
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), xml);
    }
}

#[test]
fn only_verified_roots_and_unmarked_descendants_receive_signals() {
    let f = Fixture::new("running");
    f.add_process();
    let proc = &f.env.proc_root;
    let device = f.env.device_dir("phone");
    fs::write(proc.join("bin/du"), "host executable").unwrap();
    write_fake_proc(
        proc,
        46002,
        'S',
        124,
        &format!("du\0-s\0{}", device.display()),
        "",
    );
    write_fake_proc(proc, 46003, 'S', 125, &format!("du\0{UUID_A}"), "");
    // Even a spoofed argv[0] cannot substitute for exe.
    fs::write(
        proc.join("46003/cmdline"),
        format!("x86sim\0--uuid={UUID_A}"),
    )
    .unwrap();
    for (pid, parent) in [(46004, 46001), (46005, 46004)] {
        write_fake_proc(proc, pid, 'R', u64::from(pid), "worker", "");
        let path = proc.join(pid.to_string()).join("stat");
        let stat = fs::read_to_string(&path).unwrap();
        fs::write(path, stat.replace(") R 1 ", &format!(") R {parent} "))).unwrap();
    }
    f.driver.capture(&f.store, &f.request).unwrap();
    f.driver.teardown(&f.teardown(TeardownMode::Stop)).unwrap();
    let expected: Vec<_> = [
        ProcessSignal::Stop,
        ProcessSignal::Cont,
        ProcessSignal::Stop,
        ProcessSignal::Kill,
    ]
    .into_iter()
    .flat_map(|sig| [46001, 46004, 46005].map(|pid| (pid, sig)))
    .collect();
    assert_eq!(f.signaler.recorded(), expected);
    assert!(proc.join("46002/stat").exists() && proc.join("46003/stat").exists());
}

#[test]
fn pid_reuse_during_pin_refuses_stop_resume_and_teardown() {
    for signal in [
        ProcessSignal::Stop,
        ProcessSignal::Cont,
        ProcessSignal::Kill,
    ] {
        let f = Fixture::new("running");
        f.add_process();
        if signal == ProcessSignal::Cont {
            f.driver
                .teardown(&f.teardown(TeardownMode::Freeze))
                .unwrap();
        }
        f.signaler.reuse_on_pin.store(true, Ordering::SeqCst);
        let err = match signal {
            ProcessSignal::Stop => f.driver.capture(&f.store, &f.request).unwrap_err(),
            ProcessSignal::Cont => f.driver.boot(&f.boot()).unwrap_err(),
            _ => f
                .driver
                .teardown(&f.teardown(TeardownMode::Stop))
                .unwrap_err(),
        };
        assert!(err.message.contains("starttime"), "{err}");
        assert!(!f.signaler.recorded().contains(&(46001, signal)));
        if signal == ProcessSignal::Cont {
            assert!(err.ownership_unconfirmed);
            assert!(
                f.env
                    .simbox_home
                    .join(format!("x86sim/freeze/{UUID_A}.json"))
                    .exists()
            );
        }
    }
}

#[test]
fn thaw_refuses_changed_members_replaced_missing_or_nested_cgroups() {
    for change in ["members", "replacement", "missing", "nested", "exited"] {
        let f = Fixture::new("running");
        f.add_process();
        let group = f.freeze_group(&[46001]);
        match change {
            "members" => {
                write_fake_proc(
                    &f.env.proc_root,
                    46002,
                    'S',
                    456,
                    "x86sim",
                    &format!("X86SIM_DEVICE_UUID={UUID_A}"),
                );
                fs::write(group.join("cgroup.procs"), "46001\n46002\n").unwrap();
            }
            "replacement" => {
                fs::rename(&group, f.env.cg_root.join("original")).unwrap();
                setup_fake_cgroup(&f.env.cg_root, UUID_A, &[46001], true);
            }
            "missing" => fs::remove_dir_all(&group).unwrap(),
            "nested" => fs::create_dir(group.join("subgroup")).unwrap(),
            _ => fs::remove_dir_all(f.env.proc_root.join("46001")).unwrap(),
        }
        let err = f.driver.boot(&f.boot()).unwrap_err();
        assert!(err.ownership_unconfirmed, "{change}: {err}");
        if change != "missing" {
            assert_eq!(
                fs::read_to_string(group.join("cgroup.freeze")).unwrap(),
                "1\n",
                "{change}"
            );
        }
        for suffix in ["json", "thawing"] {
            assert!(
                f.env
                    .simbox_home
                    .join(format!("x86sim/freeze/{UUID_A}.{suffix}"))
                    .exists()
            );
        }
    }
}

#[test]
fn thaw_keeps_recovery_until_inventory_confirms_running_device() {
    let f = Fixture::new("running");
    f.add_process();
    let group = setup_fake_cgroup(&f.env.cg_root, UUID_A, &[46001], false);
    let _controller = FakeCgroupController::spawn(group.clone(), Duration::ZERO);
    f.driver
        .teardown(&f.teardown(TeardownMode::Freeze))
        .unwrap();
    let phone = f.env.device_dir("phone");
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |_| {
        ok_json(inventory(&phone, "stopped"))
    });
    let driver =
        X86SimDriver::with_config(f.env.base_config(runner.clone(), f.signaler.clone(), true));
    let err = driver.boot(&f.boot()).unwrap_err();
    assert!(err.ownership_unconfirmed);
    assert_eq!(runner.calls().len(), 2);
    assert_eq!(
        fs::read_to_string(group.join("cgroup.freeze")).unwrap(),
        "0\n"
    );
    assert!(
        f.env
            .simbox_home
            .join(format!("x86sim/freeze/{UUID_A}.json"))
            .exists()
    );
    let recovered = f.driver.boot(&f.boot()).unwrap();
    assert_eq!(recovered.transition, LifecycleTransition::AlreadyRunning);
    assert!(!recovered.ownership_confirmed);
    assert!(
        !f.env
            .simbox_home
            .join(format!("x86sim/freeze/{UUID_A}.json"))
            .exists()
    );
}

#[test]
fn conflicting_sibling_claims_block_selection_and_teardown_confirmation() {
    let f = Fixture::new("running");
    let target = phone_row(&f.env.device_dir("phone"), "running");
    let other = f.env.device_dir("other");
    fs::write(
        other.join("sim.env"),
        format!("SIMULATOR_UDID={UUID_B}\nSIMULATOR_UDID={UUID_A}\n"),
    )
    .unwrap();
    let sibling = phone_row(&other, "stopped");
    let inventory = json!({"schema":1,"phones":[target,sibling]});
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |_| {
        ok_json(inventory.clone())
    });
    let driver =
        X86SimDriver::with_config(f.env.base_config(runner.clone(), f.signaler.clone(), true));
    assert!(driver.list_devices(deadline()).unwrap()[0].ownership_unconfirmed);
    for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
        let err = driver.teardown(&f.teardown(mode)).unwrap_err();
        assert_eq!(err.code, DriverErrorCode::IdentityAmbiguous);
        let after = AtomicBool::new(false);
        let sibling = sibling.clone();
        let target = target.clone();
        let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
            if spec.args.get(1).map(String::as_str) != Some("list") {
                after.store(true, Ordering::SeqCst);
                return ok_text("ok");
            }
            let row = if after.load(Ordering::SeqCst) {
                &sibling
            } else {
                &target
            };
            ok_json(json!({"schema":1,"phones":[row]}))
        });
        f.add_process();
        let post_driver =
            X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), true));
        let outcome = post_driver.teardown(&f.teardown(mode)).unwrap();
        assert_eq!(outcome.observation, Observation::Unknown);
        assert!(outcome.ownership_unconfirmed);
    }
    assert!(runner.calls().iter().all(|args| args[1] == "list"));
}

#[test]
fn capture_staging_error_preserves_failed_thaw() {
    let f = Fixture::new("running");
    f.add_process();
    let container = f.env.device_dir("phone").join("app-state").join(BUNDLE_ID);
    f.signaler.fail_resume.store(true, Ordering::SeqCst);
    symlink("test", container.join("Documents/link")).unwrap();
    let err = f.driver.capture(&f.store, &f.request).unwrap_err();
    assert_eq!(err.code, DriverErrorCode::ContainerViolation);
    assert!(err.message.contains("symlink or special file"), "{err}");
    assert!(err.message.contains("temporary thaw failed"), "{err}");
    assert!(err.ownership_unconfirmed);
    f.check_recovery();
}

#[test]
fn restore_refuses_non_directory_before_publication() {
    let f = Fixture::new("stopped");
    let req = f.restore_request();
    let container = f.env.device_dir("phone").join("app-state").join(BUNDLE_ID);
    fs::remove_dir_all(&container).unwrap();
    fs::write(&container, "not a directory").unwrap();
    let err = f.driver.restore(&f.store, &req).unwrap_err();
    assert_eq!(err.code, DriverErrorCode::ContainerViolation);
    assert!(err.message.contains("live app container"));
    assert!(!err.ownership_unconfirmed);
    assert_eq!(fs::read_to_string(container).unwrap(), "not a directory");
}

#[test]
fn stop_tracks_a_worker_after_the_simulator_root_exits() {
    let f = Fixture::new("running");
    f.add_process();
    let proc = f.env.proc_root.clone();
    write_fake_proc(&proc, 46002, 'R', 456, "worker", "");
    let path = proc.join("46002/stat");
    let stat = fs::read_to_string(&path).unwrap();
    fs::write(&path, stat.replace(") R 1 ", ") R 46001 ")).unwrap();
    let signaler = f.signaler.begin_reparenting();
    let phone = f.env.device_dir("phone");
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
        if spec.args[0] == "stop" {
            fs::remove_dir_all(proc.join("46001")).unwrap();
            fs::write(&path, &stat).unwrap();
            signaler.finish_reparenting();
            return ok_text("stopped");
        }
        let state = if proc.join("46001").exists() {
            "running"
        } else {
            "stopped"
        };
        ok_json(inventory(&phone, state))
    });
    let driver = X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), false));
    let outcome = driver.teardown(&f.teardown(TeardownMode::Stop)).unwrap();
    assert_eq!(
        f.signaler.recorded(),
        [
            (46001, ProcessSignal::Stop),
            (46002, ProcessSignal::Stop),
            (46002, ProcessSignal::Kill),
        ]
    );
    assert_eq!(outcome.observation, Observation::AllEffectsCleared);
}

#[test]
fn teardown_recovers_only_a_matching_completed_cgroup_thaw() {
    for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
        let f = Fixture::new("running");
        f.add_process();
        let group = f.freeze_group(&[46001]);
        fs::write(group.join("cgroup.events"), "frozen 0\n").unwrap();
        // No second write is needed for a completed thaw.
        fs::remove_file(group.join("cgroup.freeze")).unwrap();
        let intent = f.record_path().with_extension("thawing");
        let request = f.teardown(mode);
        assert!(
            f.driver
                .teardown(&request)
                .unwrap_err()
                .ownership_unconfirmed
        );
        assert!(
            !intent.exists(),
            "a rejected thaw must not authorize a retry"
        );
        assert!(f.record_path().exists());
        fs::write(
            &intent,
            json!({"schema":1,"uuid":UUID_B,"state":"thawing"}).to_string(),
        )
        .unwrap();
        assert!(
            f.driver
                .teardown(&request)
                .unwrap_err()
                .ownership_unconfirmed
        );
        fs::write(
            &intent,
            json!({"schema":1,"uuid":UUID_A,"state":"thawing"}).to_string(),
        )
        .unwrap();
        fs::write(group.join("cgroup.procs"), "46001\n46002\n").unwrap();
        assert!(
            f.driver
                .teardown(&request)
                .unwrap_err()
                .ownership_unconfirmed
        );
        assert!(f.signaler.recorded().is_empty());
        fs::write(group.join("cgroup.procs"), "46001\n").unwrap();
        f.driver.teardown(&request).unwrap();
        assert_eq!(
            f.signaler.recorded(),
            [(46001, ProcessSignal::Stop), (46001, ProcessSignal::Kill)]
        );
        assert!(!f.record_path().exists() && !intent.exists());
    }
}

#[test]
fn rollback_resumes_stopped_survivor_when_second_pid_exits_before_stop() {
    let f = Fixture::new("running");
    f.add_process();
    write_fake_proc(
        &f.env.proc_root,
        46002,
        'R',
        456,
        "x86sim",
        &format!("X86SIM_DEVICE_UUID={UUID_A}"),
    );
    f.signaler.exit_before_stop.store(46002, Ordering::SeqCst);
    let err = f
        .driver
        .teardown(&f.teardown(TeardownMode::Freeze))
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::QuiescenceFailed);
    assert_eq!(
        f.signaler.recorded(),
        [(46001, ProcessSignal::Stop), (46001, ProcessSignal::Cont)]
    );
    assert!(
        fs::read_to_string(f.env.proc_root.join("46001/stat"))
            .unwrap()
            .contains(") R ")
    );
    assert!(!err.ownership_unconfirmed && !f.record_path().exists());
}

#[test]
fn resume_continues_past_an_exited_or_reused_pid() {
    for reused in [false, true] {
        let f = Fixture::new("running");
        f.add_process();
        write_fake_proc(
            &f.env.proc_root,
            46002,
            'R',
            456,
            "x86sim",
            &format!("X86SIM_DEVICE_UUID={UUID_A}"),
        );
        f.driver
            .teardown(&f.teardown(TeardownMode::Freeze))
            .unwrap();
        if reused {
            f.signaler.reuse_on_pin.store(true, Ordering::SeqCst);
        } else {
            fs::remove_dir_all(f.env.proc_root.join("46001")).unwrap();
        }
        let result = f.driver.boot(&f.boot());
        assert_eq!(&f.signaler.recorded()[2..], [(46002, ProcessSignal::Cont)]);
        if reused {
            assert!(result.unwrap_err().ownership_unconfirmed);
            assert!(f.record_path().exists());
            // The next attempt can rule out the old generation before pinning.
            f.driver.boot(&f.boot()).unwrap();
            assert!(
                !f.signaler
                    .recorded()
                    .contains(&(46001, ProcessSignal::Cont))
            );
            assert!(!f.record_path().exists());
        } else {
            assert_eq!(result.unwrap().transition, LifecycleTransition::Thawed);
            assert!(!f.record_path().exists());
        }
    }
}

#[test]
fn failed_teardown_reaps_reparented_workers_even_after_command_timeout() {
    let check = |mode: TeardownMode| {
        for timeout in [false, true] {
            let f = Fixture::new("running");
            f.add_process();
            let proc = f.env.proc_root.clone();
            add_worker(&proc, 46001, 46002);
            let signaler = f.signaler.begin_reparenting();
            let phone = f.env.device_dir("phone");
            let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
                if spec.args[1] == "list" {
                    let state = if proc.join("46001").try_exists().unwrap() {
                        "running"
                    } else {
                        "stopped"
                    };
                    return ok_json(inventory(&phone, state));
                }
                match mode {
                    TeardownMode::Stop => assert_eq!(spec.args, ["stop", phone.to_str().unwrap()]),
                    _ => assert_eq!(
                        spec.args,
                        [
                            "device",
                            "delete",
                            "--stop",
                            phone.to_str().unwrap(),
                            "--json"
                        ]
                    ),
                }
                signaler.deny_pin.store(true, Ordering::SeqCst);
                fs::remove_dir_all(proc.join("46001")).unwrap();
                let child = proc.join("46002/stat");
                let stat = fs::read_to_string(&child).unwrap();
                assert!(stat.contains(") T 46001 "));
                fs::write(child, stat.replace(") T 46001 ", ") T 1 ")).unwrap();
                if timeout {
                    // The first kill attempt can fail while the command is still running.
                    // Only the retained handle can finish cleanup after the deadline.
                    signaler.deny_kill.store(46002, Ordering::SeqCst);
                    signaler.finish_reparenting();
                    thread::sleep(spec.timeout);
                    signaler.deny_kill.store(0, Ordering::SeqCst);
                    return Err(DriverErrorCode::Timeout);
                }
                signaler.finish_reparenting();
                let mut out = ok_text("")?;
                out.status_code = Some(1);
                out.stderr = b"failed after root exit".to_vec();
                Ok(out)
            });
            let driver =
                X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), false));
            let mut req = f.teardown(mode);
            if timeout {
                // The teardown first syncs about 36 small files.
                req.timeout = Duration::from_secs(6);
            }
            let err = driver.teardown(&req).unwrap_err();
            assert!(err.ownership_unconfirmed);
            if timeout {
                assert_eq!(err.code, DriverErrorCode::Timeout);
            } else {
                assert_eq!(err.code, DriverErrorCode::CommandFailed);
                assert!(err.message.contains("failed after root exit"));
            }
            assert!(
                f.signaler
                    .recorded()
                    .contains(&(46002, ProcessSignal::Kill))
            );
            assert!(!f.env.proc_root.join("46002").try_exists().unwrap());
            // The kill can finish before the cleanup deadline but exit confirmation can miss it.
            let journal = f.record_path().with_extension("stopping");
            let expired = err
                .message
                .ends_with("; teardown cleanup unconfirmed: Timeout: operation deadline expired");
            assert_eq!(journal.try_exists().unwrap(), expired, "{err}");
            let signals = f.signaler.recorded();
            let evidence = driver
                .observe_lease_state(&req.selector, &seg("slot"), MonotonicGen::ZERO, deadline())
                .unwrap();
            assert_eq!(evidence.observation, Observation::AllEffectsCleared);
            assert_eq!(f.signaler.recorded(), signals);
            assert!(!journal.try_exists().unwrap());
        }
    };
    thread::scope(|scope| {
        scope.spawn(|| check(TeardownMode::Stop));
        check(TeardownMode::DestroyDisposable);
    });
}

#[test]
fn failed_teardown_keeps_evidence_for_survivors_and_still_kills_other_pins() {
    for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
        let f = Fixture::new("running");
        f.add_process();
        let proc = f.env.proc_root.clone();
        add_worker(&proc, 46001, 46002);
        add_worker(&proc, 46001, 46003);
        f.signaler.deny_kill.store(46002, Ordering::SeqCst);
        let signaler = f.signaler.begin_reparenting();
        let phone = f.env.device_dir("phone");
        let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
            if spec.args[1] != "list" {
                fs::remove_dir_all(proc.join("46001")).unwrap();
                for pid in [46002, 46003] {
                    let path = proc.join(format!("{pid}/stat"));
                    let stat = fs::read_to_string(&path).unwrap();
                    fs::write(path, stat.replace(") T 46001 ", ") T 1 ")).unwrap();
                }
                signaler.finish_reparenting();
                return Err(DriverErrorCode::CommandFailed);
            }
            let state = if proc.join("46001").exists() {
                "running"
            } else {
                "stopped"
            };
            ok_json(inventory(&phone, state))
        });
        let driver =
            X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), false));
        let req = f.teardown(mode);
        let err = driver.teardown(&req).unwrap_err();
        assert_eq!(err.code, DriverErrorCode::CommandFailed);
        assert!(err.ownership_unconfirmed && err.message.contains("mock runner error"));
        assert!(err.message.contains("46002"));
        assert!(f.env.proc_root.join("46002").exists());
        assert!(!f.env.proc_root.join("46003").exists());
        let journal = f.record_path().with_extension("stopping");
        let record = fs::read(&journal).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&record).unwrap()["pids"][1],
            json!({"pid":46002,"starttime_ticks":456})
        );
        let signals = f.signaler.recorded();
        f.signaler.deny_kill.store(0, Ordering::SeqCst);
        assert_eq!(
            driver.teardown(&req).unwrap().observation,
            Observation::Unknown
        );
        assert_eq!(fs::read(journal).unwrap(), record);
        assert_eq!(
            f.signaler.recorded(),
            signals,
            "journal alone cannot authorize a signal"
        );
    }
}

#[test]
fn cancelled_pinned_teardown_propagates_to_worker_and_reaps_cohort() {
    use simbox_world::cancellation;
    let f = Fixture::new("running");
    f.add_process();
    let proc = f.env.proc_root.clone();
    let flag = Arc::new(AtomicBool::new(false));
    let cancel = flag.clone();
    let phone = f.env.device_dir("phone");
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
        if spec.args[1] == "list" {
            return ok_json(inventory(&phone, "running"));
        }
        assert!(!cancellation::is_cancelled());
        cancel.store(true, Ordering::Relaxed);
        assert!(cancellation::is_cancelled());
        // Simulate a command waiting for the stopped boot process to exit.
        let until = Instant::now() + spec.timeout;
        while proc.join("46001").exists() {
            if Instant::now() >= until {
                return Err(DriverErrorCode::Timeout);
            }
            thread::sleep(Duration::from_millis(2));
        }
        Err(DriverErrorCode::UnconfirmedEffect)
    });
    let driver = X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), false));
    let req = f.teardown(TeardownMode::Stop);
    let err = cancellation::with_cancellation(flag, || driver.teardown(&req)).unwrap_err();
    assert_eq!(err.code, DriverErrorCode::UnconfirmedEffect);
    assert!(err.requires_reconciliation());
    assert!(!cancellation::is_cancelled());
    assert_eq!(
        f.signaler.recorded(),
        [(46001, ProcessSignal::Stop), (46001, ProcessSignal::Kill)]
    );
    assert!(!f.record_path().with_extension("stopping").exists());
}

#[test]
fn teardown_unblocks_a_command_waiting_for_a_stopped_root() {
    for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
        let f = Fixture::new("running");
        f.add_process();
        let proc = f.env.proc_root.clone();
        let phone = f.env.device_dir("phone");
        let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
            if spec.args[1] == "list" {
                return if proc.join("46001").exists() {
                    ok_json(inventory(&phone, "running"))
                } else {
                    ok_json(after_teardown(&phone, mode))
                };
            }
            let until = Instant::now() + spec.timeout;
            while proc.join("46001").exists() {
                if Instant::now() >= until {
                    return Err(DriverErrorCode::Timeout);
                }
                thread::sleep(Duration::from_millis(5));
            }
            finish_teardown(&phone, mode);
            ok_text("stopped")
        });
        let driver =
            X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), false));
        let mut req = f.teardown(mode);
        // Each teardown syncs about 30 small files, which can be slow on a busy disk.
        req.timeout = Duration::from_secs(20);
        assert_eq!(
            driver.teardown(&req).unwrap().observation,
            Observation::AllEffectsCleared
        );
        assert_eq!(
            f.signaler.recorded(),
            [(46001, ProcessSignal::Stop), (46001, ProcessSignal::Kill)]
        );
    }
}

#[test]
fn interrupted_teardown_blocks_clearance_until_reparented_worker_exits() {
    for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
        let f = Fixture::new("running");
        f.add_process();
        let proc = f.env.proc_root.clone();
        write_fake_proc(&proc, 46002, 'R', 456, "worker", "");
        let path = proc.join("46002/stat");
        let stat = fs::read_to_string(&path).unwrap();
        fs::write(&path, stat.replace(") R 1 ", ") R 46001 ")).unwrap();
        let phone = f.env.device_dir("phone");
        let phone_folder = json!(phone);
        let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
            if spec.args.get(1).map(String::as_str) != Some("list") {
                fs::remove_dir_all(proc.join("46001")).unwrap();
                fs::write(&path, &stat).unwrap();
                finish_teardown(&phone, mode);
                panic_any("interrupted after root exit");
            }
            if proc.join("46001").exists() {
                ok_json(inventory(&phone, "running"))
            } else {
                ok_json(after_teardown(&phone, mode))
            }
        });
        let new_driver = || {
            X86SimDriver::with_config(f.env.base_config(runner.clone(), f.signaler.clone(), false))
        };
        let req = f.teardown(mode);
        // An interrupted command never publishes a completed reparenting phase.
        let signaler = f.signaler.begin_reparenting();
        let interrupted =
            catch_unwind(AssertUnwindSafe(|| new_driver().teardown(&req))).unwrap_err();
        signaler.finish_reparenting();
        assert_eq!(
            interrupted.downcast_ref::<&str>(),
            Some(&"interrupted after root exit")
        );
        let journal = f.record_path().with_extension("stopping");
        assert_eq!(journal.metadata().unwrap().mode() & 0o777, 0o600);
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        assert_eq!(record["uuid"], UUID_A);
        assert_eq!(record["device_dir"], phone_folder);
        assert_eq!(
            record["pids"],
            json!([
                {"pid":46001,"starttime_ticks":123}, {"pid":46002,"starttime_ticks":456}
            ])
        );
        let driver = new_driver();
        let observe = || {
            driver
                .observe_lease_state(&req.selector, &seg("slot"), MonotonicGen::ZERO, deadline())
                .unwrap()
                .observation
        };
        assert_eq!(observe(), Observation::Unknown);
        let retry = driver.teardown(&req).unwrap();
        assert_eq!(retry.observation, Observation::Unknown);
        assert!(retry.ownership_unconfirmed);
        assert_eq!(observe(), Observation::Unknown);
        // The recorded generation exited. A replacement must never be signaled.
        fs::remove_dir_all(f.env.proc_root.join("46002")).unwrap();
        write_fake_proc(&f.env.proc_root, 46002, 'R', 789, "worker", "");
        assert_eq!(
            driver.teardown(&req).unwrap().observation,
            Observation::AllEffectsCleared
        );
        assert_eq!(observe(), Observation::AllEffectsCleared);
        assert!(!journal.exists());
        assert_eq!(
            f.signaler.recorded(),
            [(46001, ProcessSignal::Stop), (46002, ProcessSignal::Stop)]
        );
    }
}

#[test]
fn damaged_or_misbound_teardown_record_cannot_authorize_clearance() {
    let f = Fixture::new("stopped");
    let journal = f.record_path().with_extension("stopping");
    fs::create_dir_all(journal.parent().unwrap()).unwrap();
    let request = f.teardown(TeardownMode::Stop);
    let wrong_dir = json!({
        "schema": 1, "uuid": UUID_A, "device_name": "phone",
        "device_dir": f.env.device_dir("other"),
        "pids": [{"pid":46001,"starttime_ticks":123}]
    });
    for contents in ["{".to_owned(), wrong_dir.to_string()] {
        fs::write(&journal, &contents).unwrap();
        let err = f.driver.teardown(&request).unwrap_err();
        assert!(err.ownership_unconfirmed);
        assert_eq!(fs::read_to_string(&journal).unwrap(), contents);
    }
    fs::remove_file(&journal).unwrap();
    assert_eq!(
        f.driver.teardown(&request).unwrap().observation,
        Observation::AllEffectsCleared
    );
}

#[test]
fn thaw_accepts_a_worker_fork_and_matching_retry_after_exit() {
    let f = Fixture::new("running");
    f.add_process();
    let group = f.freeze_group(&[46001]);

    // Acknowledge the thaw only after the new worker is visible to both
    // procfs and cgroup.procs. Keep the acknowledgement on disk for retry.
    let proc = f.env.proc_root.clone();
    let cg = group.clone();
    let controller = thread::spawn(move || {
        let until = deadline();
        while fs::read_to_string(cg.join("cgroup.freeze")).unwrap().trim() != "0" {
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(1));
        }
        add_worker(&proc, 46001, 46002);
        fs::write(cg.join("cgroup.procs"), "46001\n46002\n").unwrap();
        fs::write(cg.join("cgroup.events"), "frozen 0\n").unwrap();
    });
    let boot = f.driver.boot(&f.boot()).unwrap();
    controller.join().unwrap();
    assert_eq!(boot.transition, LifecycleTransition::Thawed);
    assert!(boot.ownership_confirmed);
    assert!(!f.record_path().exists());

    // Simulate a crash after the kernel completed a second thaw. The worker
    // has since exited and replaying the control write is impossible.
    f.freeze_group(&[46001, 46002]);
    fs::remove_dir_all(f.env.proc_root.join("46002")).unwrap();
    fs::write(group.join("cgroup.procs"), "46001\n").unwrap();
    fs::write(group.join("cgroup.events"), "frozen 0\n").unwrap();
    fs::remove_file(group.join("cgroup.freeze")).unwrap();
    let intent = f.record_path().with_extension("thawing");
    fs::write(
        &intent,
        json!({"schema":1,"uuid":UUID_A,"state":"thawing"}).to_string(),
    )
    .unwrap();
    let retry = f.driver.boot(&f.boot()).unwrap();
    assert_eq!(retry.transition, LifecycleTransition::AlreadyRunning);
    assert!(!retry.ownership_confirmed);
    assert!(!f.record_path().exists() && !intent.exists());
}

#[test]
fn teardown_stops_a_late_fork_before_journaling_and_dispatch() {
    for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
        let f = Fixture::new("running");
        f.add_process();
        f.signaler.fork_before_stop.store(true, Ordering::SeqCst);
        let proc = f.env.proc_root.clone();
        let journal = f.record_path().with_extension("stopping");
        let phone = f.env.device_dir("phone");
        let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
            if spec.args[1] != "list" {
                for pid in [46001, 46002] {
                    assert!(
                        fs::read_to_string(proc.join(format!("{pid}/stat")))
                            .unwrap()
                            .contains(") T ")
                    );
                }
                let record: serde_json::Value =
                    serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
                assert_eq!(record["pids"][1]["pid"], 46002);
                fs::remove_dir_all(proc.join("46001")).unwrap();
                let child = proc.join("46002/stat");
                let stat = fs::read_to_string(&child).unwrap();
                fs::write(child, stat.replace(") T 46001 ", ") T 1 ")).unwrap();
                finish_teardown(&phone, mode);
                return ok_text("stopped");
            }
            if !proc.join("46001").exists() {
                return ok_json(after_teardown(&phone, mode));
            }
            ok_json(inventory(&phone, "running"))
        });
        let driver =
            X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), false));
        let outcome = driver.teardown(&f.teardown(mode)).unwrap();
        assert_eq!(outcome.observation, Observation::AllEffectsCleared);
        assert!(!f.env.proc_root.join("46002").exists());
        assert!(!f.record_path().exists() && !f.record_path().with_extension("stopping").exists());
        assert!(
            !f.signaler
                .recorded()
                .iter()
                .any(|(_, sig)| *sig == ProcessSignal::Cont)
        );
    }
}

#[test]
fn boot_without_expected_identity_rejects_replacement_after_start() {
    let f = Fixture::new("stopped");
    let started = AtomicBool::new(false);
    let phone = f.env.device_dir("phone");
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
        if spec.args[0] == "start" {
            set_uuid(&phone, UUID_B);
            started.store(true, Ordering::SeqCst);
            return ok_text("started");
        }
        let state = if started.load(Ordering::SeqCst) {
            "running"
        } else {
            "stopped"
        };
        ok_json(inventory(&phone, state))
    });
    let driver = X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), false));
    let mut req = f.boot();
    req.selector.expected_identity = None;
    let err = driver.boot(&req).unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IdentityMismatch);
    assert!(err.ownership_unconfirmed);
}

#[test]
fn boot_marks_expired_deadline_and_failed_journal_scan_after_start_unconfirmed() {
    for expire in [true, false] {
        let f = Fixture::new("stopped");
        let dir = f.env.simbox_home.join("x86sim/freeze");
        let phone = f.env.device_dir("phone");
        let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
            if spec.args[0] == "start" {
                if expire {
                    thread::sleep(spec.timeout);
                } else {
                    fs::rename(&dir, dir.with_extension("old")).unwrap();
                    fs::write(&dir, "unreadable as a directory").unwrap();
                }
                return ok_text("started");
            }
            let state = if dir.is_dir() { "stopped" } else { "running" };
            ok_json(inventory(&phone, state))
        });
        let driver =
            X86SimDriver::with_config(f.env.base_config(runner.clone(), f.signaler.clone(), false));
        let mut req = f.boot();
        if expire {
            req.timeout = SLOW_DISK;
        }
        let err = driver.boot(&req).unwrap_err();
        assert_eq!(runner.calls()[1][0], "start");
        assert_eq!(
            err.code,
            if expire {
                DriverErrorCode::Timeout
            } else {
                DriverErrorCode::IoError
            }
        );
        assert!(err.ownership_unconfirmed);
    }
}

#[test]
fn interrupted_fallback_restore_fences_reconciliation_until_repaired()
-> Result<(), Box<dyn std::error::Error>> {
    struct InterruptedSwap(PathBuf);
    impl ContainerIo for InterruptedSwap {
        fn try_exchange(&self, parent: &fs::File, staged: &str, live: &str) -> io::Result<bool> {
            // Simulate the fallback losing its writer between the two renames.
            let intent: serde_json::Value = serde_json::from_slice(&fs::read(&self.0)?)?;
            assert_eq!(intent["bundle_id"], live);
            assert_eq!(intent["stage"], staged);
            let backup = intent["backup"]
                .as_str()
                .ok_or_else(|| io::Error::other("missing backup"))?;
            rustix::fs::renameat(parent, live, parent, backup)?;
            panic_any("interrupted after backup");
        }

        fn sync_parent(&self, parent: &fs::File) -> io::Result<()> {
            parent.sync_all()
        }
    }

    let f = Fixture::new("stopped");
    let req = f.restore_request();
    let identity = req.selector.expected_identity.as_ref().ok_or("identity")?;
    let root = f.env.simbox_home.join("driver-leases");
    let journal = f.record_path().with_extension("restoring");
    let parent = f.env.device_dir("phone").join("app-state");
    let live = parent.join(BUNDLE_ID);
    let driver = f
        .driver
        .with_container_io(Arc::new(InterruptedSwap(journal.clone())));
    {
        let mut writer = LeaseCoordinator::open_local(&root, &driver, identity)?;
        let mut lease = writer.acquire_for_restore(
            &driver,
            &req.selector,
            RunId::new("restore")?,
            deadline(),
        )?;
        let interrupted = catch_unwind(AssertUnwindSafe(|| lease.restore(&f.store, &req)));
        assert!(
            matches!(interrupted, Err(e) if e.downcast_ref::<&str>() == Some(&"interrupted after backup"))
        );
    }
    assert_eq!(journal.metadata()?.mode() & 0o777, 0o600);
    let intent: serde_json::Value = serde_json::from_slice(&fs::read(&journal)?)?;
    let backup = parent.join(intent["backup"].as_str().ok_or("backup")?);
    assert!(!live.try_exists()? && backup.is_dir());
    let recovery = LeaseCoordinator::open_local(&root, &driver, identity)?;
    let observe =
        || driver.observe_lease_state(&req.selector, &seg("slot"), MonotonicGen::ZERO, deadline());
    assert_eq!(observe()?.observation, Observation::Unknown);
    assert!(driver.list_devices(deadline())?[0].ownership_unconfirmed);
    assert!(matches!(
        driver.restore(&f.store, &req),
        Err(err) if err.ownership_unconfirmed
    ));
    assert!(matches!(
        recovery.reconcile_recovering(&driver, &req.selector, deadline()),
        Err(err) if err.code == DriverErrorCode::LeaseFenced
    ));
    assert!(matches!(
        recovery.snapshot()?.state,
        SlotState::Recovering(_)
    ));

    fs::rename(backup, live)?;
    fs::File::open(parent)?.sync_all()?;
    assert_eq!(observe()?.observation, Observation::Unknown);
    fs::remove_file(journal)?;
    assert_eq!(observe()?.observation, Observation::AllEffectsCleared);
    recovery.reconcile_recovering(&driver, &req.selector, deadline())?;
    assert_eq!(recovery.snapshot()?.state, SlotState::Idle);
    Ok(())
}

#[test]
fn fallback_restore_clears_intent_after_synced_commit_or_rollback()
-> Result<(), Box<dyn std::error::Error>> {
    struct Fallback {
        journal: PathBuf,
        fail_install: bool,
    }
    impl ContainerIo for Fallback {
        fn try_exchange(&self, parent: &fs::File, staged: &str, _: &str) -> io::Result<bool> {
            if self.fail_install {
                // Force the second rename to fail after the original is backed up.
                rustix::fs::renameat(parent, staged, parent, "unavailable")?;
            }
            Ok(false)
        }
        fn sync_parent(&self, parent: &fs::File) -> io::Result<()> {
            assert!(self.journal.is_file());
            parent.sync_all()
        }
    }
    for fail_install in [true, false] {
        let f = Fixture::new("stopped");
        let req = f.restore_request();
        let journal = f.record_path().with_extension("restoring");
        let data = f
            .env
            .device_dir("phone")
            .join("app-state")
            .join(BUNDLE_ID)
            .join("Documents/test");
        fs::write(&data, "old")?;
        let driver = f.driver.with_container_io(Arc::new(Fallback {
            journal: journal.clone(),
            fail_install,
        }));
        let result = driver.restore(&f.store, &req);
        if fail_install {
            assert!(
                matches!(result, Err(err) if !err.ownership_unconfirmed && err.message.contains("rolled back cleanly"))
            );
            assert_eq!(fs::read_to_string(data)?, "old");
        } else {
            result?;
            assert_eq!(fs::read_to_string(data)?, "fixture");
        }
        assert!(!journal.try_exists()?);
    }
    Ok(())
}

#[test]
fn restore_rollback_reports_original_error_when_cleanup_sync_also_fails()
-> Result<(), Box<dyn std::error::Error>> {
    struct CleanupFailure;
    impl ContainerIo for CleanupFailure {
        fn try_exchange(&self, parent: &fs::File, staged: &str, _: &str) -> io::Result<bool> {
            // Move the stage away so the fallback replacement fails after the
            // live tree has been backed up, while rollback can still succeed.
            rustix::fs::renameat(parent, staged, parent, "unavailable")?;
            Ok(false)
        }

        fn sync_parent(&self, _: &fs::File) -> io::Result<()> {
            Err(io::Error::other("injected rollback sync failure"))
        }
    }

    let f = Fixture::new("stopped");
    let req = f.restore_request();
    let identity = req.selector.expected_identity.as_ref().ok_or("identity")?;
    let root = f.env.simbox_home.join("driver-leases");
    let journal = f.record_path().with_extension("restoring");
    let parent = f.env.device_dir("phone").join("app-state");
    let data = parent.join(BUNDLE_ID).join("Documents/test");
    fs::write(&data, "old")?;
    let driver = f.driver.with_container_io(Arc::new(CleanupFailure));
    {
        let mut writer = LeaseCoordinator::open_local(&root, &driver, identity)?;
        let mut lease = writer.acquire_for_restore(
            &driver,
            &req.selector,
            RunId::new("restore")?,
            deadline(),
        )?;
        let error = lease.restore(&f.store, &req).unwrap_err();
        assert_eq!(error.code, DriverErrorCode::IoError);
        assert!(error.message.contains("rolled back cleanly"));
        assert!(error.message.contains("rollback directory sync failed"));
        assert!(error.message.contains("injected rollback sync failure"));
        assert!(error.ownership_unconfirmed);
    }
    assert!(journal.is_file());
    let observe =
        || driver.observe_lease_state(&req.selector, &seg("slot"), MonotonicGen::ZERO, deadline());
    assert_eq!(observe()?.observation, Observation::Unknown);
    let recovery = LeaseCoordinator::open_local(&root, &driver, identity)?;
    assert!(matches!(
        recovery.snapshot()?.state,
        SlotState::Recovering(_)
    ));
    assert!(matches!(
        recovery.reconcile_recovering(&driver, &req.selector, deadline()),
        Err(err) if err.code == DriverErrorCode::LeaseFenced
    ));

    assert_eq!(fs::read_to_string(data)?, "old");
    fs::File::open(parent)?.sync_all()?;
    assert_eq!(observe()?.observation, Observation::Unknown);
    fs::remove_file(&journal)?;
    fs::File::open(journal.parent().ok_or("freeze directory")?)?.sync_all()?;
    recovery.reconcile_recovering(&driver, &req.selector, deadline())?;
    assert_eq!(recovery.snapshot()?.state, SlotState::Idle);
    Ok(())
}

#[test]
fn failed_restore_intent_sync_keeps_reopened_lease_fenced() -> Result<(), Box<dyn std::error::Error>>
{
    struct FailedJournalSync(PathBuf);
    impl ContainerIo for FailedJournalSync {
        fn try_exchange(&self, _: &fs::File, _: &str, _: &str) -> io::Result<bool> {
            Ok(false)
        }

        fn sync_parent(&self, parent: &fs::File) -> io::Result<()> {
            assert!(self.0.is_file());
            parent.sync_all()
        }

        fn sync_journal(&self, _: &fs::File) -> io::Result<()> {
            assert!(!self.0.try_exists()?);
            Err(rustix::io::Errno::IO.into())
        }
    }

    let f = Fixture::new("stopped");
    let req = f.restore_request();
    let identity = req.selector.expected_identity.as_ref().ok_or("identity")?;
    let root = f.env.simbox_home.join("driver-leases");
    let journal = f.record_path().with_extension("restoring");
    let parent = f.env.device_dir("phone").join("app-state");
    let data = parent.join(BUNDLE_ID).join("Documents/test");
    fs::write(&data, "old")?;
    let driver = f
        .driver
        .with_container_io(Arc::new(FailedJournalSync(journal.clone())));
    {
        let mut writer = LeaseCoordinator::open_local(&root, &driver, identity)?;
        let mut lease = writer.acquire_for_restore(
            &driver,
            &req.selector,
            RunId::new("restore")?,
            deadline(),
        )?;
        let error = lease.restore(&f.store, &req).unwrap_err();
        assert!(error.ownership_unconfirmed && error.requires_reconciliation());
        assert!(error.message.contains("sync restore intent removal"));
    }
    assert_eq!(fs::read_to_string(data)?, "fixture");
    let intent: serde_json::Value = serde_json::from_slice(&fs::read(&journal)?)?;
    let backup = parent.join(intent["backup"].as_str().ok_or("backup")?);
    assert_eq!(fs::read_to_string(backup.join("Documents/test"))?, "old");
    let recovery = LeaseCoordinator::open_local(&root, &driver, identity)?;
    assert!(
        recovery
            .reconcile_recovering(&driver, &req.selector, deadline())
            .is_err()
    );
    assert!(matches!(
        recovery.snapshot()?.state,
        SlotState::Recovering(_)
    ));
    fs::remove_file(&journal)?;
    fs::File::open(journal.parent().ok_or("freeze directory")?)?.sync_all()?;
    recovery.reconcile_recovering(&driver, &req.selector, deadline())?;
    assert_eq!(recovery.snapshot()?.state, SlotState::Idle);
    Ok(())
}

#[test]
fn failed_restore_republication_leaves_independent_recovery_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    struct FailedRemoval {
        journal: PathBuf,
    }
    impl ContainerIo for FailedRemoval {
        fn try_exchange(&self, _: &fs::File, _: &str, _: &str) -> io::Result<bool> {
            Ok(false)
        }

        fn sync_parent(&self, parent: &fs::File) -> io::Result<()> {
            parent.sync_all()
        }

        fn sync_journal(&self, _: &fs::File) -> io::Result<()> {
            let dir = self
                .journal
                .parent()
                .ok_or_else(|| io::Error::other("journal parent"))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o500))?;
            Err(rustix::io::Errno::IO.into())
        }
    }

    let f = Fixture::new("stopped");
    let req = f.restore_request();
    let identity = req.selector.expected_identity.as_ref().ok_or("identity")?;
    let root = f.env.simbox_home.join("driver-leases");
    let journal = f.record_path().with_extension("restoring");
    let freeze_dir = journal.parent().ok_or("freeze directory")?.to_path_buf();
    let driver = f.driver.with_container_io(Arc::new(FailedRemoval {
        journal: journal.clone(),
    }));
    {
        let mut writer = LeaseCoordinator::open_local(&root, &driver, identity)?;
        let mut lease = writer.acquire_for_restore(
            &driver,
            &req.selector,
            RunId::new("restore")?,
            deadline(),
        )?;
        let error = lease.restore(&f.store, &req).unwrap_err();
        assert!(error.ownership_unconfirmed);
    }

    assert!(!journal.exists());
    let marker = freeze_dir.join(format!("{UUID_A}.restoring-removal"));
    assert!(marker.is_file(), "independent recovery marker must remain");
    fs::set_permissions(&freeze_dir, fs::Permissions::from_mode(0o700))?;

    let blocked = driver.restore(&f.store, &req).unwrap_err();
    assert_eq!(blocked.code, DriverErrorCode::UnconfirmedEffect);
    assert!(
        blocked
            .message
            .contains(&format!("{UUID_A}.restoring-removal"))
    );

    let recovery = LeaseCoordinator::open_local(&root, &driver, identity)?;
    assert!(
        recovery
            .reconcile_recovering(&driver, &req.selector, deadline())
            .is_err()
    );
    assert!(matches!(
        recovery.snapshot()?.state,
        SlotState::Recovering(_)
    ));

    fs::remove_file(&marker)?;
    fs::File::open(&freeze_dir)?.sync_all()?;
    recovery.reconcile_recovering(&driver, &req.selector, deadline())?;
    assert_eq!(recovery.snapshot()?.state, SlotState::Idle);
    Ok(())
}

#[test]
fn restore_sync_failure_after_first_or_fallback_publication_is_unconfirmed() {
    struct FailedSync;
    impl ContainerIo for FailedSync {
        fn try_exchange(&self, _: &fs::File, _: &str, _: &str) -> io::Result<bool> {
            Ok(false)
        }

        fn sync_parent(&self, _: &fs::File) -> io::Result<()> {
            Err(io::Error::other("injected directory sync failure"))
        }
    }
    for first in [true, false] {
        let f = Fixture::new("stopped");
        let req = f.restore_request();
        let parent = f.env.device_dir("phone").join("app-state");
        let container = parent.join(BUNDLE_ID);
        if first {
            fs::remove_dir_all(&container).unwrap();
        } else {
            fs::write(container.join("Documents/test"), "old").unwrap();
        }
        let driver = f.driver.with_container_io(Arc::new(FailedSync));
        let err = driver.restore(&f.store, &req).unwrap_err();
        assert_eq!(err.code, DriverErrorCode::IoError);
        assert!(err.ownership_unconfirmed);
        assert!(
            driver
                .observe_lease_state(&req.selector, &seg("slot"), MonotonicGen::ZERO, deadline())
                .is_ok_and(|e| e.observation == Observation::Unknown)
        );
        assert_eq!(
            fs::read_to_string(container.join("Documents/test")).unwrap(),
            "fixture"
        );
        if !first {
            let backup = fs::read_dir(&parent)
                .unwrap()
                .flatten()
                .find(|entry| entry.file_name().to_string_lossy().contains(".simbox-bak-"))
                .unwrap();
            assert_eq!(
                fs::read_to_string(backup.path().join("Documents/test")).unwrap(),
                "old"
            );
        }
    }
}

#[test]
fn expected_bundle_id_requires_a_verifiable_string_before_install() {
    let f = Fixture::new("stopped");
    let app = f.env.simbox_home.join("Demo.app");
    fs::create_dir(&app).unwrap();
    let phone = f.env.device_dir("phone");
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
        if spec.args[0] == "--phone" {
            return ok_text("installed");
        }
        ok_json(inventory(&phone, "stopped"))
    });
    let driver =
        X86SimDriver::with_config(f.env.base_config(runner.clone(), f.signaler.clone(), false));
    for plist in [
        None,
        Some("bplist00\0binary"),
        Some("<plist><dict/></plist>"),
        Some("<plist><dict><key>CFBundleIdentifier</key><integer>7</integer></dict></plist>"),
        Some(
            "<plist><dict><key>CFBundleIdentifier</key><data>com.example.demo</data></dict></plist>",
        ),
        Some(
            "<plist><dict><key>CFBundleIdentifier</key><date>com.example.demo</date></dict></plist>",
        ),
        Some(
            "<plist><dict><key>CFBundleIdentifier</key><string>other</string><key>CFBundleIdentifier</key><string>com.example.demo</string></dict></plist>",
        ),
    ] {
        if let Some(bytes) = plist {
            fs::write(app.join("Info.plist"), bytes).unwrap();
        }
        let err = driver
            .install_app(&f.request.selector, &app, Some(BUNDLE_ID), TIMEOUT)
            .unwrap_err();
        assert_eq!(err.code, DriverErrorCode::InvalidArtifact);
        assert!(runner.calls().is_empty());
    }
    fs::write(app.join("Info.plist"), "bplist00\0binary").unwrap();
    driver
        .install_app(&f.request.selector, &app, None, TIMEOUT)
        .unwrap();
    assert_eq!(runner.calls()[1][2], "install");
}

#[test]
fn restore_requires_a_stopped_device_with_no_live_handles() {
    for state in ["running", "frozen", "stopped"] {
        let f = Fixture::new(if state == "frozen" { "running" } else { state });
        if state != "stopped" {
            f.add_process();
        }
        let req = f.restore_request();
        if state == "frozen" {
            f.driver
                .teardown(&f.teardown(TeardownMode::Freeze))
                .unwrap();
        } else if state == "stopped" {
            f.add_process();
        }
        let path = f
            .env
            .device_dir("phone")
            .join("app-state")
            .join(BUNDLE_ID)
            .join("Documents/test");
        fs::write(&path, "still live").unwrap();
        let original = fs::File::open(&path).unwrap();
        let before = f.signaler.recorded();
        let err = f.driver.restore(&f.store, &req).unwrap_err();
        assert_eq!(err.code, DriverErrorCode::QuiescenceFailed);
        assert_eq!(
            fs::metadata(&path).unwrap().ino(),
            original.metadata().unwrap().ino()
        );
        assert_eq!(fs::read_to_string(path).unwrap(), "still live");
        assert_eq!(f.signaler.recorded(), before);
        assert_eq!(f.record_path().exists(), state == "frozen");
    }
}

#[test]
fn matching_thaw_intent_accepts_a_new_verified_tree_without_claiming_ownership() {
    for pending in [false, true] {
        let f = Fixture::new("running");
        f.add_process();
        let group = f.freeze_group(&[46001]);
        if pending {
            let mut record = f.record();
            record["frozen"] = json!(false);
            record["ownership_unconfirmed"] = json!(true);
            fs::write(f.record_path(), record.to_string()).unwrap();
        }
        let intent = f.record_path().with_extension("thawing");
        fs::write(
            &intent,
            json!({"schema":1,"uuid":UUID_A,"state":"thawing"}).to_string(),
        )
        .unwrap();
        fs::remove_dir_all(f.env.proc_root.join("46001")).unwrap();
        write_fake_proc(
            &f.env.proc_root,
            46003,
            'R',
            999,
            "x86sim",
            &format!("X86SIM_DEVICE_UUID={UUID_A}"),
        );
        fs::write(group.join("cgroup.events"), "frozen 0\n").unwrap();
        fs::write(group.join("cgroup.procs"), "46003\n").unwrap();
        if pending {
            // A pending request with control still set must not use the retry shortcut.
            assert!(f.driver.boot(&f.boot()).unwrap_err().ownership_unconfirmed);
            assert_eq!(
                fs::read_to_string(group.join("cgroup.freeze")).unwrap(),
                "1\n"
            );
        }
        fs::write(group.join("cgroup.freeze"), "0\n").unwrap();
        let recovered = f.driver.boot(&f.boot()).unwrap();
        assert_eq!(recovered.transition, LifecycleTransition::AlreadyRunning);
        assert!(!recovered.ownership_confirmed);
        assert!(!intent.exists() && !f.record_path().exists());
    }
}

#[test]
fn teardown_does_not_dispatch_when_workers_cannot_be_stopped() {
    let f = Fixture::new("running");
    f.add_process();
    f.signaler.honor_stop.store(false, Ordering::SeqCst);
    let phone = f.env.device_dir("phone");
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
        assert_eq!(spec.args[1], "list");
        ok_json(inventory(&phone, "running"))
    });
    let driver = X86SimDriver::with_config(f.env.base_config(runner, f.signaler.clone(), false));
    let mut req = f.teardown(TeardownMode::Stop);
    req.timeout = SLOW_DISK;
    let err = driver.teardown(&req).unwrap_err();
    assert_eq!(err.code, DriverErrorCode::QuiescenceFailed);
    assert_eq!(
        f.signaler.recorded(),
        [(46001, ProcessSignal::Stop), (46001, ProcessSignal::Cont)]
    );
    assert!(!f.record_path().exists() && !f.record_path().with_extension("stopping").exists());
}

// ---------------------------------------------------------------------------
// Finding and identifying phones as x86Sim 0.18.0 lays them out
// ---------------------------------------------------------------------------

/// A driver whose x86Sim lists exactly `rows`. Every other command succeeds.
fn listing(f: &Fixture, rows: Vec<serde_json::Value>) -> (Arc<MockRunner>, X86SimDriver) {
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
        if spec.args == ["device", "list", "--json"] {
            return ok_json(json!({"schema":1,"phones":rows}));
        }
        ok_text("ok")
    });
    let driver =
        X86SimDriver::with_config(f.env.base_config(runner.clone(), f.signaler.clone(), false));
    (runner, driver)
}

fn only_listed(runner: &MockRunner) -> bool {
    runner
        .calls()
        .iter()
        .all(|args| args[..] == ["device", "list", "--json"])
}

#[test]
fn a_phone_is_found_by_its_folder_and_sim_env() {
    let upper = UUID_A.to_uppercase();
    for sim_env in [
        format!("SIMULATOR_UDID={UUID_A}\n"),
        format!("SIMULATOR_UDID={upper}\n"),
        format!("OTHER=1\nSIMULATOR_UDID={UUID_A}\nSIMULATOR_UDID={UUID_A}\n"),
    ] {
        let f = Fixture::new("stopped");
        let phone = f.env.device_dir("phone");
        fs::write(phone.join("sim.env"), &sim_env).unwrap();
        let mut row = phone_row(&phone, "stopped");
        // x86Sim allows a space in the name. Simbox then uses the folder name.
        row["name"] = json!("My phone");
        let (_, driver) = listing(&f, vec![row]);
        let found = driver.list_devices(deadline()).unwrap();
        assert_eq!(found.len(), 1, "{sim_env}");
        assert_eq!(
            found[0].identity,
            DeviceIdentity::X86Sim {
                device_name: seg("device-a64-phone"),
                uuid: UUID_A.into(),
                device_dir: phone,
            }
        );
        assert_eq!(found[0].state, "stopped");
        assert_eq!(found[0].runtime.as_deref(), Some("iOS 27.2"));
        assert!(!found[0].ownership_unconfirmed);
    }
}

#[test]
fn a_phone_that_does_not_check_out_is_never_acted_on() {
    type Break = fn(&Path, &mut serde_json::Value);
    let mismatch = DriverErrorCode::IdentityMismatch;
    let cases: [(&str, DriverErrorCode, Break); 16] = [
        ("no folder given", mismatch, |_, row| {
            row.as_object_mut().unwrap().remove("path");
        }),
        ("folder outside var", mismatch, |dir, row| {
            let outside = dir.join("../../device-a64-phone");
            fs::create_dir_all(&outside).unwrap();
            let outside = outside.canonicalize().unwrap();
            set_uuid(&outside, UUID_A);
            row["path"] = json!(outside);
        }),
        ("folder below another phone", mismatch, |dir, row| {
            let nested = dir.join("device-a64-phone");
            fs::create_dir_all(&nested).unwrap();
            set_uuid(&nested, UUID_A);
            row["path"] = json!(nested);
        }),
        ("folder not named as a phone", mismatch, |dir, row| {
            let other = dir.with_file_name("phone");
            fs::create_dir_all(&other).unwrap();
            set_uuid(&other, UUID_A);
            row["path"] = json!(other);
            row["id"] = json!("phone");
        }),
        ("folder is a link", mismatch, |dir, _| {
            let real = dir.with_file_name("device-a64-real");
            fs::rename(dir, &real).unwrap();
            symlink(real, dir).unwrap();
        }),
        ("id names another folder", mismatch, |_, row| {
            row["id"] = json!("device-a64-other");
        }),
        ("no sim.env", mismatch, |dir, _| {
            fs::remove_file(dir.join("sim.env")).unwrap();
        }),
        ("sim.env is a link", mismatch, |dir, _| {
            let real = dir.join("real.env");
            fs::rename(dir.join("sim.env"), &real).unwrap();
            symlink(real, dir.join("sim.env")).unwrap();
        }),
        ("sim.env has no UUID", mismatch, |dir, _| {
            fs::write(dir.join("sim.env"), "HOME=/var/mobile\n").unwrap();
        }),
        ("only the list has a UUID", mismatch, |dir, row| {
            fs::write(dir.join("sim.env"), "HOME=/var/mobile\n").unwrap();
            row["uuid"] = json!(UUID_A);
        }),
        ("sim.env has a broken UUID", mismatch, |dir, _| {
            set_uuid(dir, "not-a-uuid");
        }),
        ("spaces around the UUID", mismatch, |dir, _| {
            set_uuid(dir, &format!(" {UUID_A} "));
        }),
        ("quoted UUID", mismatch, |dir, _| {
            set_uuid(dir, &format!("\"{UUID_A}\""));
        }),
        ("exported UUID", mismatch, |dir, _| {
            let line = format!("export SIMULATOR_UDID={UUID_A}\n");
            fs::write(dir.join("sim.env"), line).unwrap();
        }),
        ("sim.env is not text", mismatch, |dir, _| {
            let mut line = format!("SIMULATOR_UDID={UUID_A}\nNAME=").into_bytes();
            line.push(0xff);
            fs::write(dir.join("sim.env"), line).unwrap();
        }),
        (
            "sim.env has two UUIDs",
            DriverErrorCode::IdentityAmbiguous,
            |dir, _| {
                let both = format!("SIMULATOR_UDID={UUID_A}\nSIMULATOR_UDID={UUID_B}\n");
                fs::write(dir.join("sim.env"), both).unwrap();
            },
        ),
    ];
    for (case, code, break_it) in cases {
        let f = Fixture::new("stopped");
        let phone = f.env.device_dir("phone");
        let mut row = phone_row(&phone, "stopped");
        break_it(&phone, &mut row);
        let (runner, driver) = listing(&f, vec![row]);
        assert!(
            driver.list_devices(deadline()).unwrap().is_empty(),
            "{case}"
        );
        let mut boot = f.boot();
        boot.selector.expected_identity = None;
        let err = driver.boot(&boot).unwrap_err();
        assert_eq!(err.code, code, "{case}: {err}");
        assert!(driver.boot(&f.boot()).is_err(), "{case}");
        for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
            assert!(driver.teardown(&f.teardown(mode)).is_err(), "{case}");
        }
        assert!(only_listed(&runner), "{case}: {:?}", runner.calls());
    }
}

#[test]
fn every_command_names_the_phone_by_its_folder() {
    let f = Fixture::new("stopped");
    let phone = f.env.device_dir("phone");
    let folder = phone.to_str().unwrap().to_owned();
    let created = AtomicBool::new(false);
    let started = AtomicBool::new(false);
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
        match (spec.args[0].as_str(), spec.args[1].as_str()) {
            ("device", "list") if !created.load(Ordering::SeqCst) => {
                ok_json(json!({"schema":1,"phones":[]}))
            }
            ("device", "list") if started.load(Ordering::SeqCst) => {
                ok_json(inventory(&phone, "running"))
            }
            ("device", "list") => ok_json(inventory(&phone, "stopped")),
            (command, _) => {
                created.store(true, Ordering::SeqCst);
                started.fetch_or(command == "start", Ordering::SeqCst);
                ok_text("ok")
            }
        }
    });
    let driver =
        X86SimDriver::with_config(f.env.base_config(runner.clone(), f.signaler.clone(), false));
    let mut boot = f.boot();
    boot.selector.expected_identity = None;
    boot.preset = Some("iPhone 17 Pro".into());
    boot.gpu_mode = Some("cpu".into());
    assert_eq!(
        driver.boot(&boot).unwrap().identity,
        f.request.selector.expected_identity.clone().unwrap()
    );
    let app = f.env.simbox_home.join("Demo.app");
    fs::create_dir(&app).unwrap();
    driver
        .install_app(&f.request.selector, &app, None, TIMEOUT)
        .unwrap();
    let mut calls = runner.calls();
    calls.retain(|args| args[1] != "list");
    let app = app.canonicalize().unwrap();
    assert_eq!(
        calls,
        [
            vec!["device", "create", "--model", "iPhone 17 Pro", "phone"],
            vec!["--phone", &folder, "gpu", "set", "cpu"],
            vec!["start", &folder],
            vec!["--phone", &folder, "install", app.to_str().unwrap()],
        ]
    );
}

#[test]
fn teardown_needs_the_folder_and_the_uuid_to_match() {
    let f = Fixture::new("running");
    f.add_process();
    let phone = f.env.device_dir("phone");
    let other = f.env.device_dir("other");
    set_uuid(&other, UUID_B);
    let rows = vec![phone_row(&phone, "running"), phone_row(&other, "running")];
    let (runner, driver) = listing(&f, rows);
    let request = |uuid: &str, device_dir: &Path, mode| {
        let mut request = f.teardown(mode);
        request.selector.expected_identity = Some(DeviceIdentity::X86Sim {
            device_name: seg("phone"),
            uuid: uuid.into(),
            device_dir: device_dir.into(),
        });
        request
    };
    for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
        for (uuid, dir) in [(UUID_A, &other), (UUID_B, &phone), (UUID_B, &other)] {
            let err = driver.teardown(&request(uuid, dir, mode)).unwrap_err();
            assert_eq!(err.code, DriverErrorCode::IdentityMismatch, "{uuid}");
        }
        assert!(only_listed(&runner) && f.signaler.recorded().is_empty());
    }

    // The folder gets a new UUID after the phone was found and before it stops.
    *f.signaler.on_stop.lock().unwrap() = Some(Box::new(move || set_uuid(&phone, UUID_B)));
    let err = driver
        .teardown(&f.teardown(TeardownMode::Stop))
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IdentityMismatch, "{err}");
    assert!(only_listed(&runner));
    assert_eq!(
        f.signaler.recorded(),
        [(46001, ProcessSignal::Stop), (46001, ProcessSignal::Cont)]
    );
}

#[test]
fn capture_and_restore_refuse_a_phone_without_app_state_and_change_nothing() {
    let f = Fixture::new("stopped");
    let restore = f.restore_request();
    let phone = f.env.device_dir("phone");
    fs::remove_dir_all(phone.join("app-state")).unwrap();
    // What a real phone has instead.
    let apps = phone.join("data/Containers/Data/Application");
    fs::create_dir_all(&apps).unwrap();
    fs::write(apps.join("save"), "kept").unwrap();
    let contents = || {
        let mut names: Vec<_> = fs::read_dir(&phone)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        (names, fs::metadata(&phone).unwrap().mtime_nsec())
    };
    let before = contents();
    for err in [
        f.driver.capture(&f.store, &f.request).unwrap_err(),
        f.driver.restore(&f.store, &restore).unwrap_err(),
    ] {
        assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported, "{err}");
        assert!(err.message.contains("not supported yet"), "{err}");
        assert!(err.message.contains("no app data was changed"), "{err}");
        assert!(!err.ownership_unconfirmed);
    }
    assert_eq!(contents(), before);
    assert_eq!(fs::read_to_string(apps.join("save")).unwrap(), "kept");
}

/// Adds a process of the phone that is not x86Sim's own program.
fn add_guest(f: &Fixture, pid: u32, cmdline: &str, environ: &str) {
    fs::write(f.env.proc_root.join("bin/mldr"), "loader").unwrap();
    write_fake_proc(&f.env.proc_root, pid, 'S', 777, "mldr", environ);
    fs::write(
        f.env.proc_root.join(format!("{pid}/cmdline")),
        cmdline.as_bytes(),
    )
    .unwrap();
}

/// The command line of a phone's first process.
fn launchd_sim(phone: &Path) -> String {
    format!(
        "launchd_sim\0/Volumes/SystemRoot{}/data/var/run/launchd_bootstrap.plist\0",
        phone.display()
    )
}

/// The command line of one of x86Sim's host helpers.
fn helper(socket: &str) -> String {
    format!("x86sim-ctl\0ctl\0simaudio\0{socket}\0")
}

/// Where x86Sim 0.18.0 puts the sockets of the phone with this state folder.
fn socket_dir(state: &Path) -> String {
    let mut hash = 2_166_136_261_u32;
    for byte in state.to_str().unwrap().bytes() {
        hash = (hash ^ u32::from(byte)).wrapping_mul(16_777_619);
    }
    format!("x86sim-st-{hash:08x}")
}

#[test]
fn a_phone_with_processes_that_cannot_be_verified_is_never_partly_frozen() {
    let scope = |pid: u32| format!("0::/user.slice/x86sim.slice/x86sim-{pid}.scope\n");
    for case in [
        "uuid",
        "folder",
        "prefix",
        "server",
        "scope",
        "first",
        "state",
        "helper",
        "socket",
        "large",
        "relative",
        "relative state",
        "relative helper",
        "default state",
        "default prefix",
        "default socket",
    ] {
        for grouped in [false, true] {
            let f = Fixture::new("running");
            f.add_process();
            let phone = f.env.device_dir("phone");
            let state = phone.with_file_name("run-a64-phone");
            let default = phone.with_file_name("run-a64");
            if case.starts_with("default") {
                fs::create_dir(&default).unwrap();
                fs::write(default.join("device"), format!("{}\n", phone.display())).unwrap();
            }
            let (cmdline, environ) = match case {
                "relative" => ("sh".into(), "A64_DEVICE=device-a64-phone".to_owned()),
                "relative state" => ("sh".into(), "A64_STATE=run-a64-phone".to_owned()),
                "relative helper" => (helper("run-a64-phone/simaudio.sock"), String::new()),
                "default state" => ("sh".into(), format!("A64_STATE={}", default.display())),
                "default prefix" => ("sh".into(), "DPREFIX=/scratch/a64prefix".to_owned()),
                "default socket" => (
                    helper(&format!("/run/{}/simcam.sock", socket_dir(&default))),
                    String::new(),
                ),
                "uuid" => ("SpringBoard".into(), format!("SIMULATOR_UDID={UUID_A}")),
                "folder" => ("sh".into(), format!("A64_DEVICE={}", phone.display())),
                "prefix" => (
                    "launchd".into(),
                    "DPREFIX=/scratch/a64prefix-phone".to_owned(),
                ),
                "server" => (
                    "darlingserver\0/scratch/a64prefix-phone\0".to_owned(),
                    String::new(),
                ),
                "first" => (launchd_sim(&phone), String::new()),
                "state" => (
                    "x86sim-ctl\0ctl\0jetsam\0".into(),
                    format!("X86SIM_STATE={}", state.display()),
                ),
                "helper" => (
                    helper(&state.join("simaudio.sock").display().to_string()),
                    String::new(),
                ),
                "socket" => (
                    helper(&format!(
                        "/run/user/1000/{}/simcam.sock",
                        socket_dir(&state)
                    )),
                    String::new(),
                ),
                "large" => (
                    "app".into(),
                    format!("PAD={}\0SIMULATOR_UDID={UUID_A}", "x".repeat(100_000)),
                ),
                _ => ("helper".into(), String::new()),
            };
            add_guest(&f, 46009, &cmdline, &environ);
            symlink(phone.parent().unwrap(), f.env.proc_root.join("46009/cwd")).unwrap();
            if case == "scope" {
                for pid in [46001, 46009] {
                    let file = f.env.proc_root.join(format!("{pid}/cgroup"));
                    fs::write(file, scope(500)).unwrap();
                }
            }
            let group = grouped.then(|| setup_fake_cgroup(&f.env.cg_root, UUID_A, &[46001], false));
            for err in [
                f.driver
                    .teardown(&f.teardown(TeardownMode::Freeze))
                    .unwrap_err(),
                f.driver.capture(&f.store, &f.request).unwrap_err(),
                f.driver
                    .teardown(&f.teardown(TeardownMode::Stop))
                    .unwrap_err(),
            ] {
                assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported, "{case}");
                assert!(err.message.contains("46009"), "{case}: {err}");
                assert!(!err.ownership_unconfirmed, "{case}: {err}");
            }
            assert!(f.signaler.recorded().is_empty(), "{case}");
            assert!(!f.record_path().exists(), "{case}");
            if let Some(group) = group {
                let control = fs::read_to_string(group.join("cgroup.freeze")).unwrap();
                assert_eq!(control, "0\n", "{case}");
            }
        }
    }
}

#[test]
fn another_phones_processes_do_not_block_a_freeze() {
    let f = Fixture::new("running");
    f.add_process();
    let other = f.env.device_dir("other");
    add_guest(&f, 46011, "app", &format!("SIMULATOR_UDID={UUID_B}"));
    add_guest(&f, 46012, "app", &format!("A64_DEVICE={}", other.display()));
    add_guest(&f, 46013, "app", "DPREFIX=/scratch/a64prefix-phone2");
    add_guest(&f, 46014, "darlingserver\0/scratch/a64prefix", "");
    let state = other.with_file_name("run-a64-other");
    add_guest(&f, 46015, &launchd_sim(&other), "");
    add_guest(
        &f,
        46016,
        &helper(&format!("/run/{}/a", socket_dir(&state))),
        "",
    );
    add_guest(
        &f,
        46017,
        "app",
        &format!("X86SIM_STATE={}", state.display()),
    );
    // The default phone's places, last used by the default phone.
    let default = other.with_file_name("run-a64");
    fs::create_dir(&default).unwrap();
    let main = other.with_file_name("device-a64");
    fs::write(default.join("device"), main.to_str().unwrap()).unwrap();
    add_guest(
        &f,
        46018,
        "app",
        &format!("X86SIM_STATE={}", default.display()),
    );
    // The same relative folder, seen from somewhere else and from nowhere known.
    for pid in [46019, 46020] {
        add_guest(&f, pid, "app", "A64_DEVICE=device-a64-phone");
    }
    symlink(&f.env.simbox_home, f.env.proc_root.join("46019/cwd")).unwrap();
    let out = f
        .driver
        .teardown(&f.teardown(TeardownMode::Freeze))
        .unwrap();
    assert_eq!(out.transition, LifecycleTransition::Frozen);
    assert_eq!(f.signaler.recorded(), [(46001, ProcessSignal::Stop)]);
}

#[test]
fn a_process_that_appears_during_a_freeze_undoes_it() {
    let f = Fixture::new("running");
    f.add_process();
    let proc = f.env.proc_root.clone();
    *f.signaler.on_stop.lock().unwrap() = Some(Box::new(move || {
        let environ = format!("SIMULATOR_UDID={UUID_A}");
        write_fake_proc(&proc, 46009, 'S', 777, "worker", &environ);
    }));
    let err = f
        .driver
        .teardown(&f.teardown(TeardownMode::Freeze))
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported, "{err}");
    assert_eq!(
        f.signaler.recorded(),
        [(46001, ProcessSignal::Stop), (46001, ProcessSignal::Cont)]
    );
    assert!(!f.record_path().exists());
}

#[test]
fn a_stopped_phone_with_leftover_processes_is_not_reported_clear() {
    for state in ["stopped", "absent"] {
        let f = Fixture::new(state);
        add_guest(&f, 46009, "app", &format!("SIMULATOR_UDID={UUID_A}"));
        let observe = || {
            f.driver
                .observe_lease_state(
                    &f.request.selector,
                    &seg("slot"),
                    MonotonicGen::ZERO,
                    deadline(),
                )
                .unwrap()
                .observation
        };
        let stop = || {
            f.driver
                .teardown(&f.teardown(TeardownMode::Stop))
                .unwrap()
                .observation
        };
        assert_eq!(
            (observe(), stop()),
            (Observation::Unknown, Observation::Unknown)
        );
        fs::remove_dir_all(f.env.proc_root.join("46009")).unwrap();
        let clear = Observation::AllEffectsCleared;
        assert_eq!((observe(), stop()), (clear, clear), "{state}");
    }
}

#[test]
fn a_refused_stop_leaves_a_paused_phone_paused() {
    for grouped in [false, true] {
        for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
            let f = Fixture::new("running");
            f.add_process();
            let group = grouped.then(|| f.freeze_group(&[46001]));
            if !grouped {
                f.driver
                    .teardown(&f.teardown(TeardownMode::Freeze))
                    .unwrap();
            }
            let (record, signals) = (f.record(), f.signaler.recorded());
            add_guest(&f, 46009, "app", &format!("SIMULATOR_UDID={UUID_A}"));
            let err = f.driver.teardown(&f.teardown(mode)).unwrap_err();
            assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported, "{err}");
            assert_eq!(f.record(), record);
            assert_eq!(f.signaler.recorded(), signals);
            if let Some(group) = group {
                let control = fs::read_to_string(group.join("cgroup.freeze")).unwrap();
                assert_eq!(control.trim(), "1");
            }
        }
    }
}

#[test]
fn a_phone_paused_by_x86sim_is_not_running_and_is_left_alone() {
    let f = Fixture::new("running");
    f.add_process();
    let mut row = phone_row(&f.env.device_dir("phone"), "running");
    row["paused"] = json!(true);
    let (runner, driver) = listing(&f, vec![row]);
    let found = driver.list_devices(deadline()).unwrap();
    assert_eq!(found[0].state, "frozen");
    assert!(found[0].ownership_unconfirmed);
    let slot = seg("slot");
    let seen = driver
        .observe_lease_state(&f.request.selector, &slot, MonotonicGen::ZERO, deadline())
        .unwrap();
    assert_eq!(seen.observation, Observation::Unknown);
    let mut errors = vec![
        driver.boot(&f.boot()).unwrap_err(),
        driver.capture(&f.store, &f.request).unwrap_err(),
    ];
    for mode in [
        TeardownMode::Freeze,
        TeardownMode::Stop,
        TeardownMode::DestroyDisposable,
    ] {
        errors.push(driver.teardown(&f.teardown(mode)).unwrap_err());
    }
    for err in errors {
        assert_eq!(err.code, DriverErrorCode::QuiescenceFailed, "{err}");
        assert!(err.message.contains("Simbox did not pause it"), "{err}");
    }
    assert!(only_listed(&runner) && f.signaler.recorded().is_empty());
}

#[test]
fn x86sims_own_pause_is_left_alone_even_next_to_a_simbox_pause() {
    for grouped in [false, true] {
        let f = Fixture::new("running");
        f.add_process();
        let group = grouped.then(|| f.freeze_group(&[46001]));
        if !grouped {
            f.driver
                .teardown(&f.teardown(TeardownMode::Freeze))
                .unwrap();
        }
        let (record, signals) = (f.record(), f.signaler.recorded());
        let mut row = phone_row(&f.env.device_dir("phone"), "running");
        row["paused"] = json!(true);
        let runner = MockRunner::new(Some("/mock/x86sim".into()), move |_| {
            ok_json(json!({"schema":1,"phones":[row]}))
        });
        let driver =
            X86SimDriver::with_config(f.env.base_config(runner.clone(), f.signaler.clone(), true));
        let found = driver.list_devices(deadline()).unwrap();
        assert_eq!(found[0].state, "frozen");
        assert!(found[0].ownership_unconfirmed);
        let mut errors = vec![driver.boot(&f.boot()).unwrap_err()];
        for mode in [
            TeardownMode::Freeze,
            TeardownMode::Stop,
            TeardownMode::DestroyDisposable,
        ] {
            errors.push(driver.teardown(&f.teardown(mode)).unwrap_err());
        }
        for err in errors {
            assert!(err.message.contains("Simbox did not pause it"), "{err}");
            assert!(err.ownership_unconfirmed);
        }
        assert!(only_listed(&runner));
        assert_eq!((f.record(), f.signaler.recorded()), (record, signals));
        if let Some(group) = group {
            let control = fs::read_to_string(group.join("cgroup.freeze")).unwrap();
            assert_eq!(control.trim(), "1");
        }
        // Once x86Sim has resumed it, Simbox can undo its own pause again.
        if !grouped {
            let out = f.driver.boot(&f.boot()).unwrap();
            assert_eq!(out.transition, LifecycleTransition::Thawed);
        }
    }
}

#[test]
fn a_paused_phone_that_x86sim_stops_listing_stays_paused() {
    let f = Fixture::new("running");
    f.add_process();
    f.driver
        .teardown(&f.teardown(TeardownMode::Freeze))
        .unwrap();
    let (record, signals) = (f.record(), f.signaler.recorded());
    add_guest(&f, 46009, "app", &format!("SIMULATOR_UDID={UUID_A}"));
    fs::remove_file(f.env.x86sim_data_dir.join("var/device-a64-phone/sim.env")).unwrap();
    let (runner, driver) = listing(&f, vec![]);
    for mode in [
        TeardownMode::Freeze,
        TeardownMode::Stop,
        TeardownMode::DestroyDisposable,
    ] {
        let out = driver.teardown(&f.teardown(mode)).unwrap();
        assert_eq!(out.transition, LifecycleTransition::Noop);
        assert_eq!(out.observation, Observation::Unknown);
        assert!(out.ownership_unconfirmed);
        assert!(out.warnings[0].contains("folder is still at"));
    }
    assert!(only_listed(&runner));
    assert_eq!((f.record(), f.signaler.recorded()), (record, signals));
}

#[test]
fn a_phone_that_is_no_longer_listed_but_still_on_disk_is_not_reported_gone() {
    let f = Fixture::new("stopped");
    let phone = f.env.device_dir("phone");
    let observe = |driver: &X86SimDriver| {
        driver
            .observe_lease_state(
                &f.request.selector,
                &seg("slot"),
                MonotonicGen::ZERO,
                deadline(),
            )
            .unwrap()
            .observation
    };
    // x86Sim says it deleted the phone. Only its sim.env is gone.
    let folder = phone.clone();
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
        if spec.args[1] == "delete" {
            fs::remove_file(folder.join("sim.env")).unwrap();
            return ok_text("deleted");
        }
        let listed = folder.join("sim.env").exists();
        let rows: Vec<_> = listed
            .then(|| phone_row(&folder, "stopped"))
            .into_iter()
            .collect();
        ok_json(json!({"schema":1,"phones":rows}))
    });
    let driver =
        X86SimDriver::with_config(f.env.base_config(runner.clone(), f.signaler.clone(), false));
    let delete = f.teardown(TeardownMode::DestroyDisposable);
    for transition in [LifecycleTransition::Deleted, LifecycleTransition::Noop] {
        let out = driver.teardown(&delete).unwrap();
        assert_eq!(out.transition, transition);
        assert_eq!(out.observation, Observation::Unknown);
        assert!(out.ownership_unconfirmed);
        assert_eq!(observe(&driver), Observation::Unknown);
    }
    // A stopped phone is deleted without `--stop`, so x86Sim refuses one that
    // has started since.
    let mut calls = runner.calls();
    calls.retain(|args| args[1] == "delete");
    assert_eq!(
        calls,
        [["device", "delete", phone.to_str().unwrap(), "--json"]]
    );
    fs::remove_dir_all(&phone).unwrap();
    let clear = Observation::AllEffectsCleared;
    assert_eq!(observe(&driver), clear);
    assert_eq!(driver.teardown(&delete).unwrap().observation, clear);
}

#[test]
fn a_paired_phone_is_not_changed_when_its_partner_would_change_too() {
    let pair = |companion: &str, gizmo: &str, extra: &str| {
        format!(r#"{{"pairs":{{"P":{{"companion":"{companion}","gizmo":"{gizmo}"{extra}}}}}}}"#)
    };
    let upper = UUID_A.to_uppercase();
    let active = r#","active":true"#;
    let apart = r#","active":true,"together":false"#;
    // Whether starting or stopping is refused, then whether deleting is.
    let cases = [
        ("the phone", pair(&upper, UUID_B, active), true, true),
        ("the watch", pair(UUID_B, UUID_A, active), true, true),
        (
            "said so",
            pair(UUID_A, UUID_B, r#","active":true,"together":true"#),
            true,
            true,
        ),
        ("damaged", "{".to_owned(), true, true),
        ("no pairs field", "{}".to_owned(), true, true),
        ("apart", pair(UUID_A, UUID_B, apart), false, true),
        ("inactive by default", pair(UUID_A, UUID_B, ""), false, true),
        (
            "inactive watch",
            pair(UUID_B, UUID_A, r#","active":false"#),
            false,
            true,
        ),
        ("others", pair(UUID_B, UUID_B, active), false, false),
    ];
    for (case, pairs, run_refused, delete_refused) in cases {
        for (state, delete) in [
            ("stopped", false),
            ("running", false),
            ("stopped", true),
            ("running", true),
        ] {
            let f = Fixture::new(state);
            if state == "running" {
                f.add_process();
            }
            let phone = f.env.device_dir("phone");
            fs::write(phone.with_file_name("device_pairs.json"), &pairs).unwrap();
            // A stand-in that does what it is told, and lists the result.
            let (folder, now) = (phone.clone(), Mutex::new(state));
            let runner = MockRunner::new(Some("/mock/x86sim".into()), move |spec| {
                let mut now = now.lock().unwrap();
                match (spec.args[0].as_str(), spec.args.get(1).map(String::as_str)) {
                    ("device", Some("list")) => {
                        let rows: Vec<_> = folder
                            .exists()
                            .then(|| phone_row(&folder, *now))
                            .into_iter()
                            .collect();
                        return ok_json(json!({"schema":1,"phones":rows}));
                    }
                    ("device", Some("delete")) => fs::remove_dir_all(&folder).unwrap(),
                    ("stop", _) => *now = "stopped",
                    ("start", _) => *now = "running",
                    _ => return Err(DriverErrorCode::CommandFailed),
                }
                ok_text("ok")
            });
            let driver = X86SimDriver::with_config(f.env.base_config(
                runner.clone(),
                f.signaler.clone(),
                false,
            ));
            let teardown = |mode| {
                let out = driver.teardown(&f.teardown(mode))?;
                assert_eq!(out.observation, Observation::AllEffectsCleared, "{case}");
                Ok(out.transition)
            };
            let (result, done) = if delete {
                (
                    teardown(TeardownMode::DestroyDisposable),
                    LifecycleTransition::Deleted,
                )
            } else if state == "stopped" {
                (
                    driver.boot(&f.boot()).map(|out| out.transition),
                    LifecycleTransition::Booted,
                )
            } else {
                (teardown(TeardownMode::Stop), LifecycleTransition::Stopped)
            };
            let refused = if delete { delete_refused } else { run_refused };
            let case = format!("{case}, {state}, delete {delete}");
            assert_eq!(only_listed(&runner), refused, "{case}");
            if refused {
                let err = result.unwrap_err();
                assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported, "{case}");
                assert!(f.signaler.recorded().is_empty(), "{case}");
            } else {
                assert_eq!(result.unwrap(), done, "{case}");
            }
        }
    }
}

#[test]
fn a_phone_whose_folder_has_a_second_name_is_never_acted_on() {
    for link in ["device-a64", "device-a64-alias", "device-a64alias"] {
        for listed in [false, true] {
            for state in ["running", "stopped"] {
                let f = Fixture::new(state);
                let phone = f.env.device_dir("phone");
                let alias = phone.with_file_name(link);
                symlink(&phone, &alias).unwrap();
                // x86Sim lists links too, and acts on whichever comes first.
                let mut rows = vec![phone_row(&phone, state)];
                if listed {
                    rows.insert(0, phone_row(&alias, state));
                }
                let (runner, driver) = listing(&f, rows);
                assert!(driver.list_devices(deadline()).unwrap().is_empty());
                let mut errors = vec![
                    driver.boot(&f.boot()).unwrap_err(),
                    driver.capture(&f.store, &f.request).unwrap_err(),
                ];
                for mode in [
                    TeardownMode::Freeze,
                    TeardownMode::Stop,
                    TeardownMode::DestroyDisposable,
                ] {
                    errors.push(driver.check_teardown(&f.teardown(mode)).unwrap_err());
                    errors.push(driver.teardown(&f.teardown(mode)).unwrap_err());
                }
                for err in errors {
                    assert_eq!(err.code, DriverErrorCode::IdentityMismatch, "{err}");
                    assert!(err.message.contains(&format!("'{link}'")), "{err}");
                }
                assert!(only_listed(&runner) && f.signaler.recorded().is_empty());
            }
        }
    }
}

#[test]
fn links_that_x86sim_does_not_take_for_this_phone_are_ignored() {
    let f = Fixture::new("stopped");
    let phone = f.env.device_dir("phone");
    let other = f.env.device_dir("other");
    set_uuid(&other, UUID_B);
    symlink(&phone, phone.with_file_name("my-phone")).unwrap();
    symlink(&other, phone.with_file_name("device-a64-another")).unwrap();
    symlink("nowhere", phone.with_file_name("device-a64-gone")).unwrap();
    let (_, driver) = listing(&f, vec![phone_row(&phone, "stopped")]);
    assert_eq!(driver.list_devices(deadline()).unwrap().len(), 1);
}

#[test]
fn a_second_name_that_appears_during_a_stop_undoes_it() {
    for mode in [TeardownMode::Stop, TeardownMode::DestroyDisposable] {
        let f = Fixture::new("running");
        f.add_process();
        let phone = f.env.device_dir("phone");
        let (runner, driver) = listing(&f, vec![phone_row(&phone, "running")]);
        *f.signaler.on_stop.lock().unwrap() = Some(Box::new(move || {
            symlink(&phone, phone.with_file_name("device-a64-alias")).unwrap();
        }));
        let err = driver.teardown(&f.teardown(mode)).unwrap_err();
        assert_eq!(err.code, DriverErrorCode::IdentityMismatch, "{err}");
        assert!(err.message.contains("'device-a64-alias'"), "{err}");
        assert!(only_listed(&runner));
        assert_eq!(
            f.signaler.recorded(),
            [(46001, ProcessSignal::Stop), (46001, ProcessSignal::Cont)]
        );
        assert!(!f.record_path().exists());
    }
}

/// Starts x86Sim's own program, or a child of 46001, in `var/`.
fn add_x86sim(f: &Fixture, child: bool, environ: &str) {
    let proc = &f.env.proc_root;
    if child {
        add_worker(proc, 46001, 46002);
        fs::write(proc.join("46002/environ"), environ).unwrap();
    } else {
        let environ = format!("SIMULATOR_UDID={UUID_A}\0{environ}");
        write_fake_proc(proc, 46002, 'R', 456, "x86sim", &environ);
    }
    symlink(f.env.x86sim_data_dir.join("var"), proc.join("46002/cwd")).unwrap();
}

#[test]
fn a_process_that_names_another_phones_folder_is_not_ours() {
    for child in [false, true] {
        for (variable, value) in [
            ("A64_DEVICE", "/VAR/device-a64-other"),
            ("A64_DEVICE", "device-a64-other"),
            ("A64_DEVICE", "../var/device-a64-other"),
            ("A64_DEVICE", "/VAR/link"),
            ("A64_DEVICE", "link"),
            ("A64_DEVICE", "device-a64-gone"),
            // An empty folder is the one that the process runs in.
            ("A64_DEVICE", ""),
            ("X86SIM_DEVICE", "/VAR/device-a64-other"),
            ("X86SIM_DEVICE", "./device-a64-other"),
            ("X86SIM_DEVICE", "device-a64-other"),
            ("X86SIM_DEVICE", "link"),
        ] {
            let f = Fixture::new("running");
            f.add_process();
            let other = f.env.device_dir("other");
            symlink(&other, other.with_file_name("link")).unwrap();
            let var = other.parent().unwrap().to_str().unwrap();
            let entry = format!("{variable}={}", value.replace("/VAR", var));
            add_x86sim(&f, child, &entry);
            for mode in [TeardownMode::Freeze, TeardownMode::Stop] {
                let err = f.driver.teardown(&f.teardown(mode)).unwrap_err();
                let code = if child {
                    DriverErrorCode::IdentityAmbiguous
                } else {
                    // Its UUID still says it is this phone, so nothing is touched.
                    DriverErrorCode::CapabilityUnsupported
                };
                assert_eq!(err.code, code, "{entry}, child {child}: {err}");
            }
            assert!(f.signaler.recorded().is_empty(), "{entry}");
        }
    }
}

#[test]
fn a_process_that_names_this_phones_folder_is_still_ours() {
    for child in [false, true] {
        for (variable, value) in [
            ("A64_DEVICE", "/VAR/device-a64-phone"),
            ("A64_DEVICE", "device-a64-phone"),
            ("A64_DEVICE", "link"),
            ("X86SIM_DEVICE", "/VAR/device-a64-phone"),
            ("X86SIM_DEVICE", "device-a64-phone"),
            // To x86Sim this is the same as not set.
            ("X86SIM_DEVICE", ""),
        ] {
            let f = Fixture::new("running");
            f.add_process();
            let phone = f.env.device_dir("phone");
            symlink(&phone, phone.with_file_name("link")).unwrap();
            let var = phone.parent().unwrap().to_str().unwrap();
            let entry = format!("{variable}={}", value.replace("/VAR", var));
            add_x86sim(&f, child, &entry);
            let out = f
                .driver
                .teardown(&f.teardown(TeardownMode::Freeze))
                .unwrap_or_else(|err| panic!("{entry}, child {child}: {err}"));
            assert_eq!(out.transition, LifecycleTransition::Frozen);
            let mut stopped = f.signaler.recorded();
            stopped.sort_by_key(|(pid, _)| *pid);
            assert_eq!(
                stopped,
                [(46001, ProcessSignal::Stop), (46002, ProcessSignal::Stop)]
            );
        }
    }
}

#[test]
fn a_name_in_x86sim_device_says_which_phone_a_process_is_of() {
    // What each phone's `name` file holds, the value, and whether that is our phone.
    type Case = (&'static [(&'static str, &'static str)], &'static str, bool);
    let cases: [Case; 15] = [
        (&[], "phone", true),
        (&[], " PHONE ", true),
        (&[], "device-a64-phone", true),
        (&[("phone", " \n")], "phone", true),
        (&[("phone", "My phone\n")], "my PHONE", true),
        (&[("phone", "My phone")], "phone", true),
        (&[], "other", false),
        (&[], "device-a64-other", false),
        (&[], "nothing", false),
        (&[("other", "Work")], "work", false),
        // A phone's name goes before the end of another one's folder.
        (&[("phone", "My phone"), ("other", "phone")], "phone", false),
        // Two phones have this name, given or made up by x86Sim.
        (&[("other", "phone")], "phone", false),
        (&[("phone", "Twin"), ("second", "Twin")], "twin", false),
        (&[("phone", "Device AB"), ("ab", "")], "device ab", false),
        (&[("phone", "Main device"), ("", "")], "main device", false),
    ];
    for child in [false, true] {
        for (names, value, ours) in cases {
            let case = format!("{names:?}, {value:?}, child {child}");
            let f = Fixture::new("running");
            f.add_process();
            f.env.device_dir("other");
            for (folder, name) in names {
                fs::write(f.env.device_dir(folder).join("name"), name).unwrap();
            }
            add_x86sim(&f, child, &format!("X86SIM_DEVICE={value}"));
            // Not in `var/`, where the end of a path could be a phone's folder.
            let cwd = f.env.proc_root.join("46002/cwd");
            fs::remove_file(&cwd).unwrap();
            symlink(&f.env.simbox_home, cwd).unwrap();
            let result = f.driver.teardown(&f.teardown(TeardownMode::Freeze));
            if ours {
                let out = result.unwrap_or_else(|err| panic!("{case}: {err}"));
                assert_eq!(out.transition, LifecycleTransition::Frozen);
                assert_eq!(f.signaler.recorded().len(), 2, "{case}");
            } else {
                assert!(result.is_err(), "{case}");
                assert!(f.signaler.recorded().is_empty(), "{case}");
            }
        }
    }
}

/// Adds what can remain of a boot: a loader with no arguments or environment.
fn add_leftover(f: &Fixture, name: &str, pids: &str, mount: &str) {
    add_guest(f, 46009, "", "");
    let dir = f.env.proc_root.join("46009");
    fs::write(dir.join("comm"), format!("{name}\n")).unwrap();
    fs::write(
        dir.join("status"),
        format!("Name:\t{name}\nNSpid:\t{pids}\nThreads:\t1\n"),
    )
    .unwrap();
    fs::write(
        dir.join("mountinfo"),
        format!("30 1 8:1 / / rw - ext4 /dev/a rw\n{mount} rw - overlay overlay rw\n"),
    )
    .unwrap();
}

#[test]
fn a_leftover_loader_with_no_marks_of_its_own_is_noticed() {
    let ours = "36 30 0:32 / /scratch/a64prefix-phone";
    for (name, pids, mount, noticed) in [
        ("mldr", "46009\t1", ours, true),
        ("mldr", "46009\t7\t1", ours, true),
        ("sh", "46009\t1", ours, false),
        ("mldr", "46009\t7", ours, false),
        ("mldr", "46009", ours, false),
        (
            "mldr",
            "46009\t1",
            "36 30 0:32 / /scratch/a64prefix-other",
            false,
        ),
        (
            "mldr",
            "46009\t1",
            "36 30 0:32 /scratch/a64prefix-phone /mnt",
            false,
        ),
    ] {
        let case = format!("{name}, {pids}, {mount}");
        for state in ["stopped", "absent"] {
            let f = Fixture::new(state);
            add_leftover(&f, name, pids, mount);
            let seen = f
                .driver
                .observe_lease_state(
                    &f.request.selector,
                    &seg("slot"),
                    MonotonicGen::ZERO,
                    deadline(),
                )
                .unwrap()
                .observation;
            let out = f.driver.teardown(&f.teardown(TeardownMode::Stop)).unwrap();
            let expected = if noticed {
                Observation::Unknown
            } else {
                Observation::AllEffectsCleared
            };
            assert_eq!((seen, out.observation), (expected, expected), "{case}");
        }
        let f = Fixture::new("running");
        f.add_process();
        add_leftover(&f, name, pids, mount);
        let result = f.driver.teardown(&f.teardown(TeardownMode::Freeze));
        if noticed {
            let err = result.unwrap_err();
            assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported, "{case}");
            assert!(f.signaler.recorded().is_empty(), "{case}");
        } else {
            assert_eq!(result.unwrap().transition, LifecycleTransition::Frozen);
        }
    }
}

/// Whether Simbox, with these variables set, sees process 46009 as part of the phone.
fn notices(f: &Fixture, variables: &[(&str, &str)]) -> bool {
    let row = phone_row(&f.env.device_dir("phone"), "stopped");
    let runner = MockRunner::new(Some("/mock/x86sim".into()), move |_| {
        ok_json(json!({"schema":1,"phones":[row]}))
    });
    let mut config = f.env.base_config(runner, f.signaler.clone(), false);
    for (name, value) in variables {
        config.env_overrides.insert((*name).into(), (*value).into());
    }
    let out = X86SimDriver::with_config(config)
        .teardown(&f.teardown(TeardownMode::Stop))
        .unwrap();
    out.observation == Observation::Unknown
}

#[test]
fn a_prefix_is_told_from_another_installations_by_its_whole_path() {
    let sock = ".darlingserver.sock";
    for (scratch, noticed) in [("real one", true), ("link", true), ("elsewhere", false)] {
        for case in ["mount", "DPREFIX", "A64_DPREFIX", "socket", "server"] {
            let f = Fixture::new("stopped");
            let root = f.env.simbox_home.clone();
            for dir in ["real one", "elsewhere"] {
                fs::create_dir_all(root.join(dir).join("a64prefix-phone")).unwrap();
            }
            symlink("real one", root.join("link")).unwrap();
            let prefix = root.join(scratch).join("a64prefix-phone");
            let prefix = prefix.to_str().unwrap();
            match case {
                "mount" => {
                    let place = prefix.replace(' ', "\\040");
                    add_leftover(&f, "mldr", "46009\t1", &format!("36 30 0:32 / {place}"));
                }
                "socket" => add_guest(
                    &f,
                    46009,
                    "app",
                    &format!("__mldr_sockpath={prefix}/{sock}"),
                ),
                "server" => add_guest(&f, 46009, &format!("darlingserver\0{prefix}\0"), ""),
                variable => add_guest(&f, 46009, "app", &format!("{variable}={prefix}")),
            }
            let setting = root.join("link");
            let setting = [("X86SIM_SCRATCH", setting.to_str().unwrap())];
            assert_eq!(notices(&f, &setting), noticed, "{scratch}, {case}");
        }
    }
}

#[test]
fn the_scratch_folder_is_found_as_x86sim_finds_it() {
    // Set up as an AppImage, its settings file, the variables, where the prefix
    // is, and whether it is this phone's.
    type Case = (
        bool,
        &'static str,
        &'static [(&'static str, &'static str)],
        &'static str,
        bool,
    );
    let moved = "export X86SIM_SCRATCH=\"$HOME/x\"\n";
    let cases: [Case; 17] = [
        (false, "", &[], "/home/me/scratch/x86sim", true),
        (false, "", &[], "/home/me/.cache/x86sim", false),
        (false, "A=1\n # X86SIM_SCRATCH=/x\n", &[], "/x", false),
        (true, "", &[], "/home/me/.cache/x86sim", true),
        (true, "", &[], "/home/me/scratch/x86sim", false),
        (true, "", &[("XDG_CACHE_HOME", "/xdg")], "/xdg/x86sim", true),
        (true, "", &[("X86SIM_CACHE", "/cache")], "/cache", true),
        (false, "", &[("X86SIM_SCRATCH", "/s")], "/s", true),
        (false, moved, &[("X86SIM_SCRATCH", "/s")], "/x", false),
        (true, "", &[("X86SIM_SCRATCH", "/s")], "/s", true),
        // Simbox cannot tell, so the folder's name is enough.
        (false, moved, &[], "/x", true),
        (true, moved, &[], "/x", true),
        (false, "", &[("X86SIM_SCRATCH", "s")], "/x", true),
        (false, "", &[("X86SIM_CONFIG", "/")], "/x", true),
        (false, "", &[("X86SIM_CONFIG", "my.env")], "/x", true),
        (false, "", &[("HOME", "")], "/x", true),
        (true, "", &[("HOME", "")], "/x", true),
    ];
    for (installed, settings, variables, scratch, noticed) in cases {
        let f = Fixture::new("stopped");
        let data = &f.env.x86sim_data_dir;
        if installed {
            fs::create_dir(data.join("app")).unwrap();
            symlink("app/x86sim", data.join("cli")).unwrap();
        }
        if !settings.is_empty() {
            fs::write(data.join("x86sim.env"), settings).unwrap();
        }
        let mount = format!("36 30 0:32 / {scratch}/a64prefix-phone");
        add_leftover(&f, "mldr", "46009\t1", &mount);
        let mut all = vec![("HOME", "/home/me")];
        for unset in [
            "X86SIM_SCRATCH",
            "X86SIM_CACHE",
            "X86SIM_CONFIG",
            "XDG_CACHE_HOME",
        ] {
            all.push((unset, ""));
        }
        all.extend(variables);
        assert_eq!(
            notices(&f, &all),
            noticed,
            "installed {installed}, {settings:?}, {variables:?}, {scratch}"
        );
    }
}

#[test]
fn a_verified_process_outside_the_group_undoes_a_group_freeze() {
    // Start one more of the phone's processes at every scan in turn.
    for scan in 0_u32.. {
        let f = Fixture::new("running");
        f.add_process();
        let phone = f.env.device_dir("phone");
        let group = setup_fake_cgroup(&f.env.cg_root, UUID_A, &[46001], false);
        let _controller = FakeCgroupController::spawn(group.clone(), Duration::ZERO);
        let runner = MockRunner::new(Some(f.env.proc_root.join("bin/x86sim")), move |_| {
            ok_json(inventory(&phone, "running"))
        });
        let mut config = f.env.base_config(runner.clone(), f.signaler.clone(), true);
        config.x86sim_binary = None;
        let driver = X86SimDriver::with_config(config);
        let (proc, mut left) = (f.env.proc_root.clone(), scan);
        let added = proc.join("46002");
        *runner.on_which.lock().unwrap() = Some(Box::new(move || {
            if left == 0 && !proc.join("46002").exists() {
                let environ = format!("SIMULATOR_UDID={UUID_A}");
                write_fake_proc(&proc, 46002, 'R', 456, "x86sim", &environ);
            }
            left = left.saturating_sub(1);
        }));
        let freeze = group.join("cgroup.freeze");
        let untouched = std::time::SystemTime::UNIX_EPOCH;
        let file = fs::OpenOptions::new().write(true).open(&freeze).unwrap();
        file.set_modified(untouched).unwrap();
        let result = driver.teardown(&f.teardown(TeardownMode::Freeze));
        let control = fs::read_to_string(&freeze).unwrap();
        if !added.exists() {
            assert_eq!(result.unwrap().transition, LifecycleTransition::Frozen);
            assert_eq!(control.trim(), "1");
            // At least before and after the group was frozen.
            assert!(scan > 4, "{scan}");
            break;
        }
        let err = result.unwrap_err();
        assert_eq!(err.code, DriverErrorCode::QuiescenceFailed, "{scan}: {err}");
        assert!(!err.ownership_unconfirmed, "{scan}: {err}");
        assert_eq!(control.trim(), "0", "{scan}");
        if scan == 0 {
            // It was there from the start, so the group was never frozen at all.
            assert_eq!(
                fs::metadata(&freeze).unwrap().modified().unwrap(),
                untouched
            );
        }
        assert!(!f.record_path().exists(), "{scan}");
    }
}

#[test]
fn a_teardown_check_refuses_what_a_teardown_refuses_and_changes_nothing() {
    let all = [
        TeardownMode::Freeze,
        TeardownMode::Stop,
        TeardownMode::DestroyDisposable,
    ];
    // Running with nothing that can be verified, then with a process that cannot be.
    for stray in [false, true] {
        for mode in all {
            let f = Fixture::new("running");
            if stray {
                f.add_process();
                add_guest(&f, 46009, "app", &format!("SIMULATOR_UDID={UUID_A}"));
            }
            let (runner, driver) =
                listing(&f, vec![phone_row(&f.env.device_dir("phone"), "running")]);
            let check = driver.check_teardown(&f.teardown(mode)).unwrap_err();
            let act = driver.teardown(&f.teardown(mode)).unwrap_err();
            assert_eq!((check.code, &check.message), (act.code, &act.message));
            assert!(!check.ownership_unconfirmed);
            assert!(only_listed(&runner) && f.signaler.recorded().is_empty());
            assert!(!f.record_path().exists());
        }
    }
    // Listed as stopped, with a process that still runs.
    let f = Fixture::new("stopped");
    f.add_process();
    let delete = f.teardown(TeardownMode::DestroyDisposable);
    let (runner, driver) = listing(&f, vec![phone_row(&f.env.device_dir("phone"), "stopped")]);
    let check = driver.check_teardown(&delete).unwrap_err();
    let act = driver.teardown(&delete).unwrap_err();
    assert_eq!(check.code, DriverErrorCode::QuiescenceFailed, "{check}");
    assert_eq!((check.code, &check.message), (act.code, &act.message));
    assert!(only_listed(&runner) && f.signaler.recorded().is_empty());
    for state in ["running", "stopped", "absent"] {
        for mode in all {
            let f = Fixture::new(state);
            if state == "running" {
                f.add_process();
            }
            f.driver.check_teardown(&f.teardown(mode)).unwrap();
            assert!(f.signaler.recorded().is_empty() && !f.record_path().exists());
        }
    }
    // A pause made by Simbox can be undone by a stop, and is left in place here.
    let f = Fixture::new("running");
    f.add_process();
    f.driver
        .teardown(&f.teardown(TeardownMode::Freeze))
        .unwrap();
    let before = (f.record(), f.signaler.recorded());
    for mode in all {
        f.driver.check_teardown(&f.teardown(mode)).unwrap();
    }
    assert_eq!((f.record(), f.signaler.recorded()), before);
    // A process that cannot be verified has joined the paused phone since.
    add_guest(&f, 46009, "app", &format!("SIMULATOR_UDID={UUID_A}"));
    let freeze = f.teardown(TeardownMode::Freeze);
    let check = f.driver.check_teardown(&freeze).unwrap_err();
    let act = f.driver.teardown(&freeze).unwrap_err();
    assert_eq!((check.code, &check.message), (act.code, &act.message));
    assert_eq!((f.record(), f.signaler.recorded()), before);
}

#[test]
fn a_process_with_only_a_phones_name_is_noticed() {
    for (value, ours) in [
        ("phone", true),
        ("My Phone", true),
        ("other", false),
        ("nothing", false),
        ("", false),
    ] {
        let f = Fixture::new("stopped");
        fs::write(f.env.device_dir("phone").join("name"), "My phone\n").unwrap();
        f.env.device_dir("other");
        add_guest(&f, 46009, "app", &format!("X86SIM_DEVICE={value}"));
        assert_eq!(notices(&f, &[]), ours, "{value:?}");
    }
}

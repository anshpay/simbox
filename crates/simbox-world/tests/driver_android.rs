#![cfg(test)]

use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use flate2::{Compression, Crc, write::DeflateEncoder};
use simbox_kernel::{
    MonotonicGen, RunId, SafeSegment, Sha256Digest,
    lease::{Journal, LeaseError, LeaseFencingTable, Observation, SlotState, Transition},
    provenance::{BackendKind, HardwareProvenance, PolicyConfig, StepKind::*},
};
use simbox_world::{
    WorldStore,
    drivers::{
        BootRequest, CaptureOutcome, CaptureRequest, CommandOutput, CommandSpec,
        ConsistencyBoundary, DeviceIdentity, DeviceSelector, DriverError, DriverErrorCode,
        DriverReadiness, DriverRegistry, LeaseCoordinator, LifecycleTransition,
        MAX_SIMSTATE_DATA_BYTES, RestoreRequest, SlotBinding, TeardownLeaseError, TeardownMode,
        TeardownRequest, ToolRunner, WorldDriver,
        android::{AndroidDriver, AndroidDriverConfig, is_valid_android_package},
    },
};

#[path = "common/android_quick_boot.rs"]
mod quick_boot;
use quick_boot::*;

const TIMEOUT: Duration = Duration::from_secs(5);
const BUNDLE: &str = "com.example.demo";

fn seg(s: &str) -> SafeSegment {
    SafeSegment::new(s).unwrap()
}

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}

fn ok_out(stdout: impl Into<Vec<u8>>) -> DriverResult<CommandOutput> {
    Ok(CommandOutput {
        status_code: Some(0),
        stdout: stdout.into(),
        stderr: vec![],
        stdout_truncated: false,
        stderr_truncated: false,
    })
}

fn err_out(code: i32, stderr: impl Into<Vec<u8>>) -> DriverResult<CommandOutput> {
    Ok(CommandOutput {
        status_code: Some(code),
        stdout: vec![],
        stderr: stderr.into(),
        stdout_truncated: false,
        stderr_truncated: false,
    })
}

type DriverResult<T> = Result<T, DriverError>;

// ============================================================================
// Helper: Build valid POSIX ustar tar streams for tests (including malicious ones)
// ============================================================================

fn make_tar_header(name: &str, size: u64, typeflag: u8, linkname: &str) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    let mode = if typeflag == b'5' { 0o700 } else { 0o600 };
    hdr[100..107].copy_from_slice(format!("{mode:07o}").as_bytes());
    hdr[108..115].copy_from_slice(b"0000000");
    hdr[116..123].copy_from_slice(b"0000000");
    hdr[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    hdr[136..147].copy_from_slice(b"00000000000");
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    if !linkname.is_empty() {
        hdr[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
    }
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    hdr
}

fn append_tar_entry(out: &mut Vec<u8>, name: &str, typeflag: u8, data: &[u8], linkname: &str) {
    let hdr = make_tar_header(name, data.len() as u64, typeflag, linkname);
    out.extend_from_slice(&hdr);
    if !data.is_empty() {
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
}

fn finish_tar(out: &mut Vec<u8>) {
    out.resize(out.len() + 1024, 0);
}

fn tar_dir_to_bytes(root: &Path, subdirs: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for &sub in subdirs {
        let p = root.join(sub);
        if !p.exists() {
            continue;
        }
        append_tar_entry(&mut out, &format!("{sub}/"), b'5', &[], "");
        let mut stack = vec![(sub.to_owned(), p)];
        while let Some((rel, dir)) = stack.pop() {
            let mut entries: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let name = entry.file_name().to_string_lossy().into_owned();
                let child_rel = format!("{rel}/{name}");
                let ft = entry.file_type().unwrap();
                if ft.is_dir() {
                    append_tar_entry(&mut out, &format!("{child_rel}/"), b'5', &[], "");
                    stack.push((child_rel, entry.path()));
                } else if ft.is_file() {
                    let bytes = fs::read(entry.path()).unwrap();
                    append_tar_entry(&mut out, &child_rel, b'0', &bytes, "");
                }
            }
        }
    }
    finish_tar(&mut out);
    out
}

fn extract_tar_into(bytes: &[u8], dest: &Path) {
    let mut pos = 0usize;
    let mut pax_path: Option<String> = None;
    while pos + 512 <= bytes.len() {
        let hdr = &bytes[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let typeflag = hdr[156];
        let size_str = std::str::from_utf8(&hdr[124..136])
            .unwrap()
            .trim_matches(|c| c == '\0' || c == ' ');
        let size = u64::from_str_radix(size_str, 8).unwrap_or(0) as usize;
        let padded = size.div_ceil(512) * 512;
        let payload = &bytes[pos..pos + size];
        pos += padded;
        if typeflag == b'x' {
            let text = std::str::from_utf8(payload).unwrap();
            if let Some((_, rest)) = text.split_once("path=") {
                pax_path = Some(rest.trim_end_matches('\n').to_owned());
            }
            continue;
        }
        let name = if let Some(p) = pax_path.take() {
            p
        } else {
            let end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
            std::str::from_utf8(&hdr[..end]).unwrap().to_owned()
        };
        let target = dest.join(name.trim_end_matches('/'));
        if typeflag == b'5' {
            fs::create_dir_all(&target).unwrap();
        } else if typeflag == b'0' || typeflag == 0 {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&target, payload).unwrap();
        }
    }
}

// ============================================================================
// Helper: Build valid binary AXML AndroidManifest.xml + ZIP APK in memory
// ============================================================================

fn build_axml_manifest(package: &str) -> Vec<u8> {
    let strings = ["manifest", "package", package];
    let mut sp_data = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        offsets.push(sp_data.len() as u32);
        let utf16_units = s.encode_utf16().count() as u8;
        sp_data.push(utf16_units);
        sp_data.push(s.len() as u8);
        sp_data.extend_from_slice(s.as_bytes());
        sp_data.push(0);
    }
    while !sp_data.len().is_multiple_of(4) {
        sp_data.push(0);
    }
    let header_size = 28u32;
    let strings_start = header_size + (strings.len() as u32) * 4;
    let sp_size = strings_start + sp_data.len() as u32;
    let mut sp = Vec::new();
    sp.extend_from_slice(&1u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    sp.extend_from_slice(&(header_size as u16).to_le_bytes());
    sp.extend_from_slice(&sp_size.to_le_bytes());
    sp.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    sp.extend_from_slice(&0u32.to_le_bytes()); // styleCount
    sp.extend_from_slice(&0x100u32.to_le_bytes()); // UTF-8 flag
    sp.extend_from_slice(&strings_start.to_le_bytes());
    sp.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
    for off in offsets {
        sp.extend_from_slice(&off.to_le_bytes());
    }
    sp.extend_from_slice(&sp_data);

    // START_ELEMENT <manifest package="...">
    let mut start_el = Vec::new();
    let attr_count = 1u16;
    let start_size = 36u32 + u32::from(attr_count) * 20;
    start_el.extend_from_slice(&0x0102u16.to_le_bytes());
    start_el.extend_from_slice(&16u16.to_le_bytes());
    start_el.extend_from_slice(&start_size.to_le_bytes());
    start_el.extend_from_slice(&1u32.to_le_bytes()); // line
    start_el.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment
    start_el.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
    start_el.extend_from_slice(&0u32.to_le_bytes()); // name = "manifest"
    start_el.extend_from_slice(&20u16.to_le_bytes()); // attrStart
    start_el.extend_from_slice(&20u16.to_le_bytes()); // attrSize
    start_el.extend_from_slice(&attr_count.to_le_bytes());
    start_el.extend_from_slice(&0u16.to_le_bytes()); // idIndex
    start_el.extend_from_slice(&0u16.to_le_bytes()); // classIndex
    start_el.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
    // Attribute: package = strings[2]
    start_el.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // attr_ns
    start_el.extend_from_slice(&1u32.to_le_bytes()); // key = "package"
    start_el.extend_from_slice(&2u32.to_le_bytes()); // raw = package
    start_el.extend_from_slice(&8u16.to_le_bytes()); // typed value size
    start_el.push(0); // reserved
    start_el.push(3); // TYPE_STRING
    start_el.extend_from_slice(&2u32.to_le_bytes()); // value = package

    // END_ELEMENT </manifest>
    let mut end_el = Vec::new();
    end_el.extend_from_slice(&0x0103u16.to_le_bytes());
    end_el.extend_from_slice(&16u16.to_le_bytes());
    end_el.extend_from_slice(&24u32.to_le_bytes());
    end_el.extend_from_slice(&2u32.to_le_bytes()); // line
    end_el.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comment
    end_el.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ns
    end_el.extend_from_slice(&0u32.to_le_bytes()); // name = "manifest"

    let total = 8 + sp.len() + start_el.len() + end_el.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&3u16.to_le_bytes()); // RES_XML_TYPE
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&sp);
    out.extend_from_slice(&start_el);
    out.extend_from_slice(&end_el);
    out
}

fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data, deflate) in entries {
        let local_offset = out.len() as u32;
        let mut crc = Crc::new();
        crc.update(data);
        let crc32 = crc.sum();
        let (method, payload) = if deflate {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data).unwrap();
            (8u16, enc.finish().unwrap())
        } else {
            (0u16, data.to_vec())
        };
        let comp_len = payload.len() as u32;
        let uncomp_len = data.len() as u32;
        let name_bytes = name.as_bytes();

        // Local file header
        out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&payload);

        // Central directory header
        cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        cd.extend_from_slice(&0x031eu16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&crc32.to_le_bytes());
        cd.extend_from_slice(&comp_len.to_le_bytes());
        cd.extend_from_slice(&uncomp_len.to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }
    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // EOCD
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn write_test_apk(path: &Path, package: &str, deflate: bool) {
    let xml = build_axml_manifest(package);
    let zip = build_zip(&[("AndroidManifest.xml", &xml, deflate)]);
    fs::write(path, zip).unwrap();
}

// ============================================================================
// Stateful Fake Android Host / ToolRunner for Deterministic End-to-End Tests
// ============================================================================

#[derive(Clone, Debug)]
struct FakeDevice {
    serial: String,
    avd: String,
    transport_id: Option<String>,
    adb_state: String,
    boot_completed: bool,
}

#[derive(Default)]
struct FakeAndroidState {
    has_adb: bool,
    has_emulator: bool,
    accel_ok: bool,
    avds: Vec<String>,
    devices: Vec<FakeDevice>,
    debuggable_pkgs: BTreeSet<String>,
    guest_data_dir: Option<PathBuf>,
    snapshots: BTreeSet<String>,
    name_reply: Option<(String, String)>,
    replace_during_name_query: bool,
    replace_after_force_stop: bool,
    avd_dir: Option<PathBuf>,
    recorded_cmds: Vec<Vec<String>>,
    /// Optional custom tar bytes to return from `exec-out run-as ... tar`
    override_capture_tar: Option<Vec<u8>>,
    /// Fail `adb install` with custom stderr/stdout
    fail_install_output: Option<String>,
    replace_apk_on_inventory: Option<PathBuf>,
    installed_apk: Option<Vec<u8>>,
    /// Corrupt sha256sum output for staging verification testing
    corrupt_sha256: bool,
    cancel_after_prefs_backup: Option<Arc<AtomicBool>>,
    /// Simulate failure on `mv` matching this target substring
    fail_mv_containing: Option<String>,
    /// When failing `mv`, still perform the guest filesystem move first (simulates ADB lost reply!)
    perform_mv_before_fail: bool,
    /// Simulate an ambiguous triad during rollback (plant all 3 paths simultaneously)
    plant_ambiguous_triad_for: Option<String>,
    /// Boot sequence: when `emulator -avd <name>` is invoked, attach this device
    attach_on_launch: Option<FakeDevice>,
    /// Count of `emu kill` invocations
    kill_calls: usize,
    fail_inventory: bool,
    timeout_boot_query: bool,
}

struct FakeAndroidRunner {
    state: Arc<Mutex<FakeAndroidState>>,
}

impl FakeAndroidRunner {
    fn new(state: FakeAndroidState) -> (Arc<Self>, Arc<Mutex<FakeAndroidState>>) {
        let shared = Arc::new(Mutex::new(state));
        (
            Arc::new(Self {
                state: Arc::clone(&shared),
            }),
            shared,
        )
    }
}

impl ToolRunner for FakeAndroidRunner {
    fn which(&self, name: &str) -> Option<PathBuf> {
        let s = self.state.lock().unwrap();
        match name {
            "adb" if s.has_adb => Some(PathBuf::from("/fake/sdk/platform-tools/adb")),
            "emulator" if s.has_emulator => Some(PathBuf::from("/fake/sdk/emulator/emulator")),
            _ => None,
        }
    }

    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput> {
        if simbox_world::cancellation::is_cancelled() {
            return Err(DriverError::new(
                DriverErrorCode::CommandFailed,
                "request cancelled before spawn",
            ));
        }
        let mut s = self.state.lock().unwrap();
        let prog = spec
            .program
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let mut full = vec![prog.clone()];
        full.extend(spec.args.clone());
        s.recorded_cmds.push(full);

        let mut normalized = spec.args.clone();
        if normalized.first().map(String::as_str) == Some("-t")
            && let Some(transport_id) = normalized.get(1)
        {
            let device = if normalized.get(2).map(String::as_str) == Some("emu") {
                // ADB's console client ignores -t and falls back to the sole emulator.
                match s.devices.as_slice() {
                    [device] => device,
                    [] => return err_out(1, "no emulator found"),
                    _ => return err_out(1, "more than one emulator"),
                }
            } else {
                let Some(device) = s
                    .devices
                    .iter()
                    .find(|device| device.transport_id.as_deref() == Some(transport_id))
                else {
                    return err_out(1, "transport not found");
                };
                device
            };
            normalized[0] = "-s".to_owned();
            normalized[1] = device.serial.clone();
        }
        let args: Vec<&str> = normalized.iter().map(String::as_str).collect();
        match prog.as_str() {
            "emulator" => match args.as_slice() {
                ["-accel-check"] => {
                    if s.accel_ok {
                        ok_out("accel:\n0\nKVM (version 12) is installed and usable.\naccel\n")
                    } else {
                        err_out(1, "accel:\n1\nKVM is required to run this AVD.\n")
                    }
                }
                ["-list-avds"] => ok_out(s.avds.join("\n") + "\n"),
                ["-avd", _, ..] => {
                    if let Some(dev) = s.attach_on_launch.take() {
                        s.devices.push(dev);
                    }
                    ok_out("")
                }
                _ => err_out(1, format!("unexpected emulator args: {args:?}")),
            },
            "adb" => match args.as_slice() {
                ["version"] => ok_out("Android Debug Bridge version 1.0.41\nVersion 35.0.2\n"),
                ["devices", "-l"] => {
                    if s.fail_inventory {
                        return err_out(1, "inventory unavailable");
                    }
                    if let Some(original) = s.replace_apk_on_inventory.take() {
                        let replacement = original.with_extension("replacement");
                        write_test_apk(&replacement, "com.example.other", true);
                        fs::rename(replacement, original).unwrap();
                    }
                    let mut out = String::from("List of devices attached\n");
                    for d in &s.devices {
                        if let Some(tid) = &d.transport_id {
                            out.push_str(&format!(
                                "{} {} product:sdk_gphone transport_id:{}\n",
                                d.serial, d.adb_state, tid
                            ));
                        } else {
                            out.push_str(&format!("{} {}\n", d.serial, d.adb_state));
                        }
                    }
                    ok_out(out)
                }
                ["-s", serial, "emu", "avd", "name"] => {
                    if let Some((target, reply)) = &s.name_reply
                        && target == serial
                    {
                        return ok_out(reply.clone());
                    }
                    let replace = s.replace_during_name_query;
                    if let Some(d) = s.devices.iter_mut().find(|d| d.serial == *serial) {
                        if d.adb_state == "device" {
                            if replace {
                                d.transport_id = Some("99".into());
                            }
                            ok_out(format!("{}\nOK\n", d.avd))
                        } else {
                            err_out(1, "error: device offline")
                        }
                    } else {
                        err_out(1, "error: device not found")
                    }
                }
                ["-s", serial, "shell", "getprop", "sys.boot_completed"] => {
                    if s.timeout_boot_query {
                        return Err(DriverError::new(
                            DriverErrorCode::Timeout,
                            "injected boot completion timeout",
                        ));
                    }
                    if let Some(d) = s.devices.iter().find(|d| d.serial == *serial) {
                        ok_out(if d.boot_completed { "1\n" } else { "0\n" })
                    } else {
                        err_out(1, "error: device not found")
                    }
                }
                ["-s", serial, "install", "-r", apk_path] => {
                    assert!(
                        !apk_path.starts_with('-'),
                        "install path must not start with dash"
                    );
                    s.installed_apk = Some(fs::read(apk_path).unwrap());
                    if let Some(fail) = &s.fail_install_output {
                        return ok_out(fail.clone());
                    }
                    if s.devices.iter().any(|d| d.serial == *serial) {
                        ok_out("Performing Streamed Install\nSuccess\n")
                    } else {
                        err_out(1, "error: device not found")
                    }
                }
                ["-s", serial, "shell", "am", "force-stop", _] => {
                    if s.replace_after_force_stop {
                        let dev = s
                            .devices
                            .iter_mut()
                            .find(|dev| dev.serial == *serial)
                            .unwrap();
                        dev.transport_id = Some("99".into());
                    }
                    ok_out("")
                }
                ["-s", _, "shell", "run-as", pkg, "id"] => {
                    if s.debuggable_pkgs.contains(*pkg) {
                        ok_out("uid=10123(u0_a123) gid=10123(u0_a123)\n")
                    } else {
                        err_out(1, format!("run-as: package not debuggable: {pkg}\n"))
                    }
                }
                [
                    "-s",
                    _,
                    "exec-out",
                    "run-as",
                    pkg,
                    "tar",
                    "-cf",
                    "-",
                    roots @ ..,
                ] => {
                    if !s.debuggable_pkgs.contains(*pkg) {
                        return err_out(1, format!("run-as: package not debuggable: {pkg}\n"));
                    }
                    if let Some(custom) = s.override_capture_tar.take() {
                        return ok_out(custom);
                    }
                    let root = s.guest_data_dir.as_ref().unwrap();
                    let bytes = tar_dir_to_bytes(root, roots);
                    ok_out(bytes)
                }
                ["-s", _, "shell", "run-as", pkg, "mkdir", "-m", "0700", dir] => {
                    if !s.debuggable_pkgs.contains(*pkg) {
                        return err_out(1, format!("run-as: package not debuggable: {pkg}\n"));
                    }
                    let root = s.guest_data_dir.as_ref().unwrap();
                    fs::create_dir_all(root.join(dir)).unwrap();
                    ok_out("")
                }
                [
                    "-s",
                    _,
                    "exec-in",
                    "run-as",
                    pkg,
                    "tar",
                    "-xf",
                    "-",
                    "-C",
                    stage,
                ] => {
                    if !s.debuggable_pkgs.contains(*pkg) {
                        return err_out(1, format!("run-as: package not debuggable: {pkg}\n"));
                    }
                    let root = s.guest_data_dir.as_ref().unwrap();
                    let stdin = spec.stdin.as_deref().unwrap_or_default();
                    assert!(stdin.len() <= spec.max_stdin_bytes);
                    extract_tar_into(stdin, &root.join(stage));
                    ok_out("")
                }
                [
                    "-s",
                    _,
                    "shell",
                    "run-as",
                    _,
                    "find",
                    stage,
                    "-type",
                    "f",
                    "-exec",
                    "sha256sum",
                    "{}",
                    "+",
                ] => {
                    let root = s.guest_data_dir.as_ref().unwrap();
                    let stage_root = root.join(stage);
                    let mut found = Vec::new();
                    let mut stack = vec![((*stage).to_owned(), stage_root)];
                    while let Some((rel, dir)) = stack.pop() {
                        if let Ok(rd) = fs::read_dir(&dir) {
                            for e in rd.flatten() {
                                let name = e.file_name().to_string_lossy().into_owned();
                                let next = format!("{rel}/{name}");
                                if e.file_type().unwrap().is_dir() {
                                    stack.push((next, e.path()));
                                } else if e.file_type().unwrap().is_file() {
                                    found.push(next);
                                }
                            }
                        }
                    }
                    let mut lines = Vec::new();
                    for p in &found {
                        let bytes = fs::read(root.join(p)).unwrap();
                        let digest = if s.corrupt_sha256 {
                            "0".repeat(64)
                        } else {
                            Sha256Digest::of(&bytes).to_string()
                        };
                        lines.push(format!("{digest}  {p}\n"));
                    }
                    ok_out(lines.concat())
                }
                ["-s", _, "shell", "run-as", _, "test", "-e", path] => {
                    let Some(root) = s.guest_data_dir.as_ref() else {
                        return err_out(1, "");
                    };
                    if root.join(path).exists() {
                        ok_out("")
                    } else {
                        err_out(1, "")
                    }
                }
                ["-s", _, "shell", "run-as", _, "mv", src, dst] => {
                    let root = s.guest_data_dir.as_ref().unwrap().clone();
                    let should_fail = s
                        .fail_mv_containing
                        .as_deref()
                        .is_some_and(|pat| src.contains(pat) || dst.contains(pat));
                    if should_fail {
                        if s.perform_mv_before_fail {
                            fs::rename(root.join(src), root.join(dst)).unwrap();
                        }
                        if let Some(amb) = s.plant_ambiguous_triad_for.take() {
                            // Create all 3 paths {live, backup, staging} simultaneously.
                            let _ = fs::create_dir_all(root.join(&amb));
                            let stage_prefix = src.split('/').next().unwrap_or("");
                            let bak_prefix = dst.split('/').next().unwrap_or("");
                            if stage_prefix.starts_with(".simbox-stage-") {
                                let _ = fs::create_dir_all(root.join(stage_prefix).join(&amb));
                            }
                            if bak_prefix.starts_with(".simbox-bak-") {
                                let _ = fs::create_dir_all(root.join(bak_prefix).join(&amb));
                            }
                        }
                        s.fail_mv_containing = None;
                        return err_out(1, "simulated adb mv transport timeout");
                    }
                    fs::rename(root.join(src), root.join(dst)).unwrap();
                    if *src == "shared_prefs"
                        && dst.starts_with(".simbox-bak-")
                        && let Some(flag) = s.cancel_after_prefs_backup.take()
                    {
                        flag.store(true, Ordering::Relaxed);
                    }
                    ok_out("")
                }
                ["-s", _, "shell", "run-as", _, "rm", "-rf", path] => {
                    let root = s.guest_data_dir.as_ref().unwrap();
                    let target = root.join(path);
                    if target.is_dir() {
                        fs::remove_dir_all(&target).unwrap();
                    } else if target.exists() {
                        fs::remove_file(&target).unwrap();
                    }
                    ok_out("")
                }
                ["-t", tid, "emu", "kill"] => {
                    s.kill_calls += 1;
                    s.devices
                        .retain(|d| d.transport_id.as_deref() != Some(*tid));
                    ok_out("OK\n")
                }
                ["-s", serial, "emu", "kill"] => {
                    s.kill_calls += 1;
                    s.devices.retain(|d| d.serial != *serial);
                    ok_out("OK\n")
                }
                _ => err_out(1, format!("unexpected adb args: {args:?}")),
            },
            _ => err_out(1, format!("unexpected program: {prog}")),
        }
    }
}

fn pixel_config(tmp: &Path) -> AndroidDriverConfig {
    let sdk = tmp.join("sdk");
    write_boot_files(&sdk.join(IMAGE_DIR));
    let avds = tmp.join("avds");
    fs::create_dir_all(avds.join("pixel9.avd")).unwrap();
    fs::write(
        avds.join("pixel9.avd/config.ini"),
        format!("abi.type=x86_64\nimage.sysdir.1={IMAGE_DIR}/\n"),
    )
    .unwrap();
    AndroidDriverConfig {
        sdk_roots: Some(vec![sdk]),
        avd_home_dirs: Some(vec![avds]),
        ..test_config(tmp)
    }
}

fn pixel_device(serial: &str) -> FakeDevice {
    FakeDevice {
        serial: serial.to_owned(),
        avd: "pixel9".into(),
        transport_id: Some("9".into()),
        adb_state: "device".into(),
        boot_completed: true,
    }
}

fn pixel_selector(serial: &str) -> DeviceSelector {
    DeviceSelector {
        name: seg("pixel9"),
        expected_identity: Some(DeviceIdentity::Android {
            avd_name: seg("pixel9"),
            serial: serial.to_owned(),
            transport_id: Some("9".into()),
        }),
    }
}

fn test_config(tmp: &Path) -> AndroidDriverConfig {
    AndroidDriverConfig {
        host_os: "linux".to_owned(),
        host_arch: "x86_64".to_owned(),
        sdk_roots: Some(vec![]),
        avd_home_dirs: Some(vec![]),
        simbox_home: Some(tmp.join("simbox-home")),
        kvm_override: Some(true),
        gpu_override: Some(None),
        console_auth_token_paths: Some(vec![]),
        remote_adb_override: Some(false),
        console_shutdown_enabled: false,
        launch_via_tool_runner: true,
        poll_interval: Duration::from_millis(1),
    }
}

// ============================================================================
// 1. Missing-tool fallback & host capability probing
// ============================================================================

#[test]
fn missing_tools_return_clean_tier0_refusal_without_panics() {
    let tmp = tempfile::tempdir().unwrap();
    let (runner, _) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: false,
        has_emulator: false,
        ..Default::default()
    });
    let driver = AndroidDriver::with_config(seg("local-android"), runner, test_config(tmp.path()));

    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Unsupported);
    assert!(!report.node.ready);
    assert!(report.node.supported_steps.is_empty());
    assert!(report.licensing_notice.is_none());
    assert_eq!(report.node.backend, BackendKind::Android);
    assert_eq!(report.node.provenance, HardwareProvenance::AndroidHost);

    // Every mutating / inventory method returns MissingTool cleanly.
    let sel = DeviceSelector {
        name: seg("pixel9"),
        expected_identity: None,
    };
    assert_eq!(
        driver.list_devices(deadline()).unwrap_err().code,
        DriverErrorCode::MissingTool
    );
    assert_eq!(
        driver
            .boot(&BootRequest {
                selector: sel.clone(),
                preset: None,
                quick_boot: true,
                gpu_mode: None,
                timeout: TIMEOUT,
            })
            .unwrap_err()
            .code,
        DriverErrorCode::MissingTool
    );
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    assert_eq!(
        driver
            .capture(
                &store,
                &CaptureRequest {
                    selector: sel.clone(),
                    bundle_id: BUNDLE.to_owned(),
                    epoch_ms: 1000,
                    device_snapshot_tag: None,
                    quiesce_timeout: TIMEOUT,
                    timeout: TIMEOUT,
                }
            )
            .unwrap_err()
            .code,
        DriverErrorCode::MissingTool
    );
    assert_eq!(
        driver
            .teardown(&TeardownRequest {
                selector: sel.clone(),
                mode: TeardownMode::Stop,
                require_confirmed_identity: false,
                timeout: TIMEOUT,
            })
            .unwrap_err()
            .code,
        DriverErrorCode::MissingTool
    );
    assert_eq!(
        driver
            .observe_lease_state(&sel, &seg("slot1"), MonotonicGen::ZERO, deadline())
            .unwrap_err()
            .code,
        DriverErrorCode::MissingTool
    );
}

#[test]
fn unsupported_host_spawns_zero_subprocesses_and_degraded_no_kvm_uses_swiftshader() {
    let tmp = tempfile::tempdir().unwrap();
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        ..Default::default()
    });
    let mut cfg = test_config(tmp.path());
    cfg.host_os = "windows".to_owned();
    let unsupported = AndroidDriver::with_config(seg("win-android"), runner, cfg);
    let r = unsupported.probe(deadline());
    assert_eq!(r.readiness, DriverReadiness::Unsupported);
    assert!(!r.node.ready);
    assert!(
        state.lock().unwrap().recorded_cmds.is_empty(),
        "unsupported host must spawn zero subprocesses"
    );

    // Linux without KVM -> Degraded, ready = false, swiftshader warning present.
    let (runner2, _) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: false,
        avds: vec!["pixel9".to_owned()],
        ..Default::default()
    });
    let mut cfg2 = test_config(tmp.path());
    cfg2.kvm_override = Some(false);
    cfg2.gpu_override = Some(None);
    let degraded = AndroidDriver::with_config(seg("no-kvm"), runner2, cfg2);
    let r2 = degraded.probe(deadline());
    assert_eq!(r2.readiness, DriverReadiness::Degraded);
    assert!(!r2.node.ready);
    assert!(!r2.gpu_available);
    assert!(!r2.kvm_available);
    assert!(
        r2.warnings
            .iter()
            .any(|w| w.contains("cpu-only") && w.contains("swiftshader"))
    );
}

// ============================================================================
// 2. Provenance, capability probe, ABI filtering & Apple-step refusal
// ============================================================================

#[test]
fn probe_reports_android_capabilities_filters_abis_and_refuses_apple_steps() {
    let tmp = tempfile::tempdir().unwrap();
    let sdk = tmp.path().join("sdk");
    write_boot_files(&sdk.join(IMAGE_DIR));
    write_boot_files(&sdk.join("system-images/android-35/google_apis/arm64-v8a"));

    let avd_home = tmp.path().join("avds");
    fs::create_dir_all(avd_home.join("pixel_x64.avd")).unwrap();
    fs::write(
        avd_home.join("pixel_x64.avd/config.ini"),
        format!("abi.type=x86_64\nimage.sysdir.1={IMAGE_DIR}/\n"),
    )
    .unwrap();
    fs::create_dir_all(avd_home.join("pixel_arm.avd")).unwrap();
    fs::write(
        avd_home.join("pixel_arm.avd/config.ini"),
        "abi.type=arm64-v8a\nimage.sysdir.1=system-images/android-35/google_apis/arm64-v8a/\n",
    )
    .unwrap();

    let (runner, _) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        avds: vec!["pixel_x64".to_owned(), "pixel_arm".to_owned()],
        ..Default::default()
    });
    let mut cfg = test_config(tmp.path());
    cfg.sdk_roots = Some(vec![sdk]);
    cfg.avd_home_dirs = Some(vec![avd_home]);
    let driver = AndroidDriver::with_config(seg("local-android"), runner, cfg);

    let report = driver.probe(deadline());
    assert_eq!(report.readiness, DriverReadiness::Ready);
    assert!(report.node.ready);
    assert!(report.provenance_verified);
    assert!(report.licensing_notice.is_none());
    assert_eq!(report.node.provenance, HardwareProvenance::AndroidHost);
    assert_eq!(
        report.node.supported_steps,
        vec![Preflight, Boot, DevRun, Verify, Sweep]
    );
    assert!(
        report
            .supported_runtimes
            .iter()
            .any(|r| r == "system-images;android-35;google_apis;x86_64")
    );
    assert!(
        !report
            .supported_runtimes
            .iter()
            .any(|r| r.contains("arm64-v8a") || r == "avd:pixel_arm"),
        "incompatible arm64-v8a image/AVD must be excluded on x86_64 host"
    );
    assert!(
        report
            .supported_runtimes
            .iter()
            .any(|r| r == "avd:pixel_x64")
    );

    // Route through DriverRegistry: Android steps succeed; Apple steps fail closed!
    let registry = DriverRegistry::from_drivers(vec![Box::new(driver)]).unwrap();
    for ok_step in [Preflight, Boot, DevRun, Verify, Sweep] {
        let (selected, _) = registry
            .route(ok_step, &PolicyConfig::default(), deadline())
            .unwrap();
        assert_eq!(selected.backend(), BackendKind::Android);
    }
    for apple_step in [Sign, Archive, Release, KmpLink, XcodeAsset] {
        let err = registry
            .route(apple_step, &PolicyConfig::default(), deadline())
            .err()
            .unwrap();
        assert_eq!(err.code, DriverErrorCode::MissingCapability);
    }
    // Policy tightening requiring Apple hardware for Boot -> ProvenanceRefused!
    let strict_policy = PolicyConfig {
        require_apple_hardware_for: vec![Boot],
        deny: vec![],
    };
    let err = registry
        .route(Boot, &strict_policy, deadline())
        .err()
        .unwrap();
    assert_eq!(err.code, DriverErrorCode::ProvenanceRefused);
}

#[test]
fn probe_offers_only_verify_when_a_running_emulator_is_all_there_is() {
    let tmp = tempfile::tempdir().unwrap();
    for has_emulator in [true, false] {
        let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
            has_adb: true,
            has_emulator,
            devices: vec![FakeDevice {
                serial: "emulator-5554".into(),
                avd: "pixel".into(),
                transport_id: Some("1".into()),
                adb_state: "device".into(),
                boot_completed: true,
            }],
            ..Default::default()
        });
        let driver =
            AndroidDriver::with_config(seg("local-android"), runner, test_config(tmp.path()));
        let report = driver.probe(deadline());
        assert_eq!(report.readiness, DriverReadiness::Degraded);
        assert!(report.node.ready);
        assert_eq!(report.node.supported_steps, vec![Verify]);

        // Neither one that does not answer nor a broken adb can be used, and the report says which.
        let refused = |reason: &str| {
            let report = driver.probe(deadline());
            assert_eq!(report.readiness, DriverReadiness::Degraded);
            assert!(!report.node.ready, "{report:?}");
            assert!(report.node.supported_steps.is_empty());
            assert!(
                report.warnings.iter().any(|w| w.contains(reason)),
                "{report:?}"
            );
        };
        state.lock().unwrap().devices[0].adb_state = "offline".into();
        refused("starting or not responding");
        driver.check_tools(deadline()).unwrap();
        state.lock().unwrap().fail_inventory = true;
        refused("adb devices -l failed");
        assert_eq!(driver.check_tools(deadline()).is_err(), !has_emulator);
        state.lock().unwrap().fail_inventory = false;

        // A phone on a cable is not an emulator.
        state.lock().unwrap().devices[0].serial = "R5CT000000".into();
        let report = driver.probe(deadline());
        assert!(!report.node.ready, "{report:?}");
        assert!(report.node.supported_steps.is_empty());
    }
}

// ============================================================================
// 3. Boot, APK verification/install, capture -> WorldStore -> restore round trip
// ============================================================================

#[test]
fn boot_cold_and_already_running_and_apk_install_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        avds: vec!["pixel9".to_owned()],
        // Pre-existing unrelated emulator must be ignored by fresh boot!
        devices: vec![FakeDevice {
            serial: "emulator-5554".to_owned(),
            avd: "other-avd".to_owned(),
            transport_id: Some("1".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }],
        attach_on_launch: Some(FakeDevice {
            serial: "emulator-5556".to_owned(),
            avd: "pixel9".to_owned(),
            transport_id: Some("7".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }),
        ..Default::default()
    });
    let driver = AndroidDriver::with_config(seg("local-android"), runner, pixel_config(tmp.path()));

    // Invalid GPU mode rejected before spawning.
    let bad_gpu = driver
        .boot(&BootRequest {
            selector: DeviceSelector {
                name: seg("pixel9"),
                expected_identity: None,
            },
            preset: None,
            quick_boot: false,
            gpu_mode: Some("--evil".to_owned()),
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(bad_gpu.code, DriverErrorCode::InvalidInput);

    // Cold boot (quick_boot = false -> passes -no-snapshot-load and -gpu swiftshader_indirect).
    let outcome = driver
        .boot(&BootRequest {
            selector: DeviceSelector {
                name: seg("pixel9"),
                expected_identity: None,
            },
            preset: None,
            quick_boot: false,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(outcome.transition, LifecycleTransition::Booted);
    assert!(outcome.ownership_confirmed);
    assert_eq!(
        outcome.identity,
        DeviceIdentity::Android {
            avd_name: seg("pixel9"),
            serial: "emulator-5556".to_owned(),
            transport_id: Some("7".to_owned()),
        }
    );
    {
        let cmds = &state.lock().unwrap().recorded_cmds;
        assert!(cmds.iter().any(|c| {
            c.first().map(String::as_str) == Some("emulator")
                && c.contains(&"-no-snapshot-load".to_owned())
                && c.contains(&"swiftshader_indirect".to_owned())
        }));
    }

    // Second boot sees already-running emulator -> AlreadyRunning with ownership_confirmed = false!
    let second = driver
        .boot(&BootRequest {
            selector: DeviceSelector {
                name: seg("pixel9"),
                expected_identity: Some(outcome.identity.clone()),
            },
            preset: None,
            quick_boot: true,
            gpu_mode: None,
            timeout: TIMEOUT,
        })
        .unwrap();
    assert_eq!(second.transition, LifecycleTransition::AlreadyRunning);
    assert!(!second.ownership_confirmed);

    // APK verification: valid deflated APK succeeds; mismatched package / symlink / zip bomb fail closed!
    let apk_path = tmp.path().join("app-debug.apk");
    write_test_apk(&apk_path, BUNDLE, true);
    let sel = DeviceSelector {
        name: seg("pixel9"),
        expected_identity: Some(outcome.identity.clone()),
    };
    let installed_id = driver
        .install_app(&sel, &apk_path, Some(BUNDLE), TIMEOUT)
        .unwrap();
    assert_eq!(installed_id, outcome.identity);
    assert!(state.lock().unwrap().recorded_cmds.iter().any(|cmd| {
        cmd.starts_with(&[
            "adb".to_owned(),
            "-t".to_owned(),
            "7".to_owned(),
            "install".to_owned(),
        ])
    }));

    // Mismatched expected_bundle_id refused before invoking adb install.
    let mismatch = driver
        .install_app(&sel, &apk_path, Some("com.example.other"), TIMEOUT)
        .unwrap_err();
    assert_eq!(mismatch.code, DriverErrorCode::InvalidArtifact);

    // Symlinked APK refused.
    let link_apk = tmp.path().join("link.apk");
    symlink(&apk_path, &link_apk).unwrap();
    assert_eq!(
        driver
            .install_app(&sel, &link_apk, Some(BUNDLE), TIMEOUT)
            .unwrap_err()
            .code,
        DriverErrorCode::InvalidArtifact
    );

    // Zip-bomb ratio (>200x) refused before inflating.
    let bomb_xml = vec![0u8; 100 * 1024];
    let bomb_zip = build_zip(&[("AndroidManifest.xml", &bomb_xml, true)]);
    let bomb_path = tmp.path().join("bomb.apk");
    fs::write(&bomb_path, bomb_zip).unwrap();
    assert_eq!(
        driver
            .install_app(&sel, &bomb_path, None, TIMEOUT)
            .unwrap_err()
            .code,
        DriverErrorCode::InvalidArtifact
    );

    // Failure [INSTALL_FAILED_*] in adb output -> CommandFailed.
    state.lock().unwrap().fail_install_output =
        Some("Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]".to_owned());
    assert_eq!(
        driver
            .install_app(&sel, &apk_path, Some(BUNDLE), TIMEOUT)
            .unwrap_err()
            .code,
        DriverErrorCode::CommandFailed
    );
}

#[test]
fn mode_a_capture_to_worldstore_and_restore_roundtrip_is_byte_exact() {
    let tmp = tempfile::tempdir().unwrap();
    let guest_root = tmp.path().join("guest_app_data");
    fs::create_dir_all(guest_root.join("databases")).unwrap();
    fs::create_dir_all(guest_root.join("shared_prefs")).unwrap();
    fs::create_dir_all(guest_root.join("files/nested")).unwrap();

    let orig_db = b"SQLite format 3\0original-db-bytes";
    let orig_prefs = b"<map><string name=\"token\">v1</string></map>";
    let orig_spaced = b"escaped filename payload";
    fs::write(guest_root.join("databases/app.db"), orig_db).unwrap();
    fs::write(guest_root.join("databases/keychain.db"), b"secret-keychain").unwrap();
    fs::write(guest_root.join("shared_prefs/prefs.xml"), orig_prefs).unwrap();
    fs::write(guest_root.join("files/nested/my note.txt"), orig_spaced).unwrap();

    let id = DeviceIdentity::Android {
        avd_name: seg("pixel9"),
        serial: "emulator-5554".to_owned(),
        transport_id: Some("3".to_owned()),
    };
    let (runner, _state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        devices: vec![FakeDevice {
            serial: "emulator-5554".to_owned(),
            avd: "pixel9".to_owned(),
            transport_id: Some("3".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }],
        debuggable_pkgs: BTreeSet::from([BUNDLE.to_owned()]),
        guest_data_dir: Some(guest_root.clone()),
        ..Default::default()
    });
    let driver = AndroidDriver::with_config(seg("local-android"), runner, test_config(tmp.path()));
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    let sel = DeviceSelector {
        name: seg("pixel9"),
        expected_identity: Some(id.clone()),
    };

    // Capture into WorldStore.
    let cap = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE.to_owned(),
                epoch_ms: 1_700_000_000_000,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(cap.consistency, ConsistencyBoundary::QuiescentAppContainer);
    assert_eq!(cap.identity, id);
    assert_eq!(cap.files_captured, 3);
    assert_eq!(cap.excluded_paths, vec!["databases/keychain.db".to_owned()]);
    assert!(cap.copy_stats.reflink_files + cap.copy_stats.copy_files >= 3);

    // Mutate guest state and plant stale WAL + extra file.
    fs::write(guest_root.join("databases/app.db"), b"MUTATED").unwrap();
    fs::write(guest_root.join("databases/app.db-wal"), b"STALE-WAL").unwrap();
    fs::write(guest_root.join("files/extra.tmp"), b"EXTRA").unwrap();
    fs::remove_file(guest_root.join("files/nested/my note.txt")).unwrap();

    // Restore from WorldStore snapshot digest.
    let res = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: sel,
                bundle_id: BUNDLE.to_owned(),
                snapshot_digest: cap.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(res.identity, id);
    assert_eq!(res.files_restored, 3);

    // Byte-exact verification + stale WAL/extra files cleared + staging/bak cleaned up.
    assert_eq!(
        fs::read(guest_root.join("databases/app.db")).unwrap(),
        orig_db
    );
    assert_eq!(
        fs::read(guest_root.join("shared_prefs/prefs.xml")).unwrap(),
        orig_prefs
    );
    assert_eq!(
        fs::read(guest_root.join("files/nested/my note.txt")).unwrap(),
        orig_spaced
    );
    assert!(!guest_root.join("databases/app.db-wal").exists());
    assert!(!guest_root.join("files/extra.tmp").exists());
    assert!(!guest_root.join("databases/keychain.db").exists());
    let leftovers: Vec<_> = fs::read_dir(&guest_root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".simbox-"))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp dirs: {leftovers:?}");
}

#[test]
fn mode_a_capture_skips_missing_enrolled_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let guest_root = tmp.path().join("guest_app_data");
    fs::create_dir_all(guest_root.join("shared_prefs")).unwrap();
    fs::create_dir_all(guest_root.join("files")).unwrap();
    fs::write(guest_root.join("shared_prefs/prefs.xml"), b"prefs").unwrap();

    let (runner, _state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        devices: vec![FakeDevice {
            serial: "emulator-5554".to_owned(),
            avd: "pixel9".to_owned(),
            transport_id: Some("31".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }],
        debuggable_pkgs: BTreeSet::from([BUNDLE.to_owned()]),
        guest_data_dir: Some(guest_root),
        ..Default::default()
    });
    let driver = AndroidDriver::with_config(seg("local-android"), runner, test_config(tmp.path()));
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    let cap = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: DeviceSelector {
                    name: seg("pixel9"),
                    expected_identity: Some(DeviceIdentity::Android {
                        avd_name: seg("pixel9"),
                        serial: "emulator-5554".to_owned(),
                        transport_id: Some("31".to_owned()),
                    }),
                },
                bundle_id: BUNDLE.to_owned(),
                epoch_ms: 1_700_000_000_001,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();
    assert_eq!(cap.consistency, ConsistencyBoundary::QuiescentAppContainer);
    assert_eq!(cap.files_captured, 1);
}

#[test]
fn mode_a_restore_reconciled_rollback_and_ambiguous_triad_preservation() {
    let tmp = tempfile::tempdir().unwrap();
    let guest_root = tmp.path().join("guest_rollback");
    fs::create_dir_all(guest_root.join("databases")).unwrap();
    fs::create_dir_all(guest_root.join("shared_prefs")).unwrap();
    fs::create_dir_all(guest_root.join("files")).unwrap();
    fs::write(guest_root.join("databases/a.db"), b"snap-db").unwrap();
    fs::write(guest_root.join("shared_prefs/p.xml"), b"snap-prefs").unwrap();
    fs::write(guest_root.join("files/f.txt"), b"snap-file").unwrap();

    let id = DeviceIdentity::Android {
        avd_name: seg("pixel9"),
        serial: "emulator-5554".to_owned(),
        transport_id: Some("4".to_owned()),
    };
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        devices: vec![FakeDevice {
            serial: "emulator-5554".to_owned(),
            avd: "pixel9".to_owned(),
            transport_id: Some("4".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }],
        debuggable_pkgs: BTreeSet::from([BUNDLE.to_owned()]),
        guest_data_dir: Some(guest_root.clone()),
        ..Default::default()
    });
    let driver = AndroidDriver::with_config(seg("local-android"), runner, test_config(tmp.path()));
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    let sel = DeviceSelector {
        name: seg("pixel9"),
        expected_identity: Some(id),
    };

    let cap = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE.to_owned(),
                epoch_ms: 100,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap();

    // Replace live guest content with "pre-restore" bytes.
    fs::write(guest_root.join("databases/a.db"), b"live-db-v2").unwrap();
    fs::write(guest_root.join("shared_prefs/p.xml"), b"live-prefs-v2").unwrap();
    fs::write(guest_root.join("files/f.txt"), b"live-file-v2").unwrap();

    // Case 1: Staging sha256sum mismatch aborts BEFORE touching live roots.
    state.lock().unwrap().corrupt_sha256 = true;
    let err_sha = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE.to_owned(),
                snapshot_digest: cap.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err_sha.code, DriverErrorCode::ContainerViolation);
    assert_eq!(
        fs::read(guest_root.join("databases/a.db")).unwrap(),
        b"live-db-v2"
    );
    state.lock().unwrap().corrupt_sha256 = false;

    // Case 2: Lost reply AFTER guest moved `shared_prefs` -> `.simbox-bak/shared_prefs`
    // (databases already swapped to staged!). Reconciled rollback restores BOTH!
    {
        let mut s = state.lock().unwrap();
        s.fail_mv_containing = Some("shared_prefs".to_owned());
        s.perform_mv_before_fail = true;
    }
    let err_mv = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: sel.clone(),
                bundle_id: BUNDLE.to_owned(),
                snapshot_digest: cap.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err_mv.code, DriverErrorCode::CommandFailed);
    assert!(!err_mv.ownership_unconfirmed);
    assert_eq!(
        fs::read(guest_root.join("databases/a.db")).unwrap(),
        b"live-db-v2"
    );
    assert_eq!(
        fs::read(guest_root.join("shared_prefs/p.xml")).unwrap(),
        b"live-prefs-v2"
    );

    // Cancellation between backup and replacement must allow rollback of both
    // the missing shared_prefs and the previously replaced databases root.
    let flag = Arc::new(AtomicBool::new(false));
    state.lock().unwrap().cancel_after_prefs_backup = Some(flag.clone());
    let err = simbox_world::cancellation::with_cancellation(flag, || {
        let err = driver
            .restore(
                &store,
                &RestoreRequest {
                    selector: sel.clone(),
                    bundle_id: BUNDLE.to_owned(),
                    snapshot_digest: cap.snapshot_digest,
                    strict_permissions: false,
                    quiesce_timeout: TIMEOUT,
                    timeout: TIMEOUT,
                },
            )
            .unwrap_err();
        assert!(simbox_world::cancellation::is_cancelled());
        err
    });
    assert_eq!(err.code, DriverErrorCode::CommandFailed);
    assert!(err.message.contains("cancelled before spawn"));
    assert!(!err.requires_reconciliation());
    assert_eq!(
        fs::read(guest_root.join("databases/a.db")).unwrap(),
        b"live-db-v2"
    );
    assert_eq!(
        fs::read(guest_root.join("shared_prefs/p.xml")).unwrap(),
        b"live-prefs-v2"
    );
    assert_eq!(
        fs::read(guest_root.join("files/f.txt")).unwrap(),
        b"live-file-v2"
    );
    assert!(!fs::read_dir(&guest_root).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".simbox-")
    }));

    // Case 3: Ambiguous triad (all 3 paths exist simultaneously) -> fail closed with
    // UnconfirmedEffect + ownership_unconfirmed = true AND preserve backup/staging dirs!
    {
        let mut s = state.lock().unwrap();
        s.fail_mv_containing = Some("shared_prefs".to_owned());
        s.perform_mv_before_fail = true;
        s.plant_ambiguous_triad_for = Some("shared_prefs".to_owned());
    }
    let err_amb = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: sel,
                bundle_id: BUNDLE.to_owned(),
                snapshot_digest: cap.snapshot_digest,
                strict_permissions: false,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err_amb.code, DriverErrorCode::UnconfirmedEffect);
    assert!(err_amb.ownership_unconfirmed);
    let preserved: Vec<_> = fs::read_dir(&guest_root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".simbox-bak-") || n.starts_with(".simbox-stage-"))
        .collect();
    assert_eq!(
        preserved.len(),
        2,
        "ambiguous triad must preserve both .simbox-bak-* and .simbox-stage-*"
    );
}

// AOSP Saver populates the reserved directory in place.
fn install_prepared_payload(avd: &Path, snap: &Path) {
    let pending = avd.join("pending");
    assert!(snap.is_dir());
    for entry in fs::read_dir(&pending).unwrap() {
        let entry = entry.unwrap();
        fs::rename(entry.path(), snap.join(entry.file_name())).unwrap();
    }
    fs::remove_dir(pending).unwrap();
}

fn capture_console(
    listener: &TcpListener,
    state: &Arc<Mutex<FakeAndroidState>>,
    tag: &str,
) -> thread::JoinHandle<()> {
    let listener = listener.try_clone().unwrap();
    let state = state.clone();
    let tag = tag.to_owned();
    thread::spawn(move || {
        let (mut stream, mut commands) = accept_console(&listener);
        stream.write_all(b"OK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd name");
        stream.write_all(b"pixel9\nOK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd snapshot list");
        let existing = state.lock().unwrap().snapshots.clone();
        for name in &existing {
            writeln!(stream, "-- {name} 10M 2026-12-20 12:00:00 00:01:00.000").unwrap();
        }
        stream.write_all(b"OK\n").unwrap();
        if existing.contains(&tag) {
            assert!(commands.next().is_none());
            return;
        }
        assert_eq!(
            commands.next().unwrap().unwrap(),
            format!("avd snapshot save {tag}")
        );
        let avd = {
            let mut s = state.lock().unwrap();
            assert!(s.snapshots.insert(tag.clone()));
            s.avd_dir.clone().unwrap()
        };
        let snap = avd.join("snapshots").join(&tag);
        if avd.join("pending").exists() {
            install_prepared_payload(&avd, &snap);
        } else {
            fs::create_dir_all(&snap).unwrap();
            let sdk = avd.ancestors().nth(2).unwrap().join("sdk").join(IMAGE_DIR);
            let disk = snap.join("userdata-qemu.img");
            fs::write(&disk, b"raw-disk-v1").unwrap();
            fs::write(snap.join("snapshot.pb"), snapshot_metadata(&sdk, &disk)).unwrap();
            fs::write(snap.join("ram.bin"), b"ram-payload-bytes-v1").unwrap();
        }
        stream.write_all(b"OK\n").unwrap();
        for command in ["avd stop", "avd start"] {
            assert_eq!(commands.next().unwrap().unwrap(), command);
            stream.write_all(b"OK\n").unwrap();
        }
        if let Some(line) = commands.next() {
            assert_eq!(line.unwrap(), format!("avd snapshot delete {tag}"));
            assert!(state.lock().unwrap().snapshots.remove(&tag));
            // Leave files behind to exercise the driver's local fallback.
            stream.write_all(b"OK\n").unwrap();
            assert!(commands.next().is_none());
        }
    })
}

fn pin_capture(
    driver: &AndroidDriver,
    store: &WorldStore,
    state: &Arc<Mutex<FakeAndroidState>>,
    listener: &TcpListener,
    tag: &str,
) -> DriverResult<CaptureOutcome> {
    let mut req = capture_request(Some(tag));
    req.selector = pixel_selector(&format!(
        "emulator-{}",
        listener.local_addr().unwrap().port()
    ));
    // Prebuilt payloads must appear at save time, never before preflight.
    let avd = state.lock().unwrap().avd_dir.clone().unwrap();
    let payload = avd.join("snapshots").join(tag);
    if payload.exists() && !state.lock().unwrap().snapshots.contains(tag) {
        fs::rename(payload, avd.join("pending")).unwrap();
    }
    let server = capture_console(listener, state, tag);
    let result = driver.capture(store, &req);
    server.join().unwrap();
    result
}

fn assert_invalid_checkpoint(
    driver: &AndroidDriver,
    store: &WorldStore,
    listener: &TcpListener,
    req: &RestoreRequest,
) {
    let server = pin_console(listener);
    let error = driver.restore(store, req).unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code, DriverErrorCode::InvalidArtifact);
    assert!(!error.requires_reconciliation());
}

#[test]
fn mode_b_quick_boot_payload_pin_detects_tampered_ram_and_refuses_tag_reuse() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, selector) = bind_pixel(&state);
    let avd_dir = tmp.path().join("avds/pixel9.avd");
    let cap = pin_capture(&driver, &store, &state, &listener, "qb1").unwrap();
    assert_eq!(
        cap.consistency,
        ConsistencyBoundary::QuiescentDeviceSnapshot
    );
    let snap_meta = &cap.snapshot.as_ref().unwrap().manifest.metadata;
    assert_eq!(
        snap_meta
            .get("simbox.driver.android.qb_tag")
            .map(String::as_str),
        Some("qb1")
    );
    assert!(snap_meta.contains_key("simbox.driver.android.qb_image_sha256"));
    assert!(snap_meta.contains_key("simbox.driver.android.qb_payload_sha256"));

    let mut reuse = capture_request(Some("qb1"));
    reuse.selector = selector.clone();
    let server = capture_console(&listener, &state, "qb1");
    let reuse_err = driver.capture(&store, &reuse).unwrap_err();
    server.join().unwrap();
    assert_eq!(reuse_err.code, DriverErrorCode::InvalidInput);

    let mut restore = restore_request(cap.snapshot_digest);
    restore.selector = selector;
    let server = quick_boot_console(listener.try_clone().unwrap(), "qb1", || "pixel9");
    driver.restore(&store, &restore).unwrap();
    server.join().unwrap();

    // Tamper only ram.bin while leaving snapshot.pb unchanged.
    fs::write(avd_dir.join("snapshots/qb1/ram.bin"), b"tampered-ram-bytes").unwrap();
    assert_invalid_checkpoint(&driver, &store, &listener, &restore);

    let snap_only_pb = avd_dir.join("snapshots/qb_no_ram");
    fs::create_dir_all(&snap_only_pb).unwrap();
    fs::write(snap_only_pb.join("snapshot.pb"), b"pb-only").unwrap();
    let no_ram_err = pin_capture(&driver, &store, &state, &listener, "qb_no_ram").unwrap_err();
    assert_eq!(no_ram_err.code, DriverErrorCode::CapabilityUnsupported);
    assert!(!no_ram_err.requires_reconciliation());
    assert!(!snap_only_pb.exists());
    assert!(!state.lock().unwrap().snapshots.contains("qb_no_ram"));

    let snap_sym = avd_dir.join("snapshots/qb_symlink");
    fs::create_dir_all(&snap_sym).unwrap();
    fs::write(snap_sym.join("snapshot.pb"), b"pb").unwrap();
    fs::write(snap_sym.join("ram.bin"), b"ram").unwrap();
    symlink(avd_dir.join("config.ini"), snap_sym.join("evil_link")).unwrap();
    let sym_err = pin_capture(&driver, &store, &state, &listener, "qb_symlink").unwrap_err();
    assert_eq!(sym_err.code, DriverErrorCode::ContainerViolation);
    assert!(!sym_err.requires_reconciliation());
    assert!(!snap_sym.exists());
    assert!(avd_dir.join("config.ini").is_file());
    assert!(avd_dir.join("snapshots/qb1/ram.bin").is_file());
}

// On Linux, a concurrent fork can inherit a script writer until exec,
// causing ETXTBSY when the other test tries to execute that script.
static FAKE_TOOL_EXEC: Mutex<()> = Mutex::new(());

#[test]
fn quick_boot_fake_adb_hashes_only_between_authenticated_stop_and_start() {
    let _exec = FAKE_TOOL_EXEC.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let mut config = pixel_config(&root);
    let token = root.join(".emulator_console_auth_token");
    fs::write(&token, "test-token\n").unwrap();
    config.console_auth_token_paths = Some(vec![token]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let serial = format!("emulator-{}", listener.local_addr().unwrap().port());
    let adb = root.join("sdk/platform-tools/adb");
    fs::create_dir_all(adb.parent().unwrap()).unwrap();
    fs::write(
        &adb,
        format!(
            r#"#!/bin/sh
case "$*" in
    "devices -l") echo "{serial} device transport_id:9" ;;
    "-s {serial} emu avd name") echo pixel9 ;;
    "-t 9 shell am force-stop {BUNDLE}") : > "$0.stopped" ;;
    "-t 9 shell getprop sys.boot_completed") echo 1 ;;
    *) exit 1 ;;
esac
"#
        ),
    )
    .unwrap();
    fs::set_permissions(&adb, fs::Permissions::from_mode(0o700)).unwrap();
    let driver = AndroidDriver::with_config(
        seg("local-android"),
        Arc::new(simbox_world::drivers::DefaultToolRunner),
        config,
    );
    let store = WorldStore::open(root.join("store")).unwrap();
    let avd = paired_layout(&root);
    fs::rename(avd.join("snapshots/paired"), avd.join("pending")).unwrap();
    let overlay = avd.join("userdata-qemu.img.qcow2");
    let saved = fs::read(&overlay).unwrap();
    // Leave a regular but unreadable-as-QCOW2 overlay whenever the VM runs.
    fs::write(&overlay, b"running").unwrap();
    let server = thread::spawn(move || {
        for restore in [false, true] {
            let (mut stream, mut commands) = accept_console(&listener);
            stream
                .write_all(b"Android Console: Authentication required\nOK\n")
                .unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "auth test-token");
            stream.write_all(b"OK: authenticated\r\nOK\r\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd name");
            stream.write_all(b"pixel9\r\nOK: name\r\nOK\r\n").unwrap();
            if !restore {
                assert_eq!(commands.next().unwrap().unwrap(), "avd snapshot list");
                assert!(!adb.with_extension("stopped").exists());
                stream.write_all(b"OK\n").unwrap();
                assert_eq!(
                    commands.next().unwrap().unwrap(),
                    "avd snapshot save paired"
                );
                assert!(adb.with_extension("stopped").exists());
                install_prepared_payload(&avd, &avd.join("snapshots/paired"));
                stream.write_all(b"OK: saved\r\nOK\r\n").unwrap();
            }
            assert_eq!(commands.next().unwrap().unwrap(), "avd stop");
            fs::write(&overlay, &saved).unwrap();
            stream.write_all(b"OK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd start");
            fs::write(&overlay, b"running").unwrap();
            stream.write_all(b"OK\n").unwrap();
            if restore {
                assert_eq!(
                    commands.next().unwrap().unwrap(),
                    "avd snapshot load paired"
                );
                stream.write_all(b"OK: loaded\r\nOK\r\n").unwrap();
                for _ in 0..2 {
                    assert_eq!(commands.next().unwrap().unwrap(), "avd name");
                    stream.write_all(b"pixel9\r\nOK: name\r\nOK\r\n").unwrap();
                }
            }
            assert!(commands.next().is_none());
        }
    });
    let mut capture = capture_request(Some("paired"));
    capture.selector = pixel_selector(&serial);
    let cap = driver.capture(&store, &capture).unwrap();
    let mut restore = restore_request(cap.snapshot_digest);
    restore.selector = capture.selector;
    let outcome = driver.restore(&store, &restore).unwrap();
    server.join().unwrap();
    assert_eq!(outcome.identity, cap.identity);
}

#[test]
fn quick_boot_rejects_numeric_snapshot_ids_before_console_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, selector) = bind_pixel(&state);
    let mut request = capture_request(Some("1"));
    request.selector = selector;
    let error = driver.capture(&store, &request).unwrap_err();
    assert_eq!(error.code, DriverErrorCode::InvalidInput);
    assert!(error.hint.unwrap().contains("QEMU"));
    assert!(!error.ownership_unconfirmed);
    assert_no_console_connection(listener);
    assert!(
        !state
            .lock()
            .unwrap()
            .recorded_cmds
            .iter()
            .flatten()
            .any(|arg| matches!(arg.as_str(), "snapshot" | "force-stop"))
    );
}

#[test]
fn inventory_rejects_transport_replacement_during_serial_name_query() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, _) = fixture(tmp.path());
    state.lock().unwrap().replace_during_name_query = true;
    let error = driver.list_devices(deadline()).unwrap_err();
    assert_eq!(error.code, DriverErrorCode::IdentityMismatch);
    assert!(!error.requires_reconciliation());
}

#[test]
fn quick_boot_rechecks_target_after_force_stop_before_console_save() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, selector) = bind_pixel(&state);
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    {
        let mut adb = state.lock().unwrap();
        adb.devices.push(FakeDevice {
            avd: "other".into(),
            transport_id: Some("10".into()),
            ..pixel_device(&format!("emulator-{}", other.local_addr().unwrap().port()))
        });
        adb.replace_after_force_stop = true;
    }
    let mut request = capture_request(Some("drift"));
    request.selector = selector;
    let server = thread::spawn(move || {
        let (mut stream, mut commands) = accept_console(&listener);
        stream.write_all(b"OK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd name");
        stream.write_all(b"pixel9\nOK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd snapshot list");
        stream.write_all(b"OK\n").unwrap();
        assert!(
            commands.next().is_none(),
            "save dispatched after replacement"
        );
        assert_no_console_connection(listener);
    });
    let error = driver.capture(&store, &request).unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code, DriverErrorCode::IdentityMismatch);
    assert!(!error.requires_reconciliation());
    assert_no_console_connection(other);
    let adb = state.lock().unwrap();
    assert_eq!(adb.devices[0].transport_id.as_deref(), Some("99"));
    for device in &adb.devices {
        assert!(
            adb.recorded_cmds
                .iter()
                .any(|cmd| cmd == &["adb", "-s", &device.serial, "emu", "avd", "name"])
        );
    }
    assert!(
        adb.recorded_cmds
            .iter()
            .any(|cmd| cmd == &["adb", "-t", "9", "shell", "am", "force-stop", BUNDLE])
    );
    assert!(
        !adb.recorded_cmds
            .iter()
            .any(|cmd| cmd.iter().any(|arg| arg == "snapshot"))
    );
}

#[test]
fn quick_boot_save_refusal_or_missing_ack_never_pauses() {
    for (reply, code, uncertain) in [
        (Some("KO: refused\n"), DriverErrorCode::CommandFailed, false),
        (None, DriverErrorCode::UnconfirmedEffect, true),
        (Some("OK: saving\r\n"), DriverErrorCode::Timeout, true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (driver, state, store) = fixture(tmp.path());
        let (listener, selector) = bind_pixel(&state);
        let mut request = capture_request(Some("missing"));
        request.selector = selector;
        request.timeout = Duration::from_millis(750);
        let server = thread::spawn(move || {
            let (mut stream, mut commands) = accept_console(&listener);
            stream.write_all(b"OK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd name");
            stream.write_all(b"pixel9\nOK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd snapshot list");
            stream.write_all(b"OK: listing\r\nOK\r\n").unwrap();
            assert_eq!(
                commands.next().unwrap().unwrap(),
                "avd snapshot save missing"
            );
            if let Some(reply) = reply {
                stream.write_all(reply.as_bytes()).unwrap();
                assert!(commands.next().is_none());
            }
        });
        let error = driver.capture(&store, &request).unwrap_err();
        server.join().unwrap();
        assert_eq!(error.code, code);
        assert_eq!(error.ownership_unconfirmed, uncertain);
        assert!(error.message.contains("avd snapshot save"));
    }
}

#[test]
fn quick_boot_resume_failure_retains_lease_and_reports_pin_failure() {
    check_resume_failure(false, None, DriverErrorCode::UnconfirmedEffect);
    check_resume_failure(
        true,
        Some("KO: cannot resume\n"),
        DriverErrorCode::UnconfirmedEffect,
    );
}

#[test]
fn quick_boot_stalled_resume_times_out_and_fences_reopened_journal() {
    // Informational output is not the final acknowledgement.
    check_resume_failure(true, Some("OK: starting\r\n"), DriverErrorCode::Timeout);
}

fn check_resume_failure(corrupt: bool, reply: Option<&'static str>, expected: DriverErrorCode) {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let driver = driver.with_quick_boot_resume_timeout(Duration::from_millis(300));
    let (listener, selector) = bind_pixel(&state);
    let avd = paired_layout(tmp.path());
    let cap = pin_capture(&driver, &store, &state, &listener, "paired").unwrap();
    if corrupt {
        fs::write(avd.join("userdata-qemu.img.qcow2"), b"bad header").unwrap();
    }
    let mut request = restore_request(cap.snapshot_digest);
    request.selector = selector;
    let root = tmp.path().join("leases");
    let mut coord = LeaseCoordinator::open_local(&root, &driver, &cap.identity).unwrap();
    let grant = coord
        .acquire_leased(
            &driver,
            &request.selector,
            RunId::new("resume").unwrap(),
            deadline(),
        )
        .unwrap();
    let server = thread::spawn(move || {
        let (mut stream, mut commands) = accept_console(&listener);
        stream.write_all(b"OK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd name");
        stream.write_all(b"pixel9\nOK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd stop");
        stream.write_all(b"OK: stopping\r\nOK\r\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd start");
        if let Some(reply) = reply {
            stream.write_all(reply.as_bytes()).unwrap();
            assert!(commands.next().is_none());
        }
    });
    let error = coord
        .restore_leased(&driver, &grant, &store, &request)
        .unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code, expected);
    assert!(error.ownership_unconfirmed);
    assert!(error.message.contains("avd start"));
    assert_eq!(error.message.contains("InvalidArtifact"), corrupt);
    assert_eq!(error.message.contains("pinned snapshot disks"), corrupt);
    assert_eq!(coord.binding().device, cap.identity);
    assert!(matches!(
        coord.snapshot().unwrap().state,
        SlotState::Leased(_)
    ));
    drop(coord);
    let reopened = LeaseCoordinator::open_local(&root, &driver, &cap.identity).unwrap();
    assert!(matches!(
        reopened.snapshot().unwrap().state,
        SlotState::Recovering(_)
    ));
    assert!(matches!(
        reopened.reconcile_recovering(&driver, &request.selector, deadline()),
        Err(error) if error.code == DriverErrorCode::LeaseFenced
    ));
    state.lock().unwrap().devices.clear();
    reopened
        .reconcile_recovering(&driver, &request.selector, deadline())
        .unwrap();
    assert_eq!(reopened.snapshot().unwrap().state, SlotState::Idle);
}

#[test]
fn quick_boot_refuses_identity_drift_and_stop_rejection_before_pinning() {
    for case in ["wrong-avd", "transport-drift", "stop-refused"] {
        let tmp = tempfile::tempdir().unwrap();
        let (driver, state, store) = fixture(tmp.path());
        let (listener, selector) = bind_pixel(&state);
        let cap = pin_capture(&driver, &store, &state, &listener, "verified").unwrap();
        let mut request = restore_request(cap.snapshot_digest);
        request.selector = selector;
        let root = tmp.path().join("leases");
        let mut coord = LeaseCoordinator::open_local(&root, &driver, &cap.identity).unwrap();
        let grant = coord
            .acquire_leased(
                &driver,
                &request.selector,
                RunId::new("refused").unwrap(),
                deadline(),
            )
            .unwrap();
        let server = thread::spawn(move || {
            let (mut stream, mut commands) = accept_console(&listener);
            stream.write_all(b"OK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd name");
            if case == "transport-drift" {
                state.lock().unwrap().devices[0].transport_id = Some("10".into());
            }
            let avd = if case == "wrong-avd" {
                "other"
            } else {
                "pixel9"
            };
            writeln!(stream, "{avd}\nOK").unwrap();
            if case == "stop-refused" {
                assert_eq!(commands.next().unwrap().unwrap(), "avd stop");
                stream.write_all(b"KO: already stopped\n").unwrap();
            }
            assert!(commands.next().is_none());
        });
        let error = coord
            .restore_leased(&driver, &grant, &store, &request)
            .unwrap_err();
        server.join().unwrap();
        let expected = if case == "stop-refused" {
            DriverErrorCode::QuiescenceFailed
        } else {
            DriverErrorCode::IdentityMismatch
        };
        assert_eq!(error.code, expected);
        assert!(!error.requires_reconciliation());
        assert_eq!(coord.binding().device, cap.identity);
        coord.release_leased(grant).unwrap();
        assert!(matches!(
            coord.snapshot().unwrap().state,
            SlotState::Released(_)
        ));
    }
}

#[test]
fn quick_boot_rotation_refreshes_only_the_live_transport_for_the_same_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        devices: vec![pixel_device("emulator-5554")],
        avd_dir: Some(tmp.path().join("avds/pixel9.avd")),
        ..Default::default()
    });
    let mut cfg = pixel_config(tmp.path());
    cfg.console_shutdown_enabled = true;
    let driver = AndroidDriver::with_config(seg("local-android"), runner, cfg);
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    let (listener, selector) = bind_pixel(&state);
    let original = selector.expected_identity.as_ref().unwrap();
    let mut coord =
        LeaseCoordinator::open_local(&tmp.path().join("leases"), &driver, original).unwrap();
    let grant = coord
        .acquire_leased(
            &driver,
            &selector,
            RunId::new("quickboot").unwrap(),
            deadline(),
        )
        .unwrap();
    let mut capture = capture_request(Some("first"));
    capture.selector = selector.clone();
    let server = capture_console(&listener, &state, "first");
    let cap = coord
        .capture_leased(&driver, &grant, &store, &capture)
        .unwrap();
    server.join().unwrap();
    let mut restore = restore_request(cap.snapshot_digest);
    restore.selector = selector.clone();
    let loaded = state.clone();
    let server = quick_boot_console(listener.try_clone().unwrap(), "first", move || {
        let mut adb = loaded.lock().unwrap();
        adb.devices[0].transport_id = Some("6".into());
        adb.recorded_cmds.clear();
        "pixel9"
    });
    let outcome = coord
        .restore_leased(&driver, &grant, &store, &restore)
        .unwrap();
    server.join().unwrap();
    let mut expected = original.clone();
    let DeviceIdentity::Android { transport_id, .. } = &mut expected else {
        unreachable!()
    };
    *transport_id = Some("6".into());
    assert_eq!(outcome.identity, expected);
    assert_eq!(coord.binding().device, expected);
    assert_eq!(
        coord
            .capture_leased(&driver, &grant, &store, &capture)
            .unwrap_err()
            .code,
        DriverErrorCode::IdentityMismatch
    );
    let mut teardown = TeardownRequest {
        selector,
        mode: TeardownMode::Stop,
        require_confirmed_identity: true,
        timeout: TIMEOUT,
    };
    let Err(TeardownLeaseError::RetainedActive { grant, error }) =
        coord.cool_and_teardown(&driver, grant, &teardown)
    else {
        panic!("stale selector accepted")
    };
    assert_eq!(error.code, DriverErrorCode::IdentityMismatch);

    capture.selector = outcome.identity.selector();
    capture.device_snapshot_tag = Some("second".into());
    let server = capture_console(&listener, &state, "second");
    assert_eq!(
        coord
            .capture_leased(&driver, &grant, &store, &capture)
            .unwrap()
            .identity,
        expected
    );
    server.join().unwrap();
    teardown.selector = outcome.identity.selector();
    let killed = state.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut commands = BufReader::new(stream.try_clone().unwrap()).lines();
        stream.write_all(b"OK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd name");
        stream.write_all(b"pixel9\nOK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "kill");
        killed.lock().unwrap().devices.clear();
        stream.write_all(b"OK\n").unwrap();
    });
    let stopped = coord.cool_and_teardown(&driver, grant, &teardown).unwrap();
    server.join().unwrap();
    assert_eq!(stopped.observation, Observation::AllEffectsCleared);
    assert_eq!(stopped.identity, Some(expected));
    let idle = coord.snapshot().unwrap();
    assert_eq!(idle.state, SlotState::Idle);
    coord
        .reconcile_recovering(&driver, &teardown.selector, deadline())
        .unwrap();
    assert_eq!(coord.snapshot().unwrap(), idle);
    let adb = state.lock().unwrap();
    assert!(
        adb.recorded_cmds
            .iter()
            .any(|cmd| cmd == &["adb", "-t", "6", "shell", "getprop", "sys.boot_completed"])
    );
    assert!(
        adb.recorded_cmds
            .iter()
            .any(|cmd| cmd == &["adb", "-t", "6", "shell", "am", "force-stop", BUNDLE])
    );
    assert!(
        adb.recorded_cmds
            .iter()
            .all(|cmd| cmd[1] != "-t" || cmd[2] == "6")
    );
}

#[test]
fn quick_boot_rotation_refuses_a_different_avd_on_the_same_serial() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, selector) = bind_pixel(&state);
    let cap = pin_capture(&driver, &store, &state, &listener, "replaced").unwrap();
    let mut coord =
        LeaseCoordinator::open_local(&tmp.path().join("leases"), &driver, &cap.identity).unwrap();
    let grant = coord
        .acquire_leased(
            &driver,
            &selector,
            RunId::new("quickboot").unwrap(),
            deadline(),
        )
        .unwrap();
    let mut restore = restore_request(cap.snapshot_digest);
    restore.selector = selector;
    let replaced = state.clone();
    let server = quick_boot_console(listener, "replaced", move || {
        let mut adb = replaced.lock().unwrap();
        adb.devices[0].transport_id = Some("6".into());
        adb.devices[0].avd = "different".into();
        "different"
    });
    let error = coord
        .restore_leased(&driver, &grant, &store, &restore)
        .unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code, DriverErrorCode::IdentityMismatch);
    assert!(error.ownership_unconfirmed);
    assert_eq!(coord.binding().device, cap.identity);
    assert!(matches!(
        coord.snapshot().unwrap().state,
        SlotState::Leased(_)
    ));
    assert!(
        !state
            .lock()
            .unwrap()
            .recorded_cmds
            .iter()
            .any(|cmd| cmd[1] == "-t" && cmd[2] == "6")
    );
}

#[test]
fn refused_quick_boot_console_allows_clean_lease_release_before_load() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, _) = bind_pixel(&state);
    let capture = pin_capture(&driver, &store, &state, &listener, "qb-refused").unwrap();

    let (_socket, serial) = refused_console();
    state.lock().unwrap().devices[0].serial = serial.clone();
    let mut request = restore_request(capture.snapshot_digest);
    request.selector = pixel_selector(&serial);
    let identity = request.selector.expected_identity.as_ref().unwrap();
    let root = tmp.path().join("driver-leases");
    let mut coordinator = LeaseCoordinator::open_local(&root, &driver, identity).unwrap();
    let mut lease = coordinator
        .acquire_for_restore(
            &driver,
            &request.selector,
            RunId::new("restore").unwrap(),
            deadline(),
        )
        .unwrap();
    let error = lease.restore(&store, &request).unwrap_err();
    assert_eq!(error.code, DriverErrorCode::IoError);
    assert!(error.message.contains("cannot bind emulator console"));
    assert!(!error.ownership_unconfirmed);
    assert!(!error.requires_reconciliation());
    lease.release().unwrap();
    assert!(matches!(
        coordinator.snapshot().unwrap().state,
        SlotState::Released(_)
    ));
}

#[test]
fn accepted_quick_boot_load_timeout_keeps_reopened_lease_in_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    fs::create_dir_all(tmp.path().join("guest/files")).unwrap();
    fs::write(tmp.path().join("guest/files/data"), b"original").unwrap();
    let (listener, selector) = bind_pixel(&state);
    let capture = pin_capture(&driver, &store, &state, &listener, "qb-recovery").unwrap();
    state.lock().unwrap().timeout_boot_query = true;
    let server = quick_boot_console(listener, "qb-recovery", || "pixel9");
    let identity = selector.expected_identity.clone().unwrap();
    let root = tmp.path().join("driver-leases");
    let mut request = restore_request(capture.snapshot_digest);
    request.selector = selector;
    {
        let mut writer = LeaseCoordinator::open_local(&root, &driver, &identity).unwrap();
        let mut lease = writer
            .acquire_for_restore(
                &driver,
                &request.selector,
                RunId::new("restore").unwrap(),
                deadline(),
            )
            .unwrap();
        let error = lease.restore(&store, &request).unwrap_err();
        let mut state = state.lock().unwrap();
        state.timeout_boot_query = false;
        let mut commands = state.recorded_cmds.iter();
        server.join().unwrap();
        let poll = ["adb", "-t", "9", "shell", "getprop", "sys.boot_completed"];
        assert!(commands.any(|cmd| cmd == &poll));
        assert_eq!(error.code, DriverErrorCode::Timeout);
        assert!(error.message.contains("injected boot completion timeout"));
        assert!(error.ownership_unconfirmed);
    }

    let recovery = LeaseCoordinator::open_local(&root, &driver, &identity).unwrap();
    assert!(matches!(
        recovery.snapshot().unwrap().state,
        SlotState::Recovering(_)
    ));
    assert!(matches!(
        recovery.reconcile_recovering(&driver, &request.selector, deadline()),
        Err(err) if err.code == DriverErrorCode::LeaseFenced
    ));
    assert!(matches!(
        recovery.snapshot().unwrap().state,
        SlotState::Recovering(_)
    ));
}

// ============================================================================
// 4. Non-debuggable refusal, real BrokenPipe diagnostics, ambiguous/mismatched
//    serials, invalid package names, and symlink/traversal/hard-link rejection
// ============================================================================

#[test]
fn non_debuggable_refusal_and_invalid_package_and_ambiguous_serials() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(is_valid_android_package("com.example.app_1"));
    for bad in [
        "",
        "singleword",
        "com..empty",
        "com.1digit.bad",
        "-flag.inject",
        "com.example;rm -rf /",
        "com.example.bad-hyphen",
    ] {
        assert!(!is_valid_android_package(bad), "expected invalid: {bad}");
    }

    let id = DeviceIdentity::Android {
        avd_name: seg("pixel9"),
        serial: "emulator-5554".to_owned(),
        transport_id: Some("2".to_owned()),
    };
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        devices: vec![FakeDevice {
            serial: "emulator-5554".to_owned(),
            avd: "pixel9".to_owned(),
            transport_id: Some("2".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }],
        // Empty debuggable_pkgs -> non-debuggable release app!
        debuggable_pkgs: BTreeSet::new(),
        ..Default::default()
    });
    let driver = AndroidDriver::with_config(seg("local-android"), runner, test_config(tmp.path()));
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    let sel = DeviceSelector {
        name: seg("pixel9"),
        expected_identity: Some(id),
    };

    let rel_err = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel.clone(),
                bundle_id: "com.example.release".to_owned(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(rel_err.code, DriverErrorCode::CapabilityUnsupported);
    assert!(
        rel_err
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("debuggable=true") && h.contains("device_snapshot_tag"))
    );

    // Invalid package ID rejected before ADB.
    let bad_pkg = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: sel,
                bundle_id: "com.evil;id".to_owned(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(bad_pkg.code, DriverErrorCode::InvalidInput);

    // Mismatched transport_id -> IdentityMismatch.
    let wrong_tid = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: DeviceSelector {
                    name: seg("pixel9"),
                    expected_identity: Some(DeviceIdentity::Android {
                        avd_name: seg("pixel9"),
                        serial: "emulator-5554".to_owned(),
                        transport_id: Some("999".to_owned()),
                    }),
                },
                bundle_id: BUNDLE.to_owned(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(wrong_tid.code, DriverErrorCode::IdentityMismatch);

    // Ambiguous running emulators with same AVD name and no expected_identity -> IdentityAmbiguous.
    state.lock().unwrap().devices.push(FakeDevice {
        serial: "emulator-5556".to_owned(),
        avd: "pixel9".to_owned(),
        transport_id: Some("5".to_owned()),
        adb_state: "device".to_owned(),
        boot_completed: true,
    });
    let amb = driver
        .capture(
            &store,
            &CaptureRequest {
                selector: DeviceSelector {
                    name: seg("pixel9"),
                    expected_identity: None,
                },
                bundle_id: BUNDLE.to_owned(),
                epoch_ms: 1,
                device_snapshot_tag: None,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(amb.code, DriverErrorCode::IdentityAmbiguous);
}

fn capture_archive(
    driver: &AndroidDriver,
    state: &Mutex<FakeAndroidState>,
    store: &WorldStore,
    tar: Vec<u8>,
) -> DriverResult<CaptureOutcome> {
    state.lock().unwrap().override_capture_tar = Some(tar);
    let result = driver.capture(store, &capture_request(None));
    assert!(
        state.lock().unwrap().override_capture_tar.is_none(),
        "exec-out run-as tar did not consume the fixture"
    );
    result
}

fn archive_fixture(tmp: &Path) -> (AndroidDriver, Arc<Mutex<FakeAndroidState>>, WorldStore) {
    let (driver, state, store) = fixture(tmp);
    fs::create_dir_all(tmp.join("guest/files")).unwrap();
    fs::create_dir_all(tmp.join("guest/databases")).unwrap();
    let mut valid = Vec::new();
    append_tar_entry(&mut valid, "files/test", b'0', b"bytes", "");
    finish_tar(&mut valid);
    capture_archive(&driver, &state, &store, valid).unwrap();
    (driver, state, store)
}

#[test]
fn capture_rejects_symlinks_hardlinks_traversal_special_files_and_outside_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = archive_fixture(tmp.path());
    let cases: [(&str, u8, &[u8], &str); 7] = [
        ("databases/escape", b'2', b"", "/etc/passwd"),
        ("databases/hardlink", b'1', b"", "databases/app.db"),
        ("databases/../evil.txt", b'0', b"x", ""),
        ("/etc/passwd", b'0', b"x", ""),
        ("databases\\evil.txt", b'0', b"x", ""),
        ("cache/outside.bin", b'0', b"x", ""),
        ("databases/pipe", b'6', b"", ""),
    ];

    for (name, typeflag, data, linkname) in cases {
        let mut tar = Vec::new();
        append_tar_entry(&mut tar, name, typeflag, data, linkname);
        finish_tar(&mut tar);
        let err = capture_archive(&driver, &state, &store, tar).unwrap_err();
        assert_eq!(
            err.code,
            DriverErrorCode::ContainerViolation,
            "malicious tar entry {name:?} (type {typeflag}) must be rejected"
        );
    }

    // Empty tar stream (broken exec-out) is also rejected fail-closed!
    let empty_err = capture_archive(&driver, &state, &store, vec![]).unwrap_err();
    assert_eq!(empty_err.code, DriverErrorCode::ContainerViolation);
}

#[test]
fn real_default_tool_runner_preserves_run_as_broken_pipe_diagnostics() {
    let _exec = FAKE_TOOL_EXEC.lock().unwrap_or_else(|e| e.into_inner());
    // Exercise Stage 1's real DefaultToolRunner with a fake `adb` shell script that
    // closes stdin immediately and exits non-zero during `exec-in` (triggering real EPIPE)
    // while streaming a large (>256 KiB) tar payload from a real WorldStore snapshot!
    let tmp = tempfile::tempdir().unwrap();
    let sdk = tmp.path().join("sdk");
    fs::create_dir_all(sdk.join("platform-tools")).unwrap();
    fs::create_dir_all(sdk.join("emulator")).unwrap();
    let fake_adb = sdk.join("platform-tools/adb");
    let fake_emu = sdk.join("emulator/emulator");
    fs::write(&fake_emu, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&fake_emu, fs::Permissions::from_mode(0o755)).unwrap();

    // Create a valid snapshot in WorldStore with a 512 KiB file so stdin exceeds OS pipe buffer.
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("files")).unwrap();
    fs::write(src.join("files/big.bin"), vec![b'A'; 512 * 1024]).unwrap();
    let stage = tmp.path().join("stage");
    let mut manifest =
        simbox_world::drivers::DriverCaptureManifest::new(BackendKind::Android, BUNDLE);
    simbox_world::drivers::stage_container(&src, &stage, &mut manifest, store.copy_mode()).unwrap();
    let snap = store
        .snap_with_metadata(&stage, 1, manifest.metadata().unwrap())
        .unwrap();
    let digest: Sha256Digest = snap.digest.parse().unwrap();

    let script = r#"#!/bin/sh
case "$*" in
  "devices -l")
    printf 'List of devices attached\nemulator-5554 device transport_id:11\n'
    exit 0
    ;;
  "-s emulator-5554 emu avd name")
    printf 'pixel9\nOK\n'
    exit 0
    ;;
  *"am force-stop"*)
    exit 0
    ;;
  *"run-as com.example.demo id"*)
    printf 'uid=10001\n'
    exit 0
    ;;
  *"mkdir -m 0700"*|*"rm -rf"*)
    exit 0
    ;;
  *"exec-in"*)
    printf 'run-as: package not debuggable: com.example.demo\n' >&2
    exit 1
    ;;
esac
exit 0
"#;
    fs::write(&fake_adb, script).unwrap();
    fs::set_permissions(&fake_adb, fs::Permissions::from_mode(0o755)).unwrap();

    let cfg = AndroidDriverConfig {
        host_os: "linux".to_owned(),
        host_arch: "x86_64".to_owned(),
        sdk_roots: Some(vec![sdk]),
        avd_home_dirs: Some(vec![]),
        simbox_home: Some(tmp.path().join("simbox-home")),
        kvm_override: Some(true),
        gpu_override: Some(None),
        console_auth_token_paths: Some(vec![]),
        remote_adb_override: Some(false),
        console_shutdown_enabled: false,
        launch_via_tool_runner: true,
        poll_interval: Duration::from_millis(1),
    };
    let driver = AndroidDriver::with_config(
        seg("local-android"),
        Arc::new(simbox_world::drivers::DefaultToolRunner),
        cfg,
    );
    let err = driver
        .restore(
            &store,
            &RestoreRequest {
                selector: DeviceSelector {
                    name: seg("pixel9"),
                    expected_identity: Some(DeviceIdentity::Android {
                        avd_name: seg("pixel9"),
                        serial: "emulator-5554".to_owned(),
                        transport_id: Some("11".to_owned()),
                    }),
                },
                bundle_id: BUNDLE.to_owned(),
                snapshot_digest: digest,
                strict_permissions: false,
                quiesce_timeout: TIMEOUT,
                timeout: TIMEOUT,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported);
    assert!(
        err.message.contains("package not debuggable"),
        "expected BrokenPipe-preserved stderr diagnostic, got: {}",
        err.message
    );
}

// ============================================================================
// 5. Identity-safe teardown, bound TCP console & LeaseCoordinator integration
// ============================================================================

#[test]
fn teardown_refuses_unconfirmed_and_mismatched_and_unresolved_devices() {
    let tmp = tempfile::tempdir().unwrap();
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        devices: vec![FakeDevice {
            serial: "emulator-5554".to_owned(),
            avd: "foreign-avd".to_owned(),
            transport_id: Some("10".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }],
        ..Default::default()
    });
    let driver = AndroidDriver::with_config(seg("local-android"), runner, test_config(tmp.path()));

    // Missing expected_identity when require_confirmed_identity == true -> IdentityMismatch.
    let unconf = driver
        .teardown(&TeardownRequest {
            selector: DeviceSelector {
                name: seg("pixel9"),
                expected_identity: None,
            },
            mode: TeardownMode::Stop,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(unconf.code, DriverErrorCode::IdentityMismatch);
    assert_eq!(state.lock().unwrap().kill_calls, 0);

    // Foreign AVD bound to same serial -> IdentityMismatch, zero kill dispatched!
    let foreign = driver
        .teardown(&TeardownRequest {
            selector: DeviceSelector {
                name: seg("pixel9"),
                expected_identity: Some(DeviceIdentity::Android {
                    avd_name: seg("pixel9"),
                    serial: "emulator-5554".to_owned(),
                    transport_id: Some("10".to_owned()),
                }),
            },
            mode: TeardownMode::Stop,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(foreign.code, DriverErrorCode::IdentityMismatch);
    assert_eq!(state.lock().unwrap().kill_calls, 0);

    // Unresolved offline emulator prevents falsely claiming AllEffectsCleared!
    state.lock().unwrap().devices = vec![FakeDevice {
        serial: "emulator-5558".to_owned(),
        avd: "unknown".to_owned(),
        transport_id: Some("12".to_owned()),
        adb_state: "offline".to_owned(),
        boot_completed: false,
    }];
    let unresolved = driver
        .teardown(&TeardownRequest {
            selector: DeviceSelector {
                name: seg("pixel9"),
                expected_identity: Some(DeviceIdentity::Android {
                    avd_name: seg("pixel9"),
                    serial: "emulator-5554".to_owned(),
                    transport_id: Some("10".to_owned()),
                }),
            },
            mode: TeardownMode::Stop,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    assert_eq!(unresolved.code, DriverErrorCode::UnconfirmedEffect);
    assert!(unresolved.ownership_unconfirmed);
    assert_eq!(state.lock().unwrap().kill_calls, 0);
}

#[test]
fn bound_tcp_console_authenticates_verifies_avd_and_blocks_port_rebind() {
    let tmp = tempfile::tempdir().unwrap();
    let token_path = tmp.path().join(".emulator_console_auth_token");
    fs::write(&token_path, "secret-token-42\n").unwrap();

    // Test A: Happy path over real loopback TCP listener with auth + avd name + kill.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let serial = format!("emulator-{port}");

    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        devices: vec![FakeDevice {
            serial: serial.clone(),
            avd: "pixel9".to_owned(),
            transport_id: Some("21".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }],
        ..Default::default()
    });
    let state_for_server = Arc::clone(&state);
    let kill_received = Arc::new(AtomicBool::new(false));
    let kill_flag = Arc::clone(&kill_received);
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        writer
            .write_all(b"Android Console: Authentication required\r\nOK\r\n")
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "auth secret-token-42");
        writer.write_all(b"OK\r\n").unwrap();

        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "avd name");
        writer.write_all(b"pixel9\r\nOK\r\n").unwrap();

        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "kill");
        kill_flag.store(true, Ordering::SeqCst);
        state_for_server.lock().unwrap().devices.clear();
        writer
            .write_all(b"OK: killing emulator, bye bye\r\n")
            .unwrap();
    });

    let mut cfg = test_config(tmp.path());
    cfg.console_shutdown_enabled = true;
    cfg.console_auth_token_paths = Some(vec![token_path.clone()]);
    let driver = AndroidDriver::with_config(seg("local-android"), runner, cfg);
    let expected_id = DeviceIdentity::Android {
        avd_name: seg("pixel9"),
        serial: serial.clone(),
        transport_id: Some("21".to_owned()),
    };
    let out = driver
        .teardown(&TeardownRequest {
            selector: DeviceSelector {
                name: seg("pixel9"),
                expected_identity: Some(expected_id.clone()),
            },
            mode: TeardownMode::Stop,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap();
    server.join().unwrap();
    assert!(kill_received.load(Ordering::SeqCst));
    assert_eq!(out.transition, LifecycleTransition::Stopped);
    assert_eq!(out.observation, Observation::AllEffectsCleared);
    assert_eq!(out.identity, Some(expected_id));

    // Test B: Rebound console (TOCTOU attack where another AVD took the console port) ->
    // refuses kill and returns IdentityMismatch!
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    let serial2 = format!("emulator-{port2}");
    let (runner2, state2) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        devices: vec![FakeDevice {
            serial: serial2.clone(),
            avd: "pixel9".to_owned(),
            transport_id: Some("22".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }],
        ..Default::default()
    });
    let rebound_kill = Arc::new(AtomicBool::new(false));
    let rebound_flag = Arc::clone(&rebound_kill);
    let server2 = thread::spawn(move || {
        let (stream, _) = listener2.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        writer
            .write_all(b"Android Console: ready\r\nOK\r\n")
            .unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "avd name");
        // Different AVD answers on the bound console socket!
        writer.write_all(b"hijacked-other-avd\r\nOK\r\n").unwrap();
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) > 0 && line.trim() == "kill" {
            rebound_flag.store(true, Ordering::SeqCst);
        }
    });
    let mut cfg2 = test_config(tmp.path());
    cfg2.console_shutdown_enabled = true;
    let driver2 = AndroidDriver::with_config(seg("local-android"), runner2, cfg2);
    let rebound_err = driver2
        .teardown(&TeardownRequest {
            selector: DeviceSelector {
                name: seg("pixel9"),
                expected_identity: Some(DeviceIdentity::Android {
                    avd_name: seg("pixel9"),
                    serial: serial2,
                    transport_id: Some("22".to_owned()),
                }),
            },
            mode: TeardownMode::Stop,
            require_confirmed_identity: true,
            timeout: TIMEOUT,
        })
        .unwrap_err();
    server2.join().unwrap();
    assert_eq!(rebound_err.code, DriverErrorCode::IdentityMismatch);
    assert!(!rebound_kill.load(Ordering::SeqCst));
    assert_eq!(state2.lock().unwrap().kill_calls, 0);
}

struct FlakyJournal {
    entries: Mutex<Vec<Transition>>,
    fail_on_append_num: AtomicUsize,
    appends: AtomicUsize,
}

impl FlakyJournal {
    fn new(fail_on_append_num: usize) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            fail_on_append_num: AtomicUsize::new(fail_on_append_num),
            appends: AtomicUsize::new(0),
        }
    }
}

impl Journal for FlakyJournal {
    fn load(&self) -> Result<Vec<Transition>, LeaseError> {
        Ok(self.entries.lock().unwrap().clone())
    }
    fn append(&mut self, entry: &Transition) -> Result<(), LeaseError> {
        let n = self.appends.fetch_add(1, Ordering::SeqCst) + 1;
        if n == self.fail_on_append_num.load(Ordering::SeqCst) {
            // Exhausted is a retained pre-commit error so LeaseCoordinator retains the grant!
            return Err(LeaseError::Exhausted);
        }
        self.entries.lock().unwrap().push(entry.clone());
        Ok(())
    }
}

#[test]
fn reconnect_cannot_bypass_an_unreconciled_android_lease() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("driver-leases");
    let serial = "emulator-5554";
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        devices: vec![FakeDevice {
            transport_id: Some("1".into()),
            ..pixel_device(serial)
        }],
        ..Default::default()
    });
    let driver = AndroidDriver::with_config(seg("local-android"), runner, test_config(tmp.path()));
    let identity = |transport: &str| DeviceIdentity::Android {
        avd_name: seg("pixel9"),
        serial: serial.into(),
        transport_id: Some(transport.into()),
    };
    let old = identity("1");
    let new = identity("2");
    let owner = RunId::new("test")?;
    let inventory = || state.lock().map_err(|_| "fake inventory lock poisoned");
    let first = LeaseCoordinator::open_local(&root, &driver, &old)?;
    let grant = first.acquire_leased(&driver, &old.selector(), owner.clone(), deadline())?;
    inventory()?.devices[0].transport_id = Some("2".into());
    assert!(LeaseCoordinator::open_local(&root, &driver, &new).is_err());
    // An operation lost its acknowledgement. Drop the writer without Release.
    drop(first);
    let second = LeaseCoordinator::open_local(&root, &driver, &new)?;
    assert!(matches!(second.snapshot()?.state, SlotState::Recovering(_)));
    assert!(matches!(
        second.acquire_leased(&driver, &new.selector(), owner.clone(), deadline()),
        Err(error) if error.code == DriverErrorCode::LeaseFenced
    ));
    assert!(
        second
            .reconcile_recovering(&driver, &new.selector(), deadline())
            .is_err()
    );
    drop(second);

    let original = LeaseCoordinator::open_local(&root, &driver, &old)?;
    assert!(
        original
            .reconcile_recovering(&driver, &old.selector(), deadline())
            .is_err()
    );
    let current = inventory()?.devices.remove(0);
    original.reconcile_recovering(&driver, &old.selector(), deadline())?;
    drop(original);
    inventory()?.devices.push(current);
    let reopened = LeaseCoordinator::open_local(&root, &driver, &new)?;
    assert!(matches!(
        reopened.acquire_leased(&driver, &old.selector(), owner.clone(), deadline()),
        Err(error) if error.code == DriverErrorCode::IdentityMismatch
    ));
    let next = reopened.acquire_leased(&driver, &new.selector(), owner, deadline())?;
    assert!(next.generation() > grant.generation());
    assert!(reopened.release_leased(grant).is_err());
    reopened.release_leased(next)?;
    Ok(())
}

#[test]
fn lease_coordinator_cool_and_cool_released_and_teardown_safety() {
    let tmp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let serial = format!("emulator-{}", listener.local_addr().unwrap().port());
    let device = DeviceIdentity::Android {
        avd_name: seg("pixel9"),
        serial: serial.clone(),
        transport_id: Some("30".to_owned()),
    };
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        devices: vec![FakeDevice {
            serial: serial.clone(),
            avd: "pixel9".to_owned(),
            transport_id: Some("30".to_owned()),
            adb_state: "device".to_owned(),
            boot_completed: true,
        }],
        ..Default::default()
    });
    let mut cfg = test_config(tmp.path());
    cfg.console_shutdown_enabled = true;
    let driver = AndroidDriver::with_config(seg("local-android"), runner, cfg);

    let slot = seg("android-slot-1");
    let binding = SlotBinding {
        node_id: seg("local-android"),
        backend: BackendKind::Android,
        device: device.clone(),
    };
    // Fail the 3rd append (BeginCool: 1=Acquire, 2=Release, 3=BeginCool) with Exhausted
    // so `cool_and_teardown` returns `RetainedReleased` and we prove `cool_released_and_teardown`
    // completes cooling + teardown safely without skipping cooling or double-killing!
    let table = LeaseFencingTable::open(slot, FlakyJournal::new(3)).unwrap();
    let coord = LeaseCoordinator::new(binding, table);
    let sel = DeviceSelector {
        name: seg("pixel9"),
        expected_identity: Some(device.clone()),
    };

    let owner = RunId::new("run-android-01").unwrap();
    let grant = coord
        .acquire_leased(&driver, &sel, owner, deadline())
        .unwrap();
    assert_eq!(coord.binding().device, device);
    let listed = driver.list_devices(deadline()).unwrap();
    assert_eq!(listed.len(), 1);

    let req = TeardownRequest {
        selector: sel,
        mode: TeardownMode::Stop,
        require_confirmed_identity: true,
        timeout: TIMEOUT,
    };

    // First attempt commits Release, fails BeginCool cleanly -> RetainedReleased, ZERO kill!
    let released_grant = match coord.cool_and_teardown(&driver, grant, &req) {
        Err(TeardownLeaseError::RetainedReleased { grant, .. }) => grant,
        other => panic!("expected RetainedReleased, got {other:?}"),
    };
    assert_eq!(state.lock().unwrap().kill_calls, 0);

    // Retry via `cool_released_and_teardown` -> commits BeginCool, kills bound emulator, commits FinishCool!
    let server_state = Arc::clone(&state);
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        stream.write_all(b"OK\n").unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "avd name");
        stream.write_all(b"pixel9\nOK\n").unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "kill");
        server_state.lock().unwrap().devices.clear();
        stream.write_all(b"OK\n").unwrap();
    });
    let outcome = coord
        .cool_released_and_teardown(&driver, released_grant, &req)
        .unwrap();
    assert_eq!(outcome.transition, LifecycleTransition::Stopped);
    assert_eq!(outcome.observation, Observation::AllEffectsCleared);
    server.join().unwrap();
    assert_eq!(state.lock().unwrap().kill_calls, 0);
    assert_eq!(coord.snapshot().unwrap().state, SlotState::Idle);
}

fn fixture(tmp: &Path) -> (AndroidDriver, Arc<Mutex<FakeAndroidState>>, WorldStore) {
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        has_emulator: true,
        accel_ok: true,
        avds: vec!["pixel9".into()],
        devices: vec![pixel_device("emulator-5554")],
        avd_dir: Some(tmp.join("avds/pixel9.avd")),
        guest_data_dir: Some(tmp.join("guest")),
        debuggable_pkgs: BTreeSet::from([BUNDLE.to_owned()]),
        ..Default::default()
    });
    (
        AndroidDriver::with_config(seg("local-android"), runner, pixel_config(tmp)),
        state,
        WorldStore::open(tmp.join("store")).unwrap(),
    )
}

fn capture_request(tag: Option<&str>) -> CaptureRequest {
    CaptureRequest {
        selector: pixel_selector("emulator-5554"),
        bundle_id: BUNDLE.into(),
        epoch_ms: 500,
        device_snapshot_tag: tag.map(str::to_owned),
        quiesce_timeout: TIMEOUT,
        timeout: TIMEOUT,
    }
}

fn restore_request(snapshot_digest: Sha256Digest) -> RestoreRequest {
    RestoreRequest {
        selector: pixel_selector("emulator-5554"),
        bundle_id: BUNDLE.into(),
        snapshot_digest,
        strict_permissions: false,
        quiesce_timeout: TIMEOUT,
        timeout: TIMEOUT,
    }
}

#[test]
fn missing_transport_blocks_device_commands_even_with_a_matching_serial() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    fs::create_dir_all(tmp.path().join("guest/files")).unwrap();
    fs::write(tmp.path().join("guest/files/data"), b"original").unwrap();
    let cap = driver.capture(&store, &capture_request(None)).unwrap();
    let apk = tmp.path().join("app.apk");
    write_test_apk(&apk, BUNDLE, true);
    {
        let mut state = state.lock().unwrap();
        state.devices[0].transport_id = None;
        state.recorded_cmds.clear();
    }
    let devices = driver.list_devices(deadline()).unwrap();
    assert!(devices[0].ownership_unconfirmed);
    let mut selector = pixel_selector("emulator-5554");
    selector.expected_identity = Some(DeviceIdentity::Android {
        avd_name: seg("pixel9"),
        serial: "emulator-5554".into(),
        transport_id: None,
    });
    for tag in [None, Some("quick")] {
        let mut req = capture_request(tag);
        req.selector = selector.clone();
        assert_eq!(
            driver.capture(&store, &req).unwrap_err().code,
            DriverErrorCode::IdentityMismatch
        );
    }
    let mut restore = restore_request(cap.snapshot_digest);
    restore.selector = selector.clone();
    assert_eq!(
        driver.restore(&store, &restore).unwrap_err().code,
        DriverErrorCode::IdentityMismatch
    );
    assert_eq!(
        driver
            .install_app(&selector, &apk, Some(BUNDLE), TIMEOUT)
            .unwrap_err()
            .code,
        DriverErrorCode::IdentityMismatch
    );
    selector.expected_identity = None;
    assert_eq!(
        driver
            .boot(&BootRequest {
                selector,
                preset: None,
                quick_boot: true,
                gpu_mode: None,
                timeout: TIMEOUT,
            })
            .unwrap_err()
            .code,
        DriverErrorCode::IdentityMismatch
    );
    for cmd in &state.lock().unwrap().recorded_cmds {
        assert_eq!(cmd, &["adb", "devices", "-l"]);
    }
}

#[test]
fn restore_rejects_replacement_with_same_avd_and_serial() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    fs::create_dir_all(tmp.path().join("guest/files")).unwrap();
    fs::write(tmp.path().join("guest/files/data"), b"original").unwrap();
    let cap = driver.capture(&store, &capture_request(None)).unwrap();
    {
        let mut state = state.lock().unwrap();
        state.devices[0].transport_id = Some("10".into());
        state.recorded_cmds.clear();
    }
    let err = driver
        .restore(&store, &restore_request(cap.snapshot_digest))
        .unwrap_err();
    assert_eq!(err.code, DriverErrorCode::IdentityMismatch);
    let state = state.lock().unwrap();
    assert_eq!(state.recorded_cmds.len(), 3);
    assert_eq!(state.recorded_cmds[0], ["adb", "devices", "-l"]);
    assert_eq!(
        state.recorded_cmds[1],
        ["adb", "-s", "emulator-5554", "emu", "avd", "name"]
    );
    assert_eq!(state.recorded_cmds[2], ["adb", "devices", "-l"]);
}

#[test]
fn restore_keeps_shell_metacharacters_out_of_adb_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let dir = tmp.path().join("guest/files");
    fs::create_dir_all(&dir).unwrap();
    let name = "literal '$(id); echo * & \"test`id` ";
    fs::write(dir.join(name), b"original").unwrap();
    let cap = driver.capture(&store, &capture_request(None)).unwrap();
    fs::remove_file(dir.join(name)).unwrap();
    driver
        .restore(&store, &restore_request(cap.snapshot_digest))
        .unwrap();
    assert_eq!(fs::read(dir.join(name)).unwrap(), b"original");
    for cmd in &state.lock().unwrap().recorded_cmds {
        // adb shell joins all remaining arguments into one command.
        assert!(!cmd.join(" ").contains("$(id)"));
    }
}

#[test]
fn install_uses_verified_private_apk_after_source_replacement() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, _) = fixture(tmp.path());
    let source = tmp.path().join("app.apk");
    write_test_apk(&source, BUNDLE, true);
    let original = fs::read(&source).unwrap();
    state.lock().unwrap().replace_apk_on_inventory = Some(source.clone());
    driver
        .install_app(
            &pixel_selector("emulator-5554"),
            &source,
            Some(BUNDLE),
            TIMEOUT,
        )
        .unwrap();
    assert_ne!(fs::read(&source).unwrap(), original);
    let state = state.lock().unwrap();
    assert_eq!(state.installed_apk.as_ref(), Some(&original));
    let path = state
        .recorded_cmds
        .iter()
        .find(|cmd| cmd.iter().any(|a| a == "install"))
        .unwrap()
        .last()
        .unwrap();
    assert!(Path::new(path).is_absolute());
    assert!(
        !Path::new(path).exists(),
        "private APK should have been removed"
    );
}

fn bind_pixel(state: &Mutex<FakeAndroidState>) -> (TcpListener, DeviceSelector) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let serial = format!("emulator-{}", listener.local_addr().unwrap().port());
    state.lock().unwrap().devices[0].serial = serial.clone();
    (listener, pixel_selector(&serial))
}

#[test]
fn quick_boot_pins_internal_snapshot_and_backing_but_excludes_live_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let avd = paired_layout(tmp.path());
    let overlay = avd.join("userdata-qemu.img.qcow2");
    let (listener, selector) = bind_pixel(&state);
    let cap = pin_capture(&driver, &store, &state, &listener, "paired").unwrap();
    let mut req = restore_request(cap.snapshot_digest);
    req.selector = selector;
    let mut live = fs::read(&overlay).unwrap();
    live[9 * CLUSTER] ^= 1;
    // Deleting a shared snapshot can update COPIED in a surviving L2.
    live[6 * CLUSTER] ^= 0x80;
    live.extend([0xbb; CLUSTER]);
    live[8 * CLUSTER..8 * CLUSTER + 8].copy_from_slice(&(10u64 * 512).to_be_bytes());
    fs::write(&overlay, live).unwrap();
    let server = quick_boot_console(listener.try_clone().unwrap(), "paired", || "pixel9");
    driver.restore(&store, &req).unwrap();
    server.join().unwrap();
    for (path, at) in [
        (&overlay, 7 * CLUSTER + 42),
        (&avd.join("userdata-qemu.img"), 123),
        (&avd.join("snapshots/paired/ram.bin"), 1),
        (&overlay, 6 * CLUSTER + 15),
    ] {
        let mut b = fs::read(path).unwrap();
        b[at] ^= 1;
        fs::write(path, &b).unwrap();
        assert_invalid_checkpoint(&driver, &store, &listener, &req);
        b[at] ^= 1;
        fs::write(path, b).unwrap();
    }
    assert_no_console_connection(listener);
}

#[test]
fn quick_boot_rejects_relocated_saved_l1_before_load() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let overlay = paired_layout(tmp.path()).join("userdata-qemu.img.qcow2");
    let (listener, selector) = bind_pixel(&state);
    let cap = pin_capture(&driver, &store, &state, &listener, "paired").unwrap();
    let mut bytes = fs::read(&overlay).unwrap();
    let new_l1 = bytes.len() as u64;
    bytes.extend_from_within(5 * CLUSTER..6 * CLUSTER);
    bytes[4 * CLUSTER..4 * CLUSTER + 8].copy_from_slice(&new_l1.to_be_bytes());
    // The running emulator still holds the old L1 offset.
    bytes[5 * CLUSTER..5 * CLUSTER + 8].fill(0);
    fs::write(&overlay, bytes).unwrap();
    let mut request = restore_request(cap.snapshot_digest);
    request.selector = selector;
    assert_invalid_checkpoint(&driver, &store, &listener, &request);
    assert_no_console_connection(listener);
}

#[test]
fn quick_boot_handles_v2_and_explicit_standalone_userdata_base() {
    for version in [2, 3] {
        let tmp = tempfile::tempdir().unwrap();
        let (driver, state, store) = fixture(tmp.path());
        let avd = paired_layout(tmp.path());
        let base = avd.join("userdata-qemu.img");
        let overlay = avd.join("userdata-qemu.img.qcow2");
        let mut b = overlay_bytes(base.to_str().unwrap(), "paired");
        b[7] = version;
        if version == 2 {
            b.copy_within(104..120, 72);
            b[88..120].fill(0);
            b[6 * CLUSTER + 15] = 0;
        } else {
            // The emulator explicitly names the format of its userdata base.
            b[104..117].copy_from_slice(b"\xe2\x79\x2a\xca\0\0\0\x05qcow2");
            let mut leaf = overlay_bytes("", "unused");
            leaf[8..20].fill(0);
            leaf[60..72].fill(0);
            fs::write(&base, leaf).unwrap();
            fs::write(
                avd.join("snapshots/paired/snapshot.pb"),
                snapshot_metadata(&tmp.path().join("sdk").join(IMAGE_DIR), &base),
            )
            .unwrap();
        }
        // Walk past a different tag with a non-aligned record length.
        b[63] = 2;
        b.copy_within(4 * CLUSTER..4 * CLUSTER + 64, 4 * CLUSTER + 64);
        b[4 * CLUSTER + 57..4 * CLUSTER + 63].copy_from_slice(b"before");
        b[4 * CLUSTER + 64 + 56] = b'2';
        fs::write(&overlay, b).unwrap();
        let (listener, selector) = bind_pixel(&state);
        let cap = pin_capture(&driver, &store, &state, &listener, "paired").unwrap();
        let server = quick_boot_console(listener.try_clone().unwrap(), "paired", || "pixel9");
        let mut req = restore_request(cap.snapshot_digest);
        req.selector = selector;
        driver.restore(&store, &req).unwrap();
        server.join().unwrap();
        if version == 3 {
            let mut bytes = fs::read(&base).unwrap();
            bytes[9 * CLUSTER] ^= 1;
            fs::write(&base, bytes).unwrap();
            assert_invalid_checkpoint(&driver, &store, &listener, &req);
        }
    }
}

#[test]
fn quick_boot_rejects_ambiguous_or_unsafe_internal_snapshots() {
    for case in [
        "external",
        "missing",
        "duplicate",
        "unpaired",
        "unreferenced",
        "parent",
        "snapshot-overlay",
        "nested-typed",
        "base-hardlink",
        "base-symlink",
        "stray-ram",
        "external-data",
        "unknown-extension",
        "missing-format",
        "duplicate-format",
        "unsupported-format",
        "missing-backing",
        "backing-overflow",
        "l1",
        "l2",
        "data",
        "misaligned",
        "compressed",
        "features",
        "encrypted",
        "version",
        "bits",
        "overflow",
        "truncated",
        "hardlink",
        "symlink",
        "nested",
        "magic",
        "zero-l1",
        "extra",
        "reserved",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (driver, state, store) = fixture(tmp.path());
        let (listener, selector) = bind_pixel(&state);
        let avd = paired_layout(tmp.path());
        let path = avd.join("userdata-qemu.img.qcow2");
        let mut b = fs::read(&path).unwrap();
        match case {
            "external" => b = overlay_bytes("../userdata-qemu.img", "paired"),
            "missing" => b = overlay_bytes("userdata-qemu.img", "other"),
            "duplicate" => {
                b[63] = 2;
                b.copy_within(4 * CLUSTER..4 * CLUSTER + 64, 4 * CLUSTER + 64);
            }
            "unpaired" => fs::write(avd.join("unknown.img.qcow2"), &b).unwrap(),
            "unreferenced" => {
                fs::write(avd.join("other.img"), b"data").unwrap();
                fs::write(
                    avd.join("other.img.qcow2"),
                    overlay_bytes("other.img", "paired"),
                )
                .unwrap();
            }
            "parent" => fs::OpenOptions::new()
                .append(true)
                .open(avd.join("snapshots/paired/snapshot.pb"))
                .unwrap()
                .write_all(&[106, 1, b'x'])
                .unwrap(),
            "nested-typed" => {
                b[104..117].copy_from_slice(b"\xe2\x79\x2a\xca\0\0\0\x05qcow2");
                let mut chained = overlay_bytes("/outside.img", "unused");
                chained[60..72].fill(0);
                fs::write(avd.join("userdata-qemu.img"), &chained[..1024]).unwrap();
            }
            "base-hardlink" => {
                fs::hard_link(avd.join("userdata-qemu.img"), avd.join("alias")).unwrap()
            }
            "base-symlink" => {
                fs::rename(avd.join("userdata-qemu.img"), avd.join("target")).unwrap();
                symlink("target", avd.join("userdata-qemu.img")).unwrap();
            }
            "stray-ram" => fs::write(avd.join("ram.bin.dirty"), b"ram").unwrap(),
            "external-data" => b[104..108].copy_from_slice(b"DATA"),
            "unknown-extension" => b[104] = 42,
            "missing-format" => b[104..120].fill(0),
            "duplicate-format" => b.copy_within(104..120, 120),
            "unsupported-format" => b[112..115].copy_from_slice(b"qed"),
            "missing-backing" => {
                b[8..20].fill(0);
                b[104..120].fill(0);
            }
            "backing-overflow" => b[8..16].copy_from_slice(&(u64::MAX - 7).to_be_bytes()),
            "snapshot-overlay" => fs::write(avd.join("snapshots/paired/data.qcow2"), &b).unwrap(),
            "l1" => b[4 * CLUSTER + 5] = 1,
            "l2" => b[5 * CLUSTER + 5] = 1,
            "data" => b[6 * CLUSTER + 5] = 1,
            "misaligned" => b[5 * CLUSTER + 7] = 2,
            "compressed" => b[6 * CLUSTER] = 0x40,
            "features" => b[79] = 4,
            "encrypted" => b[35] = 1,
            "version" => b[7] = 4,
            "bits" => b[23] = 32,
            "overflow" => b[64..72].fill(0xff),
            "truncated" => b.truncate(7 * CLUSTER + 1),
            "hardlink" => fs::hard_link(&path, avd.join("alias")).unwrap(),
            "symlink" => {
                fs::rename(&path, avd.join("target")).unwrap();
                symlink("target", &path).unwrap();
            }
            "nested" => fs::write(avd.join("userdata-qemu.img"), &b[..1024]).unwrap(),
            "magic" => b[0] = 0,
            "zero-l1" => b[4 * CLUSTER + 11] = 0,
            "extra" => b[4 * CLUSTER + 36..4 * CLUSTER + 40].fill(0xff),
            "reserved" => b[6 * CLUSTER] = 0x10,
            _ => unreachable!(),
        }
        fs::write(path, b).unwrap();
        let result = match case {
            "unpaired" | "base-hardlink" | "base-symlink" | "stray-ram" | "hardlink"
            | "symlink" => {
                // These are rejected by the pre-save disk inventory.
                let mut req = capture_request(Some("paired"));
                req.selector = selector;
                let result = driver.capture(&store, &req);
                assert_no_console_connection(listener);
                result
            }
            _ => pin_capture(&driver, &store, &state, &listener, "paired"),
        };
        assert_eq!(
            result.unwrap_err().code,
            DriverErrorCode::CapabilityUnsupported,
            "{case}"
        );
    }
}

#[test]
fn quick_boot_rejects_incomplete_images_and_external_disk_state() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, selector) = bind_pixel(&state);
    let avd = tmp.path().join("avds/pixel9.avd");
    let sdk = tmp.path().join("sdk").join(IMAGE_DIR);
    let bad = avd.join("snapshots/textures");
    fs::create_dir_all(&bad).unwrap();
    fs::write(
        bad.join("snapshot.pb"),
        snapshot_metadata(&sdk, &bad.join("data.img")),
    )
    .unwrap();
    fs::write(bad.join("textures.bin"), b"textures").unwrap();
    assert_eq!(
        pin_capture(&driver, &store, &state, &listener, "textures")
            .unwrap_err()
            .code,
        DriverErrorCode::CapabilityUnsupported
    );

    let external = avd.join("snapshots/external");
    fs::create_dir_all(&external).unwrap();
    fs::write(
        external.join("snapshot.pb"),
        snapshot_metadata(&sdk, &avd.join("userdata-qemu.img")),
    )
    .unwrap();
    fs::write(external.join("ram.bin"), b"ram").unwrap();
    fs::write(external.join("unrelated.img"), b"unrelated").unwrap();
    assert_eq!(
        pin_capture(&driver, &store, &state, &listener, "external")
            .unwrap_err()
            .code,
        DriverErrorCode::CapabilityUnsupported
    );

    let cap = pin_capture(&driver, &store, &state, &listener, "valid").unwrap();
    let mut req = restore_request(cap.snapshot_digest);
    req.selector = selector;
    let overlay = avd.join("userdata-qemu.img.qcow2");
    fs::write(&overlay, b"outside the pinned path").unwrap();
    assert_invalid_checkpoint(&driver, &store, &listener, &req);
    let mut overlay_capture = capture_request(Some("overlay"));
    overlay_capture.selector = req.selector.clone();
    assert_eq!(
        driver.capture(&store, &overlay_capture).unwrap_err().code,
        DriverErrorCode::CapabilityUnsupported
    );
    assert!(!state.lock().unwrap().snapshots.contains("overlay"));
    fs::remove_file(&overlay).unwrap();
    for path in [
        sdk.join("system.img"),
        sdk.join("kernel-ranchu"),
        sdk.join("ramdisk.img"),
        avd.join("snapshots/valid/userdata-qemu.img"),
    ] {
        let original = fs::read(&path).unwrap();
        fs::write(&path, vec![0x55; original.len()]).unwrap();
        assert_invalid_checkpoint(&driver, &store, &listener, &req);
        fs::write(&path, original).unwrap();
    }
    let disk = avd.join("snapshots/valid/userdata-qemu.img");
    fs::remove_file(&disk).unwrap();
    assert_invalid_checkpoint(&driver, &store, &listener, &req);
    fs::write(disk, b"raw-disk-v1").unwrap();
    fs::remove_dir_all(&sdk).unwrap();
    assert_invalid_checkpoint(&driver, &store, &listener, &req);
    let mut absent_capture = capture_request(Some("absent"));
    absent_capture.selector = req.selector.clone();
    assert_eq!(
        driver.capture(&store, &absent_capture).unwrap_err().code,
        DriverErrorCode::CapabilityUnsupported
    );
    let state = state.lock().unwrap();
    assert!(!state.snapshots.contains("absent"));
    assert_no_console_connection(listener);
}

#[test]
fn avd_inventory_requires_matching_abi_and_complete_boot_files() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, _, _) = fixture(tmp.path());
    let config = tmp.path().join("avds/pixel9.avd/config.ini");
    let sdk = tmp.path().join("sdk").join(IMAGE_DIR);
    let original = fs::read(&config).unwrap();
    for invalid in [
        "".to_owned(),
        format!("image.sysdir.1={IMAGE_DIR}/\n"),
        "abi.type=x86_64\n".into(),
        "abi.type=x86_64\nimage.sysdir.1=system-images/android-35/google_apis/arm64-v8a/\n".into(),
        "abi.type=x86_64\nimage.sysdir.1=system-images/android-34/google_apis/x86_64/\n".into(),
    ] {
        fs::write(&config, invalid).unwrap();
        let report = driver.probe(deadline());
        // The emulator that already runs can be used, but none can be started.
        assert_eq!(report.node.supported_steps, vec![Verify]);
        assert!(
            !report
                .supported_runtimes
                .iter()
                .any(|r| r.starts_with("avd:"))
        );
    }
    fs::write(&config, original).unwrap();
    fs::write(sdk.join("source.properties"), b"AndroidVersion.ApiLevel=35").unwrap();
    for missing in ["kernel-ranchu", "system.img", "ramdisk.img"] {
        let file = sdk.join(missing);
        fs::remove_file(&file).unwrap();
        assert!(driver.probe(deadline()).supported_runtimes.is_empty());
        symlink(sdk.join("source.properties"), &file).unwrap();
        assert!(driver.probe(deadline()).supported_runtimes.is_empty());
        fs::remove_file(&file).unwrap();
        write_boot_files(&sdk);
    }
    let report = driver.probe(deadline());
    assert!(report.node.supported_steps.contains(&Boot));
}

#[test]
fn malformed_pax_record_lengths_are_refused_without_panicking() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = archive_fixture(tmp.path());
    for len in [usize::MAX, 0, 1, 2, 3, 4] {
        let mut tar = Vec::new();
        let records = format!("6 x=a\n{len} path=files/test\n");
        append_tar_entry(&mut tar, "PaxHeader", b'x', records.as_bytes(), "");
        append_tar_entry(&mut tar, "files/test", b'0', b"bytes", "");
        finish_tar(&mut tar);
        assert_eq!(
            capture_archive(&driver, &state, &store, tar)
                .unwrap_err()
                .code,
            DriverErrorCode::ContainerViolation
        );
    }
}

#[test]
fn checkpoint_lock_contention_obeys_request_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let locks = tmp.path().join("simbox-home/android/locks");
    fs::create_dir_all(&locks).unwrap();
    let lock = fs::File::create(locks.join("pixel9.lock")).unwrap();
    lock.lock().unwrap();
    // Release the guard even if a regression blocks in flock.
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        let mut req = capture_request(Some("contended"));
        req.timeout = Duration::from_millis(100);
        tx.send(driver.capture(&store, &req)).unwrap();
    });
    let result = rx.recv_timeout(TIMEOUT);
    drop(lock);
    worker.join().unwrap();
    assert_eq!(result.unwrap().unwrap_err().code, DriverErrorCode::Timeout);
    assert!(state.lock().unwrap().snapshots.is_empty());
}

fn teardown_request(serial: &str) -> TeardownRequest {
    TeardownRequest {
        selector: pixel_selector(serial),
        mode: TeardownMode::Stop,
        require_confirmed_identity: true,
        timeout: TIMEOUT,
    }
}

#[test]
fn teardown_never_falls_back_to_reusable_serial_or_transport() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, _) = fixture(tmp.path());
    let mut req = teardown_request("emulator-5554");
    state
        .lock()
        .unwrap()
        .devices
        .push(pixel_device("emulator-5554"));
    assert_eq!(
        driver.teardown(&req).unwrap_err().code,
        DriverErrorCode::IdentityAmbiguous
    );
    state.lock().unwrap().devices.pop();
    for transport_id in [Some("9".to_owned()), None] {
        state.lock().unwrap().devices[0].transport_id = transport_id.clone();
        req.selector.expected_identity = Some(DeviceIdentity::Android {
            avd_name: seg("pixel9"),
            serial: "emulator-5554".into(),
            transport_id,
        });
        let e = driver.teardown(&req).unwrap_err();
        assert_eq!(e.code, DriverErrorCode::UnconfirmedEffect);
        assert!(e.ownership_unconfirmed);
    }
    let state = state.lock().unwrap();
    assert_eq!(state.kill_calls, 0);
    assert_eq!(state.devices.len(), 1);
}

fn refused_console() -> (socket2::Socket, String) {
    // Reserve a loopback port without listening so connect must fail.
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket
        .bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let serial = format!(
        "emulator-{}",
        socket.local_addr().unwrap().as_socket().unwrap().port()
    );
    (socket, serial)
}

#[test]
fn refused_console_connection_does_not_dispatch_adb_kill() {
    let (_socket, serial) = refused_console();
    let tmp = tempfile::tempdir().unwrap();
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        devices: vec![pixel_device(&serial)],
        ..Default::default()
    });
    let mut cfg = test_config(tmp.path());
    cfg.console_shutdown_enabled = true;
    let driver = AndroidDriver::with_config(seg("local-android"), runner, cfg);
    let error = driver.teardown(&teardown_request(&serial)).unwrap_err();
    assert_eq!(error.code, DriverErrorCode::UnconfirmedEffect);
    assert!(error.ownership_unconfirmed);
    assert_eq!(state.lock().unwrap().kill_calls, 0);
}

#[test]
fn bound_console_refuses_same_name_replacement_and_unterminated_overflow() {
    let tmp = tempfile::tempdir().unwrap();
    for overflow in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let serial = format!("emulator-{}", listener.local_addr().unwrap().port());
        let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
            has_adb: true,
            devices: vec![pixel_device(&serial)],
            ..Default::default()
        });
        let mut cfg = test_config(tmp.path());
        cfg.console_shutdown_enabled = true;
        let driver = AndroidDriver::with_config(seg("local-android"), runner, cfg);
        let server_state = Arc::clone(&state);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if overflow {
                // Keep the socket open. Reading until LF would time out.
                stream.write_all(&vec![b'x'; 64 * 1024]).unwrap();
            } else {
                stream.write_all(b"OK\n").unwrap();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.trim(), "avd name");
                server_state.lock().unwrap().devices[0].transport_id = Some("10".to_owned());
                stream.write_all(b"pixel9\nOK\n").unwrap();
                line.clear();
            }
            assert_eq!(
                reader.read_line(&mut line).unwrap(),
                0,
                "unexpected command {line}"
            );
        });
        let error = driver.teardown(&teardown_request(&serial)).unwrap_err();
        server.join().unwrap();
        if overflow {
            assert!(error.message.contains("Overflow"), "{error:?}");
        } else {
            assert_eq!(error.code, DriverErrorCode::IdentityMismatch);
        }
        assert_eq!(state.lock().unwrap().kill_calls, 0);
    }
}

#[test]
fn acknowledged_kill_with_failed_inventory_leaves_ownership_unconfirmed() {
    let tmp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let serial = format!("emulator-{}", listener.local_addr().unwrap().port());
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        devices: vec![pixel_device(&serial)],
        ..Default::default()
    });
    let mut cfg = test_config(tmp.path());
    cfg.console_shutdown_enabled = true;
    let driver = AndroidDriver::with_config(seg("local-android"), runner, cfg);
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
        stream.write_all(b"OK\n").unwrap();
        assert_eq!(lines.next().unwrap().unwrap(), "avd name");
        stream.write_all(b"pixel9\nOK\n").unwrap();
        assert_eq!(lines.next().unwrap().unwrap(), "kill");
        state.lock().unwrap().fail_inventory = true;
        stream.write_all(b"OK\n").unwrap();
    });
    let error = driver.teardown(&teardown_request(&serial)).unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code, DriverErrorCode::CommandFailed);
    assert!(error.message.contains("inventory unavailable"));
    assert!(error.ownership_unconfirmed);
}

#[test]
fn mode_a_restores_maximum_payload_with_tar_framing() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, _, store) = fixture(tmp.path());
    let dir = tmp.path().join("guest/files");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("payload.bin");
    fs::File::create(&file)
        .unwrap()
        .set_len(MAX_SIMSTATE_DATA_BYTES)
        .unwrap();
    let mut capture = capture_request(None);
    capture.timeout = Duration::from_secs(120);
    let cap = driver.capture(&store, &capture).unwrap();
    fs::remove_file(&file).unwrap();
    let mut restore = restore_request(cap.snapshot_digest);
    restore.timeout = capture.timeout;
    driver.restore(&store, &restore).unwrap();
    assert_eq!(fs::metadata(file).unwrap().len(), MAX_SIMSTATE_DATA_BYTES);
}

#[test]
fn quick_boot_capture_after_restore_pins_both_saved_disks_and_ram() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, selector) = bind_pixel(&state);
    let avd = paired_layout(tmp.path());
    let parent = avd.join("snapshots/paired");
    let child = avd.join("snapshots/second");
    fs::write(parent.join("textures.bin"), b"parent textures").unwrap();
    let first = pin_capture(&driver, &store, &state, &listener, "paired").unwrap();
    let mut restore = restore_request(first.snapshot_digest);
    restore.selector = selector;
    let server = quick_boot_console(listener.try_clone().unwrap(), "paired", || "pixel9");
    driver.restore(&store, &restore).unwrap();
    server.join().unwrap();

    // Mutate the guest's active cluster, then save a second internal
    // snapshot with its own L1/L2 and data, preserving the first mapping.
    let overlay = avd.join("userdata-qemu.img.qcow2");
    let mut disk = fs::read(&overlay).unwrap();
    disk[9 * CLUSTER..].fill(0xcd);
    save_second_mapping(&mut disk);
    fs::write(&overlay, &disk).unwrap();
    fs::create_dir(&child).unwrap();
    let mut pb = fs::read(parent.join("snapshot.pb")).unwrap();
    pb.extend(b"\x6a\x06paired");
    fs::write(child.join("snapshot.pb"), pb).unwrap();
    fs::write(child.join("ram.bin"), b"mutated").unwrap();
    let captured = pin_capture(&driver, &store, &state, &listener, "second").unwrap();
    assert_ne!(first.snapshot_digest, captured.snapshot_digest);
    restore.snapshot_digest = captured.snapshot_digest;
    disk[9 * CLUSTER..10 * CLUSTER].fill(0xef);
    fs::write(&overlay, &disk).unwrap();
    let server = quick_boot_console(listener.try_clone().unwrap(), "second", || "pixel9");
    driver.restore(&store, &restore).unwrap();
    server.join().unwrap();

    for at in [7 * CLUSTER, 12 * CLUSTER] {
        disk[at] ^= 1;
        fs::write(&overlay, &disk).unwrap();
        assert_invalid_checkpoint(&driver, &store, &listener, &restore);
        disk[at] ^= 1;
    }
    fs::write(&overlay, disk).unwrap();
    let moved = child.join("parents/paired/textures.bin");
    fs::create_dir_all(moved.parent().unwrap()).unwrap();
    fs::rename(parent.join("textures.bin"), &moved).unwrap();
    assert_invalid_checkpoint(&driver, &store, &listener, &restore);
    fs::rename(moved, parent.join("textures.bin")).unwrap();
    fs::remove_dir_all(child.join("parents")).unwrap();
    fs::write(parent.join("ram.bin"), b"bad").unwrap();
    assert_invalid_checkpoint(&driver, &store, &listener, &restore);
    fs::remove_dir_all(parent).unwrap();
    assert_invalid_checkpoint(&driver, &store, &listener, &restore);
    assert!(child.is_dir());
}

#[test]
fn quick_boot_refuses_cyclic_parents_and_cleans_only_the_new_tag() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, _) = bind_pixel(&state);
    let avd = tmp.path().join("avds/pixel9.avd");
    for (tag, parent) in [("one", "two"), ("two", "one")] {
        let dir = avd.join("snapshots").join(tag);
        fs::create_dir_all(&dir).unwrap();
        let disk = dir.join("data.img");
        fs::write(&disk, b"disk").unwrap();
        let mut pb = snapshot_metadata(&tmp.path().join("sdk").join(IMAGE_DIR), &disk);
        pb.extend([106, 3]);
        pb.extend(parent.as_bytes());
        fs::write(dir.join("snapshot.pb"), pb).unwrap();
        fs::write(dir.join("ram.bin"), tag).unwrap();
    }
    let err = pin_capture(&driver, &store, &state, &listener, "two").unwrap_err();
    assert_eq!(err.code, DriverErrorCode::CapabilityUnsupported);
    assert!(!err.requires_reconciliation());
    assert!(!avd.join("snapshots/two").exists());
    assert_eq!(fs::read(avd.join("snapshots/one/ram.bin")).unwrap(), b"one");
    assert!(state.lock().unwrap().snapshots.is_empty());
}

#[test]
fn quick_boot_failed_publication_deletes_the_new_checkpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, _) = bind_pixel(&state);
    let root = tmp.path().join("simbox-home/android");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("tmp"), b"block manifest staging").unwrap();
    let error = pin_capture(&driver, &store, &state, &listener, "staging").unwrap_err();
    assert_eq!(error.code, DriverErrorCode::IoError);
    assert!(
        !tmp.path()
            .join("avds/pixel9.avd/snapshots/staging")
            .exists()
    );
    assert!(state.lock().unwrap().snapshots.is_empty());
}

#[test]
fn quick_boot_rejects_unlisted_existing_directory_and_cleans_partial_saves() {
    for case in [
        "existing",
        "disconnected",
        "refused",
        "resume-failed",
        "replaced",
        "console-cleaned",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (driver, state, store) = fixture(tmp.path());
        let (listener, selector) = bind_pixel(&state);
        let mut request = capture_request(Some("partial"));
        request.selector = selector;
        let tag = tmp.path().join("avds/pixel9.avd/snapshots/partial");
        let payload = tag.join("ram.bin");
        if case == "existing" {
            fs::create_dir_all(&tag).unwrap();
            fs::write(&payload, b"original").unwrap();
        }
        let snap = tag.clone();
        let server = thread::spawn(move || {
            let (mut stream, mut commands) = accept_console(&listener);
            stream.write_all(b"OK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd name");
            stream.write_all(b"pixel9\nOK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd snapshot list");
            stream.write_all(b"OK\n").unwrap();
            if case == "existing" {
                assert!(commands.next().is_none());
                return;
            }
            assert_eq!(
                commands.next().unwrap().unwrap(),
                "avd snapshot save partial"
            );
            assert!(snap.is_dir());
            fs::write(snap.join("ram.bin"), b"partial").unwrap();
            if case == "disconnected" {
                return;
            }
            if case == "resume-failed" {
                stream.write_all(b"OK\n").unwrap();
                assert_eq!(commands.next().unwrap().unwrap(), "avd stop");
                stream.write_all(b"OK\n").unwrap();
                assert_eq!(commands.next().unwrap().unwrap(), "avd start");
            }
            stream.write_all(b"KO: refused\n").unwrap();
            assert_eq!(
                commands.next().unwrap().unwrap(),
                "avd snapshot delete partial"
            );
            if matches!(case, "replaced" | "console-cleaned") {
                fs::remove_dir_all(&snap).unwrap();
                if case == "replaced" {
                    fs::create_dir(&snap).unwrap();
                    fs::write(snap.join("ram.bin"), b"replacement").unwrap();
                }
                stream.write_all(b"OK\n").unwrap();
            } else {
                stream.write_all(b"KO: incomplete\n").unwrap();
            }
        });
        let error = driver.capture(&store, &request).unwrap_err();
        server.join().unwrap();
        if case == "existing" {
            assert_eq!(error.code, DriverErrorCode::InvalidInput);
            assert_eq!(fs::read(payload).unwrap(), b"original");
        } else if case == "replaced" {
            assert_eq!(fs::read(payload).unwrap(), b"replacement");
            assert!(error.requires_reconciliation());
        } else {
            assert!(!tag.exists(), "{case}");
            assert_eq!(
                error.requires_reconciliation(),
                case != "console-cleaned",
                "{case}"
            );
        }
    }
}

#[test]
fn missing_console_token_is_reported_during_inventory_and_bound_handshake() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, selector) = bind_pixel(&state);
    let check = |error: DriverError| {
        assert_eq!(error.code, DriverErrorCode::MissingCapability);
        assert!(error.message.contains(".emulator_console_auth_token"));
        assert!(!error.ownership_unconfirmed);
        assert!(!error.requires_reconciliation());
    };
    let serial = state.lock().unwrap().devices[0].serial.clone();
    let mut request = capture_request(Some("auth"));
    request.selector = selector;
    for reply in [
        "KO: unknown command, try 'help'\n",
        "Authentication required\n",
        "",
    ] {
        state.lock().unwrap().name_reply = Some((serial.clone(), reply.into()));
        let devices = driver.list_devices(deadline()).unwrap();
        assert_eq!(devices[0].state, "console_auth_required");
        check(driver.capture(&store, &request).unwrap_err());
        check(driver.teardown(&teardown_request(&serial)).unwrap_err());
    }
    state.lock().unwrap().name_reply = None;
    let server = thread::spawn(move || {
        let (mut stream, mut commands) = accept_console(&listener);
        stream
            .write_all(b"Android Console: Authentication required\r\nOK\r\n")
            .unwrap();
        assert!(commands.next().is_none());
    });
    check(driver.capture(&store, &request).unwrap_err());
    server.join().unwrap();
    assert!(
        !state
            .lock()
            .unwrap()
            .recorded_cmds
            .iter()
            .flatten()
            .any(|arg| arg == "force-stop")
    );
}

#[test]
fn android_lease_contention_is_clean_and_released_reconcile_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, selector) = bind_pixel(&state);
    let root = tmp.path().join("leases");
    let identity = selector.expected_identity.as_ref().unwrap();
    let winner = LeaseCoordinator::open_local(&root, &driver, identity).unwrap();
    let grant = winner
        .acquire_leased(
            &driver,
            &selector,
            RunId::new("winner").unwrap(),
            deadline(),
        )
        .unwrap();
    let prior = winner.snapshot().unwrap();
    let calls = state.lock().unwrap().recorded_cmds.len();
    let Err(busy) = LeaseCoordinator::open_local(&root, &driver, identity) else {
        panic!("concurrent writer accepted");
    };
    assert_eq!(busy.code, DriverErrorCode::LeaseBusy);
    assert_eq!(serde_json::to_string(&busy.code).unwrap(), "\"lease_busy\"");
    assert!(!busy.ownership_unconfirmed);
    assert!(!busy.requires_reconciliation());
    assert_eq!(state.lock().unwrap().recorded_cmds.len(), calls);
    assert_eq!(winner.snapshot().unwrap(), prior);
    let mut request = capture_request(Some("winner"));
    request.selector = selector.clone();
    let server = capture_console(&listener, &state, "winner");
    winner
        .capture_leased(&driver, &grant, &store, &request)
        .unwrap();
    server.join().unwrap();
    winner.release_leased(grant).unwrap();
    drop(winner);
    let reopened = LeaseCoordinator::open_local(&root, &driver, identity).unwrap();
    let clean = reopened.snapshot().unwrap();
    assert!(matches!(clean.state, SlotState::Released(_)));
    reopened
        .reconcile_recovering(&driver, &selector, deadline())
        .unwrap();
    assert_eq!(reopened.snapshot().unwrap(), clean);
    let mut wrong = selector.clone();
    wrong.name = seg("other");
    assert_eq!(
        reopened
            .reconcile_recovering(&driver, &wrong, deadline())
            .unwrap_err()
            .code,
        DriverErrorCode::IdentityMismatch
    );
}

#[test]
fn unauthenticated_peer_does_not_block_verified_capture_or_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let (runner, state) = FakeAndroidRunner::new(FakeAndroidState {
        has_adb: true,
        devices: vec![pixel_device("emulator-5554")],
        avd_dir: Some(tmp.path().join("avds/pixel9.avd")),
        ..Default::default()
    });
    let mut config = pixel_config(tmp.path());
    config.console_shutdown_enabled = true;
    let driver = AndroidDriver::with_config(seg("local-android"), runner, config);
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    let (listener, selector) = bind_pixel(&state);
    let serial = state.lock().unwrap().devices[0].serial.clone();
    let other = if serial == "emulator-5556" {
        "emulator-5558"
    } else {
        "emulator-5556"
    };
    {
        let mut adb = state.lock().unwrap();
        adb.devices.insert(
            0,
            FakeDevice {
                transport_id: Some("10".into()),
                ..pixel_device(other)
            },
        );
        adb.name_reply = Some((other.into(), "Authentication required\n".into()));
    }
    let devices = driver.list_devices(deadline()).unwrap();
    assert_eq!(devices.len(), 2);
    assert_eq!(devices[0].identity, selector.expected_identity.unwrap());
    assert_eq!(devices[1].state, "console_auth_required");
    assert!(devices[1].ownership_unconfirmed);
    pin_capture(&driver, &store, &state, &listener, "verified").unwrap();
    let killed = state.clone();
    let server = thread::spawn(move || {
        let (mut stream, mut commands) = accept_console(&listener);
        stream.write_all(b"OK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd name");
        stream.write_all(b"pixel9\nOK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "kill");
        killed.lock().unwrap().devices.retain(|d| d.serial == other);
        stream.write_all(b"OK\n").unwrap();
    });
    let stopped = driver.teardown(&teardown_request(&serial)).unwrap();
    server.join().unwrap();
    assert_eq!(stopped.observation, Observation::AllEffectsCleared);
    assert_eq!(state.lock().unwrap().devices[0].serial, other);
}

#[test]
fn quick_boot_save_reply_cannot_grant_ownership_of_a_replacement() {
    for (reply, replaced) in [("KO: refused\n", true), ("OK\n", true), ("OK\n", false)] {
        let tmp = tempfile::tempdir().unwrap();
        let (driver, state, store) = fixture(tmp.path());
        let (listener, selector) = bind_pixel(&state);
        let mut request = capture_request(Some("reserved"));
        request.selector = selector;
        let tag = tmp.path().join("avds/pixel9.avd/snapshots/reserved");
        let snap = tag.clone();
        let server = thread::spawn(move || {
            let (mut stream, mut commands) = accept_console(&listener);
            stream.write_all(b"OK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd name");
            stream.write_all(b"pixel9\nOK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd snapshot list");
            stream.write_all(b"OK\n").unwrap();
            assert_eq!(
                commands.next().unwrap().unwrap(),
                "avd snapshot save reserved"
            );
            fs::remove_dir(&snap).unwrap();
            if replaced {
                fs::create_dir(&snap).unwrap();
                fs::write(snap.join("ram.bin"), b"foreign").unwrap();
            }
            stream.write_all(reply.as_bytes()).unwrap();
            assert!(
                commands.next().is_none(),
                "no pause or delete after ownership loss"
            );
        });
        let error = driver.capture(&store, &request).unwrap_err();
        server.join().unwrap();
        assert!(error.ownership_unconfirmed && error.requires_reconciliation());
        if replaced {
            assert_eq!(fs::read(tag.join("ram.bin")).unwrap(), b"foreign");
        } else {
            assert!(!tag.exists());
        }
    }
}

#[test]
fn quick_boot_accepts_sixteen_tags_and_rolls_back_only_the_seventeenth() {
    let tmp = tempfile::tempdir().unwrap();
    let (driver, state, store) = fixture(tmp.path());
    let (listener, selector) = bind_pixel(&state);
    let snapshots = tmp.path().join("avds/pixel9.avd/snapshots");
    let sdk = tmp.path().join("sdk").join(IMAGE_DIR);
    let mut saved = Vec::new();
    for i in 1..=17 {
        let tag = format!("snap{i}");
        let dir = snapshots.join(&tag);
        fs::create_dir_all(&dir).unwrap();
        let disk = dir.join("data.img");
        fs::write(&disk, tag.as_bytes()).unwrap();
        let mut pb = snapshot_metadata(&sdk, &disk);
        if i > 1 {
            let parent = format!("snap{}", i - 1);
            pb.extend([106, parent.len() as u8]);
            pb.extend(parent.as_bytes());
        }
        fs::write(dir.join("snapshot.pb"), &pb).unwrap();
        fs::write(dir.join("ram.bin"), tag.as_bytes()).unwrap();
        if i <= 16 {
            saved.push((dir.clone(), tag.clone(), pb));
        }
        if i == 16 {
            let cap = pin_capture(&driver, &store, &state, &listener, &tag).unwrap();
            let mut req = restore_request(cap.snapshot_digest);
            req.selector = selector.clone();
            let server = quick_boot_console(listener.try_clone().unwrap(), "snap16", || "pixel9");
            driver.restore(&store, &req).unwrap();
            server.join().unwrap();
        } else if i == 17 {
            let error = pin_capture(&driver, &store, &state, &listener, &tag).unwrap_err();
            assert_eq!(error.code, DriverErrorCode::CapabilityUnsupported);
            assert!(!error.requires_reconciliation());
            assert!(!dir.exists());
        }
    }
    for (dir, tag, metadata) in saved {
        assert_eq!(fs::read(dir.join("ram.bin")).unwrap(), tag.as_bytes());
        assert_eq!(fs::read(dir.join("data.img")).unwrap(), tag.as_bytes());
        assert_eq!(fs::read(dir.join("snapshot.pb")).unwrap(), metadata);
    }
    assert_eq!(
        state.lock().unwrap().snapshots,
        BTreeSet::from(["snap16".to_owned()])
    );
}

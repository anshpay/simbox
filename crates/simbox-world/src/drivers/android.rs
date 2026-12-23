//! Tier 1 Android Emulator `WorldDriver` (`DRIVERS_SPEC.md` §4.1).
//!
//! Zero eager probing at construction time; zero root privileges; strict
//! identity-bound selectors, APK binary `AndroidManifest.xml` verification,
//! debuggable `run-as` tar streaming with reconciled rollback, payload-pinned
//! AVD Quick Boot checkpoints, and bound emulator console teardown.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use flate2::{Crc, read::DeflateDecoder};
use rustix::{
    fs::{FileType, FlockOperation, Mode, OFlags},
    process::{Pid, Signal, kill_process_group},
};
use sha2::{Digest, Sha256};
use simbox_kernel::{
    MonotonicGen, SafeRelPath, SafeSegment, Sha256Digest,
    lease::{Evidence, Observation},
    provenance::{BackendKind, HardwareProvenance, NodeCapabilities, StepKind},
};

use super::*;
use crate::cow;

mod motion;
mod qcow2;
use qcow2::L1Digest;
#[cfg(test)]
mod quick_boot_tests;

const ENROLLED_ROOTS: [&str; 3] = ["databases", "shared_prefs", "files"];
const DEFAULT_STDIO_LIMIT: usize = 256 * 1024;
// Allow bounded framing (headers, padding and terminators) beyond the file data cap.
const TAR_STREAM_LIMIT: usize = MAX_SIMSTATE_DATA_BYTES as usize + 8 * 1024 * 1024;
const MAX_APK_CENTRAL_DIR_BYTES: usize = 8 * 1024 * 1024;
const MAX_APK_XML_BYTES: usize = 4 * 1024 * 1024;
const MAX_APK_INFLATE_RATIO: u64 = 200;
const MAX_SCAN_ENTRIES: usize = 1024;
const MAX_QUICK_BOOT_CHAIN: usize = 16;
const QUICK_BOOT_RESUME_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONSOLE_AUTH_TOKEN_BYTES: usize = 4096;
const MAX_CONSOLE_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_PAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_GNU_LONGNAME_BYTES: usize = 4096;
const AXML_NONE: u32 = 0xFFFF_FFFF;

const DEBUGGABLE_HINT: &str =
    "Rebuild with debuggable=true or use device_snapshot_tag for AVD Quick Boot snapshots.";

const ALLOWED_GPU_MODES: [&str; 7] = [
    "auto",
    "host",
    "swiftshader_indirect",
    "angle_indirect",
    "guest",
    "off",
    "mesa",
];

const ACCEL_FAILURE_MARKERS: [&str; 8] = [
    "is not installed",
    "no cpu acceleration",
    "kvm is required",
    "not supported",
    "cannot be started",
    "permission denied",
    "please ensure kvm",
    "accel is not",
];

/// Configuration for `AndroidDriver`. Defaults lazily inspect host environment
/// only when `probe()` or a lifecycle method is invoked; tests may inject
/// isolated paths, host OS/arch, and acceleration/GPU overrides without
/// reading real host state.
#[derive(Clone, Debug)]
pub struct AndroidDriverConfig {
    pub host_os: String,
    pub host_arch: String,
    /// Explicit SDK roots (`ANDROID_HOME` / `ANDROID_SDK_ROOT`). When `None`,
    /// resolved lazily from process environment variables.
    pub sdk_roots: Option<Vec<PathBuf>>,
    /// Explicit AVD home directories (`ANDROID_AVD_HOME` / `~/.android/avd`).
    /// When `None`, resolved lazily from process environment variables.
    pub avd_home_dirs: Option<Vec<PathBuf>>,
    /// Explicit `SIMBOX_HOME` for logs, locks, and private temporary staging.
    pub simbox_home: Option<PathBuf>,
    /// Explicit override for `/dev/kvm` availability (tests).
    pub kvm_override: Option<bool>,
    /// Explicit override for host GPU detection (tests): `Some(None)` forces
    /// headless CPU-only `swiftshader_indirect`, `Some(Some(name))` reports GPU.
    pub gpu_override: Option<Option<String>>,
    /// Explicit paths searched for emulator console auth token (tests).
    pub console_auth_token_paths: Option<Vec<PathBuf>>,
    /// Treat `adb` as set to use another computer, whatever the environment says (tests).
    pub assume_remote_adb: bool,
    /// Allow shutdown over a verified, bound loopback TCP console only.
    pub console_shutdown_enabled: bool,
    /// When `true`, launch `emulator` through the injected `ToolRunner` (used
    /// for mock/scripted tests). When `false` (`new_default()`), spawn a
    /// detached process group with private `0o600` log file.
    pub launch_via_tool_runner: bool,
    /// Polling cadence for boot readiness and teardown disappearance checks.
    pub poll_interval: Duration,
}

impl Default for AndroidDriverConfig {
    fn default() -> Self {
        Self {
            host_os: canonical_host_os(std::env::consts::OS),
            host_arch: std::env::consts::ARCH.to_owned(),
            sdk_roots: None,
            avd_home_dirs: None,
            simbox_home: None,
            kvm_override: None,
            gpu_override: None,
            console_auth_token_paths: None,
            assume_remote_adb: false,
            console_shutdown_enabled: true,
            launch_via_tool_runner: false,
            poll_interval: Duration::from_millis(250),
        }
    }
}

pub struct AndroidDriver {
    id: SafeSegment,
    runner: Arc<dyn ToolRunner>,
    config: AndroidDriverConfig,
    quick_boot_resume_timeout: Duration,
}

impl AndroidDriver {
    /// O(1) default constructor with zero subprocesses and zero filesystem I/O.
    pub fn new_default() -> Self {
        let Ok(id) = SafeSegment::new("local-android") else {
            unreachable!("fixed ASCII node ID is a valid segment")
        };
        Self::with_config(
            id,
            Arc::new(DefaultToolRunner),
            AndroidDriverConfig::default(),
        )
    }

    /// Construct with an injectable `ToolRunner` (defaults to runner-mediated
    /// emulator launch and short poll interval for deterministic tests).
    pub fn with_runner(id: SafeSegment, runner: Arc<dyn ToolRunner>) -> Self {
        let config = AndroidDriverConfig {
            launch_via_tool_runner: true,
            poll_interval: Duration::from_millis(1),
            ..AndroidDriverConfig::default()
        };
        Self::with_config(id, runner, config)
    }

    /// Construct with full explicit configuration and injectable `ToolRunner`.
    pub fn with_config(
        id: SafeSegment,
        runner: Arc<dyn ToolRunner>,
        mut config: AndroidDriverConfig,
    ) -> Self {
        config.host_os = canonical_host_os(&config.host_os);
        Self {
            id,
            runner,
            config,
            quick_boot_resume_timeout: QUICK_BOOT_RESUME_TIMEOUT,
        }
    }

    /// Shorten the independent Quick Boot resume budget. Zero and values
    /// above 15 seconds use the default so cleanup cannot be disabled.
    pub fn with_quick_boot_resume_timeout(mut self, timeout: Duration) -> Self {
        self.quick_boot_resume_timeout = if timeout.is_zero() {
            QUICK_BOOT_RESUME_TIMEOUT
        } else {
            timeout.min(QUICK_BOOT_RESUME_TIMEOUT)
        };
        self
    }
}

fn canonical_host_os(raw: &str) -> String {
    match raw {
        "macos" | "darwin" => "darwin".to_owned(),
        other => other.to_owned(),
    }
}

fn is_supported_host(host_os: &str, host_arch: &str) -> bool {
    matches!(host_os, "linux" | "darwin") && matches!(host_arch, "x86_64" | "aarch64" | "arm64")
}

fn err(code: DriverErrorCode, message: impl Into<String>, hint: Option<&str>) -> DriverError {
    DriverError {
        code,
        message: message.into(),
        hint: hint.map(str::to_owned),
        ownership_unconfirmed: false,
        source: None,
    }
}

fn unconfirmed_err(
    code: DriverErrorCode,
    message: impl Into<String>,
    hint: Option<&str>,
) -> DriverError {
    DriverError {
        code,
        message: message.into(),
        hint: hint.map(str::to_owned),
        ownership_unconfirmed: true,
        source: None,
    }
}

fn remaining_budget(deadline: Instant, cap: Duration) -> DriverResult<Duration> {
    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| err(DriverErrorCode::Timeout, "operation deadline expired", None))?;
    Ok(rem.min(cap))
}

fn sanitize_single_line(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !out.is_empty() && !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
        if out.len() >= max_len {
            break;
        }
    }
    out.trim().to_owned()
}

/// Validates Android application/package IDs per `DRIVERS_SPEC.md` §4.1:
/// `^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`, length <= 255.
pub fn is_valid_android_package(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 255 || !pkg.contains('.') {
        return false;
    }
    pkg.split('.').all(|seg| {
        !seg.is_empty()
            && seg.as_bytes()[0].is_ascii_alphabetic()
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn validate_android_package(pkg: &str, code: DriverErrorCode) -> DriverResult<()> {
    if !is_valid_android_package(pkg) {
        return Err(err(
            code,
            format!(
                "invalid Android package identifier '{}'",
                sanitize_single_line(pkg, 64)
            ),
            Some("Provide a valid reverse-DNS Android package ID such as 'com.example.app'."),
        ));
    }
    Ok(())
}

fn validate_gpu_mode(mode: &str) -> DriverResult<()> {
    if ALLOWED_GPU_MODES.contains(&mode) {
        Ok(())
    } else {
        Err(err(
            DriverErrorCode::InvalidInput,
            format!(
                "unsupported Android emulator gpu_mode '{}'",
                sanitize_single_line(mode, 64)
            ),
            Some("Use one of: auto, host, swiftshader_indirect, angle_indirect, guest, off, mesa."),
        ))
    }
}

fn parse_emulator_port(serial: &str) -> Option<u16> {
    let port_str = serial.strip_prefix("emulator-")?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

/// Whether nothing answers where this emulator's console would be. An empty list
/// from `adb` is not enough, as the emulator may be known to another `adb` server.
fn console_is_closed(serial: &str, deadline: Instant) -> bool {
    let (Some(port), Ok(timeout)) = (
        parse_emulator_port(serial),
        remaining_budget(deadline, Duration::from_secs(2)),
    ) else {
        return false;
    };
    TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), timeout)
        .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
}

/// Whether the settings that `adb` reads keep it on this computer's server.
fn is_local_adb_server(socket: &str, address: &str) -> bool {
    let is_local_host = |host: &str| {
        let address = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
        matches!(host, "" | "localhost")
            || address
                .unwrap_or(host)
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    };
    let is_port = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    let is_local_socket = match socket.strip_prefix("tcp:") {
        Some(port) if is_port(port) => true,
        Some(server) => is_local_host(server.rsplit_once(':').map_or(server, |(host, _)| host)),
        None => socket.is_empty() || socket.starts_with("local"),
    };
    is_local_socket && is_local_host(address)
}

fn is_valid_transport_id(tid: &str) -> bool {
    !tid.is_empty()
        && tid.bytes().all(|b| b.is_ascii_digit())
        && tid.parse::<u64>().is_ok_and(|n| n > 0)
}

#[derive(Clone, Debug)]
struct ExpectedAndroid {
    avd_name: SafeSegment,
    serial: String,
    transport_id: Option<String>,
}

fn validate_selector_identity(selector: &DeviceSelector) -> DriverResult<Option<ExpectedAndroid>> {
    let Some(expected) = &selector.expected_identity else {
        return Ok(None);
    };
    match expected {
        DeviceIdentity::Android {
            avd_name,
            serial,
            transport_id,
        } => {
            if avd_name != &selector.name {
                return Err(err(
                    DriverErrorCode::IdentityMismatch,
                    format!(
                        "selector name '{}' does not match expected Android AVD '{}'",
                        selector.name, avd_name
                    ),
                    Some("Match selector.name to expected_identity.avd_name."),
                ));
            }
            if parse_emulator_port(serial).is_none() {
                return Err(err(
                    DriverErrorCode::IdentityMismatch,
                    format!(
                        "expected Android serial '{}' is not a valid emulator-<port> identity",
                        sanitize_single_line(serial, 64)
                    ),
                    Some("Provide a canonical emulator-<port> serial."),
                ));
            }
            if let Some(tid) = transport_id
                && !is_valid_transport_id(tid)
            {
                return Err(err(
                    DriverErrorCode::IdentityMismatch,
                    format!(
                        "expected Android transport_id '{}' is invalid",
                        sanitize_single_line(tid, 32)
                    ),
                    Some("Provide a positive numeric ADB transport_id."),
                ));
            }
            Ok(Some(ExpectedAndroid {
                avd_name: avd_name.clone(),
                serial: serial.clone(),
                transport_id: transport_id.clone(),
            }))
        }
        _ => Err(err(
            DriverErrorCode::IdentityMismatch,
            "selector expected_identity is not an Android DeviceIdentity",
            Some("Provide a DeviceIdentity::Android for AndroidDriver operations."),
        )),
    }
}

#[derive(Clone, Debug)]
struct ResolvedEmulator {
    avd_name: SafeSegment,
    serial: String,
    transport_id: String,
    state: String,
}

impl ResolvedEmulator {
    fn args(&self) -> Vec<String> {
        vec!["-t".to_owned(), self.transport_id.clone()]
    }

    fn identity(&self) -> DeviceIdentity {
        DeviceIdentity::Android {
            avd_name: self.avd_name.clone(),
            serial: self.serial.clone(),
            transport_id: Some(self.transport_id.clone()),
        }
    }
}

#[derive(Clone, Debug)]
struct UnresolvedEmulator {
    serial: String,
    transport_id: Option<String>,
    state: String,
}

#[derive(Clone, Debug, Default)]
struct AdbInventory {
    resolved: Vec<ResolvedEmulator>,
    unresolved: Vec<UnresolvedEmulator>,
}

#[derive(Clone, Debug)]
struct RawAdbDevice {
    serial: String,
    adb_state: String,
    transport_id: Option<String>,
}

const CONSOLE_AUTH_REQUIRED: &str = "console_auth_required";

impl AdbInventory {
    fn require_console_access(&self, expected: Option<&ExpectedAndroid>) -> DriverResult<()> {
        if let Some(id) = expected
            && self
                .unresolved
                .iter()
                .any(|row| row.serial == id.serial && row.state == CONSOLE_AUTH_REQUIRED)
        {
            return Err(missing_console_token(&id.serial));
        }
        Ok(())
    }

    fn require_transport(&self, expected: Option<&ExpectedAndroid>) -> DriverResult<()> {
        if self.unresolved.iter().any(|d| {
            d.state == "device"
                && d.transport_id.is_none()
                && expected.is_none_or(|id| id.serial == d.serial)
        }) {
            return Err(err(
                DriverErrorCode::IdentityMismatch,
                "cannot confirm emulator identity without an ADB transport_id",
                Some("Check that adb devices -l reports a transport_id for the emulator."),
            ));
        }
        Ok(())
    }
}

fn parse_adb_devices_output(stdout: &str) -> DriverResult<Vec<RawAdbDevice>> {
    let mut devices = Vec::new();
    let mut seen = BTreeSet::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('*')
            || line
                .to_ascii_lowercase()
                .starts_with("list of devices attached")
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if parse_emulator_port(serial).is_none() {
            continue;
        }
        if !seen.insert(serial) {
            return Err(err(
                DriverErrorCode::IdentityAmbiguous,
                "duplicate emulator serial in adb inventory",
                None,
            ));
        }
        let mut transport_id = None;
        for tok in parts {
            if let Some(val) = tok.strip_prefix("transport_id:") {
                if transport_id.is_some() || !is_valid_transport_id(val) {
                    return Err(err(
                        DriverErrorCode::IdentityAmbiguous,
                        "invalid or duplicate emulator transport ID",
                        None,
                    ));
                }
                transport_id = Some(val.to_owned());
            }
        }
        devices.push(RawAdbDevice {
            serial: serial.to_owned(),
            adb_state: state.to_ascii_lowercase(),
            transport_id,
        });
    }
    Ok(devices)
}

impl DeviceRecord {
    /// Only check a selected row. An unresolved console has a placeholder
    /// AVD name, so this diagnostic precedes full identity comparison.
    pub fn check_console_access(&self) -> DriverResult<()> {
        if let DeviceIdentity::Android { serial, .. } = &self.identity
            && self.state == CONSOLE_AUTH_REQUIRED
        {
            return Err(missing_console_token(serial));
        }
        Ok(())
    }
}

fn missing_console_token(serial: &str) -> DriverError {
    err(
        DriverErrorCode::MissingCapability,
        format!(
            "cannot authenticate emulator console for '{serial}': .emulator_console_auth_token is missing or unreadable"
        ),
        Some(
            "Ensure the emulator and adb use the same home and a readable ~/.emulator_console_auth_token.",
        ),
    )
}

fn parse_avd_name_output(stdout: &str) -> Option<SafeSegment> {
    let mut lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("* daemon "))
        .collect();
    if lines.is_empty() {
        return None;
    }
    if lines
        .iter()
        .any(|l| l.starts_with("KO:") || l.starts_with("error:"))
    {
        return None;
    }
    if lines.last().copied() == Some("OK") {
        lines.pop();
    }
    if lines.len() != 1 {
        return None;
    }
    SafeSegment::new(lines[0]).ok()
}

fn parse_list_avds_output(stdout: &str) -> Vec<SafeSegment> {
    let mut avds = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.contains('|') {
            continue;
        }
        if let Ok(seg) = SafeSegment::new(line)
            && seen.insert(seg.clone())
        {
            avds.push(seg);
        }
    }
    avds
}

fn parse_accel_check_output(
    status: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> (bool, Option<String>) {
    let combined = match (stdout.trim(), stderr.trim()) {
        ("", "") => String::new(),
        (a, "") => a.to_owned(),
        ("", b) => b.to_owned(),
        (a, b) => format!("{a}\n{b}"),
    };
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut accel_code: Option<i32> = None;
    for pair in lines.windows(2) {
        if pair[0].eq_ignore_ascii_case("accel:")
            && pair[1].bytes().all(|b| b.is_ascii_digit())
            && let Ok(code) = pair[1].parse::<i32>()
        {
            accel_code = Some(code);
            break;
        }
    }
    if status != Some(0) {
        let detail = sanitize_single_line(&combined, 256);
        return (
            false,
            Some(format!(
                "emulator -accel-check exited with status {:?}{}",
                status,
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            )),
        );
    }
    if let Some(code) = accel_code
        && code != 0
    {
        return (
            false,
            Some(format!(
                "emulator -accel-check reported code {code}: {}",
                sanitize_single_line(&combined, 256)
            )),
        );
    }
    let lower = combined.to_ascii_lowercase();
    if ACCEL_FAILURE_MARKERS.iter().any(|m| lower.contains(m)) {
        return (
            false,
            Some(format!(
                "CPU virtualization acceleration unavailable: {}",
                sanitize_single_line(&combined, 256)
            )),
        );
    }
    (true, None)
}

fn abi_compatible_with_host(abi: &str, host_arch: &str) -> bool {
    match host_arch {
        "x86_64" => matches!(abi, "x86_64" | "x86"),
        "aarch64" | "arm64" => abi == "arm64-v8a",
        _ => false,
    }
}

fn is_executable_regular_file(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
}

fn parse_snapshot_list_tags(stdout: &str) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line == "OK"
            || line.starts_with("OK:")
            || line.starts_with("KO:")
            || line.starts_with("List of snapshots")
            || line.starts_with("ID ")
            || line.starts_with("ID\t")
            || line.starts_with("There is no snapshot")
        {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Format: `<ID> <TAG> <VM SIZE> <DATE> <TIME> <VM CLOCK>`
        // Emulator 37.3 uses "--" when the per-disk snapshot IDs differ.
        if cols.len() >= 2 && (cols[0] == "--" || cols[0].bytes().all(|b| b.is_ascii_digit())) {
            tags.insert(cols[1].to_owned());
        } else if cols.len() == 1 {
            tags.insert(cols[0].to_owned());
        }
    }
    tags
}

fn parse_ini_kv(raw: &str) -> Option<BTreeMap<&str, &str>> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let (k, v) = trimmed.split_once('=')?;
        if map.insert(k.trim(), v.trim()).is_some() {
            return None;
        }
    }
    Some(map)
}

const KERNELS: [&str; 3] = ["kernel-ranchu-64", "kernel-ranchu", "kernel-qemu"];

fn has_boot_files(dir: &File) -> bool {
    let present = |name: &str| {
        cow::regular(dir, name.as_ref())
            .and_then(|f| f.metadata())
            .is_ok_and(|m| m.len() > 0)
    };
    present("system.img") && present("ramdisk.img") && KERNELS.into_iter().any(present)
}

struct AvdImage {
    config: String,
    path: PathBuf,
    dir: File,
}

fn unsupported_image() -> DriverError {
    err(
        DriverErrorCode::CapabilityUnsupported,
        "AVD requires a compatible ABI and a complete local SDK kernel, ramdisk and system image",
        None,
    )
}

fn unsupported_checkpoint() -> DriverError {
    err(
        DriverErrorCode::CapabilityUnsupported,
        "Quick Boot requires verifiable SDK images, local RAM and pinned snapshot disks",
        Some(
            "Use raw tag-local disks or paired local QCOW2 overlays with a matching internal snapshot.",
        ),
    )
}

// Android external/qemu android/emu/protos/snapshot.proto. Read only the
// varint and length-delimited fields used by Snapshot and Image. No recursion,
// allocations based on wire lengths, or interpretation of paths as authority.
fn proto_varint(input: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = input.split_first()?;
        *input = rest;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return Some(value);
        }
    }
    None
}

fn proto_bytes<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(proto_varint(input)?).ok()?;
    let (value, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(value)
}

struct MountedImage<'a> {
    path: &'a Path,
    size: Option<u64>,
}

struct SnapshotMetadata<'a> {
    images: BTreeMap<u64, MountedImage<'a>>,
    parent: Option<SafeSegment>,
}

fn snapshot_images(mut bytes: &[u8]) -> Option<SnapshotMetadata<'_>> {
    let mut images = BTreeMap::new();
    let mut parent = None;
    let mut seen = BTreeSet::new();
    while !bytes.is_empty() {
        let key = proto_varint(&mut bytes)?;
        // Match (field number, wire type) against the AOSP schema.
        match (key >> 3, key & 7) {
            (3, 2) => {
                // repeated Image images = 3
                let mut entry = proto_bytes(&mut bytes)?;
                let (mut kind, mut path, mut present) = (None, None, None);
                let mut size = None;
                while !entry.is_empty() {
                    match proto_varint(&mut entry)? {
                        8 if kind.is_none() => kind = Some(proto_varint(&mut entry)?),
                        18 if path.is_none() => {
                            path = Some(Path::new(
                                std::str::from_utf8(proto_bytes(&mut entry)?).ok()?,
                            ))
                        }
                        24 if present.is_none() => present = Some(proto_varint(&mut entry)?),
                        32 if size.is_none() => size = Some(proto_varint(&mut entry)?),
                        40 => {
                            proto_varint(&mut entry)?;
                        }
                        _ => return None,
                    }
                }
                let id = kind?;
                if !(1..=11).contains(&id) || !seen.insert(id) {
                    return None;
                }
                match present? {
                    1 => {
                        images.insert(id, MountedImage { path: path?, size });
                    }
                    0 if path.is_none_or(|p| p.as_os_str().is_empty()) => {}
                    _ => return None,
                }
            }
            (13, 2) if parent.is_none() => {
                // AOSP records the previously loaded tag, even for a new
                // full snapshot. It cannot name a path or a numeric QEMU ID.
                parent = Some(std::str::from_utf8(proto_bytes(&mut bytes)?).ok()?);
            }
            (1 | 2 | 7..=11 | 16 | 20 | 21, 0) => {
                proto_varint(&mut bytes)?;
            }
            (4 | 5 | 12 | 14 | 15 | 17..=19, 2) => {
                proto_bytes(&mut bytes)?;
            }
            _ => return None,
        }
    }
    let parent = match parent {
        None | Some("") => None,
        Some(tag) if tag.bytes().all(|b| b.is_ascii_digit()) => return None,
        Some(tag) => Some(SafeSegment::new(tag).ok()?),
    };
    Some(SnapshotMetadata { images, parent })
}

// Treat metadata paths only as assertions about already opened files. Never
// open a path from snapshot.pb or the QCOW2 header.
fn lexical_path(path: &Path) -> DriverResult<PathBuf> {
    use std::path::Component;
    let mut result = PathBuf::new();
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(unsupported_checkpoint());
    }
    for part in path.components() {
        match part {
            Component::RootDir | Component::Normal(_) => result.push(part),
            Component::CurDir => (),
            Component::ParentDir if result.pop() => (),
            _ => return Err(unsupported_checkpoint()),
        }
    }
    Ok(result)
}

fn verify_image_references(
    pb: &[u8],
    sdk: &Path,
    snapshot: &Path,
    mut pairs: BTreeSet<PathBuf>,
    pinned: &BTreeMap<PathBuf, u64>,
) -> DriverResult<Option<SafeSegment>> {
    let SnapshotMetadata { images, parent } =
        snapshot_images(pb).ok_or_else(unsupported_checkpoint)?;
    if !(images.contains_key(&1) || images.contains_key(&2))
        || ![3, 6, 7].into_iter().all(|id| images.contains_key(&id))
    {
        return Err(unsupported_checkpoint());
    }
    for (kind, MountedImage { path, size }) in images {
        let path = lexical_path(path)?;
        let actual = pinned.get(&path).ok_or_else(unsupported_checkpoint)?;
        if size.is_some_and(|n| n != *actual) {
            return Err(unsupported_checkpoint());
        }
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(unsupported_checkpoint)?;
        let valid = match kind {
            1 | 2 => KERNELS.contains(&name),
            3 => name == "system.img",
            5 => name == "userdata.img",
            7 => name == "ramdisk.img",
            10 => name == "vendor.img",
            4 | 6 | 8 | 9 | 11 => {
                if !name.ends_with(".img")
                    || (path.parent() != Some(snapshot) && !pairs.remove(&path))
                {
                    return Err(unsupported_checkpoint());
                }
                continue;
            }
            _ => false,
        };
        if !valid || path.parent() != Some(sdk) {
            return Err(unsupported_checkpoint());
        }
    }
    if !pairs.is_empty() {
        return Err(unsupported_checkpoint());
    }
    Ok(parent)
}

fn insert_payload(
    payloads: &mut BTreeMap<SafeRelPath, Sha256Digest>,
    path: String,
    digest: Sha256Digest,
) -> DriverResult<()> {
    let key = SafeRelPath::new(path).map_err(|_| violation("unsafe Quick Boot payload path"))?;
    if payloads.insert(key, digest).is_some() {
        return Err(unsupported_checkpoint());
    }
    Ok(())
}

fn checkpoint_digest(mut file: File, deadline: Instant, disk: bool) -> DriverResult<Sha256Digest> {
    let before = file.metadata()?;
    if before.nlink() != 1 {
        return Err(violation("hard link in Quick Boot image or payload"));
    }
    if disk {
        let mut magic = [0; 4];
        file.read_exact(&mut magic)
            .map_err(|_| unsupported_checkpoint())?;
        if magic == *b"QFI\xfb" {
            return Err(unsupported_checkpoint());
        }
        file.rewind()?;
    }
    let mut hasher = Sha256::new();
    let mut buf = [0; 64 * 1024];
    let mut input = (&file).take(before.len());
    while input.limit() > 0 {
        remaining_budget(deadline, Duration::MAX)?;
        let n = input.read(&mut buf)?;
        if n == 0 {
            return Err(unsupported_checkpoint());
        }
        hasher.update(&buf[..n]);
    }
    let after = file.metadata()?;
    if after.nlink() != 1
        || before.len() != after.len()
        || before.modified()? != after.modified()?
    {
        return Err(unsupported_checkpoint());
    }
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

fn is_run_as_refusal(stderr: &str, stdout: &str) -> bool {
    let combined = format!("{stderr}\n{stdout}").to_ascii_lowercase();
    combined.contains("not debuggable")
        || combined.contains("permission denied")
        || combined.contains("package not debuggable")
        || combined.contains("is unknown")
        || combined.contains("could not set capabilities")
}

/// Private RAII temporary directory (`0o700`) created outside `WorldStore`.
struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    fn create(base: &Path, prefix: &str) -> DriverResult<Self> {
        let parent = cow::directory(base, true)?;
        let name = format!(".{prefix}-{:032x}", rand::random::<u128>());
        let _dir = cow::mkdir(&parent, name.as_ref())?;
        Ok(Self {
            path: base.join(name),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// Remove only the directory reserved before save. Never follow a
// symlink or descend into a mount if the emulator left partial payloads.
fn remove_snapshot_dir(
    parent: &File,
    name: &OsStr,
    dir: &File,
    depth: usize,
    deadline: Instant,
) -> io::Result<()> {
    use rustix::fs::{AtFlags, unlinkat};
    if depth > 128 || Instant::now() >= deadline {
        return Err(io::Error::other("snapshot cleanup limit reached"));
    }
    cow::ensure_owned(parent, name, dir)?;
    for child in cow::names(dir)? {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if cow::kind(dir, &child)? == FileType::Directory {
            let nested = cow::tree_subdir(dir, &child)?;
            remove_snapshot_dir(dir, &child, &nested, depth + 1, deadline)?;
        } else {
            unlinkat(dir, &child, AtFlags::empty())?;
        }
    }
    cow::ensure_owned(parent, name, dir)?;
    unlinkat(parent, name, AtFlags::REMOVEDIR)?;
    Ok(())
}

/// Exclusive advisory `flock` guard for an AVD checkpoint slot.
struct AvdLockGuard {
    _file: File,
}

impl AvdLockGuard {
    fn acquire(lock_root: &Path, avd_name: &SafeSegment, deadline: Instant) -> DriverResult<Self> {
        let dir = cow::directory(lock_root, true)?;
        let file_name = format!("{avd_name}.lock");
        let file: File = rustix::fs::openat(
            &dir,
            file_name.as_str(),
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| DriverError {
            source: Some(Box::new(io::Error::from(e))),
            ..err(
                DriverErrorCode::IoError,
                format!("failed to open AVD checkpoint lock for '{avd_name}'"),
                None,
            )
        })?
        .into();
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(err(
                DriverErrorCode::ContainerViolation,
                "AVD checkpoint lock path is not a regular file",
                None,
            ));
        }
        loop {
            let pause = remaining_budget(deadline, Duration::from_millis(10))?;
            match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => break,
                Err(rustix::io::Errno::WOULDBLOCK) => thread::sleep(pause),
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(io::Error::from(e).into()),
            }
        }
        cow::ensure_owned(&dir, file_name.as_ref(), &file)?;
        Ok(Self { _file: file })
    }
}

impl AndroidDriver {
    fn configured_sdk_roots(&self) -> Vec<PathBuf> {
        if let Some(roots) = &self.config.sdk_roots {
            return roots.clone();
        }
        let mut out = Vec::new();
        for key in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
            if let Some(val) = std::env::var_os(key) {
                let path = PathBuf::from(val);
                if path.is_absolute() && !out.contains(&path) {
                    out.push(path);
                }
            }
        }
        out
    }

    fn configured_avd_homes(&self) -> Vec<PathBuf> {
        if let Some(dirs) = &self.config.avd_home_dirs {
            return dirs.clone();
        }
        let mut out = Vec::new();
        if let Some(val) = std::env::var_os("ANDROID_AVD_HOME") {
            let p = PathBuf::from(val);
            if p.is_absolute() {
                out.push(p);
            }
        }
        if let Some(val) = std::env::var_os("ANDROID_USER_HOME") {
            let p = PathBuf::from(val).join("avd");
            if p.is_absolute() && !out.contains(&p) {
                out.push(p);
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            let p = PathBuf::from(home).join(".android").join("avd");
            if p.is_absolute() && !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    fn simbox_android_root(&self) -> PathBuf {
        if let Some(home) = &self.config.simbox_home {
            return home.join("android");
        }
        if let Some(val) = std::env::var_os("SIMBOX_HOME") {
            let p = PathBuf::from(val);
            if p.is_absolute() {
                return p.join("android");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("simbox")
                .join("android");
        }
        std::env::temp_dir().join("simbox-android")
    }

    fn find_adb(&self) -> Option<PathBuf> {
        for root in self.configured_sdk_roots() {
            let candidate = root.join("platform-tools").join("adb");
            if is_executable_regular_file(&candidate) {
                return Some(candidate);
            }
        }
        self.runner.which("adb")
    }

    fn find_emulator(&self) -> Option<PathBuf> {
        for root in self.configured_sdk_roots() {
            let candidate = root.join("emulator").join("emulator");
            if is_executable_regular_file(&candidate) {
                return Some(candidate);
            }
        }
        self.runner.which("emulator")
    }

    fn require_adb(&self) -> DriverResult<PathBuf> {
        self.find_adb().ok_or_else(|| {
            err(
                DriverErrorCode::MissingTool,
                "Android 'adb' binary was not found in ANDROID_HOME, ANDROID_SDK_ROOT, or PATH",
                Some("Install Android platform-tools and set ANDROID_HOME or add adb to PATH."),
            )
        })
    }

    fn require_emulator(&self) -> DriverResult<PathBuf> {
        self.find_emulator().ok_or_else(|| {
            err(
                DriverErrorCode::MissingTool,
                "Android 'emulator' binary was not found in ANDROID_HOME, ANDROID_SDK_ROOT, or PATH",
                Some("Install the Android Emulator SDK package and set ANDROID_HOME or add emulator to PATH."),
            )
        })
    }

    fn run_cmd(
        &self,
        program: &Path,
        args: Vec<String>,
        stdin: Option<Vec<u8>>,
        max_stdin_bytes: usize,
        timeout: Duration,
        max_stdout_bytes: usize,
    ) -> DriverResult<CommandOutput> {
        self.runner.run(&CommandSpec {
            program: program.to_path_buf(),
            args,
            env_overrides: BTreeMap::new(),
            stdin,
            max_stdin_bytes,
            timeout,
            max_stdout_bytes,
            max_stderr_bytes: DEFAULT_STDIO_LIMIT,
        })
    }

    fn probe_kvm(&self) -> bool {
        if let Some(val) = self.config.kvm_override {
            return val;
        }
        if self.config.host_os != "linux" {
            return false;
        }
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
    }

    fn probe_gpu(&self, deadline: Instant) -> (bool, Option<String>) {
        if let Some(val) = &self.config.gpu_override {
            return (val.is_some(), val.clone());
        }
        if self.config.host_os == "darwin" {
            return (true, Some("Apple Metal".to_owned()));
        }
        let Some(vulkaninfo) = self.runner.which("vulkaninfo") else {
            return (false, None);
        };
        let Ok(timeout) = remaining_budget(deadline, Duration::from_secs(3)) else {
            return (false, None);
        };
        let Ok(out) = self.run_cmd(
            &vulkaninfo,
            vec!["--summary".to_owned()],
            None,
            0,
            timeout,
            DEFAULT_STDIO_LIMIT,
        ) else {
            return (false, None);
        };
        if out.status_code != Some(0) || out.stdout_truncated {
            return (false, None);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("deviceName")
                && let Some((_, name)) = rest.split_once('=')
            {
                let clean = name.trim();
                let lower = clean.to_ascii_lowercase();
                if !clean.is_empty()
                    && !lower.contains("llvmpipe")
                    && !lower.contains("lavapipe")
                    && !lower.contains("swiftshader")
                {
                    return (true, Some(clean.to_owned()));
                }
            }
        }
        (false, None)
    }

    fn scan_compatible_system_images(&self) -> Vec<String> {
        let mut runtimes = BTreeSet::new();
        let mut scanned = 0usize;
        for sdk_root in self.configured_sdk_roots() {
            let sys_dir = sdk_root.join("system-images");
            let Ok(root_fd) = cow::directory(&sys_dir, false) else {
                continue;
            };
            let Ok(apis) = cow::names(&root_fd) else {
                continue;
            };
            for api_os in apis {
                if scanned >= MAX_SCAN_ENTRIES {
                    break;
                }
                scanned += 1;
                let Some(api) = api_os.to_str() else {
                    continue;
                };
                if SafeSegment::new(api).is_err() {
                    continue;
                }
                let Ok(api_fd) = cow::subdir(&root_fd, &api_os) else {
                    continue;
                };
                let Ok(tags) = cow::names(&api_fd) else {
                    continue;
                };
                for tag_os in tags {
                    if scanned >= MAX_SCAN_ENTRIES {
                        break;
                    }
                    scanned += 1;
                    let Some(tag) = tag_os.to_str() else {
                        continue;
                    };
                    if SafeSegment::new(tag).is_err() {
                        continue;
                    }
                    let Ok(tag_fd) = cow::subdir(&api_fd, &tag_os) else {
                        continue;
                    };
                    let Ok(abis) = cow::names(&tag_fd) else {
                        continue;
                    };
                    for abi_os in abis {
                        if scanned >= MAX_SCAN_ENTRIES {
                            break;
                        }
                        scanned += 1;
                        let Some(abi) = abi_os.to_str() else {
                            continue;
                        };
                        if !abi_compatible_with_host(abi, &self.config.host_arch) {
                            continue;
                        }
                        let Ok(abi_fd) = cow::subdir(&tag_fd, &abi_os) else {
                            continue;
                        };
                        if has_boot_files(&abi_fd) {
                            runtimes.insert(format!("system-images;{api};{tag};{abi}"));
                        }
                    }
                }
            }
        }
        runtimes.into_iter().collect()
    }

    fn avd_is_compatible_on_disk(&self, avd: &SafeSegment) -> bool {
        self.locate_avd_dir(avd)
            .is_some_and(|dir| self.resolve_avd_image(&dir).is_ok())
    }

    fn resolve_avd_image(&self, avd: &Path) -> DriverResult<AvdImage> {
        let dir = cow::directory(avd, false)?;
        let mut config = String::new();
        cow::regular(&dir, "config.ini".as_ref())
            .map_err(|_| unsupported_image())?
            .take((DEFAULT_STDIO_LIMIT + 1) as u64)
            .read_to_string(&mut config)?;
        if config.len() > DEFAULT_STDIO_LIMIT || config.contains('\0') {
            return Err(unsupported_image());
        }
        let kv = parse_ini_kv(&config).ok_or_else(unsupported_image)?;
        let abi = kv.get("abi.type").copied().ok_or_else(unsupported_image)?;
        let rel = kv
            .get("image.sysdir.1")
            .copied()
            .ok_or_else(unsupported_image)?;
        let parts: Vec<_> = rel.trim_end_matches('/').split('/').collect();
        if !abi_compatible_with_host(abi, &self.config.host_arch)
            || !matches!(parts.as_slice(), ["system-images", _, _, arch] if *arch == abi)
            || parts.iter().any(|s| SafeSegment::new(*s).is_err())
            || kv.keys().any(|k| {
                (k.starts_with("image.sysdir.") && *k != "image.sysdir.1")
                    || matches!(
                        *k,
                        "kernel.path" | "disk.ramdisk.path" | "disk.systemPartition.initPath"
                    )
            })
        {
            return Err(unsupported_image());
        }
        for sdk in self.configured_sdk_roots() {
            let path = sdk.join(rel);
            if let Ok(dir) = cow::directory(&path, false) {
                if !has_boot_files(&dir) {
                    return Err(unsupported_image());
                }
                return Ok(AvdImage { config, path, dir });
            }
        }
        Err(unsupported_image())
    }

    fn locate_avd_dir(&self, avd: &SafeSegment) -> Option<PathBuf> {
        let folder = format!("{avd}.avd");
        for home in self.configured_avd_homes() {
            let candidate = home.join(&folder);
            if cow::directory(&candidate, false).is_ok() {
                return Some(candidate);
            }
        }
        None
    }

    /// The console is always reached on this computer. A server elsewhere would
    /// list its own emulators under the same names and ports.
    fn require_local_adb_server(&self) -> DriverResult<()> {
        let [socket, address] = ["ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS"]
            .map(|name| std::env::var_os(name).unwrap_or_default());
        if self.config.assume_remote_adb
            || !is_local_adb_server(&socket.to_string_lossy(), &address.to_string_lossy())
        {
            return Err(err(
                DriverErrorCode::CapabilityUnsupported,
                "adb is set to use another computer, and Simbox can only use emulators on this one",
                Some(
                    "Unset ADB_SERVER_SOCKET and ANDROID_ADB_SERVER_ADDRESS, or run Simbox on the computer that runs the emulator.",
                ),
            ));
        }
        Ok(())
    }

    fn adb_devices(&self, adb: &Path, deadline: Instant) -> DriverResult<Vec<RawAdbDevice>> {
        self.require_local_adb_server()?;
        let timeout = remaining_budget(deadline, Duration::from_secs(10))?;
        let out = self.run_cmd(
            adb,
            vec!["devices".to_owned(), "-l".to_owned()],
            None,
            0,
            timeout,
            DEFAULT_STDIO_LIMIT,
        )?;
        if out.status_code != Some(0) || out.stdout_truncated {
            return Err(err(
                DriverErrorCode::CommandFailed,
                format!(
                    "adb devices -l failed: {}",
                    sanitize_single_line(&String::from_utf8_lossy(&out.stderr), 256)
                ),
                Some("Verify the adb server is healthy and reachable."),
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_adb_devices_output(&stdout)
    }

    fn scan_adb_inventory(&self, adb: &Path, deadline: Instant) -> DriverResult<AdbInventory> {
        let raw_devices = self.adb_devices(adb, deadline)?;
        let mut inv = AdbInventory::default();
        for dev in raw_devices {
            if dev.adb_state != "device" {
                inv.unresolved.push(UnresolvedEmulator {
                    serial: dev.serial,
                    transport_id: dev.transport_id,
                    state: dev.adb_state,
                });
                continue;
            }
            // adb emu ignores -t, so query by serial and recheck all resolved
            // transports after the name queries to catch serial reuse.
            let Some(transport_id) = dev.transport_id.as_ref() else {
                inv.unresolved.push(UnresolvedEmulator {
                    serial: dev.serial,
                    transport_id: None,
                    state: dev.adb_state,
                });
                continue;
            };
            let Ok(q_timeout) = remaining_budget(deadline, Duration::from_secs(5)) else {
                inv.unresolved.push(UnresolvedEmulator {
                    serial: dev.serial,
                    transport_id: dev.transport_id,
                    state: "offline".to_owned(),
                });
                continue;
            };
            let name_out = self.run_cmd(
                adb,
                vec![
                    "-s".to_owned(),
                    dev.serial.clone(),
                    "emu".to_owned(),
                    "avd".to_owned(),
                    "name".to_owned(),
                ],
                None,
                0,
                q_timeout,
                DEFAULT_STDIO_LIMIT,
            );
            let mut state = "offline";
            if let Ok(out) = name_out {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if out.status_code == Some(0)
                    && !out.stdout_truncated
                    && let Some(avd_name) = parse_avd_name_output(&stdout)
                {
                    inv.resolved.push(ResolvedEmulator {
                        avd_name,
                        serial: dev.serial,
                        transport_id: transport_id.clone(),
                        state: "running".to_owned(),
                    });
                    continue;
                }
                // adb emu strips the first two OK replies. Without auth,
                // that can consume the name itself, leaving empty stdout.
                let auth_error =
                    [&stdout, &String::from_utf8_lossy(&out.stderr)]
                        .iter()
                        .any(|text| {
                            let text = text.to_ascii_lowercase();
                            text.contains("authentication required")
                                || text.contains("authentication token")
                                || text.contains("auth_token")
                                || text.contains("ko: unknown command")
                        });
                if (auth_error || (out.status_code == Some(0) && stdout.trim().is_empty()))
                    && self.read_console_auth_token().is_none()
                {
                    state = CONSOLE_AUTH_REQUIRED;
                }
            }
            inv.unresolved.push(UnresolvedEmulator {
                serial: dev.serial,
                transport_id: dev.transport_id,
                state: state.to_owned(),
            });
        }
        if !inv.resolved.is_empty() {
            self.verify_transports(adb, &inv.resolved, deadline)?;
        }
        Ok(inv)
    }

    fn resolve_running_device(
        &self,
        adb: &Path,
        selector: &DeviceSelector,
        deadline: Instant,
    ) -> DriverResult<ResolvedEmulator> {
        let expected = validate_selector_identity(selector)?;
        let inv = self.scan_adb_inventory(adb, deadline)?;
        inv.require_console_access(expected.as_ref())?;
        inv.require_transport(expected.as_ref())?;
        if let Some(exp) = expected {
            if let Some(found) = inv.resolved.iter().find(|d| d.serial == exp.serial) {
                if found.avd_name != exp.avd_name {
                    return Err(err(
                        DriverErrorCode::IdentityMismatch,
                        format!(
                            "serial '{}' is running AVD '{}', not expected '{}'",
                            found.serial, found.avd_name, exp.avd_name
                        ),
                        Some("Refresh device inventory before targeting this emulator."),
                    ));
                }
                if let Some(exp_tid) = &exp.transport_id
                    && &found.transport_id != exp_tid
                {
                    return Err(err(
                        DriverErrorCode::IdentityMismatch,
                        format!(
                            "serial '{}' transport_id {:?} does not match expected '{}'",
                            found.serial, found.transport_id, exp_tid
                        ),
                        Some(
                            "The emulator port was reused by another instance; re-resolve identity.",
                        ),
                    ));
                }
                return Ok(found.clone());
            }
            if inv.resolved.iter().any(|d| d.avd_name == exp.avd_name) {
                return Err(err(
                    DriverErrorCode::IdentityMismatch,
                    format!(
                        "AVD '{}' is running on a different serial than expected '{}'",
                        exp.avd_name, exp.serial
                    ),
                    Some("Update selector.expected_identity to match the active emulator."),
                ));
            }
            return Err(err(
                DriverErrorCode::DeviceNotFound,
                format!(
                    "expected Android emulator '{}' ({}) is not running",
                    exp.avd_name, exp.serial
                ),
                Some("Boot the target AVD before running this operation."),
            ));
        }

        let matches: Vec<&ResolvedEmulator> = inv
            .resolved
            .iter()
            .filter(|d| d.avd_name == selector.name)
            .collect();
        match matches.as_slice() {
            [] => Err(err(
                DriverErrorCode::DeviceNotFound,
                format!("Android AVD '{}' is not currently running", selector.name),
                Some("Boot the AVD first or check `adb devices -l`."),
            )),
            [single] => Ok((*single).clone()),
            _ => Err(err(
                DriverErrorCode::IdentityAmbiguous,
                format!(
                    "multiple running emulators match AVD '{}' ({})",
                    selector.name,
                    matches
                        .iter()
                        .map(|m| m.serial.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Some("Supply selector.expected_identity with an explicit serial and transport_id."),
            )),
        }
    }

    fn is_boot_completed(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        deadline: Instant,
    ) -> DriverResult<bool> {
        let timeout = remaining_budget(deadline, Duration::from_secs(5))?;
        let mut args = target.args();
        args.extend([
            "shell".to_owned(),
            "getprop".to_owned(),
            "sys.boot_completed".to_owned(),
        ]);
        let out = self.run_cmd(adb, args, None, 0, timeout, DEFAULT_STDIO_LIMIT)?;
        Ok(out.status_code == Some(0) && String::from_utf8_lossy(&out.stdout).trim() == "1")
    }

    fn wait_boot_completed(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        deadline: Instant,
    ) -> DriverResult<()> {
        loop {
            if self.is_boot_completed(adb, target, deadline)? {
                return Ok(());
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(err(
                    DriverErrorCode::Timeout,
                    format!(
                        "timed out waiting for '{}' sys.boot_completed == 1",
                        target.serial
                    ),
                    None,
                ));
            };
            if rem.is_zero() {
                return Err(err(
                    DriverErrorCode::Timeout,
                    format!(
                        "timed out waiting for '{}' sys.boot_completed == 1",
                        target.serial
                    ),
                    None,
                ));
            }
            thread::sleep(self.config.poll_interval.min(rem));
        }
    }

    fn force_stop_app(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        pkg: &str,
        deadline: Instant,
    ) -> DriverResult<()> {
        let timeout = remaining_budget(deadline, Duration::from_secs(15))?;
        let mut args = target.args();
        args.extend([
            "shell".to_owned(),
            "am".to_owned(),
            "force-stop".to_owned(),
            pkg.to_owned(),
        ]);
        let out = self.run_cmd(adb, args, None, 0, timeout, DEFAULT_STDIO_LIMIT)?;
        if out.status_code != Some(0) {
            return Err(err(
                DriverErrorCode::QuiescenceFailed,
                format!(
                    "failed to force-stop '{}' on '{}': {}",
                    pkg,
                    target.serial,
                    sanitize_single_line(&String::from_utf8_lossy(&out.stderr), 256)
                ),
                Some("Ensure the device is online and the package is installed."),
            ));
        }
        Ok(())
    }

    fn probe_run_as(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        pkg: &str,
        deadline: Instant,
    ) -> DriverResult<()> {
        let timeout = remaining_budget(deadline, Duration::from_secs(10))?;
        let mut args = target.args();
        args.extend([
            "shell".to_owned(),
            "run-as".to_owned(),
            pkg.to_owned(),
            "id".to_owned(),
        ]);
        let out = self.run_cmd(adb, args, None, 0, timeout, DEFAULT_STDIO_LIMIT)?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status_code != Some(0) || is_run_as_refusal(&stderr, &stdout) {
            let detail = sanitize_single_line(
                if stderr.trim().is_empty() {
                    &stdout
                } else {
                    &stderr
                },
                256,
            );
            return Err(err(
                DriverErrorCode::CapabilityUnsupported,
                format!(
                    "run-as refused for package '{}' on '{}': {}",
                    pkg,
                    target.serial,
                    if detail.is_empty() {
                        "non-debuggable or inaccessible app container"
                    } else {
                        &detail
                    }
                ),
                Some(DEBUGGABLE_HINT),
            ));
        }
        Ok(())
    }

    fn run_as_cmd(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        pkg: &str,
        subargs: &[&str],
        deadline: Instant,
    ) -> DriverResult<CommandOutput> {
        let timeout = remaining_budget(deadline, Duration::from_secs(30))?;
        let mut args = Vec::with_capacity(5 + subargs.len());
        args.extend(target.args());
        args.push("shell".to_owned());
        args.push("run-as".to_owned());
        args.push(pkg.to_owned());
        for a in subargs {
            args.push((*a).to_owned());
        }
        self.run_cmd(adb, args, None, 0, timeout, DEFAULT_STDIO_LIMIT)
    }

    fn run_as_test_exists(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        pkg: &str,
        path: &str,
        deadline: Instant,
    ) -> DriverResult<bool> {
        let out = self.run_as_cmd(adb, target, pkg, &["test", "-e", path], deadline)?;
        match out.status_code {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            other => Err(err(
                DriverErrorCode::CommandFailed,
                format!(
                    "run-as test -e '{}' returned unexpected status {:?}: {}",
                    path,
                    other,
                    sanitize_single_line(&String::from_utf8_lossy(&out.stderr), 256)
                ),
                None,
            )),
        }
    }

    fn run_as_rm_rf(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        pkg: &str,
        path: &str,
        deadline: Instant,
    ) -> DriverResult<()> {
        let out = self.run_as_cmd(adb, target, pkg, &["rm", "-rf", path], deadline)?;
        if out.status_code != Some(0) {
            return Err(err(
                DriverErrorCode::CommandFailed,
                format!(
                    "run-as rm -rf '{}' failed: {}",
                    path,
                    sanitize_single_line(&String::from_utf8_lossy(&out.stderr), 256)
                ),
                None,
            ));
        }
        Ok(())
    }

    fn run_as_mv(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        pkg: &str,
        src: &str,
        dst: &str,
        deadline: Instant,
    ) -> DriverResult<()> {
        let out = self.run_as_cmd(adb, target, pkg, &["mv", src, dst], deadline)?;
        if out.status_code != Some(0) {
            return Err(err(
                DriverErrorCode::CommandFailed,
                format!(
                    "run-as mv '{}' '{}' failed: {}",
                    src,
                    dst,
                    sanitize_single_line(&String::from_utf8_lossy(&out.stderr), 256)
                ),
                None,
            ));
        }
        Ok(())
    }

    fn cleanup_remote_staging(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        pkg: &str,
        stage_name: &str,
        bak_name: &str,
        deadline: Instant,
    ) -> Vec<String> {
        // Cleanup must remain possible after cancellation, within the supplied deadline.
        crate::cancellation::scope(None, || {
            let mut warnings = Vec::new();
            for dir in [stage_name, bak_name] {
                if let Err(e) = self.run_as_rm_rf(adb, target, pkg, dir, deadline) {
                    warnings.push(format!(
                        "leftover remote staging directory '{dir}' could not be removed: {}",
                        e.message
                    ));
                }
            }
            warnings
        })
    }

    fn spawn_emulator_detached(
        &self,
        emulator: &Path,
        avd: &SafeSegment,
        args: &[String],
    ) -> DriverResult<Child> {
        let logs_root = self.simbox_android_root().join("logs");
        let log_dir = cow::directory(&logs_root, true)?;
        let log_name = format!("{avd}.log");
        let log_file: File = rustix::fs::openat(
            &log_dir,
            log_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| DriverError {
            source: Some(Box::new(io::Error::from(e))),
            ..err(
                DriverErrorCode::IoError,
                format!("failed to open private emulator log for '{avd}'"),
                None,
            )
        })?
        .into();
        let stderr_file = log_file.try_clone()?;
        Command::new(emulator)
            .args(args)
            .env("LC_ALL", "C")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .map_err(|e| DriverError {
                code: if e.kind() == io::ErrorKind::NotFound {
                    DriverErrorCode::MissingTool
                } else {
                    DriverErrorCode::CommandFailed
                },
                message: format!("failed to spawn Android emulator for '{avd}': {e}"),
                hint: Some("Verify the Android emulator binary and AVD configuration.".to_owned()),
                ownership_unconfirmed: false,
                source: Some(Box::new(e)),
            })
    }

    fn read_console_auth_token(&self) -> Option<String> {
        let candidates = if let Some(paths) = &self.config.console_auth_token_paths {
            paths.clone()
        } else {
            let mut list = Vec::new();
            if let Some(home) = std::env::var_os("HOME") {
                list.push(PathBuf::from(home).join(".emulator_console_auth_token"));
            }
            if let Some(user_home) = std::env::var_os("ANDROID_USER_HOME") {
                list.push(PathBuf::from(user_home).join(".emulator_console_auth_token"));
            }
            list
        };
        for path in candidates {
            let Some(parent_path) = path.parent() else {
                continue;
            };
            let Some(name) = path.file_name() else {
                continue;
            };
            let Ok(parent) = cow::directory(parent_path, false) else {
                continue;
            };
            let Ok(file) = cow::regular(&parent, name) else {
                continue;
            };
            let mut raw = Vec::new();
            if file
                .take((MAX_CONSOLE_AUTH_TOKEN_BYTES + 1) as u64)
                .read_to_end(&mut raw)
                .is_err()
                || raw.len() > MAX_CONSOLE_AUTH_TOKEN_BYTES
            {
                continue;
            }
            let Ok(text) = String::from_utf8(raw) else {
                continue;
            };
            let token = text.trim();
            if !token.is_empty()
                && token.is_ascii()
                && !token.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Some(token.to_owned());
            }
        }
        None
    }

    fn bind_console(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        deadline: Instant,
    ) -> DriverResult<BufReader<TcpStream>> {
        let serial = &target.serial;
        let Some(port) = parse_emulator_port(serial) else {
            return Err(err(
                DriverErrorCode::IdentityMismatch,
                format!("cannot bind emulator console for non-emulator serial '{serial}'"),
                None,
            ));
        };
        let Ok(timeout) = remaining_budget(deadline, Duration::from_secs(10)) else {
            return Err(unconfirmed_err(
                DriverErrorCode::Timeout,
                format!("timed out before connecting to emulator console for '{serial}'"),
                None,
            ));
        };
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
            unconfirmed_err(
                DriverErrorCode::UnconfirmedEffect,
                format!("cannot bind emulator console for '{serial}': {e}"),
                None,
            )
        })?;
        let _ = stream.set_nodelay(true);
        let mut reader = BufReader::new(stream);
        let (banner, status) = read_console_response(&mut reader, deadline);
        if status != ConsoleStatus::Ok {
            return Err(unconfirmed_err(
                DriverErrorCode::CommandFailed,
                format!("emulator console handshake failed for '{serial}' ({status:?})"),
                None,
            ));
        }
        if banner
            .iter()
            .any(|l| l.to_ascii_lowercase().contains("authentication required"))
        {
            let Some(token) = self.read_console_auth_token() else {
                return Err(missing_console_token(serial));
            };
            send_console_line(reader.get_mut(), &format!("auth {token}"), deadline)?;
            let (_, auth_status) = read_console_response(&mut reader, deadline);
            if auth_status != ConsoleStatus::Ok {
                return Err(err(
                    DriverErrorCode::CommandFailed,
                    format!(
                        "emulator console authentication failed for '{serial}' ({auth_status:?})"
                    ),
                    None,
                ));
            }
        }
        Self::verify_console_avd(&mut reader, target, deadline)?;
        // A replacement can have the same AVD name. Recheck the transport
        // while holding this exact socket, without opening a second console.
        self.verify_transports(adb, std::slice::from_ref(target), deadline)?;
        Ok(reader)
    }

    fn verify_transports(
        &self,
        adb: &Path,
        targets: &[ResolvedEmulator],
        deadline: Instant,
    ) -> DriverResult<()> {
        let online: BTreeMap<_, _> = self
            .adb_devices(adb, deadline)?
            .into_iter()
            .filter(|d| d.adb_state == "device")
            .filter_map(|d| Some((d.serial, d.transport_id?)))
            .collect();
        if let Some(target) = targets
            .iter()
            .find(|target| online.get(&target.serial) != Some(&target.transport_id))
        {
            return Err(err(
                DriverErrorCode::IdentityMismatch,
                format!("emulator transport changed for '{}'", target.serial),
                None,
            ));
        }
        Ok(())
    }

    fn verify_console_avd(
        reader: &mut BufReader<TcpStream>,
        target: &ResolvedEmulator,
        deadline: Instant,
    ) -> DriverResult<()> {
        let serial = &target.serial;
        let expected_avd = &target.avd_name;
        send_console_line(reader.get_mut(), "avd name", deadline)?;
        let (mut name_lines, name_status) = read_console_response(reader, deadline);
        if name_status != ConsoleStatus::Ok {
            return Err(unconfirmed_err(
                DriverErrorCode::CommandFailed,
                format!("bound console AVD identity query failed for '{serial}' ({name_status:?})"),
                None,
            ));
        }
        name_lines.retain(|line| !line.starts_with("OK:"));
        let actual_avd = parse_avd_name_output(&name_lines.join("\n"));
        if actual_avd.as_ref() != Some(expected_avd) {
            return Err(err(
                DriverErrorCode::IdentityMismatch,
                format!(
                    "refusing command for '{serial}': bound console belongs to AVD {:?}, not '{expected_avd}'",
                    actual_avd.map(|s| s.to_string())
                ),
                Some("Re-resolve device inventory; another AVD rebound this console port."),
            ));
        }
        Ok(())
    }

    fn kill_bound_console(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        deadline: Instant,
    ) -> DriverResult<()> {
        let serial = &target.serial;
        let mut reader = self.bind_console(adb, target, deadline)?;
        send_console_line(reader.get_mut(), "kill", deadline)?;
        let (kill_lines, kill_status) =
            read_console_reply(&mut reader, deadline, ConsoleReply::Kill);
        if !matches!(kill_status, ConsoleStatus::Ok | ConsoleStatus::Eof) {
            return Err(unconfirmed_err(
                DriverErrorCode::CommandFailed,
                format!(
                    "bound console kill failed for '{serial}' ({kill_status:?}): {}",
                    sanitize_single_line(&kill_lines.join(" "), 256)
                ),
                None,
            ));
        }
        Ok(())
    }

    fn checkpoint_image(
        &self,
        avd_dir: &Path,
    ) -> DriverResult<(AvdImage, File, BTreeSet<PathBuf>)> {
        let image = self.resolve_avd_image(avd_dir)?;
        let avd = cow::directory(avd_dir, false)?;
        let mut bases = BTreeSet::new();
        let mut overlays = BTreeSet::new();
        for entry in cow::names(&avd)? {
            let name = entry.to_str().ok_or_else(unsupported_checkpoint)?;
            if name.starts_with("ram.bin") {
                return Err(unsupported_checkpoint());
            }
            if let Some(base) = name.strip_suffix(".qcow2") {
                overlays.insert(avd_dir.join(base));
            } else if name.ends_with(".img") {
                bases.insert(avd_dir.join(name));
            } else {
                continue;
            }
            let file = cow::regular(&avd, &entry).map_err(|_| unsupported_checkpoint())?;
            if file.metadata()?.nlink() != 1 {
                return Err(unsupported_checkpoint());
            }
        }
        // Reject stray disks before issuing save. After save, snapshot.pb
        // must account for every pair exactly once.
        if bases != overlays || bases.len() > 5 {
            return Err(unsupported_checkpoint());
        }
        Ok((image, avd, bases))
    }

    // Setup and snapshot listing are read-only. Both the flag and
    // UnconfirmedEffect independently trigger lease recovery.
    fn before_effect(mut error: DriverError) -> DriverError {
        error.ownership_unconfirmed = false;
        if error.code == DriverErrorCode::UnconfirmedEffect {
            error.code = DriverErrorCode::IoError;
        }
        error
    }

    fn console_command(
        console: &mut BufReader<TcpStream>,
        dev: &ResolvedEmulator,
        line: &str,
        deadline: Instant,
        refusal: DriverErrorCode,
    ) -> DriverResult<Vec<String>> {
        send_console_line(console.get_mut(), line, deadline).map_err(|mut error| {
            if error.ownership_unconfirmed {
                error.code = DriverErrorCode::UnconfirmedEffect;
            }
            error.message = format!("{line} failed for '{}': {}", dev.serial, error.message);
            error
        })?;
        let (lines, status) = read_console_response(console, deadline);
        if status == ConsoleStatus::Ok {
            return Ok(lines);
        }
        let mut message = format!(
            "bound console {line} failed for '{}' ({status:?})",
            dev.serial
        );
        if !lines.is_empty() {
            message = format!("{message}: {}", sanitize_single_line(&lines.join(" "), 256));
        }
        Err(match status {
            ConsoleStatus::Ko => err(refusal, message, None),
            ConsoleStatus::Timeout => unconfirmed_err(DriverErrorCode::Timeout, message, None),
            _ => unconfirmed_err(DriverErrorCode::UnconfirmedEffect, message, None),
        })
    }

    /// Keep the verified socket through resume and any subsequent load. The
    /// guest can dirty active QCOW2 clusters even after a successful save.
    fn quiesced_quick_boot_pin(
        &self,
        console: &mut BufReader<TcpStream>,
        dev: &ResolvedEmulator,
        deadline: Instant,
        pin: impl FnOnce() -> DriverResult<QuickBootPin>,
    ) -> DriverResult<QuickBootPin> {
        Self::console_command(
            console,
            dev,
            "avd stop",
            deadline,
            DriverErrorCode::QuiescenceFailed,
        )?;

        // Never propagate a pin error until we've attempted to resume. The
        // hash may have consumed the entire operation budget.
        let result = pin();
        let resume_deadline = Instant::now() + self.quick_boot_resume_timeout;
        if let Err(mut error) = Self::console_command(
            console,
            dev,
            "avd start",
            resume_deadline,
            DriverErrorCode::UnconfirmedEffect,
        ) {
            // Even a clean refusal leaves the emulator potentially paused.
            error.ownership_unconfirmed = true;
            if let Err(pin_error) = result {
                error
                    .message
                    .push_str(&format!(". Quick Boot pin also failed: {pin_error}"));
                error.source = Some(Box::new(pin_error));
            }
            return Err(error);
        }
        let pin = result?;
        remaining_budget(deadline, Duration::MAX)?;
        Ok(pin)
    }

    fn quick_boot_pin(
        &self,
        avd_dir: &Path,
        tag: &SafeSegment,
        mode: L1Digest,
        deadline: Instant,
    ) -> DriverResult<QuickBootPin> {
        let (image, avd, pairs) = self.checkpoint_image(avd_dir)?;
        let mut pinned = BTreeMap::new();
        let mut hasher = Sha256::new();
        hasher.update(Sha256Digest::of(image.config.as_bytes()).as_bytes());
        for entry in cow::names(&image.dir)? {
            let name = entry.to_str().ok_or_else(unsupported_checkpoint)?;
            if name.ends_with(".qcow2") {
                return Err(unsupported_checkpoint());
            }
            if KERNELS.contains(&name) || name.ends_with(".img") || name == "source.properties" {
                let file = cow::regular(&image.dir, &entry)?;
                pinned.insert(image.path.join(name), file.metadata()?.len());
                let digest = checkpoint_digest(file, deadline, name.ends_with(".img"))?;
                hasher.update(name.as_bytes());
                hasher.update([0]);
                hasher.update(digest.as_bytes());
            }
        }
        let qb_image_sha256 = Sha256Digest::from_bytes(hasher.finalize().into());

        // Pin the common backing files once, then require a complete,
        // independently verifiable checkpoint for every tag in the chain.
        let mut disks = Vec::with_capacity(pairs.len());
        for path in &pairs {
            let name = path.file_name().ok_or_else(unsupported_checkpoint)?;
            let base = cow::regular(&avd, name)?;
            let before = base.metadata()?;
            let backing = checkpoint_digest(base.try_clone()?, deadline, false)?;
            pinned.insert(path.clone(), before.len());
            disks.push((path, base, before, backing));
        }

        let mut payloads = BTreeMap::new();
        let mut chain = Vec::new();
        let mut next = Some(tag.clone());
        let mut count = 0;
        while let Some(current) = next {
            if chain.len() >= MAX_QUICK_BOOT_CHAIN || chain.iter().any(|(seen, _)| seen == &current)
            {
                return Err(unsupported_checkpoint());
            }
            let snap_dir = avd_dir.join("snapshots").join(current.as_str());
            let mut files = pinned.clone();
            let prefix = if current == *tag {
                String::new()
            } else {
                format!("parents/{current}/")
            };
            let metadata = Self::snapshot_payloads(
                &snap_dir,
                &prefix,
                &mut files,
                &mut payloads,
                &mut count,
                deadline,
            )?;
            next =
                verify_image_references(&metadata, &image.path, &snap_dir, pairs.clone(), &files)?;
            chain.push((current, prefix));
        }

        // Finish all long RAM hashes before reading any live overlay. Keep
        // every saved root open until the last overlay has been hashed.
        let mut retained = Vec::new();
        for (current, prefix) in &chain {
            for (path, base, before, backing) in &disks {
                let pair = qcow2::PinnedPair::pin(
                    &avd,
                    path,
                    base.try_clone()?,
                    before.clone(),
                    current,
                    mode,
                    deadline,
                )?;
                let name = path
                    .file_name()
                    .and_then(OsStr::to_str)
                    .ok_or_else(unsupported_checkpoint)?;
                if current == tag {
                    insert_payload(&mut payloads, format!("avd/{name}"), *backing)?;
                }
                insert_payload(
                    &mut payloads,
                    format!("{prefix}avd/{}", pair.overlay_name),
                    pair.digest,
                )?;
                retained.push((current, pair));
            }
        }

        let mut agg = Sha256::new();
        for (path, digest) in &payloads {
            agg.update(path.as_str().as_bytes());
            agg.update(b":");
            agg.update(digest.to_string().as_bytes());
            agg.update(b"\n");
        }
        qcow2::verify_pairs(&avd, &mut retained, mode, deadline)?;
        Ok(QuickBootPin {
            qb_tag: tag.clone(),
            qb_image_sha256,
            qb_payload_sha256: Sha256Digest::from_bytes(agg.finalize().into()),
            payloads,
        })
    }

    fn snapshot_payloads(
        snap_dir: &Path,
        prefix: &str,
        pinned: &mut BTreeMap<PathBuf, u64>,
        payloads: &mut BTreeMap<SafeRelPath, Sha256Digest>,
        count: &mut usize,
        deadline: Instant,
    ) -> DriverResult<Vec<u8>> {
        let root = cow::directory(snap_dir, false).map_err(|_| {
            err(
                DriverErrorCode::CapabilityUnsupported,
                format!(
                    "Quick Boot snapshot directory '{}' is inaccessible or contains symlinks",
                    snap_dir.display()
                ),
                Some("Ensure the AVD stores Quick Boot checkpoint files locally without symlinks."),
            )
        })?;
        let mut pending = vec![String::new()];
        let mut metadata = Vec::new();
        let mut has_ram = false;

        while let Some(rel) = pending.pop() {
            remaining_budget(deadline, Duration::MAX)?;
            let dir = if rel.is_empty() {
                root.try_clone()?
            } else {
                cow::descend(&root, Path::new(&rel))?
            };
            for child in cow::names(&dir)? {
                *count += 1;
                if *count > MAX_SIMSTATE_FILES {
                    return Err(err(
                        DriverErrorCode::ContainerViolation,
                        "Quick Boot snapshot directory exceeds file count limit",
                        None,
                    ));
                }
                let leaf = child.to_str().ok_or_else(|| {
                    err(
                        DriverErrorCode::ContainerViolation,
                        "non-UTF-8 entry in Quick Boot snapshot directory",
                        None,
                    )
                })?;
                // Only the driver may introduce an ancestor's manifest
                // prefix. A child file must never impersonate its parent.
                if rel.is_empty() && leaf == "parents" && prefix.is_empty() {
                    return Err(unsupported_checkpoint());
                }
                let next_rel = if rel.is_empty() {
                    leaf.to_owned()
                } else {
                    format!("{rel}/{leaf}")
                };
                match cow::kind(&dir, &child)? {
                    FileType::Directory => pending.push(next_rel),
                    FileType::RegularFile => {
                        let file = cow::regular(&dir, &child)?;
                        if file.metadata()?.nlink() != 1 {
                            return Err(err(
                                DriverErrorCode::ContainerViolation,
                                format!("hard link rejected in Quick Boot snapshot: '{next_rel}'"),
                                None,
                            ));
                        }
                        if leaf.ends_with(".qcow2") {
                            return Err(unsupported_checkpoint());
                        }
                        pinned.insert(snap_dir.join(&next_rel), file.metadata()?.len());
                        let digest = if next_rel == "snapshot.pb" {
                            file.take((DEFAULT_STDIO_LIMIT + 1) as u64)
                                .read_to_end(&mut metadata)?;
                            if metadata.len() > DEFAULT_STDIO_LIMIT {
                                return Err(unsupported_checkpoint());
                            }
                            Sha256Digest::of(&metadata)
                        } else {
                            if next_rel == "ram.bin" && file.metadata()?.len() > 0 {
                                has_ram = true;
                            }
                            checkpoint_digest(file, deadline, leaf.ends_with(".img"))?
                        };
                        insert_payload(payloads, format!("{prefix}{next_rel}"), digest)?;
                    }
                    _ => {
                        return Err(err(
                            DriverErrorCode::ContainerViolation,
                            format!(
                                "symlink or special file rejected in Quick Boot snapshot: '{next_rel}'"
                            ),
                            None,
                        ));
                    }
                }
            }
        }

        if !has_ram {
            return Err(unsupported_checkpoint());
        }
        Ok(metadata)
    }

    fn capture_mode_a(
        &self,
        adb: &Path,
        dev: &ResolvedEmulator,
        store: &WorldStore,
        req: &CaptureRequest,
        deadline: Instant,
    ) -> DriverResult<CaptureOutcome> {
        let quiesce_deadline = Instant::now() + req.quiesce_timeout.min(req.timeout);
        self.force_stop_app(adb, dev, &req.bundle_id, quiesce_deadline.min(deadline))?;
        self.probe_run_as(adb, dev, &req.bundle_id, deadline)?;

        let mut enrolled_dirs = Vec::with_capacity(3);
        for root in ["databases", "shared_prefs", "files"] {
            if self.run_as_test_exists(adb, dev, &req.bundle_id, root, deadline)? {
                enrolled_dirs.push(root);
            }
        }
        if enrolled_dirs.is_empty() {
            return Err(err(
                DriverErrorCode::ContainerViolation,
                "Android app container has none of the enrolled data directories",
                None,
            ));
        }
        let mut args = dev.args();
        args.extend([
            "exec-out".to_owned(),
            "run-as".to_owned(),
            req.bundle_id.clone(),
            "tar".to_owned(),
            "-cf".to_owned(),
            "-".to_owned(),
        ]);
        args.extend(enrolled_dirs.into_iter().map(str::to_owned));
        let timeout = remaining_budget(deadline, Duration::from_secs(120))?;
        let out = self.run_cmd(adb, args, None, 0, timeout, TAR_STREAM_LIMIT)?;
        if out.stdout_truncated {
            return Err(err(
                DriverErrorCode::ContainerViolation,
                "Android app container tar stream exceeded the encoded archive limit",
                Some("Reduce app data size or use Quick Boot checkpoints."),
            ));
        }
        if out.status_code != Some(0) {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            if is_run_as_refusal(&stderr, &stdout) {
                return Err(err(
                    DriverErrorCode::CapabilityUnsupported,
                    format!(
                        "run-as tar capture refused for '{}': {}",
                        req.bundle_id,
                        sanitize_single_line(&stderr, 256)
                    ),
                    Some(DEBUGGABLE_HINT),
                ));
            }
            return Err(err(
                DriverErrorCode::CommandFailed,
                format!(
                    "adb exec-out run-as tar failed (status {:?}): {}",
                    out.status_code,
                    sanitize_single_line(&stderr, 256)
                ),
                None,
            ));
        }

        let work = PrivateTempDir::create(&self.simbox_android_root().join("tmp"), "android-cap")?;
        let unpack_dir = work.path().join("unpacked");
        let stage_dir = work.path().join("staged");
        cow::directory(&unpack_dir, true)?;
        extract_verified_android_tar(&out.stdout, &unpack_dir)?;

        let mut manifest = DriverCaptureManifest::new(BackendKind::Android, &req.bundle_id);
        manifest.limitations = vec![
            "Android app-container capture requires android:debuggable=\"true\" (run-as)."
                .to_owned(),
            "Android Keystore / Keychain hardware-backed credentials are excluded from app-container captures."
                .to_owned(),
        ];
        let stage_stats =
            stage_container(&unpack_dir, &stage_dir, &mut manifest, store.copy_mode())?;
        let metadata = manifest.metadata()?;
        let (snap, mut copy_stats) =
            store.snap_with_metadata_and_stats(&stage_dir, req.epoch_ms, metadata)?;
        copy_stats.reflink_files += stage_stats.copy_stats.reflink_files;
        copy_stats.copy_files += stage_stats.copy_stats.copy_files;
        let snapshot_digest = snap.digest.parse::<Sha256Digest>().map_err(|_| {
            err(
                DriverErrorCode::InvalidArtifact,
                "WorldStore returned malformed snapshot digest",
                None,
            )
        })?;
        Ok(CaptureOutcome {
            snapshot_digest,
            epoch_ms: req.epoch_ms,
            manifest_entries: snap.manifest.entries.len(),
            snapshot: Some(snap),
            identity: dev.identity(),
            consistency: ConsistencyBoundary::QuiescentAppContainer,
            files_captured: stage_stats.files,
            total_bytes: stage_stats.bytes,
            copy_stats,
            copy_strategy: copy_stats.strategy(),
            excluded_paths: manifest.excluded_paths,
            limitations: manifest.limitations,
            warnings: vec![],
        })
    }

    fn capture_mode_b(
        &self,
        adb: &Path,
        dev: &ResolvedEmulator,
        raw_tag: &str,
        store: &WorldStore,
        req: &CaptureRequest,
        deadline: Instant,
    ) -> DriverResult<CaptureOutcome> {
        let tag = SafeSegment::new(raw_tag).map_err(|_| {
            err(
                DriverErrorCode::InvalidInput,
                format!(
                    "invalid Quick Boot snapshot tag '{}'",
                    sanitize_single_line(raw_tag, 64)
                ),
                Some("Provide a SafeSegment tag (ASCII alphanumerics, '.', '_', '-')."),
            )
        })?;
        // QEMU resolves IDs before names when replacing a snapshot. The
        // console's snapshot list may hide those IDs behind "--".
        if tag.as_str().bytes().all(|b| b.is_ascii_digit()) {
            return Err(err(
                DriverErrorCode::InvalidInput,
                format!("numeric Quick Boot snapshot tag '{tag}' is unsafe"),
                Some(
                    "Include a non-digit character to avoid collisions with QEMU internal snapshot IDs.",
                ),
            ));
        }
        let avd_dir = self.locate_avd_dir(&dev.avd_name).ok_or_else(|| {
            err(
                DriverErrorCode::CapabilityUnsupported,
                format!(
                    "cannot locate local AVD directory for '{}' to verify Quick Boot payload integrity",
                    dev.avd_name
                ),
                Some("Configure ANDROID_AVD_HOME so Simbox can hash Quick Boot payloads."),
            )
        })?;
        let _lock = AvdLockGuard::acquire(
            &self.simbox_android_root().join("locks"),
            &dev.avd_name,
            deadline,
        )?;

        let (_, avd, _) = self.checkpoint_image(&avd_dir)?;
        // adb emu can ignore -t and select a different emulator. Keep one
        // authenticated connection for every console command in this capture.
        let mut console = self
            .bind_console(adb, dev, deadline)
            .map_err(Self::before_effect)?;
        let list = Self::console_command(
            &mut console,
            dev,
            "avd snapshot list",
            deadline.min(Instant::now() + Duration::from_secs(15)),
            DriverErrorCode::CommandFailed,
        )
        .map_err(Self::before_effect)?;
        let existing = parse_snapshot_list_tags(&list.join("\n"));
        let snapshots_name = OsStr::new("snapshots");
        let snapshots = match cow::tree_subdir(&avd, snapshots_name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => cow::mkdir(&avd, snapshots_name)?,
            result => result?,
        };
        let name = OsStr::new(tag.as_str());
        // The console can omit damaged checkpoints. Even a dangling link
        // must prevent save and must never authorize rollback.
        let occupied = match cow::kind(&snapshots, name) {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        if occupied || existing.contains(tag.as_str()) {
            return Err(err(
                DriverErrorCode::InvalidInput,
                format!("Quick Boot snapshot tag '{tag}' already exists; refusing to overwrite"),
                Some("Choose a unique immutable snapshot tag."),
            ));
        }

        let quiesce_deadline = Instant::now() + req.quiesce_timeout.min(req.timeout);
        self.force_stop_app(adb, dev, &req.bundle_id, quiesce_deadline.min(deadline))?;

        // Recheck transport after the shell round trip, still holding the
        // original socket. Never reconnect to a replacement on this port.
        self.verify_transports(adb, std::slice::from_ref(dev), deadline)
            .map_err(Self::before_effect)?;
        cow::ensure_owned(&avd, snapshots_name, &snapshots)?;
        // AOSP Saver uses mkdir-if-needed. Publish a private, already open
        // directory with NOREPLACE so save cannot confer ownership of a
        // foreign entry that appeared while the console was processing it.
        let mut reservation = cow::Stage::new(&snapshots)?;
        reservation.publish(name)?;
        let check_owner = || -> io::Result<()> {
            let current = cow::directory(&avd_dir, false)?;
            cow::ensure_owned(&current, snapshots_name, &snapshots)?;
            cow::ensure_owned(&snapshots, name, &reservation.dir)
        };
        let saved = check_owner().map_err(DriverError::from).and_then(|()| {
            Self::console_command(
                &mut console,
                dev,
                &format!("avd snapshot save {tag}"),
                deadline.min(Instant::now() + Duration::from_secs(120)),
                DriverErrorCode::CommandFailed,
            )
        });
        let acknowledged = saved.is_ok();
        let result = saved.and_then(|_| {
            check_owner()?;
            let pin = self.quiesced_quick_boot_pin(&mut console, dev, deadline, || {
                self.quick_boot_pin(&avd_dir, &tag, L1Digest::Normalized, deadline)
            })?;
            check_owner()?;
            self.publish_quick_boot(store, req, dev, pin)
        });
        result.map_err(|mut error| {
            // WorldStore has already installed the manifest. A peer can
            // have accepted its pin before the directory sync failed.
            if let Some(sync_error) = error
                .source
                .as_deref()
                .and_then(|e| e.downcast_ref::<io::Error>())
                .and_then(io::Error::get_ref)
                .and_then(|e| e.downcast_ref::<cow::DurabilityUnconfirmed>())
            {
                error.code = DriverErrorCode::UnconfirmedEffect;
                error.ownership_unconfirmed = true;
                error.message = format!(
                    "Quick Boot checkpoint '{tag}' preserved for reconciliation: {sync_error}"
                );
                return error;
            }
            // A refusal can still leave a partial save. A replaced or
            // missing reservation never authorizes a name-based delete.
            let cleanup = check_owner().and_then(|()| {
                if !acknowledged && cow::names(&reservation.dir)?.is_empty() {
                    return reservation.cleanup_published();
                }
                let delete = Self::console_command(
                    &mut console,
                    dev,
                    &format!("avd snapshot delete {tag}"),
                    Instant::now() + QUICK_BOOT_RESUME_TIMEOUT,
                    DriverErrorCode::CommandFailed,
                );
                match cow::kind(&snapshots, name) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                    Ok(_) => {
                        check_owner()?;
                        remove_snapshot_dir(
                            &snapshots,
                            name,
                            &reservation.dir,
                            0,
                            Instant::now() + QUICK_BOOT_RESUME_TIMEOUT,
                        )?;
                    }
                }
                delete.map(|_| ()).map_err(io::Error::other)
            });
            if let Err(reason) = cleanup {
                error.ownership_unconfirmed = true;
                error.message.push_str(&format!(
                    ". Quick Boot cleanup for '{tag}' unconfirmed: {reason}"
                ));
            }
            error
        })
    }

    fn publish_quick_boot(
        &self,
        store: &WorldStore,
        req: &CaptureRequest,
        dev: &ResolvedEmulator,
        pin: QuickBootPin,
    ) -> DriverResult<CaptureOutcome> {
        let work = PrivateTempDir::create(&self.simbox_android_root().join("tmp"), "android-qb")?;
        let empty_src = work.path().join("empty");
        let stage_dir = work.path().join("staged");
        cow::directory(&empty_src, true)?;

        let mut manifest = DriverCaptureManifest::new(BackendKind::Android, &req.bundle_id);
        manifest.quick_boot = Some(pin);
        manifest.limitations =
            vec!["AVD Quick Boot snapshots are host/ABI/image-bound and non-portable.".to_owned()];

        let stage_stats =
            stage_container(&empty_src, &stage_dir, &mut manifest, store.copy_mode())?;
        let metadata = manifest.metadata()?;
        let (snap, mut copy_stats) =
            store.snap_with_metadata_and_stats(&stage_dir, req.epoch_ms, metadata)?;
        copy_stats.reflink_files += stage_stats.copy_stats.reflink_files;
        copy_stats.copy_files += stage_stats.copy_stats.copy_files;
        let snapshot_digest = snap.digest.parse::<Sha256Digest>().map_err(|_| {
            err(
                DriverErrorCode::InvalidArtifact,
                "WorldStore returned malformed snapshot digest",
                None,
            )
        })?;
        Ok(CaptureOutcome {
            snapshot_digest,
            epoch_ms: req.epoch_ms,
            manifest_entries: snap.manifest.entries.len(),
            snapshot: Some(snap),
            identity: dev.identity(),
            consistency: ConsistencyBoundary::QuiescentDeviceSnapshot,
            files_captured: stage_stats.files,
            total_bytes: stage_stats.bytes,
            copy_stats,
            copy_strategy: copy_stats.strategy(),
            excluded_paths: manifest.excluded_paths,
            limitations: manifest.limitations,
            warnings: vec![],
        })
    }

    fn restore_mode_b(
        &self,
        adb: &Path,
        dev: &ResolvedEmulator,
        pin: &QuickBootPin,
        permissions: PermissionsReport,
        warnings: Vec<String>,
        deadline: Instant,
    ) -> DriverResult<RestoreOutcome> {
        let avd_dir = self.locate_avd_dir(&dev.avd_name).ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                format!(
                    "cannot locate local AVD directory for '{}' to verify Quick Boot snapshot '{}'",
                    dev.avd_name, pin.qb_tag
                ),
                None,
            )
        })?;
        let _lock = AvdLockGuard::acquire(
            &self.simbox_android_root().join("locks"),
            &dev.avd_name,
            deadline,
        )?;

        let mut console = self
            .bind_console(adb, dev, deadline)
            .map_err(Self::before_effect)?;
        let actual = self.quiesced_quick_boot_pin(&mut console, dev, deadline, || {
            let read = |mode| {
                self.quick_boot_pin(&avd_dir, &pin.qb_tag, mode, deadline)
                    .map_err(|mut e| {
                        if e.code != DriverErrorCode::Timeout {
                            e.code = DriverErrorCode::InvalidArtifact;
                        }
                        e
                    })
            };
            let actual = read(L1Digest::Normalized)?;
            // v0.4.1 pinned raw L1 entries. Retry the entire pin while still paused.
            if actual.qb_image_sha256 == pin.qb_image_sha256
                && (actual.qb_payload_sha256 != pin.qb_payload_sha256
                    || actual.payloads != pin.payloads)
            {
                return read(L1Digest::Legacy);
            }
            Ok(actual)
        })?;
        if actual.qb_image_sha256 != pin.qb_image_sha256 {
            return Err(err(
                DriverErrorCode::InvalidArtifact,
                "AVD system-image fingerprint mismatch; refusing Quick Boot restore",
                None,
            ));
        }
        if actual.qb_payload_sha256 != pin.qb_payload_sha256 || actual.payloads != pin.payloads {
            return Err(err(
                DriverErrorCode::InvalidArtifact,
                format!(
                    "Quick Boot checkpoint '{}' payload digest mismatch (RAM/disk or snapshot.pb modified)",
                    pin.qb_tag
                ),
                Some("Refusing to load a tampered or drifted Quick Boot checkpoint."),
            ));
        }

        // Once load is dispatched, even a lost reply can mean the whole
        // device was restored. Never reconnect or release on uncertain state.
        let restored = self
            .load_quick_boot(adb, dev, &mut console, &pin.qb_tag, deadline)
            .map_err(|error| DriverError {
                ownership_unconfirmed: true,
                ..error
            })?;
        Ok(RestoreOutcome {
            identity: restored.identity(),
            files_restored: 0,
            total_bytes: 0,
            copy_stats: CopyStats::default(),
            copy_strategy: None,
            defaults_written: false,
            permissions,
            warnings,
        })
    }

    fn load_quick_boot(
        &self,
        adb: &Path,
        dev: &ResolvedEmulator,
        console: &mut BufReader<TcpStream>,
        tag: &SafeSegment,
        deadline: Instant,
    ) -> DriverResult<ResolvedEmulator> {
        let load_deadline = deadline.min(Instant::now() + Duration::from_secs(120));
        send_console_line(
            console.get_mut(),
            &format!("avd snapshot load {tag}"),
            load_deadline,
        )?;
        let (_, status) = read_console_response(console, load_deadline);
        if status != ConsoleStatus::Ok {
            return Err(err(
                if status == ConsoleStatus::Timeout {
                    DriverErrorCode::Timeout
                } else {
                    DriverErrorCode::CommandFailed
                },
                format!("bound console snapshot load '{tag}' failed ({status:?})"),
                None,
            ));
        }

        // adbd may restart after the first post-load inventory. Poll by
        // serial and bind each candidate to the original console socket.
        loop {
            let devices = self.adb_devices(adb, deadline)?;
            if let Some(row) = devices
                .into_iter()
                .find(|d| d.serial == dev.serial && d.adb_state == "device")
            {
                let transport_id = row.transport_id.ok_or_else(|| {
                    err(
                        DriverErrorCode::IdentityMismatch,
                        "restored emulator has no ADB transport ID",
                        None,
                    )
                })?;
                let candidate = ResolvedEmulator {
                    transport_id,
                    ..dev.clone()
                };
                Self::verify_console_avd(console, &candidate, deadline)?;
                if self.is_boot_completed(adb, &candidate, deadline)?
                    && self.adb_devices(adb, deadline)?.iter().any(|d| {
                        d.serial == dev.serial
                            && d.adb_state == "device"
                            && d.transport_id.as_ref() == Some(&candidate.transport_id)
                    })
                {
                    Self::verify_console_avd(console, &candidate, deadline)?;
                    return Ok(candidate);
                }
            }
            thread::sleep(remaining_budget(deadline, self.config.poll_interval)?);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn restore_mode_a(
        &self,
        adb: &Path,
        dev: &ResolvedEmulator,
        unpacked_dir: &Path,
        stats: ContainerStats,
        permissions: PermissionsReport,
        mut warnings: Vec<String>,
        req: &RestoreRequest,
        deadline: Instant,
    ) -> DriverResult<RestoreOutcome> {
        let pkg = &req.bundle_id;
        let quiesce_deadline = Instant::now() + req.quiesce_timeout.min(req.timeout);
        self.force_stop_app(adb, dev, pkg, quiesce_deadline.min(deadline))?;
        self.probe_run_as(adb, dev, pkg, deadline)?;

        let (tar_bytes, expected_digests) = build_android_restore_tar(unpacked_dir)?;
        if tar_bytes.len() > TAR_STREAM_LIMIT {
            return Err(err(
                DriverErrorCode::ContainerViolation,
                "Android restore tar stream exceeded the encoded archive limit",
                None,
            ));
        }

        let suffix = format!("{:016x}", rand::random::<u64>());
        let stage_name = format!(".simbox-stage-{suffix}");
        let bak_name = format!(".simbox-bak-{suffix}");

        for dir_name in [&stage_name, &bak_name] {
            let out =
                self.run_as_cmd(adb, dev, pkg, &["mkdir", "-m", "0700", dir_name], deadline)?;
            if out.status_code != Some(0) {
                let _ =
                    self.cleanup_remote_staging(adb, dev, pkg, &stage_name, &bak_name, deadline);
                return Err(err(
                    DriverErrorCode::CommandFailed,
                    format!(
                        "failed to create app-owned staging directory '{dir_name}': {}",
                        sanitize_single_line(&String::from_utf8_lossy(&out.stderr), 256)
                    ),
                    None,
                ));
            }
        }

        // Stream verified tar archive into app-owned staging over CommandSpec.stdin.
        let stream_timeout = remaining_budget(deadline, Duration::from_secs(120))?;
        let exec_in_res = self.run_cmd(
            adb,
            {
                let mut args = dev.args();
                args.extend([
                    "exec-in".to_owned(),
                    "run-as".to_owned(),
                    pkg.clone(),
                    "tar".to_owned(),
                    "-xf".to_owned(),
                    "-".to_owned(),
                    "-C".to_owned(),
                    stage_name.clone(),
                ]);
                args
            },
            Some(tar_bytes.clone()),
            TAR_STREAM_LIMIT,
            stream_timeout,
            DEFAULT_STDIO_LIMIT,
        );
        let stream_out = match exec_in_res {
            Ok(out)
                if out.status_code != Some(0)
                    && String::from_utf8_lossy(&out.stderr)
                        .to_ascii_lowercase()
                        .contains("unknown command") =>
            {
                let retry_timeout = remaining_budget(deadline, Duration::from_secs(120))?;
                self.run_cmd(
                    adb,
                    {
                        let mut args = dev.args();
                        args.extend([
                            "shell".to_owned(),
                            "-T".to_owned(),
                            "run-as".to_owned(),
                            pkg.clone(),
                            "tar".to_owned(),
                            "-xf".to_owned(),
                            "-".to_owned(),
                            "-C".to_owned(),
                            stage_name.clone(),
                        ]);
                        args
                    },
                    Some(tar_bytes),
                    TAR_STREAM_LIMIT,
                    retry_timeout,
                    DEFAULT_STDIO_LIMIT,
                )
            }
            other => other,
        };
        let stream_out = match stream_out {
            Ok(out) => out,
            Err(e) => {
                let _ =
                    self.cleanup_remote_staging(adb, dev, pkg, &stage_name, &bak_name, deadline);
                return Err(e);
            }
        };
        if stream_out.status_code != Some(0) {
            let _ = self.cleanup_remote_staging(adb, dev, pkg, &stage_name, &bak_name, deadline);
            let stderr = String::from_utf8_lossy(&stream_out.stderr);
            let stdout = String::from_utf8_lossy(&stream_out.stdout);
            if is_run_as_refusal(&stderr, &stdout) {
                return Err(err(
                    DriverErrorCode::CapabilityUnsupported,
                    format!(
                        "run-as refused during restore tar stream for '{}': {}",
                        pkg,
                        sanitize_single_line(&stderr, 256)
                    ),
                    Some(DEBUGGABLE_HINT),
                ));
            }
            return Err(err(
                DriverErrorCode::CommandFailed,
                format!(
                    "streaming tar restore into app staging failed (status {:?}): {}",
                    stream_out.status_code,
                    sanitize_single_line(&stderr, 256)
                ),
                None,
            ));
        }

        // Verify exact staged file inventory & SHA-256 digests BEFORE touching live roots.
        if let Err(e) =
            self.verify_remote_staging(adb, dev, pkg, &stage_name, &expected_digests, deadline)
        {
            let _ = self.cleanup_remote_staging(adb, dev, pkg, &stage_name, &bak_name, deadline);
            return Err(e);
        }

        // Probe initial existence of every enrolled root before any swap.
        let mut initial_exists = BTreeMap::new();
        for root in ENROLLED_ROOTS {
            match self.run_as_test_exists(adb, dev, pkg, root, deadline) {
                Ok(exists) => {
                    initial_exists.insert(root, exists);
                }
                Err(e) => {
                    let _ = self.cleanup_remote_staging(
                        adb,
                        dev,
                        pkg,
                        &stage_name,
                        &bak_name,
                        deadline,
                    );
                    return Err(e);
                }
            }
        }

        // Pre-dispatch intent & per-root swap with guest-state-reconciled rollback.
        let mut dispatched_roots: Vec<&str> = Vec::with_capacity(ENROLLED_ROOTS.len());
        let mut swap_error: Option<DriverError> = None;
        for root in ENROLLED_ROOTS {
            // Record intent BEFORE sending either mv over ADB.
            dispatched_roots.push(root);
            if initial_exists.get(root).copied().unwrap_or(false) {
                let bak_target = format!("{bak_name}/{root}");
                if let Err(e) = self.run_as_mv(adb, dev, pkg, root, &bak_target, deadline) {
                    swap_error = Some(e);
                    break;
                }
            }
            let staged_src = format!("{stage_name}/{root}");
            if let Err(e) = self.run_as_mv(adb, dev, pkg, &staged_src, root, deadline) {
                swap_error = Some(e);
                break;
            }
        }

        if let Some(primary_err) = swap_error {
            let rollback_deadline = Instant::now() + Duration::from_secs(30);
            // Once a move was attempted the guest may have no live root.
            // Use the recovery budget even if the forward request was cancelled.
            crate::cancellation::scope(None, || {
                self.reconcile_restore_rollback(
                    adb,
                    dev,
                    pkg,
                    &dispatched_roots,
                    &initial_exists,
                    &stage_name,
                    &bak_name,
                    rollback_deadline,
                )
            })?;
            let _ = self.cleanup_remote_staging(
                adb,
                dev,
                pkg,
                &stage_name,
                &bak_name,
                rollback_deadline,
            );
            return Err(primary_err);
        }

        warnings.extend(self.cleanup_remote_staging(
            adb,
            dev,
            pkg,
            &stage_name,
            &bak_name,
            deadline,
        ));
        Ok(RestoreOutcome {
            identity: dev.identity(),
            files_restored: stats.files,
            total_bytes: stats.bytes,
            copy_stats: stats.copy_stats,
            copy_strategy: stats.copy_stats.strategy(),
            defaults_written: false,
            permissions,
            warnings,
        })
    }

    fn verify_remote_staging(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        pkg: &str,
        stage_name: &str,
        expected: &BTreeMap<String, String>,
        deadline: Instant,
    ) -> DriverResult<()> {
        // adb shell joins argv. Only the generated stage name crosses that
        // boundary. Guest find passes filenames directly to sha256sum via exec.
        let mut args = target.args();
        args.extend(
            [
                "shell",
                "run-as",
                pkg,
                "find",
                stage_name,
                "-type",
                "f",
                "-exec",
                "sha256sum",
                "{}",
                "+",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        let output = self.run_cmd(
            adb,
            args,
            None,
            0,
            remaining_budget(deadline, Duration::from_secs(30))?,
            // One digest, separators, stage prefix and validated path per file.
            MAX_SIMSTATE_FILES * (4096 + 256),
        )?;
        if output.status_code != Some(0) || output.stdout_truncated {
            return Err(err(
                DriverErrorCode::CommandFailed,
                format!(
                    "failed to hash staged files: {}",
                    sanitize_single_line(&String::from_utf8_lossy(&output.stderr), 256)
                ),
                None,
            ));
        }
        let prefix = format!("{stage_name}/");
        let mut verified = BTreeSet::new();
        let sums = std::str::from_utf8(&output.stdout)
            .map_err(|_| violation("non-UTF-8 staged file list"))?;
        for line in sums.lines() {
            let (digest, path) = line
                .split_once("  ")
                .ok_or_else(|| violation("malformed guest sha256sum output"))?;
            let rel = path
                .strip_prefix(&prefix)
                .ok_or_else(|| violation("unexpected sha256sum path"))?;
            if expected.get(rel).map(String::as_str) != Some(digest) || !verified.insert(rel) {
                return Err(violation("unexpected, duplicate or corrupt staged file"));
            }
        }
        if verified.len() != expected.len() {
            return Err(err(
                DriverErrorCode::ContainerViolation,
                "guest staged file SHA-256 verification failed against WorldStore manifest",
                None,
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_restore_rollback(
        &self,
        adb: &Path,
        target: &ResolvedEmulator,
        pkg: &str,
        dispatched_roots: &[&str],
        initial_exists: &BTreeMap<&str, bool>,
        stage_name: &str,
        bak_name: &str,
        deadline: Instant,
    ) -> DriverResult<()> {
        for &root in dispatched_roots.iter().rev() {
            let bak_path = format!("{bak_name}/{root}");
            let stage_path = format!("{stage_name}/{root}");
            let probe = (
                self.run_as_test_exists(adb, target, pkg, root, deadline),
                self.run_as_test_exists(adb, target, pkg, &bak_path, deadline),
                self.run_as_test_exists(adb, target, pkg, &stage_path, deadline),
            );
            let (live, backup, staging) = match probe {
                (Ok(l), Ok(b), Ok(s)) => (l, b, s),
                _ => {
                    // Fail closed: preserve all three paths intact.
                    return Err(unconfirmed_err(
                        DriverErrorCode::UnconfirmedEffect,
                        format!(
                            "rollback triad probe failed for root '{root}'; preserving '{root}', '{bak_name}', and '{stage_name}' intact"
                        ),
                        Some("Inspect guest app data directory manually before retrying."),
                    ));
                }
            };
            let existed = initial_exists.get(root).copied().unwrap_or(false);
            match (existed, live, backup, staging) {
                // Step A backed up live -> backup, Step B did not install live.
                (_, false, true, _) => {
                    if self
                        .run_as_mv(adb, target, pkg, &bak_path, root, deadline)
                        .is_err()
                    {
                        return Err(unconfirmed_err(
                            DriverErrorCode::UnconfirmedEffect,
                            format!(
                                "failed to restore backup '{bak_path}' -> '{root}'; preserving '{bak_name}' and '{stage_name}'"
                            ),
                            None,
                        ));
                    }
                }
                // Step B installed staged -> live, original intact in backup.
                (_, true, true, false) => {
                    if self.run_as_rm_rf(adb, target, pkg, root, deadline).is_err()
                        || self
                            .run_as_mv(adb, target, pkg, &bak_path, root, deadline)
                            .is_err()
                    {
                        return Err(unconfirmed_err(
                            DriverErrorCode::UnconfirmedEffect,
                            format!(
                                "failed to roll back installed root '{root}' from '{bak_path}'; preserving remaining backup paths"
                            ),
                            None,
                        ));
                    }
                }
                // Initially-absent root was installed: remove live to return to absent.
                (false, true, false, false) => {
                    if self.run_as_rm_rf(adb, target, pkg, root, deadline).is_err() {
                        return Err(unconfirmed_err(
                            DriverErrorCode::UnconfirmedEffect,
                            format!(
                                "failed to remove newly installed root '{root}' during rollback"
                            ),
                            None,
                        ));
                    }
                }
                // Step A never occurred on guest; live still holds original bytes (or absent as initially).
                (true, true, false, true) | (false, false, false, true) => {}
                // Ambiguous triad (e.g., all three present, or initially present with both live & backup missing).
                _ => {
                    return Err(unconfirmed_err(
                        DriverErrorCode::UnconfirmedEffect,
                        format!(
                            "ambiguous rollback triad for root '{root}' (existed={existed}, live={live}, backup={backup}, staging={staging}); preserving '{root}', '{bak_name}', and '{stage_name}' intact"
                        ),
                        Some(
                            "Do not delete backup or staging directories until reconciled manually.",
                        ),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsoleStatus {
    Ok,
    Ko,
    Timeout,
    Eof,
    Error,
    Overflow,
}

fn send_console_line(stream: &mut TcpStream, line: &str, deadline: Instant) -> DriverResult<()> {
    let timeout = remaining_budget(deadline, Duration::from_secs(5))?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| {
        unconfirmed_err(
            DriverErrorCode::IoError,
            format!("failed setting console write timeout: {e}"),
            None,
        )
    })?;
    stream
        .write_all(format!("{line}\r\n").as_bytes())
        .map_err(|e| {
            unconfirmed_err(
                DriverErrorCode::CommandFailed,
                format!("failed writing to emulator console: {e}"),
                None,
            )
        })
}

enum ConsoleReply {
    Reusable,
    Kill,
}

fn read_console_response(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
) -> (Vec<String>, ConsoleStatus) {
    read_console_reply(reader, deadline, ConsoleReply::Reusable)
}

fn read_console_reply(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
    reply: ConsoleReply,
) -> (Vec<String>, ConsoleStatus) {
    let mut lines = Vec::new();
    let mut total = 0usize;
    let mut buf = Vec::new();
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return (lines, ConsoleStatus::Timeout);
        };
        if rem.is_zero() {
            return (lines, ConsoleStatus::Timeout);
        }
        if total == MAX_CONSOLE_RESPONSE_BYTES {
            return (lines, ConsoleStatus::Overflow);
        }
        if reader.get_ref().set_read_timeout(Some(rem)).is_err() {
            return (lines, ConsoleStatus::Error);
        }
        // One fill per deadline check, even for a peer that never sends LF.
        match reader.fill_buf() {
            Ok([]) => return (lines, ConsoleStatus::Eof),
            Ok(chunk) => {
                let newline = chunk.iter().position(|&b| b == b'\n');
                let n = newline.map_or(chunk.len(), |i| i + 1);
                if n > MAX_CONSOLE_RESPONSE_BYTES - total {
                    return (lines, ConsoleStatus::Overflow);
                }
                total += n;
                buf.extend_from_slice(&chunk[..n]);
                reader.consume(n);
                if newline.is_none() {
                    continue;
                }
                let decoded = String::from_utf8_lossy(&buf).trim().to_owned();
                // An informational OK: line can precede the actual OK. Leaving
                // that terminator buffered would acknowledge the next command.
                let is_ok = matches!(buf.as_slice(), b"OK\n" | b"OK\r\n")
                    || (matches!(reply, ConsoleReply::Kill)
                        && decoded.starts_with("OK: killing emulator"));
                let is_ko = decoded.starts_with("KO:");
                buf.clear();
                lines.push(decoded);
                if is_ok {
                    return (lines, ConsoleStatus::Ok);
                }
                if is_ko {
                    return (lines, ConsoleStatus::Ko);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return (lines, ConsoleStatus::Timeout);
            }
            // A handled Ctrl-C interrupts a read with a timeout. The reply is still coming.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return (lines, ConsoleStatus::Error),
        }
    }
}

fn reap_on_exit(mut child: Child) -> DriverResult<()> {
    // Keep ownership until the waiter exists so thread creation failure can still
    // follow the failed-boot cleanup path.
    let (sender, receiver) = std::sync::mpsc::channel::<Child>();
    let waiter = thread::Builder::new()
        .name("android-emulator-reaper".into())
        .spawn(move || {
            if let Ok(mut child) = receiver.recv() {
                let _ = child.wait();
            }
        });
    if let Err(error) = waiter {
        let _ = terminate_process_group_and_reap(&mut child);
        return Err(unconfirmed_err(
            DriverErrorCode::CommandFailed,
            format!("failed to start emulator reaper: {error}"),
            None,
        ));
    }
    sender.send(child).map_err(|mut error| {
        let _ = terminate_process_group_and_reap(&mut error.0);
        unconfirmed_err(
            DriverErrorCode::CommandFailed,
            "emulator reaper disconnected",
            None,
        )
    })
}

fn terminate_process_group_and_reap(child: &mut Child) -> bool {
    let pid_i32 = child.id() as i32;
    if let Some(pid) = Pid::from_raw(pid_i32) {
        let _ = kill_process_group(pid, Signal::TERM);
    } else {
        let _ = child.kill();
    }
    let grace_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < grace_deadline {
        if child.try_wait().is_ok_and(|s| s.is_some()) {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    if let Some(pid) = Pid::from_raw(pid_i32) {
        let _ = kill_process_group(pid, Signal::KILL);
    }
    let _ = child.kill();
    child.wait().is_ok()
}

impl WorldDriver for AndroidDriver {
    fn backend(&self) -> BackendKind {
        BackendKind::Android
    }

    fn node_id(&self) -> &SafeSegment {
        &self.id
    }

    fn check_tools(&self, deadline: Instant) -> DriverResult<()> {
        if !is_supported_host(&self.config.host_os, &self.config.host_arch) {
            return Err(DriverError::new(
                DriverErrorCode::UnsupportedHost,
                "unsupported Android emulator host",
            ));
        }
        let adb = self.require_adb()?;
        self.require_local_adb_server()?;
        // An emulator that is already there explains more than the missing program.
        if self.find_emulator().is_none() && self.adb_devices(&adb, deadline)?.is_empty() {
            self.require_emulator()?;
        }
        Ok(())
    }

    fn probe(&self, deadline: Instant) -> CapabilityReport {
        let host_os = self.config.host_os.clone();
        let host_arch = self.config.host_arch.clone();
        if !is_supported_host(&host_os, &host_arch) {
            let mut report = CapabilityReport::unavailable(
                self,
                false,
                &format!("AndroidDriver does not support host {host_os}/{host_arch}"),
            );
            report.host_os = host_os;
            report.host_arch = host_arch;
            return report;
        }

        // One that already runs is used through adb alone. The rest is for starting one.
        let none_running = |adb: &Path| {
            self.adb_devices(adb, deadline)
                .is_ok_and(|devices| devices.is_empty())
        };
        let emulator = self.find_emulator();
        let adb = match self.find_adb() {
            Some(adb) if emulator.is_none() && none_running(&adb) => Err("emulator"),
            Some(adb) => Ok(adb),
            None if emulator.is_none() => Err("adb, emulator"),
            None => Err("adb"),
        };
        let adb = match adb {
            Ok(adb) => adb,
            Err(missing) => {
                let mut report = CapabilityReport::unavailable(
                    self,
                    false,
                    &format!(
                        "Missing required Android SDK tools: {missing} (set ANDROID_HOME/ANDROID_SDK_ROOT or install to PATH)"
                    ),
                );
                report.host_os = host_os;
                report.host_arch = host_arch;
                report.readiness = DriverReadiness::Unsupported;
                return report;
            }
        };
        let run_emulator = |argument: &str| {
            let timeout = remaining_budget(deadline, Duration::from_secs(5)).ok()?;
            let arguments = vec![argument.to_owned()];
            self.run_cmd(
                emulator.as_ref()?,
                arguments,
                None,
                0,
                timeout,
                DEFAULT_STDIO_LIMIT,
            )
            .ok()
        };

        let engine_version = remaining_budget(deadline, Duration::from_secs(5))
            .ok()
            .and_then(|t| {
                self.run_cmd(
                    &adb,
                    vec!["version".to_owned()],
                    None,
                    0,
                    t,
                    DEFAULT_STDIO_LIMIT,
                )
                .ok()
            })
            .filter(|o| o.status_code == Some(0) && !o.stdout_truncated)
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .map(|l| sanitize_single_line(l, 128))
            });

        let kvm_available = self.probe_kvm();
        let (accel_ok, accel_msg) = run_emulator("-accel-check").map_or_else(
            || {
                let reason = if emulator.is_some() {
                    "emulator -accel-check timed out or failed"
                } else {
                    "The 'emulator' program was not found, so Simbox can use running emulators but not start one."
                };
                (false, Some(reason.to_owned()))
            },
            |o| {
                parse_accel_check_output(
                    o.status_code,
                    &String::from_utf8_lossy(&o.stdout),
                    &String::from_utf8_lossy(&o.stderr),
                )
            },
        );
        let effective_accel = if host_os == "linux" {
            kvm_available && accel_ok
        } else {
            accel_ok
        };

        let (gpu_available, gpu_name) = self.probe_gpu(deadline);

        let avds = run_emulator("-list-avds")
            .filter(|o| o.status_code == Some(0) && !o.stdout_truncated)
            .map(|o| parse_list_avds_output(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();

        let mut supported_runtimes = self.scan_compatible_system_images();
        for avd in &avds {
            if self.avd_is_compatible_on_disk(avd) {
                let entry = format!("avd:{avd}");
                if !supported_runtimes.contains(&entry) {
                    supported_runtimes.push(entry);
                }
            }
        }

        let mut warnings = Vec::new();
        if host_os == "linux" && !kvm_available {
            warnings.push(
                "/dev/kvm is not readable/writable; hardware acceleration unavailable".to_owned(),
            );
        }
        if let Some(msg) = accel_msg {
            warnings.push(msg);
        }

        let has_avd = supported_runtimes.iter().any(|r| r.starts_with("avd:"));
        if !has_avd {
            let mut warning =
                "No compatible AVD with verified local boot files was found.".to_owned();
            if self.configured_sdk_roots().is_empty() {
                warning += " Set ANDROID_HOME to the Android SDK folder.";
            }
            warnings.push(warning);
        }
        let can_start = effective_accel && has_avd && self.require_local_adb_server().is_ok();
        let (readiness, ready, supported_steps) = if can_start {
            (
                DriverReadiness::Ready,
                true,
                vec![
                    StepKind::Preflight,
                    StepKind::Boot,
                    StepKind::DevRun,
                    StepKind::Verify,
                    StepKind::Sweep,
                ],
            )
        } else {
            let reason = match self.adb_devices(&adb, deadline) {
                Ok(devices) if devices.iter().any(|d| d.adb_state == "device") => None,
                Ok(devices) if devices.is_empty() => Some("No Android emulator is running.".into()),
                Ok(_) => Some(
                    "An Android emulator is starting or not responding. Wait for it and try again."
                        .into(),
                ),
                Err(error) => Some(error.message),
            };
            let is_running = reason.is_none();
            warnings.extend(reason);
            let steps = is_running.then_some(StepKind::Verify);
            (
                DriverReadiness::Degraded,
                is_running,
                steps.into_iter().collect(),
            )
        };
        if !gpu_available {
            warnings.push(
                "cpu-only: no hardware Vulkan/GPU detected; defaulting to -gpu swiftshader_indirect (swiftshader)"
                    .to_owned(),
            );
        }

        CapabilityReport {
            node: NodeCapabilities {
                id: self.id.clone(),
                backend: BackendKind::Android,
                provenance: HardwareProvenance::AndroidHost,
                ready,
                supported_steps,
            },
            readiness,
            provenance_verified: true,
            host_os,
            host_arch,
            gpu_available,
            gpu_name,
            kvm_available,
            engine_version,
            supported_platforms: vec!["android".to_owned()],
            supported_runtimes,
            capture_boundaries: vec![
                ConsistencyBoundary::QuiescentAppContainer,
                ConsistencyBoundary::QuiescentDeviceSnapshot,
            ],
            limitations: vec![
                "App-container capture/restore requires android:debuggable=\"true\" (run-as); non-debuggable/release APKs are refused."
                    .to_owned(),
                "Android Keystore / Keychain hardware-backed credentials are excluded from app-container captures."
                    .to_owned(),
                "Quick Boot requires local RAM and raw tag-local disks or paired AVD disks with a verifiable internal snapshot. Parent snapshots must be complete and local (up to 16 tags). External backing files are unsupported."
                    .to_owned(),
            ],
            warnings,
            licensing_notice: None,
        }
    }

    fn list_devices(&self, deadline: Instant) -> DriverResult<Vec<DeviceRecord>> {
        let adb = self.require_adb()?;
        let inv = self
            .scan_adb_inventory(&adb, deadline)
            .map_err(Self::before_effect)?;
        let mut records = Vec::with_capacity(inv.resolved.len() + inv.unresolved.len());
        for dev in inv.resolved {
            records.push(DeviceRecord {
                identity: dev.identity(),
                state: dev.state,
                runtime: None,
                ownership_unconfirmed: false,
                identity_ambiguous: false,
            });
        }
        for dev in inv.unresolved {
            if let Ok(fallback_name) = SafeSegment::new(&dev.serial) {
                records.push(DeviceRecord {
                    identity: DeviceIdentity::Android {
                        avd_name: fallback_name,
                        serial: dev.serial,
                        transport_id: dev.transport_id,
                    },
                    state: dev.state,
                    runtime: None,
                    ownership_unconfirmed: true,
                    identity_ambiguous: false,
                });
            }
        }
        Ok(records)
    }

    fn boot(&self, req: &BootRequest) -> DriverResult<BootOutcome> {
        let started = Instant::now();
        if req.timeout.is_zero() {
            return Err(err(
                DriverErrorCode::Timeout,
                "boot timeout must be greater than zero",
                None,
            ));
        }
        let deadline = started + req.timeout;
        let expected = validate_selector_identity(&req.selector)?;
        if let Some(mode) = &req.gpu_mode {
            validate_gpu_mode(mode)?;
        }
        let adb = self.require_adb()?;
        let emulator = self.require_emulator()?;
        let _avd_lock = AvdLockGuard::acquire(
            &self.simbox_android_root().join("locks"),
            &req.selector.name,
            deadline,
        )?;

        // Pre-boot attachment snapshot.
        let pre_inv = self.scan_adb_inventory(&adb, deadline)?;
        pre_inv.require_console_access(expected.as_ref())?;
        pre_inv.require_transport(expected.as_ref())?;
        let preexisting_serials: BTreeSet<(String, Option<String>)> = pre_inv
            .resolved
            .iter()
            .map(|d| (d.serial.clone(), Some(d.transport_id.clone())))
            .chain(
                pre_inv
                    .unresolved
                    .iter()
                    .map(|d| (d.serial.clone(), d.transport_id.clone())),
            )
            .collect();

        let existing_matches: Vec<&ResolvedEmulator> = pre_inv
            .resolved
            .iter()
            .filter(|d| d.avd_name == req.selector.name)
            .collect();
        if existing_matches.len() > 1 {
            return Err(err(
                DriverErrorCode::IdentityAmbiguous,
                format!(
                    "multiple running emulators already match AVD '{}'",
                    req.selector.name
                ),
                Some("Pass expected_identity to select one specific instance."),
            ));
        }
        if let Some(existing) = existing_matches.first() {
            if let Some(exp) = &expected
                && (existing.serial != exp.serial
                    || exp
                        .transport_id
                        .as_ref()
                        .is_some_and(|t| &existing.transport_id != t))
            {
                return Err(err(
                    DriverErrorCode::IdentityMismatch,
                    format!(
                        "running AVD '{}' has serial '{}' / transport_id {:?}, not expected '{}' / {:?}",
                        req.selector.name,
                        existing.serial,
                        existing.transport_id,
                        exp.serial,
                        exp.transport_id
                    ),
                    None,
                ));
            }
            self.wait_boot_completed(&adb, existing, deadline)?;
            return Ok(BootOutcome {
                identity: existing.identity(),
                transition: LifecycleTransition::AlreadyRunning,
                ownership_confirmed: false,
                duration_ms: started.elapsed().as_millis() as u64,
                warnings: vec![],
            });
        }

        // Verify requested AVD exists in inventory.
        let list_timeout = remaining_budget(deadline, Duration::from_secs(10))?;
        let list_out = self.run_cmd(
            &emulator,
            vec!["-list-avds".to_owned()],
            None,
            0,
            list_timeout,
            DEFAULT_STDIO_LIMIT,
        )?;
        if list_out.status_code != Some(0) || list_out.stdout_truncated {
            return Err(err(
                DriverErrorCode::CommandFailed,
                format!(
                    "emulator -list-avds failed: {}",
                    sanitize_single_line(&String::from_utf8_lossy(&list_out.stderr), 256)
                ),
                None,
            ));
        }
        let avds = parse_list_avds_output(&String::from_utf8_lossy(&list_out.stdout));
        if !avds.contains(&req.selector.name) {
            return Err(err(
                DriverErrorCode::DeviceNotFound,
                format!("Android AVD '{}' was not found", req.selector.name),
                Some("Create the AVD with avdmanager or pick an AVD from `emulator -list-avds`."),
            ));
        }

        if !self.avd_is_compatible_on_disk(&req.selector.name) {
            return Err(unsupported_image());
        }
        let mut warnings = Vec::new();
        let gpu_mode = if let Some(mode) = &req.gpu_mode {
            mode.clone()
        } else {
            let (gpu_avail, _) = self.probe_gpu(deadline);
            if gpu_avail {
                "auto".to_owned()
            } else {
                warnings.push(
                    "cpu-only: no hardware GPU detected; launching emulator with -gpu swiftshader_indirect (swiftshader)"
                        .to_owned(),
                );
                "swiftshader_indirect".to_owned()
            }
        };

        let mut emu_args = vec![
            "-avd".to_owned(),
            req.selector.name.to_string(),
            "-no-window".to_owned(),
            "-no-audio".to_owned(),
            "-no-boot-anim".to_owned(),
            "-gpu".to_owned(),
            gpu_mode,
        ];
        if !req.quick_boot {
            emu_args.push("-no-snapshot-load".to_owned());
        }

        let mut spawned_child: Option<Child> = None;
        if self.config.launch_via_tool_runner {
            let launch_timeout = remaining_budget(deadline, Duration::from_secs(15))?;
            let out = self.run_cmd(
                &emulator,
                emu_args,
                None,
                0,
                launch_timeout,
                DEFAULT_STDIO_LIMIT,
            )?;
            if out.status_code != Some(0) {
                return Err(err(
                    DriverErrorCode::CommandFailed,
                    format!(
                        "emulator launch failed for '{}': {}",
                        req.selector.name,
                        sanitize_single_line(&String::from_utf8_lossy(&out.stderr), 256)
                    ),
                    None,
                ));
            }
        } else {
            spawned_child =
                Some(self.spawn_emulator_detached(&emulator, &req.selector.name, &emu_args)?);
        }

        // Poll until newly attached emulator resolves avd name and sys.boot_completed == 1.
        loop {
            if let Some(child) = spawned_child.as_mut()
                && let Ok(Some(status)) = child.try_wait()
            {
                return Err(err(
                    DriverErrorCode::CommandFailed,
                    format!(
                        "Android emulator for '{}' exited prematurely with status {:?}",
                        req.selector.name,
                        status.code()
                    ),
                    Some("Check SIMBOX_HOME/android/logs/<avd>.log for details."),
                ));
            }

            if let Ok(inv) = self.scan_adb_inventory(&adb, deadline) {
                let new_matches: Vec<&ResolvedEmulator> = inv
                    .resolved
                    .iter()
                    .filter(|d| {
                        d.avd_name == req.selector.name
                            && !preexisting_serials
                                .contains(&(d.serial.clone(), Some(d.transport_id.clone())))
                    })
                    .collect();
                if new_matches.len() > 1 {
                    if let Some(child) = spawned_child.as_mut() {
                        let _ = terminate_process_group_and_reap(child);
                    }
                    return Err(unconfirmed_err(
                        DriverErrorCode::IdentityAmbiguous,
                        format!(
                            "multiple newly attached emulators resolved AVD '{}'",
                            req.selector.name
                        ),
                        None,
                    ));
                }
                if let Some(found) = new_matches.first() {
                    if let Some(exp) = &expected
                        && (found.serial != exp.serial
                            || exp
                                .transport_id
                                .as_ref()
                                .is_some_and(|t| &found.transport_id != t))
                    {
                        if let Some(child) = spawned_child.as_mut() {
                            let _ = terminate_process_group_and_reap(child);
                        }
                        return Err(unconfirmed_err(
                            DriverErrorCode::IdentityMismatch,
                            format!(
                                "newly booted AVD '{}' attached as '{}' ({:?}), not expected '{}' ({:?})",
                                req.selector.name,
                                found.serial,
                                found.transport_id,
                                exp.serial,
                                exp.transport_id
                            ),
                            None,
                        ));
                    }
                    if self
                        .is_boot_completed(&adb, found, deadline)
                        .unwrap_or(false)
                    {
                        if let Some(child) = spawned_child {
                            reap_on_exit(child)?;
                        }
                        return Ok(BootOutcome {
                            identity: found.identity(),
                            transition: LifecycleTransition::Booted,
                            ownership_confirmed: true,
                            duration_ms: started.elapsed().as_millis() as u64,
                            warnings,
                        });
                    }
                }
            }

            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                if let Some(child) = spawned_child.as_mut() {
                    let _ = terminate_process_group_and_reap(child);
                }
                return Err(unconfirmed_err(
                    DriverErrorCode::Timeout,
                    format!("timed out booting Android AVD '{}'", req.selector.name),
                    None,
                ));
            };
            if rem.is_zero() {
                if let Some(child) = spawned_child.as_mut() {
                    let _ = terminate_process_group_and_reap(child);
                }
                return Err(unconfirmed_err(
                    DriverErrorCode::Timeout,
                    format!("timed out booting Android AVD '{}'", req.selector.name),
                    None,
                ));
            }
            thread::sleep(self.config.poll_interval.min(rem));
        }
    }

    fn install_app(
        &self,
        selector: &DeviceSelector,
        artifact_path: &Path,
        expected_bundle_id: Option<&str>,
        timeout: Duration,
    ) -> DriverResult<DeviceIdentity> {
        if timeout.is_zero() {
            return Err(err(
                DriverErrorCode::Timeout,
                "install timeout must be greater than zero",
                None,
            ));
        }
        if let Some(expected_pkg) = expected_bundle_id {
            validate_android_package(expected_pkg, DriverErrorCode::InvalidInput)?;
        }
        let deadline = Instant::now() + timeout;
        let work = PrivateTempDir::create(&self.simbox_android_root().join("tmp"), "android-apk")?;
        let dir = cow::directory(work.path(), false)?;
        let staged = stage_and_inspect_apk(artifact_path, expected_bundle_id, &dir, deadline)?;
        let abs_apk = std::path::absolute(work.path().join("app.apk"))?;
        let apk_arg = abs_apk.to_str().ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "private APK staging path must be UTF-8",
                None,
            )
        })?;

        let adb = self.require_adb()?;
        let dev = self.resolve_running_device(&adb, selector, deadline)?;

        let install_dir = cow::directory(work.path(), false)?;
        cow::ensure_owned(&install_dir, OsStr::new("app.apk"), &staged)?;
        let install_timeout = remaining_budget(deadline, timeout)?;
        // Never pass `--` before `<abs_apk>`: `adb` forwards `--` to `pm` before `-S`.
        let mut install_args = dev.args();
        install_args.extend(["install".to_owned(), "-r".to_owned(), apk_arg.to_owned()]);
        let out = self.run_cmd(
            &adb,
            install_args,
            None,
            0,
            install_timeout,
            DEFAULT_STDIO_LIMIT,
        )?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stdout}\n{stderr}");
        if out.status_code != Some(0)
            || !combined.contains("Success")
            || combined.contains("Failure [")
        {
            return Err(err(
                DriverErrorCode::CommandFailed,
                format!(
                    "adb install failed on '{}': {}",
                    dev.serial,
                    sanitize_single_line(&combined, 256)
                ),
                Some("Ensure the APK is valid, ABI-compatible, and signed for installation."),
            ));
        }
        Ok(dev.identity())
    }

    fn play(&self, req: &PlayRequest) -> DriverResult<PlayOutcome> {
        self.play_motion(req)
    }

    fn capture(&self, store: &WorldStore, req: &CaptureRequest) -> DriverResult<CaptureOutcome> {
        if req.timeout.is_zero() || req.quiesce_timeout.is_zero() {
            return Err(err(
                DriverErrorCode::Timeout,
                "capture and quiesce timeouts must be greater than zero",
                None,
            ));
        }
        validate_android_package(&req.bundle_id, DriverErrorCode::InvalidInput)?;
        let deadline = Instant::now() + req.timeout;
        let adb = self.require_adb()?;
        let dev = self.resolve_running_device(&adb, &req.selector, deadline)?;

        match req.device_snapshot_tag.as_deref() {
            None => self.capture_mode_a(&adb, &dev, store, req, deadline),
            Some(tag) => self.capture_mode_b(&adb, &dev, tag, store, req, deadline),
        }
    }

    fn restore(&self, store: &WorldStore, req: &RestoreRequest) -> DriverResult<RestoreOutcome> {
        self.restore_for_lease(store, req)
            .map(|(outcome, _)| outcome)
    }

    fn restore_for_lease(
        &self,
        store: &WorldStore,
        req: &RestoreRequest,
    ) -> DriverResult<(RestoreOutcome, Option<leased::VerifiedQuickBoot>)> {
        if req.timeout.is_zero() || req.quiesce_timeout.is_zero() {
            return Err(err(
                DriverErrorCode::Timeout,
                "restore and quiesce timeouts must be greater than zero",
                None,
            ));
        }
        validate_android_package(&req.bundle_id, DriverErrorCode::InvalidInput)?;
        let deadline = Instant::now() + req.timeout;
        let adb = self.require_adb()?;

        // Pre-validate snapshot BEFORE touching the live device.
        let work = PrivateTempDir::create(&self.simbox_android_root().join("tmp"), "android-res")?;
        let unpacked_dir = work.path().join("unpacked");
        let (manifest, stats) = restore_container(
            store,
            req.snapshot_digest,
            &unpacked_dir,
            BackendKind::Android,
            &req.bundle_id,
        )?;

        let mut permissions = PermissionsReport::default();
        let mut warnings = Vec::new();
        if !manifest.permissions.is_empty() {
            if req.strict_permissions {
                return Err(err(
                    DriverErrorCode::CapabilityUnsupported,
                    "Android restore does not apply Apple TCC permissions in strict_permissions mode",
                    Some(
                        "Disable strict_permissions or omit TCC permissions for Android restores.",
                    ),
                ));
            }
            permissions.requested = manifest.permissions.clone();
            permissions.unsupported = manifest.permissions;
            warnings.push(
                "Recorded permissions in snapshot were skipped; Android restore does not apply TCC grants."
                    .to_owned(),
            );
        }

        let dev = self.resolve_running_device(&adb, &req.selector, deadline)?;
        if let Some(pin) = &manifest.quick_boot {
            let outcome = self.restore_mode_b(&adb, &dev, pin, permissions, warnings, deadline)?;
            Ok((outcome, Some(leased::VerifiedQuickBoot(pin.qb_tag.clone()))))
        } else {
            self.restore_mode_a(
                &adb,
                &dev,
                &unpacked_dir,
                stats,
                permissions,
                warnings,
                req,
                deadline,
            )
            .map(|outcome| (outcome, None))
        }
    }

    fn teardown(&self, req: &TeardownRequest) -> DriverResult<TeardownOutcome> {
        if req.timeout.is_zero() {
            return Err(err(
                DriverErrorCode::Timeout,
                "teardown timeout must be greater than zero",
                None,
            ));
        }
        let deadline = Instant::now() + req.timeout;
        let expected = validate_selector_identity(&req.selector)?;
        if req.require_confirmed_identity && expected.is_none() {
            return Err(err(
                DriverErrorCode::IdentityMismatch,
                "teardown requires selector.expected_identity when require_confirmed_identity is true",
                Some(
                    "Pass the confirmed DeviceIdentity::Android returned by boot() or list_devices().",
                ),
            ));
        }
        if req.mode == TeardownMode::DestroyDisposable {
            return Err(err(
                DriverErrorCode::CapabilityUnsupported,
                "AndroidDriver does not support DestroyDisposable AVD deletion",
                Some("Use TeardownMode::Stop or TeardownMode::Freeze."),
            ));
        }

        let adb = self.require_adb()?;
        let inv = self.scan_adb_inventory(&adb, deadline)?;

        inv.require_console_access(expected.as_ref())?;
        let target: Option<ResolvedEmulator> = if let Some(exp) = &expected {
            if let Some(found) = inv.resolved.iter().find(|d| d.serial == exp.serial) {
                if found.avd_name != exp.avd_name {
                    return Err(err(
                        DriverErrorCode::IdentityMismatch,
                        format!(
                            "refusing to stop '{}': running AVD '{}' does not match expected '{}'",
                            found.serial, found.avd_name, exp.avd_name
                        ),
                        Some("Never stop a replacement emulator bound to the same serial."),
                    ));
                }
                if let Some(exp_tid) = &exp.transport_id
                    && &found.transport_id != exp_tid
                {
                    return Err(err(
                        DriverErrorCode::IdentityMismatch,
                        format!(
                            "refusing to stop '{}': transport_id {:?} does not match expected '{}'",
                            found.serial, found.transport_id, exp_tid
                        ),
                        None,
                    ));
                }
                Some(found.clone())
            } else if inv.unresolved.iter().any(|u| u.serial == exp.serial) {
                return Err(unconfirmed_err(
                    DriverErrorCode::UnconfirmedEffect,
                    format!(
                        "expected serial '{}' is present in an unresolved ADB state; cannot confirm identity or stopped state",
                        exp.serial
                    ),
                    None,
                ));
            } else if inv.resolved.iter().any(|d| d.avd_name == exp.avd_name) {
                return Err(err(
                    DriverErrorCode::IdentityMismatch,
                    format!(
                        "AVD '{}' is running on a different serial than expected '{}'",
                        exp.avd_name, exp.serial
                    ),
                    None,
                ));
            } else if !inv.unresolved.is_empty() {
                return Err(unconfirmed_err(
                    DriverErrorCode::UnconfirmedEffect,
                    format!(
                        "unresolved emulator entries exist while AVD '{}' is absent from resolved inventory; cannot confirm stopped",
                        exp.avd_name
                    ),
                    None,
                ));
            } else {
                None
            }
        } else {
            let matches: Vec<&ResolvedEmulator> = inv
                .resolved
                .iter()
                .filter(|d| d.avd_name == req.selector.name)
                .collect();
            match matches.as_slice() {
                [] => {
                    if !inv.unresolved.is_empty() {
                        return Err(unconfirmed_err(
                            DriverErrorCode::UnconfirmedEffect,
                            format!(
                                "unresolved emulator entries exist while AVD '{}' is absent from resolved inventory",
                                req.selector.name
                            ),
                            None,
                        ));
                    }
                    None
                }
                [single] => Some((*single).clone()),
                _ => {
                    return Err(err(
                        DriverErrorCode::IdentityAmbiguous,
                        format!(
                            "multiple running emulators match AVD '{}'; refusing ambiguous teardown",
                            req.selector.name
                        ),
                        Some("Provide selector.expected_identity with an explicit serial."),
                    ));
                }
            }
        };

        let Some(target) = target else {
            return Ok(TeardownOutcome {
                transition: LifecycleTransition::AlreadyStopped,
                identity: req.selector.expected_identity.clone(),
                observation: Observation::AllEffectsCleared,
                ownership_unconfirmed: false,
                warnings: vec![],
            });
        };

        if !self.config.console_shutdown_enabled
            || expected
                .as_ref()
                .and_then(|id| id.transport_id.as_ref())
                .is_none()
        {
            return Err(unconfirmed_err(
                DriverErrorCode::UnconfirmedEffect,
                "shutdown requires a confirmed transport ID and a bound emulator console",
                None,
            ));
        }
        self.kill_bound_console(&adb, &target, deadline)?;

        // Poll until `(serial, transport_id)` disappears from `adb devices -l`.
        loop {
            let check_inv =
                self.scan_adb_inventory(&adb, deadline)
                    .map_err(|error| DriverError {
                        ownership_unconfirmed: true,
                        ..error
                    })?;
            let still_present = check_inv
                .resolved
                .iter()
                .any(|d| d.serial == target.serial && d.transport_id == target.transport_id)
                || check_inv.unresolved.iter().any(|u| {
                    u.serial == target.serial
                        && u.transport_id.as_ref() == Some(&target.transport_id)
                });
            if !still_present {
                let transition = match req.mode {
                    TeardownMode::Freeze => LifecycleTransition::Frozen,
                    TeardownMode::Stop | TeardownMode::DestroyDisposable => {
                        LifecycleTransition::Stopped
                    }
                };
                return Ok(TeardownOutcome {
                    transition,
                    identity: Some(target.identity()),
                    observation: Observation::AllEffectsCleared,
                    ownership_unconfirmed: false,
                    warnings: vec![],
                });
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(unconfirmed_err(
                    DriverErrorCode::Timeout,
                    format!(
                        "timed out waiting for '{}' ({}) to exit after kill",
                        target.avd_name, target.serial
                    ),
                    None,
                ));
            };
            if rem.is_zero() {
                return Err(unconfirmed_err(
                    DriverErrorCode::Timeout,
                    format!(
                        "timed out waiting for '{}' ({}) to exit after kill",
                        target.avd_name, target.serial
                    ),
                    None,
                ));
            }
            thread::sleep(self.config.poll_interval.min(rem));
        }
    }

    fn observe_lease_state(
        &self,
        selector: &DeviceSelector,
        slot: &SafeSegment,
        revision: MonotonicGen,
        deadline: Instant,
    ) -> DriverResult<Evidence> {
        let expected = validate_selector_identity(selector)?;
        let adb = self.require_adb()?;
        let inv = self.scan_adb_inventory(&adb, deadline)?;

        inv.require_console_access(expected.as_ref())?;
        let observation = if let Some(exp) = expected {
            if let Some(found) = inv.resolved.iter().find(|d| d.serial == exp.serial) {
                let tid_ok = exp
                    .transport_id
                    .as_ref()
                    .is_none_or(|t| &found.transport_id == t);
                if found.avd_name == exp.avd_name && tid_ok {
                    Observation::RunningAndUnfrozen
                } else {
                    Observation::Unknown
                }
            } else if inv.unresolved.is_empty() && console_is_closed(&exp.serial, deadline) {
                Observation::AllEffectsCleared
            } else {
                Observation::Unknown
            }
        } else if inv.resolved.iter().any(|d| d.avd_name == selector.name) {
            Observation::RunningAndUnfrozen
        } else if !inv.unresolved.is_empty() {
            Observation::Unknown
        } else {
            Observation::AllEffectsCleared
        };

        Ok(Evidence {
            slot: slot.clone(),
            revision,
            observation,
        })
    }
}

// ============================================================================
// Bounded in-memory APK ZIP + binary AndroidManifest.xml (AXML) inspection
// ============================================================================

fn stage_and_inspect_apk(
    artifact_path: &Path,
    expected_bundle_id: Option<&str>,
    dir: &File,
    deadline: Instant,
) -> DriverResult<File> {
    let raw_bytes = artifact_path.as_os_str().as_bytes();
    if raw_bytes.is_empty()
        || raw_bytes.contains(&0)
        || artifact_path
            .to_str()
            .is_some_and(|s| s.chars().any(char::is_control))
    {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "APK path is empty or contains control characters",
            None,
        ));
    }
    if artifact_path
        .extension()
        .and_then(OsStr::to_str)
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("apk"))
    {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "Android install artifact must have a .apk extension",
            Some("Provide a valid regular .apk file."),
        ));
    }
    let parent_path = artifact_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = artifact_path.file_name().ok_or_else(|| {
        err(
            DriverErrorCode::InvalidArtifact,
            "APK path lacks a file name",
            None,
        )
    })?;
    let parent_dir = cow::directory(parent_path, false).map_err(|_| {
        err(
            DriverErrorCode::InvalidArtifact,
            "APK parent directory is inaccessible or contains symlinks",
            None,
        )
    })?;
    let source = cow::regular(&parent_dir, file_name).map_err(|_| {
        err(
            DriverErrorCode::InvalidArtifact,
            "APK artifact must be a regular non-symlink file",
            None,
        )
    })?;

    // Inspect only the private copy. A rename or in-place edit of the
    // caller's file during device discovery cannot change adb's input.
    let mut apk_file = cow::create_file(dir, OsStr::new("app.apk"))?;
    let size = source.metadata()?.len();
    if size > 4 * 1024 * 1024 * 1024 {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "APK exceeds 4 GiB staging limit",
            None,
        ));
    }
    let space = rustix::fs::fstatvfs(dir).map_err(io::Error::from)?;
    if size > space.f_bavail.saturating_mul(space.f_frsize) {
        return Err(io::Error::from(io::ErrorKind::StorageFull).into());
    }
    let mut input = source.take(size);
    let mut buf = [0; 64 * 1024];
    while input.limit() != 0 {
        remaining_budget(deadline, Duration::MAX)?;
        let n = input.read(&mut buf)?;
        if n == 0 {
            return Err(err(
                DriverErrorCode::InvalidArtifact,
                "APK truncated while staging",
                None,
            ));
        }
        apk_file.write_all(&buf[..n])?;
    }
    cow::set_mode(&apk_file, 0o400)?;
    let package = inspect_apk_package(&mut apk_file)?;
    if let Some(expected) = expected_bundle_id
        && package != expected
    {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            format!("APK manifest package '{package}' does not match expected '{expected}'"),
            Some("Provide the APK built for the requested Android package ID."),
        ));
    }

    Ok(apk_file)
}

fn read_u16_le(data: &[u8], off: usize) -> DriverResult<u16> {
    let bytes: [u8; 2] = data
        .get(off..off + 2)
        .ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "truncated APK binary data",
                None,
            )
        })?
        .try_into()
        .map_err(|_| {
            err(
                DriverErrorCode::InvalidArtifact,
                "truncated APK binary data",
                None,
            )
        })?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], off: usize) -> DriverResult<u32> {
    let bytes: [u8; 4] = data
        .get(off..off + 4)
        .ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "truncated APK binary data",
                None,
            )
        })?
        .try_into()
        .map_err(|_| {
            err(
                DriverErrorCode::InvalidArtifact,
                "truncated APK binary data",
                None,
            )
        })?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(data: &[u8], off: usize) -> DriverResult<u64> {
    let bytes: [u8; 8] = data
        .get(off..off + 8)
        .ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "truncated APK binary data",
                None,
            )
        })?
        .try_into()
        .map_err(|_| {
            err(
                DriverErrorCode::InvalidArtifact,
                "truncated APK binary data",
                None,
            )
        })?;
    Ok(u64::from_le_bytes(bytes))
}

/// Extracts and parses `AndroidManifest.xml` from an open regular APK file
/// without extracting any files to disk, enforcing 8 MiB ZIP central directory,
/// 4 MiB uncompressed manifest, and 200x compression-ratio limits.
pub fn inspect_apk_package(file: &mut File) -> DriverResult<String> {
    let file_len = file.metadata()?.len();
    if file_len < 22 {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "APK file is too small to be a valid ZIP archive",
            None,
        ));
    }

    let tail_len = file_len.min(65535 + 22) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;

    // Locate End of Central Directory record (0x06054b50).
    let mut eocd_rel: Option<usize> = None;
    for i in (0..=tail_len.saturating_sub(22)).rev() {
        if tail.get(i..i + 4) == Some(&[0x50, 0x4b, 0x05, 0x06]) {
            let comment_len = read_u16_le(&tail, i + 20)? as usize;
            if i + 22 + comment_len == tail_len {
                eocd_rel = Some(i);
                break;
            }
        }
    }
    let eocd_off = eocd_rel.ok_or_else(|| {
        err(
            DriverErrorCode::InvalidArtifact,
            "APK lacks a valid ZIP End of Central Directory record",
            None,
        )
    })?;
    let eocd_abs = tail_start + eocd_off as u64;

    let mut cd_entries = u64::from(read_u16_le(&tail, eocd_off + 10)?);
    let mut cd_size = u64::from(read_u32_le(&tail, eocd_off + 12)?);
    let mut cd_offset = u64::from(read_u32_le(&tail, eocd_off + 16)?);

    // Handle ZIP64 EOCD locator when 32-bit fields are saturated.
    if cd_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        if eocd_abs < 20 {
            return Err(err(
                DriverErrorCode::InvalidArtifact,
                "invalid ZIP64 EOCD locator offset",
                None,
            ));
        }
        let mut loc = [0u8; 20];
        file.seek(SeekFrom::Start(eocd_abs - 20))?;
        file.read_exact(&mut loc)?;
        if loc[0..4] != [0x50, 0x4b, 0x06, 0x07] {
            return Err(err(
                DriverErrorCode::InvalidArtifact,
                "missing ZIP64 EOCD locator",
                None,
            ));
        }
        let zip64_off = read_u64_le(&loc, 8)?;
        if zip64_off.checked_add(56).is_none_or(|end| end > file_len) {
            return Err(err(
                DriverErrorCode::InvalidArtifact,
                "ZIP64 EOCD record out of bounds",
                None,
            ));
        }
        let mut z64 = [0u8; 56];
        file.seek(SeekFrom::Start(zip64_off))?;
        file.read_exact(&mut z64)?;
        if z64[0..4] != [0x50, 0x4b, 0x06, 0x06] {
            return Err(err(
                DriverErrorCode::InvalidArtifact,
                "invalid ZIP64 EOCD signature",
                None,
            ));
        }
        cd_entries = read_u64_le(&z64, 32)?;
        cd_size = read_u64_le(&z64, 40)?;
        cd_offset = read_u64_le(&z64, 48)?;
    }

    if cd_size > MAX_APK_CENTRAL_DIR_BYTES as u64
        || cd_offset
            .checked_add(cd_size)
            .is_none_or(|end| end > file_len)
    {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "Android APK ZIP central directory exceeds 8 MiB limit or file bounds",
            None,
        ));
    }

    let cd_len = usize::try_from(cd_size).map_err(|_| {
        err(
            DriverErrorCode::InvalidArtifact,
            "Android APK ZIP central directory size overflow",
            None,
        )
    })?;
    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd = vec![0u8; cd_len];
    file.read_exact(&mut cd)?;

    struct ManifestEntry {
        flags: u16,
        method: u16,
        crc32: u32,
        comp_size: u64,
        uncomp_size: u64,
        ext_attr: u32,
        local_offset: u64,
    }

    let mut pos = 0usize;
    let mut manifest: Option<ManifestEntry> = None;
    let mut manifest_count = 0usize;
    let mut parsed_entries = 0u64;

    while pos < cd.len() && parsed_entries < cd_entries {
        if cd.get(pos..pos + 4) != Some(&[0x50, 0x4b, 0x01, 0x02]) {
            return Err(err(
                DriverErrorCode::InvalidArtifact,
                "malformed ZIP central directory header",
                None,
            ));
        }
        let flags = read_u16_le(&cd, pos + 8)?;
        let method = read_u16_le(&cd, pos + 10)?;
        let crc32 = read_u32_le(&cd, pos + 16)?;
        let mut comp_size = u64::from(read_u32_le(&cd, pos + 20)?);
        let mut uncomp_size = u64::from(read_u32_le(&cd, pos + 24)?);
        let name_len = read_u16_le(&cd, pos + 28)? as usize;
        let extra_len = read_u16_le(&cd, pos + 30)? as usize;
        let comment_len = read_u16_le(&cd, pos + 32)? as usize;
        let ext_attr = read_u32_le(&cd, pos + 38)?;
        let mut local_offset = u64::from(read_u32_le(&cd, pos + 42)?);

        let name_start = pos + 46;
        let extra_start = name_start + name_len;
        let comment_start = extra_start + extra_len;
        let next = comment_start + comment_len;
        if next > cd.len() {
            return Err(err(
                DriverErrorCode::InvalidArtifact,
                "truncated ZIP central directory entry",
                None,
            ));
        }
        let name_bytes = &cd[name_start..extra_start];
        if name_bytes == b"AndroidManifest.xml" {
            // Resolve ZIP64 extra field if needed.
            if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF || local_offset == 0xFFFF_FFFF
            {
                let mut ex = extra_start;
                while ex + 4 <= comment_start {
                    let hid = read_u16_le(&cd, ex)?;
                    let hlen = read_u16_le(&cd, ex + 2)? as usize;
                    let body = ex + 4;
                    if body + hlen > comment_start {
                        break;
                    }
                    if hid == 0x0001 {
                        let mut cur = body;
                        if uncomp_size == 0xFFFF_FFFF && cur + 8 <= body + hlen {
                            uncomp_size = read_u64_le(&cd, cur)?;
                            cur += 8;
                        }
                        if comp_size == 0xFFFF_FFFF && cur + 8 <= body + hlen {
                            comp_size = read_u64_le(&cd, cur)?;
                            cur += 8;
                        }
                        if local_offset == 0xFFFF_FFFF && cur + 8 <= body + hlen {
                            local_offset = read_u64_le(&cd, cur)?;
                        }
                        break;
                    }
                    ex = body + hlen;
                }
            }
            manifest_count += 1;
            manifest = Some(ManifestEntry {
                flags,
                method,
                crc32,
                comp_size,
                uncomp_size,
                ext_attr,
                local_offset,
            });
        }
        pos = next;
        parsed_entries += 1;
    }

    if manifest_count != 1 {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "Android APK requires exactly one AndroidManifest.xml entry",
            None,
        ));
    }
    let Some(entry) = manifest else {
        unreachable!("manifest_count == 1 guarantees Some");
    };

    let mode_type = (entry.ext_attr >> 16) & 0o170000;
    if !(mode_type == 0 || mode_type == 0o100000)
        || (entry.flags & 1) != 0
        || !matches!(entry.method, 0 | 8)
        || entry.uncomp_size == 0
        || entry.uncomp_size > MAX_APK_XML_BYTES as u64
        || entry.comp_size == 0
        || entry.comp_size > (MAX_APK_XML_BYTES + 65536) as u64
        || entry.uncomp_size > MAX_APK_INFLATE_RATIO.saturating_mul(entry.comp_size)
    {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "unsafe Android APK AndroidManifest.xml entry, mode, encryption, or compression ratio",
            None,
        ));
    }

    if entry
        .local_offset
        .checked_add(30)
        .is_none_or(|end| end > file_len)
    {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "APK local file header out of bounds",
            None,
        ));
    }
    file.seek(SeekFrom::Start(entry.local_offset))?;
    let mut lfh = [0u8; 30];
    file.read_exact(&mut lfh)?;
    if lfh[0..4] != [0x50, 0x4b, 0x03, 0x04] {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "invalid APK local file header signature",
            None,
        ));
    }
    let lfh_name_len = read_u16_le(&lfh, 26)? as usize;
    let lfh_extra_len = read_u16_le(&lfh, 28)? as usize;
    let mut lfh_name = vec![0u8; lfh_name_len];
    file.read_exact(&mut lfh_name)?;
    if lfh_name != b"AndroidManifest.xml" {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "APK local header filename mismatch for AndroidManifest.xml",
            None,
        ));
    }
    let data_offset = entry
        .local_offset
        .checked_add(30 + lfh_name_len as u64 + lfh_extra_len as u64)
        .ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "APK offset overflow",
                None,
            )
        })?;
    if data_offset
        .checked_add(entry.comp_size)
        .is_none_or(|end| end > file_len)
    {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "APK manifest payload exceeds file bounds",
            None,
        ));
    }
    file.seek(SeekFrom::Start(data_offset))?;
    let mut compressed = vec![0u8; entry.comp_size as usize];
    file.read_exact(&mut compressed)?;

    let xml_bytes = match entry.method {
        0 => {
            if entry.comp_size != entry.uncomp_size {
                return Err(err(
                    DriverErrorCode::InvalidArtifact,
                    "stored APK AndroidManifest.xml size mismatch",
                    None,
                ));
            }
            compressed
        }
        8 => {
            let mut decoder = DeflateDecoder::new(&compressed[..]);
            let mut out = Vec::new();
            decoder
                .by_ref()
                .take((MAX_APK_XML_BYTES + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|_| {
                    err(
                        DriverErrorCode::InvalidArtifact,
                        "failed to inflate APK AndroidManifest.xml",
                        None,
                    )
                })?;
            if out.len() as u64 != entry.uncomp_size {
                return Err(err(
                    DriverErrorCode::InvalidArtifact,
                    "inflated APK AndroidManifest.xml size mismatch",
                    None,
                ));
            }
            out
        }
        _ => unreachable!("checked compression method above"),
    };

    let mut crc = Crc::new();
    crc.update(&xml_bytes);
    if crc.sum() != entry.crc32 {
        return Err(err(
            DriverErrorCode::InvalidArtifact,
            "APK AndroidManifest.xml CRC-32 checksum mismatch",
            None,
        ));
    }

    parse_binary_axml(&xml_bytes)
}

fn axml_require(cond: bool) -> DriverResult<()> {
    if cond {
        Ok(())
    } else {
        Err(err(
            DriverErrorCode::InvalidArtifact,
            "malformed Android APK binary AndroidManifest.xml",
            None,
        ))
    }
}

fn axml_length(data: &[u8], mut pos: usize, width: usize) -> DriverResult<(usize, usize)> {
    if width == 1 {
        let first = usize::from(*data.get(pos).ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "truncated AXML string length",
                None,
            )
        })?);
        pos += 1;
        if (first & 0x80) != 0 {
            let second = usize::from(*data.get(pos).ok_or_else(|| {
                err(
                    DriverErrorCode::InvalidArtifact,
                    "truncated AXML string length",
                    None,
                )
            })?);
            Ok((((first ^ 0x80) << 8) | second, pos + 1))
        } else {
            Ok((first, pos))
        }
    } else {
        let first = usize::from(read_u16_le(data, pos)?);
        pos += 2;
        if (first & 0x8000) != 0 {
            let second = usize::from(read_u16_le(data, pos)?);
            Ok((((first ^ 0x8000) << 16) | second, pos + 2))
        } else {
            Ok((first, pos))
        }
    }
}

fn axml_parse_string_pool(chunk: &[u8], header: usize) -> DriverResult<Vec<String>> {
    axml_require(header == 28 && chunk.len() >= 28)?;
    let count = read_u32_le(chunk, 8)? as usize;
    let styles = read_u32_le(chunk, 12)?;
    let flags = read_u32_le(chunk, 16)?;
    let start = read_u32_le(chunk, 20)? as usize;
    let style_start = read_u32_le(chunk, 24)?;
    axml_require(
        count > 0
            && count <= 65536
            && (flags & !0x101) == 0
            && styles == 0
            && style_start == 0
            && header + count * 4 <= start
            && start < chunk.len()
            && start.is_multiple_of(4),
    )?;
    let width = if (flags & 0x100) != 0 { 1 } else { 2 };
    let mut strings = Vec::with_capacity(count);
    let mut budget = MAX_APK_XML_BYTES;
    for i in 0..count {
        let offset = read_u32_le(chunk, header + i * 4)? as usize;
        let mut pos = start.checked_add(offset).ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "AXML string offset overflow",
                None,
            )
        })?;
        axml_require(pos.is_multiple_of(width))?;
        let (units, next_pos) = axml_length(chunk, pos, width)?;
        pos = next_pos;
        let size = if width == 1 {
            let (byte_len, after_len) = axml_length(chunk, pos, 1)?;
            pos = after_len;
            byte_len
        } else {
            units.checked_mul(2).ok_or_else(|| {
                err(
                    DriverErrorCode::InvalidArtifact,
                    "AXML string size overflow",
                    None,
                )
            })?
        };
        budget = budget.checked_sub(size).ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "AXML string pool decoding budget exceeded",
                None,
            )
        })?;
        let end = pos.checked_add(size).ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "AXML string end overflow",
                None,
            )
        })?;
        let term_end = end.checked_add(width).ok_or_else(|| {
            err(
                DriverErrorCode::InvalidArtifact,
                "AXML string terminator overflow",
                None,
            )
        })?;
        axml_require(term_end <= chunk.len())?;
        axml_require(chunk[end..term_end].iter().all(|&b| b == 0))?;
        let value = if width == 1 {
            std::str::from_utf8(&chunk[pos..end])
                .map_err(|_| {
                    err(
                        DriverErrorCode::InvalidArtifact,
                        "invalid UTF-8 in AXML",
                        None,
                    )
                })?
                .to_owned()
        } else {
            let mut u16s = Vec::with_capacity(units);
            for &pair in chunk[pos..end].as_chunks::<2>().0 {
                u16s.push(u16::from_le_bytes(pair));
            }
            String::from_utf16(&u16s).map_err(|_| {
                err(
                    DriverErrorCode::InvalidArtifact,
                    "invalid UTF-16 in AXML",
                    None,
                )
            })?
        };
        axml_require(value.encode_utf16().count() == units && !value.contains('\0'))?;
        strings.push(value);
    }
    Ok(strings)
}

fn axml_parse_attributes(
    chunk: &[u8],
    strings: &[String],
    is_root: bool,
) -> DriverResult<Option<String>> {
    axml_require(chunk.len() >= 36)?;
    let start = read_u16_le(chunk, 24)? as usize;
    let stride = read_u16_le(chunk, 26)? as usize;
    let count = read_u16_le(chunk, 28)? as usize;
    let id_idx = read_u16_le(chunk, 30)? as usize;
    let class_idx = read_u16_le(chunk, 32)? as usize;
    let style_idx = read_u16_le(chunk, 34)? as usize;
    axml_require(start == 20 && stride == 20 && 36 + count * stride == chunk.len())?;
    axml_require(id_idx <= count && class_idx <= count && style_idx <= count)?;
    let mut package = None;
    for i in 0..count {
        let off = 16 + start + i * stride;
        let attr_ns = read_u32_le(chunk, off)?;
        let key = read_u32_le(chunk, off + 4)? as usize;
        let raw = read_u32_le(chunk, off + 8)?;
        let length = read_u16_le(chunk, off + 12)?;
        let reserved = chunk[off + 14];
        let typ = chunk[off + 15];
        let value = read_u32_le(chunk, off + 16)?;
        axml_require(attr_ns == AXML_NONE || (attr_ns as usize) < strings.len())?;
        axml_require(key < strings.len() && (raw == AXML_NONE || (raw as usize) < strings.len()))?;
        axml_require(
            length == 8 && reserved == 0 && (typ != 3 || (value as usize) < strings.len()),
        )?;
        if is_root && attr_ns == AXML_NONE && strings[key] == "package" {
            axml_require(package.is_none() && typ == 3)?;
            let pkg = &strings[value as usize];
            axml_require(raw == AXML_NONE || strings[raw as usize] == *pkg)?;
            validate_android_package(pkg, DriverErrorCode::InvalidArtifact)?;
            package = Some(pkg.clone());
        }
    }
    Ok(package)
}

fn parse_binary_axml(data: &[u8]) -> DriverResult<String> {
    axml_require(data.len() >= 8)?;
    let root_kind = read_u16_le(data, 0)?;
    let root_header = read_u16_le(data, 2)?;
    let root_size = read_u32_le(data, 4)? as usize;
    axml_require(root_kind == 3 && root_header == 8 && root_size == data.len())?;

    let mut pos = 8usize;
    let mut strings: Vec<String> = Vec::new();
    let mut elements: Vec<(u32, u32)> = Vec::new();
    let mut namespaces: Vec<(u32, u32, usize)> = Vec::new();
    let mut package: Option<String> = None;
    let mut mapped = false;

    while pos < data.len() {
        let kind = read_u16_le(data, pos)?;
        let header = read_u16_le(data, pos + 2)? as usize;
        let size = read_u32_le(data, pos + 4)? as usize;
        axml_require(
            8 <= header && header <= size && size <= data.len() - pos && size.is_multiple_of(4),
        )?;
        let chunk = &data[pos..pos + size];
        pos += size;
        if kind == 1 {
            axml_require(strings.is_empty())?;
            strings = axml_parse_string_pool(chunk, header)?;
            continue;
        }
        axml_require(!strings.is_empty())?;
        if kind == 0x180 {
            axml_require(
                header == 8
                    && !mapped
                    && namespaces.is_empty()
                    && package.is_none()
                    && size <= 8 + 4 * strings.len(),
            )?;
            mapped = true;
            continue;
        }
        axml_require(header == 16 && chunk.len() >= 24)?;
        let comment = read_u32_le(chunk, 12)?;
        axml_require(comment == AXML_NONE || (comment as usize) < strings.len())?;
        let ns = read_u32_le(chunk, 16)?;
        let name = read_u32_le(chunk, 20)?;
        axml_require(
            (ns == AXML_NONE || (ns as usize) < strings.len()) && (name as usize) < strings.len(),
        )?;
        match kind {
            0x100 => {
                axml_require(size == 24 && (package.is_none() || !elements.is_empty()))?;
                namespaces.push((ns, name, elements.len()));
            }
            0x101 => {
                axml_require(size == 24 && namespaces.pop() == Some((ns, name, elements.len())))?;
            }
            0x103 => {
                axml_require(size == 24 && elements.pop() == Some((ns, name)))?;
            }
            0x102 => {
                let is_root = elements.is_empty();
                if is_root {
                    axml_require(
                        package.is_none()
                            && ns == AXML_NONE
                            && strings[name as usize] == "manifest",
                    )?;
                }
                let found = axml_parse_attributes(chunk, &strings, is_root)?;
                if is_root {
                    package = Some(found.ok_or_else(|| {
                        err(
                            DriverErrorCode::InvalidArtifact,
                            "Android APK manifest lacks an unqualified package attribute",
                            None,
                        )
                    })?);
                }
                elements.push((ns, name));
            }
            _ => {
                return Err(err(
                    DriverErrorCode::InvalidArtifact,
                    format!("unsupported Android APK binary XML chunk 0x{kind:x}"),
                    None,
                ));
            }
        }
    }
    axml_require(elements.is_empty() && namespaces.is_empty())?;
    package.ok_or_else(|| {
        err(
            DriverErrorCode::InvalidArtifact,
            "incomplete Android APK manifest or missing package attribute",
            None,
        )
    })
}

// ============================================================================
// Hardened in-memory POSIX ustar / PAX tar reader & writer
// ============================================================================

fn violation(msg: impl Into<String>) -> DriverError {
    err(DriverErrorCode::ContainerViolation, msg, None)
}

fn tar_parse_octal(field: &[u8]) -> DriverResult<u64> {
    // Support GNU base-256 positive integer encoding if high bit is set.
    if let Some(&first) = field.first()
        && (first & 0x80) != 0
    {
        let mut val: u64 = u64::from(first & 0x7f);
        for &b in &field[1..] {
            val = val
                .checked_shl(8)
                .ok_or_else(|| violation("tar numeric field overflow"))?
                | u64::from(b);
        }
        return Ok(val);
    }
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<_>>();
    let s = std::str::from_utf8(&trimmed)
        .map_err(|_| violation("non-UTF-8 tar octal field"))?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| violation("invalid octal value in tar header"))
}

fn tar_verify_checksum(header: &[u8; 512]) -> DriverResult<()> {
    let expected = tar_parse_octal(&header[148..156])?;
    let mut sum = 0u64;
    for (idx, &b) in header.iter().enumerate() {
        if (148..156).contains(&idx) {
            sum += u64::from(b' ');
        } else {
            sum += u64::from(b);
        }
    }
    if sum != expected {
        return Err(violation("tar header checksum mismatch"));
    }
    Ok(())
}

fn tar_cstr(field: &[u8]) -> DriverResult<&str> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).map_err(|_| violation("non-UTF-8 tar path"))
}

fn parse_pax_records(data: &[u8]) -> DriverResult<(Option<String>, Option<u64>)> {
    let mut path = None;
    let mut size = None;
    let mut remaining = data;
    while !remaining.is_empty() {
        let space = remaining
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| violation("malformed PAX record"))?;
        let (digits, _) = remaining
            .split_at_checked(space)
            .ok_or_else(|| violation("malformed PAX length"))?;
        let rec_len = std::str::from_utf8(digits)
            .ok()
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or_else(|| violation("invalid PAX record length"))?;
        let (record, tail) = remaining
            .split_at_checked(rec_len)
            .ok_or_else(|| violation("truncated PAX record"))?;
        let body = record
            .strip_prefix(digits)
            .and_then(|s| s.strip_prefix(b" "))
            .and_then(|s| s.strip_suffix(b"\n"))
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or_else(|| violation("invalid PAX record body"))?;
        remaining = tail;
        if let Some((k, v)) = body.split_once('=') {
            match k {
                "path" => path = Some(v.to_owned()),
                "size" => {
                    size = Some(
                        v.parse::<u64>()
                            .map_err(|_| violation("invalid PAX size"))?,
                    );
                }
                _ => {}
            }
        }
    }
    Ok((path, size))
}

fn normalize_android_tar_path(raw: &str, is_dir: bool) -> DriverResult<Option<String>> {
    if raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(violation(
            "tar entry contains backslash or control characters",
        ));
    }
    if raw.starts_with('/') {
        return Err(violation("tar entry contains absolute path"));
    }
    let mut p = raw;
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    if is_dir {
        p = p.trim_end_matches('/');
    }
    if p.is_empty() || p == "." {
        if is_dir {
            return Ok(None);
        }
        return Err(violation("tar regular file has empty path"));
    }
    if p.ends_with('/') {
        return Err(violation("tar regular file ends with slash"));
    }
    if p.len() >= 4096 {
        return Err(violation("tar path exceeds 4096 bytes"));
    }
    let parts: Vec<&str> = p.split('/').collect();
    if parts.len() > 254 {
        return Err(violation("tar path exceeds depth limit"));
    }
    for part in &parts {
        if part.is_empty() || *part == "." || *part == ".." || part.len() > 255 {
            return Err(violation("tar path contains traversal or invalid segment"));
        }
    }
    if !ENROLLED_ROOTS.contains(&parts[0]) {
        return Err(violation(format!(
            "tar path '{}' is outside enrolled Android roots",
            parts[0]
        )));
    }
    Ok(Some(p.to_owned()))
}

fn extract_verified_android_tar(bytes: &[u8], dest_root: &Path) -> DriverResult<()> {
    if bytes.len() < 1024 || !bytes.len().is_multiple_of(512) {
        return Err(violation(
            "tar stream is empty, truncated, or not a multiple of 512 bytes",
        ));
    }
    let root_fd = cow::directory(dest_root, false)?;
    let mut pos = 0usize;
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut gnu_longname: Option<String> = None;
    let mut seen_files = BTreeSet::new();
    let mut file_count = 0usize;
    let mut total_bytes = 0u64;
    let mut saw_eof = false;

    while pos < bytes.len() {
        let header: &[u8; 512] = bytes[pos..pos + 512]
            .try_into()
            .map_err(|_| violation("truncated tar header"))?;
        pos += 512;
        if header.iter().all(|&b| b == 0) {
            saw_eof = true;
            break;
        }
        tar_verify_checksum(header)?;
        let typeflag = header[156];
        let header_size = tar_parse_octal(&header[124..136])?;
        let effective_size = if matches!(typeflag, b'x' | b'L') {
            header_size
        } else {
            pax_size.take().unwrap_or(header_size)
        };
        let max_for_kind = match typeflag {
            b'x' => MAX_PAX_HEADER_BYTES as u64,
            b'L' => MAX_GNU_LONGNAME_BYTES as u64,
            _ => MAX_SIMSTATE_DATA_BYTES,
        };
        if effective_size > max_for_kind {
            return Err(violation("tar entry exceeds maximum allowed size"));
        }
        let size_usize =
            usize::try_from(effective_size).map_err(|_| violation("tar entry size overflow"))?;
        let padded = size_usize
            .checked_add(511)
            .map(|n| (n / 512) * 512)
            .ok_or_else(|| violation("tar entry size overflow"))?;
        let data_end = pos
            .checked_add(size_usize)
            .ok_or_else(|| violation("tar data end overflow"))?;
        let next_pos = pos
            .checked_add(padded)
            .ok_or_else(|| violation("tar next block overflow"))?;
        if next_pos > bytes.len() {
            return Err(violation("truncated tar payload"));
        }
        let payload = &bytes[pos..data_end];
        pos = next_pos;

        if typeflag == b'x' {
            let (p, s) = parse_pax_records(payload)?;
            pax_path = p;
            pax_size = s;
            continue;
        }
        if typeflag == b'L' {
            let trimmed = payload
                .iter()
                .copied()
                .take_while(|&b| b != 0)
                .collect::<Vec<_>>();
            gnu_longname =
                Some(String::from_utf8(trimmed).map_err(|_| violation("non-UTF-8 GNU longname"))?);
            continue;
        }

        let raw_name = if let Some(p) = pax_path.take() {
            gnu_longname = None;
            p
        } else if let Some(p) = gnu_longname.take() {
            p
        } else {
            let name = tar_cstr(&header[0..100])?;
            let prefix = tar_cstr(&header[345..500])?;
            if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            }
        };

        match typeflag {
            b'5' => {
                if effective_size != 0 {
                    return Err(violation("tar directory entry has non-zero payload"));
                }
                if let Some(rel) = normalize_android_tar_path(&raw_name, true)? {
                    ensure_subdir_chain(&root_fd, &rel)?;
                }
            }
            b'0' | 0 => {
                let Some(rel) = normalize_android_tar_path(&raw_name, false)? else {
                    return Err(violation("tar regular file resolved to empty path"));
                };
                if !seen_files.insert(rel.clone()) {
                    return Err(violation(format!("duplicate tar entry '{rel}'")));
                }
                file_count += 1;
                if file_count > MAX_SIMSTATE_FILES {
                    return Err(violation("tar exceeds MAX_SIMSTATE_FILES limit"));
                }
                total_bytes = total_bytes
                    .checked_add(effective_size)
                    .ok_or_else(|| violation("tar byte total overflow"))?;
                if total_bytes > MAX_SIMSTATE_DATA_BYTES {
                    return Err(violation(
                        "tar exceeds MAX_SIMSTATE_DATA_BYTES (64 MiB) limit",
                    ));
                }
                let lower = rel.to_ascii_lowercase();
                if effective_size > MAX_SIMSTATE_JSON_BYTES
                    && (lower.starts_with("shared_prefs/")
                        || lower.ends_with(".json")
                        || lower.ends_with(".plist"))
                {
                    return Err(violation("tar preferences/JSON entry exceeds 4 MiB limit"));
                }
                let (parent_dir, file_name) = match rel.rsplit_once('/') {
                    Some((parent_rel, leaf)) => (ensure_subdir_chain(&root_fd, parent_rel)?, leaf),
                    None => (root_fd.try_clone()?, rel.as_str()),
                };
                let mut out = cow::create_file(&parent_dir, OsStr::new(file_name))?;
                out.write_all(payload)?;
                out.sync_all()?;
            }
            b'1' => {
                return Err(violation(format!(
                    "hard link rejected in Android container tar: '{raw_name}'"
                )));
            }
            b'2' => {
                return Err(violation(format!(
                    "symlink rejected in Android container tar: '{raw_name}'"
                )));
            }
            _ => {
                return Err(violation(format!(
                    "unsupported special file typeflag 0x{typeflag:02x} in tar: '{raw_name}'"
                )));
            }
        }
    }
    if !saw_eof || pax_path.is_some() || pax_size.is_some() || gnu_longname.is_some() {
        return Err(violation(
            "tar stream missing EOF block or has dangling extended header",
        ));
    }
    Ok(())
}

fn ensure_subdir_chain(root: &File, rel: &str) -> DriverResult<File> {
    let mut dir = root.try_clone()?;
    for seg in rel.split('/') {
        dir = match cow::mkdir(&dir, OsStr::new(seg)) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                cow::subdir(&dir, OsStr::new(seg))?
            }
            Err(e) => return Err(e.into()),
        };
    }
    Ok(dir)
}

fn tar_write_octal(buf: &mut [u8], value: u64) -> DriverResult<()> {
    let width = buf.len() - 1;
    let formatted = format!("{value:0width$o}");
    if formatted.len() > width {
        return Err(violation("tar numeric field exceeds ustar octal width"));
    }
    buf[..width].copy_from_slice(formatted.as_bytes());
    buf[width] = 0;
    Ok(())
}

fn tar_split_ustar_path(path: &str) -> Option<(&str, &str)> {
    if path.len() <= 100 {
        return Some(("", path));
    }
    for (idx, _) in path.match_indices('/') {
        let prefix = &path[..idx];
        let name = &path[idx + 1..];
        if !prefix.is_empty() && prefix.len() <= 155 && !name.is_empty() && name.len() <= 100 {
            return Some((prefix, name));
        }
    }
    None
}

fn tar_append_header(
    out: &mut Vec<u8>,
    name: &str,
    prefix: &str,
    mode: u64,
    size: u64,
    typeflag: u8,
) -> DriverResult<()> {
    let mut hdr = [0u8; 512];
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    tar_write_octal(&mut hdr[100..108], mode)?;
    tar_write_octal(&mut hdr[108..116], 0)?;
    tar_write_octal(&mut hdr[116..124], 0)?;
    tar_write_octal(&mut hdr[124..136], size)?;
    tar_write_octal(&mut hdr[136..148], 0)?;
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let checksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    let chk = format!("{checksum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk.as_bytes());
    out.extend_from_slice(&hdr);
    Ok(())
}

fn tar_append_pax_path(out: &mut Vec<u8>, full_path: &str) -> DriverResult<()> {
    let body = format!("path={full_path}\n");
    let mut len = body.len() + 2;
    loop {
        let candidate = format!("{len} {body}");
        if candidate.len() == len {
            tar_append_header(
                out,
                "PaxHeaders/entry",
                "",
                0o644,
                candidate.len() as u64,
                b'x',
            )?;
            out.extend_from_slice(candidate.as_bytes());
            let rem = candidate.len() % 512;
            if rem != 0 {
                out.resize(out.len() + (512 - rem), 0);
            }
            return Ok(());
        }
        len = candidate.len();
    }
}

fn tar_append_entry(
    out: &mut Vec<u8>,
    full_path: &str,
    mode: u64,
    typeflag: u8,
    data: &[u8],
) -> DriverResult<()> {
    if let Some((prefix, name)) = tar_split_ustar_path(full_path) {
        tar_append_header(out, name, prefix, mode, data.len() as u64, typeflag)?;
    } else {
        tar_append_pax_path(out, full_path)?;
        tar_append_header(
            out,
            "PaxLongPath/entry",
            "",
            mode,
            data.len() as u64,
            typeflag,
        )?;
    }
    if !data.is_empty() {
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
    Ok(())
}

fn build_android_restore_tar(
    unpacked_dir: &Path,
) -> DriverResult<(Vec<u8>, BTreeMap<String, String>)> {
    let root_fd = cow::directory(unpacked_dir, false)?;
    let mut tar = Vec::new();
    let mut digests = BTreeMap::new();

    for enrolled in ENROLLED_ROOTS {
        // Always include every enrolled root directory (empty 0700 if absent in snapshot).
        tar_append_entry(&mut tar, &format!("{enrolled}/"), 0o700, b'5', &[])?;
        let Ok(sub_fd) = cow::subdir(&root_fd, OsStr::new(enrolled)) else {
            continue;
        };
        let mut stack: Vec<(String, File)> = vec![(enrolled.to_owned(), sub_fd)];
        while let Some((rel, dir)) = stack.pop() {
            let names: Vec<OsString> = cow::names(&dir)?;
            let mut dirs_here = Vec::new();
            for child in names {
                let leaf = child
                    .to_str()
                    .ok_or_else(|| violation("non-UTF-8 restored file name"))?;
                let child_rel = format!("{rel}/{leaf}");
                match cow::kind(&dir, &child)? {
                    FileType::Directory => {
                        tar_append_entry(&mut tar, &format!("{child_rel}/"), 0o700, b'5', &[])?;
                        dirs_here.push((child_rel, cow::subdir(&dir, &child)?));
                    }
                    FileType::RegularFile => {
                        let mut f = cow::regular(&dir, &child)?;
                        let mut content = Vec::new();
                        f.read_to_end(&mut content)?;
                        let digest = Sha256Digest::of(&content).to_string();
                        tar_append_entry(&mut tar, &child_rel, 0o600, b'0', &content)?;
                        digests.insert(child_rel, digest);
                    }
                    _ => {
                        return Err(violation(
                            "symlink or special file in restored snapshot tree",
                        ));
                    }
                }
            }
            for item in dirs_here.into_iter().rev() {
                stack.push(item);
            }
        }
    }

    // Two 512-byte zero blocks terminate the tar archive.
    tar.resize(tar.len() + 1024, 0);
    Ok((tar, digests))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::process::test_kill_process;

    #[test]
    fn snapshot_list_accepts_shared_and_per_disk_ids() {
        let tags = parse_snapshot_list_tags(
            "ID  TAG  VM SIZE\r\n--  gate  75M\r\n2  other  30M\r\nOK\r\n",
        );
        assert_eq!(
            tags,
            BTreeSet::from(["gate".to_owned(), "other".to_owned()])
        );
    }

    #[test]
    fn only_an_adb_server_on_this_computer_is_local() {
        for (socket, address) in [
            ("", ""),
            ("tcp:5037", ""),
            ("tcp:localhost:5038", ""),
            ("tcp:127.0.0.1:5038", ""),
            ("tcp:127.0.0.2:5037", ""),
            ("tcp:[::1]:5038", ""),
            ("localfilesystem:/tmp/adb.sock", ""),
            ("", "localhost"),
            ("", "::1"),
        ] {
            assert!(is_local_adb_server(socket, address), "{socket} {address}");
        }
        for (socket, address) in [
            ("tcp:192.0.2.7:5037", ""),
            ("tcp:build-host:5037", ""),
            ("tcp:build-host", ""),
            ("tcp:localhost.example.com:5037", ""),
            ("tcp:127.0.0.1.example.com:5037", ""),
            ("vsock:2:5037", ""),
            ("", "192.0.2.7"),
            ("tcp:5037", "build-host"),
        ] {
            assert!(!is_local_adb_server(socket, address), "{socket} {address}");
        }
    }

    #[test]
    fn lexical_paths_reject_root_escape_and_nul() {
        assert_eq!(
            lexical_path(Path::new("/avd//./../avd/disk.img")).unwrap(),
            Path::new("/avd/disk.img")
        );
        for path in ["/../avd/disk.img", "../disk.img", "/avd/evil\0/../disk.img"] {
            assert!(lexical_path(Path::new(path)).is_err());
        }
    }

    #[test]
    fn successful_launch_reaper_collects_exited_child() -> Result<(), Box<dyn std::error::Error>> {
        let child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .process_group(0)
            .spawn()?;
        let pid = Pid::from_raw(child.id() as i32).ok_or("invalid child PID")?;
        reap_on_exit(child)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while test_kill_process(pid).is_ok() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(test_kill_process(pid), Err(rustix::io::Errno::SRCH));
        Ok(())
    }
}

//! Bounded record/replay for a diskless x86 PC. Supply a trusted, quiescent
//! flat BIOS image in a private SIMBOX_HOME and an absolute trusted QEMU path.
//! An unattached qcow2 holds QEMU's initial machine snapshot. Replay runs on
//! private copies because loading that snapshot can modify the qcow2.
//!
//! Record samples at observed stops. Replay seeks to those exact counts.
//! Only QMP event order/data and CPU register text at these cuts are compared.
//! Clock ticks are instruction-derived, independent of host timestamps and
//! distinct from the guest RTC. Never execute untrusted replay bundles.

use std::{
    ffi::OsStr,
    fs::{File, Metadata},
    io::{self, BufRead, BufReader, Read, Seek, Write},
    os::unix::{
        fs::{FileExt, MetadataExt, PermissionsExt},
        net::UnixStream,
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustix::process::{
    self, Pid, Resource, Rlimit, Signal, WaitId, WaitIdOptions, kill_process_group,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use simbox_kernel::Sha256Digest;

use crate::cow::{self, CloneMethod, CopyMode, CopyStrategy, Stage};

const BOOT: &str = "boot.bin";
const SNAPSHOT: &str = "disk.qcow2";
const LOG: &str = "events.rr";
const MAX_STEPS: usize = 1024;
const MAX_BOOT: u64 = 16 << 20;
const MAX_ARTIFACT: u64 = 256 << 20;
const MAX_FRAME: usize = 64 * 1024;

#[derive(Debug)]
pub enum Error {
    UnsafePath,
    KvmConflict,
    MissingQemu,
    MissingQemuImg,
    NoTcg,
    NoPcMachine,
    NoIcountReplay,
    InvalidImage,
    InvalidConfig,
    InputChanged,
    Timeout,
    ProcessFailed(Option<i32>),
    Protocol,
    CommandRejected(&'static str),
    MissingObservation,
    /// A mismatch was already observed when QMP quit or process exit failed.
    DivergedDuringShutdown {
        divergence: Box<Divergence>,
        shutdown: Box<Error>,
    },
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            _ => Self::Io(e),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "QEMU record/replay: {self:?}")
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::DivergedDuringShutdown { shutdown, .. } => Some(shutdown.as_ref()),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Accelerator {
    Tcg,
    Kvm,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Limit {
    DisklessX86PcOnly,
    NoNetworkOrPassthrough,
    ExternalEffectsUncontrolled,
    UnsampledMemoryAndDevicesUnverified,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub version: String,
    pub accelerator: Accelerator,
    pub limits: Vec<Limit>,
}

#[derive(Clone, Debug)]
pub struct RecordConfig {
    /// Single new directory name under SIMBOX_HOME.
    pub bundle: String,
    /// Single existing file name under SIMBOX_HOME.
    pub firmware: String,
    pub accelerator: Accelerator,
    pub shift: u8,
    pub checkpoints: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayConfig {
    pub bundle: String,
    pub capabilities: Capabilities,
    pub shift: u8,
    pub firmware: Sha256Digest,
    pub snapshot: Sha256Digest,
    pub rrfile: Sha256Digest,
    pub checkpoints: Vec<Checkpoint>,
    #[serde(default)]
    pub copy_strategy: Option<CopyStrategy>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub icount: u64,
    pub instruction_ns: u64,
    pub events: Sha256Digest,
    pub registers: Sha256Digest,
}

impl Checkpoint {
    pub fn new(
        icount: u64,
        shift: u8,
        events: Sha256Digest,
        registers: Sha256Digest,
    ) -> Result<Self> {
        if shift > 10 || icount > i64::MAX as u64 {
            return Err(Error::InvalidConfig);
        }
        let instruction_ns = icount.checked_mul(1 << shift).ok_or(Error::InvalidConfig)?;
        Ok(Self {
            icount,
            instruction_ns,
            events,
            registers,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Divergence {
    /// Zero-based index of the first differing observation.
    pub step: usize,
    pub replay: ReplayConfig,
    pub observed: Checkpoint,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Matched {
        digest: Sha256Digest,
        limits: Vec<Limit>,
    },
    Diverged(Box<Divergence>),
    Inconclusive {
        step: usize,
    },
}

fn segment(name: &str) -> Result<&OsStr> {
    if name.len() > 128
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(Error::UnsafePath);
    }
    Ok(OsStr::new(name))
}

fn validate(accelerator: Accelerator, shift: u8, steps: usize, bundle: &str) -> Result<()> {
    segment(bundle)?;
    if accelerator != Accelerator::Tcg {
        return Err(Error::KvmConflict);
    }
    if shift > 10 || !(1..=MAX_STEPS).contains(&steps) {
        return Err(Error::InvalidConfig);
    }
    Ok(())
}

impl ReplayConfig {
    fn validate(&self) -> Result<()> {
        validate(
            self.capabilities.accelerator,
            self.shift,
            self.checkpoints.len(),
            &self.bundle,
        )?;
        let mut last = 0;
        for c in &self.checkpoints {
            if c.icount <= last
                || *c != Checkpoint::new(c.icount, self.shift, c.events, c.registers)?
            {
                return Err(Error::InvalidConfig);
            }
            last = c.icount;
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Sha256Digest> {
        self.validate()?;
        let bytes =
            serde_json::to_vec(&("simbox.qemu-rr.v1", self)).map_err(|_| Error::Protocol)?;
        Ok(Sha256Digest::of(&bytes))
    }

    pub fn compare(&self, observations: &[Checkpoint]) -> Result<Outcome> {
        self.validate()?;
        for (step, (expected, actual)) in self.checkpoints.iter().zip(observations).enumerate() {
            if expected != actual {
                return Ok(Outcome::Diverged(Box::new(Divergence {
                    step,
                    replay: self.clone(),
                    observed: actual.clone(),
                })));
            }
        }
        if self.checkpoints.len() != observations.len() {
            return Ok(Outcome::Inconclusive {
                step: observations.len().min(self.checkpoints.len()),
            });
        }
        Ok(Outcome::Matched {
            digest: self.digest()?,
            limits: self.capabilities.limits.clone(),
        })
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Record,
    Replay,
}

fn argv(mode: Mode, shift: u8) -> Vec<String> {
    let rr = match mode {
        Mode::Record => "record",
        Mode::Replay => "replay",
    };
    // No caller-supplied path enters QEMU's comma-delimited option grammar.
    [
        "-machine",
        "pc",
        "-accel",
        "tcg,thread=single",
        "-smp",
        "1",
        "-nodefaults",
        "-display",
        "none",
        "-nic",
        "none",
        "-S",
        "-qmp",
        "stdio",
        "-rtc",
        "clock=vm,base=2000-01-01T00:00:00",
        "-icount",
        &format!("shift={shift},rr={rr},rrfile={LOG},rrsnapshot=init"),
        "-drive",
        "file=disk.qcow2,format=qcow2,if=none,id=snap",
        "-bios",
        BOOT,
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

impl RecordConfig {
    pub fn argv(&self) -> Result<Vec<String>> {
        validate(self.accelerator, self.shift, self.checkpoints, &self.bundle)?;
        segment(&self.firmware)?;
        Ok(argv(Mode::Record, self.shift))
    }
}

impl ReplayConfig {
    pub fn argv(&self) -> Result<Vec<String>> {
        self.validate()?;
        Ok(argv(Mode::Replay, self.shift))
    }
}

#[derive(Clone, Copy)]
struct Deadline(Instant);

impl Deadline {
    fn remaining(self) -> Result<Duration> {
        let left = self.0.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(Error::Timeout)
        } else {
            Ok(left)
        }
    }

    fn check(self) -> io::Result<()> {
        self.remaining()
            .map(|_| ())
            .map_err(|_| io::ErrorKind::TimedOut.into())
    }

    fn pause(self) -> Result<()> {
        thread::sleep(self.remaining()?.min(Duration::from_millis(1)));
        Ok(())
    }
}

struct Process(Child);

impl Process {
    fn reap_failure(&self, deadline: Deadline) -> Option<Error> {
        let id = Pid::from_child(&self.0);
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        let grace = Deadline(deadline.0.min(Instant::now() + Duration::from_millis(250)));
        loop {
            if grace.remaining().is_err() {
                return None;
            }
            match process::waitid(WaitId::Pid(id), options) {
                Ok(Some(status)) => {
                    return match status.exit_status() {
                        Some(0) => None,
                        code => Some(Error::ProcessFailed(code)),
                    };
                }
                Ok(None) => {
                    if grace.pause().is_err() {
                        return None;
                    }
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return None,
            }
        }
    }

    fn wait(self, deadline: Deadline) -> Result<()> {
        // Leave the leader waitable until Drop has signalled the group. Reaping
        // it first could allow its PID to be reused by an unrelated group.
        let id = Pid::from_child(&self.0);
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        loop {
            deadline.remaining()?;
            match process::waitid(WaitId::Pid(id), options) {
                Ok(Some(status)) => {
                    return match status.exit_status() {
                        Some(0) => Ok(()),
                        code => Err(Error::ProcessFailed(code)),
                    };
                }
                Ok(None) => deadline.pause()?,
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(io::Error::from(e).into()),
            }
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // A launcher can exit before helpers close QMP or stop writing files.
        let group = Pid::from_child(&self.0);
        if kill_process_group(group, Signal::TERM).is_ok() {
            thread::sleep(Duration::from_millis(10));
        }
        let _ = kill_process_group(group, Signal::KILL);
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(binary: &Path) -> Command {
    let mut cmd = Command::new(binary);
    cmd.process_group(0)
        .env_clear()
        .env("HOME", ".")
        .env("TMPDIR", ".")
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

// A socketpair keeps the monitor private and avoids pathname races and
// sun_path length limits. Use nonblocking I/O with explicit deadline polling
// because Darwin returns EINVAL from setsockopt(SO_RCVTIMEO/SO_SNDTIMEO) once
// a short-lived child closes its end of the AF_UNIX socketpair.
struct Channel {
    stream: UnixStream,
    deadline: Deadline,
}

impl Channel {
    fn new(stream: UnixStream, deadline: Deadline) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self { stream, deadline })
    }

    fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            self.deadline.remaining()?;
            match self.stream.write(buf) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(n) => buf = &buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.deadline.pause()?,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

impl Read for Channel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            self.deadline
                .remaining()
                .map_err(|_| io::ErrorKind::TimedOut)?;
            match self.stream.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.deadline.pause().map_err(|_| io::ErrorKind::TimedOut)?;
                }
                result => return result,
            }
        }
    }
}

fn capture(binary: &Path, args: &[&str], dir: &File, deadline: Deadline) -> Result<String> {
    deadline.remaining()?;
    let (stream, writer) = UnixStream::pair()?;
    let channel = Channel::new(stream, deadline)?;
    let process = Process(
        staged(binary, dir)?
            .args(args)
            .stdout(std::os::fd::OwnedFd::from(writer))
            .spawn()?,
    );
    let mut out = String::new();
    channel.take(256 * 1024).read_to_string(&mut out)?;
    if out.len() == 256 * 1024 {
        return Err(Error::Protocol);
    }
    process.wait(deadline)?;
    Ok(out)
}

struct Qmp {
    reader: BufReader<Channel>,
    id: u64,
    events: Vec<Value>,
    truncated: bool,
}

impl Qmp {
    fn frame(&mut self) -> Result<Value> {
        self.truncated = false;
        let mut line = Vec::new();
        self.reader
            .by_ref()
            .take(MAX_FRAME as u64)
            .read_until(b'\n', &mut line)?;
        if line.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        if !line.ends_with(b"\n") {
            if line.len() < MAX_FRAME {
                self.truncated = true;
            }
            return Err(Error::Protocol);
        }
        serde_json::from_slice(&line).map_err(|_| Error::Protocol)
    }

    fn call(&mut self, name: &'static str, args: Value) -> Result<Value> {
        self.id += 1;
        let mut data = json!({"execute":name, "arguments":args, "id":self.id}).to_string();
        data.push_str("\r\n");
        let channel = self.reader.get_mut();
        channel.write_all(data.as_bytes())?;
        loop {
            let mut response = self.frame()?;
            if let Some(event) = response["event"].as_str() {
                if self.events.len() >= 64 {
                    return Err(Error::Protocol);
                }
                self.events.push(json!([event, response["data"]]));
                continue;
            }
            if response["id"].as_u64() != Some(self.id) {
                return Err(Error::Protocol);
            }
            if response.get("error").is_some() {
                return Err(Error::CommandRejected(name));
            }
            return response
                .get_mut("return")
                .map(Value::take)
                .ok_or(Error::Protocol);
        }
    }

    fn running(&mut self) -> Result<bool> {
        self.call("query-status", json!({}))?["running"]
            .as_bool()
            .ok_or(Error::Protocol)
    }

    fn count(&mut self, mode: Mode) -> Result<u64> {
        let result = self.call("query-replay", json!({}))?;
        let expected = match mode {
            Mode::Record => "record",
            Mode::Replay => "play",
        };
        if result["mode"] != expected || result["filename"] != LOG {
            return Err(Error::NoIcountReplay);
        }
        result["icount"].as_u64().ok_or(Error::Protocol)
    }

    fn observe(&mut self, mode: Mode, shift: u8, target: u64) -> Result<Checkpoint> {
        self.events.clear();
        let deadline = self.reader.get_ref().deadline;
        match mode {
            Mode::Record => {
                self.call("cont", json!({}))?;
                while self.count(mode)? <= target {
                    deadline.pause()?;
                }
                self.call("stop", json!({}))?;
            }
            Mode::Replay => {
                self.call("replay-seek", json!({"icount":target}))?;
                while self.running()? {
                    deadline.pause()?;
                }
            }
        }
        if self.running()? {
            return Err(Error::MissingObservation);
        }
        let count = self.count(mode)?;
        let state = self.call(
            "human-monitor-command",
            json!({"command-line":"info registers"}),
        )?;
        let text = state
            .as_str()
            .filter(|s| s.contains("EIP=") || s.contains("RIP="))
            .ok_or(Error::MissingObservation)?;
        if !self.events.iter().any(|e| e[0] == "RESUME")
            || !self.events.iter().any(|e| e[0] == "STOP")
        {
            return Err(Error::MissingObservation);
        }
        Checkpoint::new(
            count,
            shift,
            Sha256Digest::of(json!(self.events).to_string().as_bytes()),
            Sha256Digest::of(text.as_bytes()),
        )
    }
}

fn private_directory(dir: &File) -> Result<()> {
    let meta = dir.metadata()?;
    if meta.uid() != process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(Error::UnsafePath);
    }
    Ok(())
}

// Bind both qemu-img and QEMU to the directory inode, even across a rename.
#[allow(unsafe_code)]
fn staged(binary: &Path, dir: &File) -> Result<Command> {
    private_directory(dir)?;
    let cwd = rustix::io::fcntl_dupfd_cloexec(dir, 3).map_err(io::Error::from)?;
    let inherited = process::getrlimit(Resource::Fsize);
    let cap = Some(inherited.current.unwrap_or(MAX_ARTIFACT).min(MAX_ARTIFACT));
    let limit = Rlimit {
        current: cap,
        maximum: cap,
    };
    let mut cmd = command(binary);
    #[cfg(target_os = "linux")]
    let parent_pid = process::getpid().as_raw_nonzero().get();
    // SAFETY: Only fchdir, setrlimit, and (on Linux) prctl/getppid/_exit run
    // between fork and exec. All are direct async-signal-safe OS calls. The
    // captured CLOEXEC descriptor is owned by the command, above stdio, and
    // no allocation or lock is used.
    unsafe {
        cmd.pre_exec(move || {
            process::fchdir(&cwd)?;
            process::setrlimit(Resource::Fsize, limit)?;
            #[cfg(target_os = "linux")]
            {
                if nix::libc::prctl(
                    nix::libc::PR_SET_PDEATHSIG,
                    nix::libc::SIGKILL as nix::libc::c_ulong,
                    0 as nix::libc::c_ulong,
                    0 as nix::libc::c_ulong,
                    0 as nix::libc::c_ulong,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if nix::libc::getppid() != parent_pid {
                    nix::libc::_exit(128 + nix::libc::SIGKILL);
                }
            }
            Ok(())
        });
    }
    Ok(cmd)
}

fn executable(path: &Path, missing: Error) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::UnsafePath);
    }
    let Ok(real) = path.canonicalize() else {
        return Err(missing);
    };
    if real.as_os_str() != path.as_os_str() {
        return Err(Error::UnsafePath);
    }
    let meta = path.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(missing);
    }
    Ok(())
}

fn check_image(image: &File) -> Result<()> {
    let len = image.metadata()?.len();
    if !(65536..=MAX_BOOT).contains(&len) || len % 65536 != 0 {
        return Err(Error::InvalidImage);
    }
    Ok(())
}

const MAX_L1_ENTRIES: u64 = 4 * 1024 * 1024; // QEMU limits L1 tables to 32 MiB.
const MAX_SNAPSHOTS: u32 = 65_536;
const MAX_REFCOUNT_BYTES: u64 = 8 << 20;
const MAX_SNAPSHOT_BYTES: u64 = 64 << 20;
const EXTENDED_L2: u64 = 1 << 4;
const COPIED: u64 = 1 << 63;
const COMPRESSED: u64 = 1 << 62;
const CLUSTER_OFFSET: u64 = 0x00ff_ffff_ffff_fe00;
const MIGRATION_HEADER: &[u8; 8] = b"QEVM\0\0\0\x03";

fn be_u32(buf: &[u8], offset: usize) -> Result<u32> {
    buf.get(offset..offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or(Error::InvalidImage)
}

fn be_u64(buf: &[u8], offset: usize) -> Result<u64> {
    buf.get(offset..offset + 8)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_be_bytes)
        .ok_or(Error::InvalidImage)
}

fn aligned_range(offset: u64, size: u64, cluster: u64, file_len: u64) -> bool {
    offset >= cluster
        && offset.is_multiple_of(cluster)
        && offset.checked_add(size).is_some_and(|end| end <= file_len)
}

#[derive(Clone, Copy)]
struct QcowLayout {
    cluster: u64,
    disk: u64,
    l2_entry_size: u64,
}

impl QcowLayout {
    fn coverage(self) -> u64 {
        self.cluster * (self.cluster / self.l2_entry_size)
    }
}

struct QcowReader<'a> {
    file: &'a File,
    len: u64,
    deadline: Deadline,
}

impl<'a> QcowReader<'a> {
    fn new(file: &'a File, deadline: Deadline) -> Result<Self> {
        Ok(Self {
            file,
            len: artifact_size(file, MAX_ARTIFACT)?,
            deadline,
        })
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.deadline.remaining()?;
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.len)
        {
            return Err(Error::InvalidImage);
        }
        self.file
            .read_exact_at(buf, offset)
            .map_err(|_| Error::InvalidImage)
    }

    fn check_l1(&self, offset: u64, entries: u64, layout: QcowLayout, vm: u64) -> Result<()> {
        let coverage = layout.coverage();
        if vm > MAX_ARTIFACT
            || entries < layout.disk.div_ceil(coverage) + vm.div_ceil(coverage)
            || entries > MAX_L1_ENTRIES
            || !aligned_range(offset, entries * 8, layout.cluster, self.len)
        {
            return Err(Error::InvalidImage);
        }
        Ok(())
    }

    fn mapped_cluster(&self, entry: u64, cluster: u64) -> Result<u64> {
        let offset = entry & CLUSTER_OFFSET;
        // Reject reserved bits and zero clusters, including preallocated zeros.
        if entry & !(COPIED | CLUSTER_OFFSET) != 0
            || !aligned_range(offset, cluster, cluster, self.len)
        {
            return Err(Error::InvalidImage);
        }
        Ok(offset)
    }

    fn check_vm_state(&self, l1: u64, layout: QcowLayout, vm: u64) -> Result<()> {
        if vm < MIGRATION_HEADER.len() as u64 {
            return Err(Error::InvalidImage);
        }
        // VM state starts at the next L1 boundary after the disk. check_l1
        // bounded the entire range in this snapshot's table.
        let cluster = layout.cluster;
        let entry_size = layout.l2_entry_size;
        let mut l1_offset = l1 + layout.disk.div_ceil(layout.coverage()) * 8;
        let mut remaining = vm;
        let mut table = Vec::new();
        while remaining != 0 {
            let mut entry = [0; 8];
            self.read(l1_offset, &mut entry)?;
            let l2 = self.mapped_cluster(u64::from_be_bytes(entry), cluster)?;
            let bytes = (remaining.div_ceil(cluster) * entry_size).min(cluster);
            table.resize(bytes as usize, 0);
            self.read(l2, &mut table)?;
            for entry in table.chunks_exact(entry_size as usize) {
                self.deadline.remaining()?;
                let used = remaining.min(cluster);
                self.check_vm_cluster(entry, cluster, used, remaining == vm)?;
                remaining -= used;
            }
            l1_offset += 8;
        }
        Ok(())
    }

    fn check_vm_cluster(&self, entry: &[u8], cluster: u64, used: u64, first: bool) -> Result<()> {
        let descriptor = be_u64(entry, 0)?;
        let extended = entry.len() == 16;
        let bitmap = if extended { be_u64(entry, 8)? } else { 0 };
        if descriptor & COMPRESSED != 0 {
            if bitmap != 0 || descriptor & COPIED != 0 {
                return Err(Error::InvalidImage);
            }
            return self.check_compressed_vm_state(descriptor, cluster, first);
        }
        if extended {
            // The final cluster may use only a prefix of its 32 subclusters.
            // Low bits allocate subclusters, high bits mark explicit zeroes.
            let required = (1u64 << used.div_ceil(cluster / 32)) - 1;
            if bitmap & required != required || bitmap & (bitmap >> 32) != 0 {
                return Err(Error::InvalidImage);
            }
        }
        let data = self.mapped_cluster(descriptor, cluster)?;
        if first {
            let mut header = [0; 8];
            self.read(data, &mut header)?;
            if &header != MIGRATION_HEADER {
                return Err(Error::InvalidImage);
            }
        }
        Ok(())
    }

    fn check_compressed_vm_state(&self, descriptor: u64, cluster: u64, first: bool) -> Result<()> {
        // QCOW2 encodes the number of additional 512-byte sectors above
        // the unaligned byte offset. Only the default raw deflate is enabled.
        let shift = 62 - (cluster.ilog2() - 8);
        let offset = descriptor & ((1 << shift) - 1);
        let sectors = ((descriptor & !COMPRESSED) >> shift) + 1;
        let size = sectors * 512 - offset % 512;
        if offset < cluster || size > cluster + 512 {
            return Err(Error::InvalidImage);
        }
        let mut compressed = vec![0; size as usize];
        self.read(offset, &mut compressed)?;
        let mut data = vec![0; cluster as usize + 1];
        let mut decoder = flate2::Decompress::new(false);
        let status = decoder
            .decompress(&compressed, &mut data, flate2::FlushDecompress::Finish)
            .map_err(|_| Error::InvalidImage)?;
        self.deadline.remaining()?;
        if status != flate2::Status::StreamEnd
            || decoder.total_out() != cluster
            || (first && !data.starts_with(MIGRATION_HEADER))
        {
            return Err(Error::InvalidImage);
        }
        Ok(())
    }

    fn validate(&self, require_init: bool) -> Result<()> {
        let mut header = [0; 112];
        self.read(0, &mut header)?;
        let version = be_u32(&header, 4)?;
        let cluster_bits = be_u32(&header, 20)?;
        let virtual_size = be_u64(&header, 24)?;
        let backing_offset = be_u64(&header, 8)?;
        let backing_size = be_u32(&header, 16)?;
        let crypt_method = be_u32(&header, 32)?;
        if &header[..4] != b"QFI\xfb"
            || !matches!(version, 2 | 3)
            || !(9..=21).contains(&cluster_bits)
            || !(512..=MAX_ARTIFACT).contains(&virtual_size)
            || !virtual_size.is_multiple_of(512)
            || backing_offset != 0
            || backing_size != 0
            || crypt_method != 0
        {
            return Err(Error::InvalidImage);
        }
        let incompatible = be_u64(&header, 72)?;
        if version == 3 {
            let length = be_u32(&header, 100)? as usize;
            if incompatible & !EXTENDED_L2 != 0
                || (incompatible & EXTENDED_L2 != 0 && cluster_bits < 14)
                || header[80..96] != [0; 16]
                || be_u32(&header, 96)? != 4
                || !matches!(length, 104 | 112)
                || header[104..length].iter().any(|&byte| byte != 0)
            {
                return Err(Error::InvalidImage);
            }
        } else if header[72..104] != [0; 32] {
            return Err(Error::InvalidImage);
        }
        let cluster = 1u64 << cluster_bits;
        let layout = QcowLayout {
            cluster,
            disk: virtual_size,
            l2_entry_size: if incompatible & EXTENDED_L2 != 0 {
                16
            } else {
                8
            },
        };
        self.check_l1(be_u64(&header, 40)?, be_u32(&header, 36)? as u64, layout, 0)?;
        let refcount_bytes = be_u32(&header, 56)? as u64 * cluster;
        if !(1..=MAX_REFCOUNT_BYTES).contains(&refcount_bytes)
            || !aligned_range(be_u64(&header, 48)?, refcount_bytes, cluster, self.len)
        {
            return Err(Error::InvalidImage);
        }
        let count = be_u32(&header, 60)?;
        let offset = be_u64(&header, 64)?;
        if count == 0 && offset == 0 && !require_init {
            return Ok(());
        }
        if !(1..=MAX_SNAPSHOTS).contains(&count) || !aligned_range(offset, 40, cluster, self.len) {
            return Err(Error::InvalidImage);
        }
        self.snapshots(offset, count, layout, require_init)
    }

    fn snapshots(
        &self,
        mut position: u64,
        count: u32,
        layout: QcowLayout,
        require_init: bool,
    ) -> Result<()> {
        let start = position;
        let mut found_init = false;
        for _ in 0..count {
            let mut record = [0; 40];
            self.read(position, &mut record)?;
            let id_len = u16::from_be_bytes([record[12], record[13]]) as usize;
            let name_len = u16::from_be_bytes([record[14], record[15]]) as usize;
            let extra = be_u32(&record, 36)? as usize;
            if id_len > 1024 || name_len > 1024 || !matches!(extra, 0 | 8 | 16 | 24) {
                return Err(Error::InvalidImage);
            }
            let size = extra + id_len + name_len;
            let next = (position + 40 + size as u64).next_multiple_of(8);
            if next - start > MAX_SNAPSHOT_BYTES {
                return Err(Error::InvalidImage);
            }
            let mut data = vec![0; size];
            self.read(position + 40, &mut data)?;
            position = next;

            // QCowSnapshotExtraData holds large VM size, disk size and
            // instruction count, in that order. The first overrides the u32.
            let vm = if extra >= 8 {
                be_u64(&data, 0)?
            } else {
                be_u32(&record, 32)? as u64
            };
            if extra >= 16 && be_u64(&data, 8)? != layout.disk {
                return Err(Error::InvalidImage);
            }
            let l1 = be_u64(&record, 0)?;
            self.check_l1(l1, be_u32(&record, 8)? as u64, layout, vm)?;
            let id = &data[extra..extra + id_len];
            let name = &data[extra + id_len..];
            if id.contains(&0) || name.contains(&0) || (id == b"init" && name != id) {
                return Err(Error::InvalidImage);
            }
            if name == b"init" {
                if found_init {
                    return Err(Error::InvalidImage);
                }
                self.check_vm_state(l1, layout, vm)?;
                found_init = true;
            }
        }
        if require_init && !found_init {
            return Err(Error::InvalidImage);
        }
        Ok(())
    }
}

struct StageGuard(File);

impl Drop for StageGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn stage(home: &File, deadline: Deadline) -> Result<(StageGuard, Stage)> {
    private_directory(home)?;
    match cow::recover_dir_checked(home, &|| deadline.check()) {
        Ok(_) => (),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
        Err(e) => return Err(e.into()),
    }
    deadline.remaining()?;
    let space = rustix::fs::fstatvfs(home).map_err(io::Error::from)?;
    // Check headroom for both the snapshot and the log, plus boot and ledger.
    if space.f_bavail.saturating_mul(space.f_frsize) < 2 * MAX_ARTIFACT + MAX_BOOT + (1 << 20) {
        return Err(io::Error::from(io::ErrorKind::StorageFull).into());
    }
    let (guard, stage) = Stage::for_store(home)?;
    Ok((StageGuard(guard), stage))
}

fn artifact_size(file: &File, max: u64) -> Result<u64> {
    let size = file.metadata()?.len();
    if !(1..=max).contains(&size) {
        return Err(Error::InvalidImage);
    }
    Ok(size)
}

// Upstream replay/replay.c defines REPLAY_VERSION. EVENT_END follows the
// shutdown causes in replay/replay-internal.h, so 7.2 added snapshot-load
// and changed EVENT_END without bumping REPLAY_VERSION.
fn replay_format(qemu_version: &str) -> Option<(u32, u8)> {
    let release = qemu_version.strip_prefix("QEMU emulator version ")?;
    let mut parts = release.splitn(3, '.');
    let branch = (parts.next()?, parts.next()?);
    let tail = parts.next()?;
    let micro = tail
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse::<u32>()
        .ok()?;
    // Upstream uses .50 and later for development of the next release.
    // Packagers may also identify a prerelease in the version suffix.
    if micro >= 50
        || tail
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|word| matches!(word, "rc" | "pre" | "prerelease" | "dev" | "alpha" | "beta"))
    {
        return None;
    }
    match branch {
        ("5", "2") | ("6", "0" | "1" | "2") | ("7", "0") => Some((0x00e0_200a, 0x20)),
        ("7", "1") => Some((0x00e0_200c, 0x26)),
        ("7", "2") | ("8" | "9" | "10", "0" | "1" | "2") => Some((0x00e0_200c, 0x27)),
        ("11", "0") => Some((0x00e0_200d, 0x27)),
        ("11", "1" | "2") => Some((0x00e0_200e, 0x27)),
        _ => None,
    }
}

// replay_finish() appends EVENT_END, then seeks back to write REPLAY_VERSION.
// QEMU can exit successfully after a write error. Verify both markers and
// decode every intervening record so malformed payloads are refused as
// InvalidImage before QEMU can stall or exit on them. Positional reads leave
// the pinned file's cursor untouched.
fn check_replay_log(file: &File, qemu_version: &str, deadline: Deadline) -> Result<()> {
    deadline.remaining()?;
    let size = artifact_size(file, MAX_ARTIFACT)?;
    let mut header = [0; 12];
    if size <= header.len() as u64 {
        return Err(Error::InvalidImage);
    }
    deadline.remaining()?;
    file.read_exact_at(&mut header, 0)?;
    let version = be_u32(&header, 0)?;
    // The recorder seeks over the reserved field in a freshly created file.
    if be_u64(&header, 4)? != 0 {
        return Err(Error::InvalidImage);
    }
    deadline.remaining()?;
    let mut last = [0];
    file.read_exact_at(&mut last, size - 1)?;
    deadline.remaining()?;
    let format = (version, last[0]);
    if replay_format(qemu_version).is_some_and(|expected| format != expected) {
        return Err(Error::InvalidImage);
    }
    let layout = replay_layout(format, qemu_version).ok_or(Error::InvalidImage)?;
    if last[0] != layout.end {
        return Err(Error::InvalidImage);
    }
    let end = size - 1;
    let mut cursor = ReplayCursor::new(file, header.len() as u64, end, deadline);
    while cursor.position() < end {
        let event = cursor.byte()?;
        check_replay_event(event, &layout, &mut cursor)?;
    }
    Ok(())
}

// Event codes in replay/replay-internal.h depend on REPLAY_VERSION and
// EVENT_END together. Decoding records is required because QEMU's reader
// trusts every payload boundary; a corrupted interior byte can stall replay
// or surface as an exit status instead of an invalid image.
#[derive(Clone, Copy)]
struct ReplayLayout {
    end: u8,
    legacy_async: bool,
    shutdown: u8,
    shutdown_last: u8,
    char_write: u8,
    char_read_all: u8,
    char_read_all_error: u8,
    audio_out: u8,
    audio_in: u8,
    random: u8,
    clock: u8,
    clock_last: u8,
    checkpoint: u8,
    checkpoint_last: u8,
    input: InputLayout,
    framed_audio_in: bool,
}

#[derive(Clone, Copy)]
enum InputLayout {
    // QEMU 5.2 through 11.0 write an InputEvent with an explicit key-value
    // type: kind 0 is a key. Multi-touch is kind 4 from QEMU 8.1, while the
    // button and QKeyCode tables grow across releases.
    KeyValue { kinds: u8, buttons: u8, qcodes: u16 },
    // QEMU 11.1 and later write a flat QemuInputEvent with a numeric key.
    Qemu { kinds: u8, buttons: u8 },
}

const LOG_CHECKPOINTS: u8 = 9;
const LOG_BUFFER: usize = 64 * 1024;
const INPUT_AXES: u32 = 2;
const INPUT_MULTITOUCH_TYPES: u32 = 5;

const REPLAY_LAYOUTS: [ReplayLayout; 5] = [
    // 5.2 through 7.0: EVENT_ASYNC carries checkpoint id and kind.
    ReplayLayout {
        end: 0x20,
        legacy_async: true,
        shutdown: 4,
        shutdown_last: 14,
        char_write: 15,
        char_read_all: 16,
        char_read_all_error: 17,
        audio_out: 18,
        audio_in: 19,
        random: 20,
        clock: 21,
        clock_last: 22,
        checkpoint: 23,
        checkpoint_last: 31,
        input: InputLayout::KeyValue {
            kinds: 4,
            buttons: 9,
            qcodes: 150,
        },
        framed_audio_in: false,
    },
    // 7.1: one event code per async kind; no snapshot-load shutdown cause.
    ReplayLayout {
        end: 0x26,
        legacy_async: false,
        shutdown: 10,
        shutdown_last: 20,
        char_write: 21,
        char_read_all: 22,
        char_read_all_error: 23,
        audio_out: 24,
        audio_in: 25,
        random: 26,
        clock: 27,
        clock_last: 28,
        checkpoint: 29,
        checkpoint_last: 37,
        input: InputLayout::KeyValue {
            kinds: 4,
            buttons: 9,
            qcodes: 150,
        },
        framed_audio_in: false,
    },
    // 7.2 through 10.2: snapshot-load widens the shutdown range.
    ReplayLayout {
        end: 0x27,
        legacy_async: false,
        shutdown: 10,
        shutdown_last: 21,
        char_write: 22,
        char_read_all: 23,
        char_read_all_error: 24,
        audio_out: 25,
        audio_in: 26,
        random: 27,
        clock: 28,
        clock_last: 29,
        checkpoint: 30,
        checkpoint_last: 38,
        input: InputLayout::KeyValue {
            kinds: 5,
            buttons: 10,
            qcodes: 162,
        },
        framed_audio_in: false,
    },
    // 11.0: audio-in records a sample count before the samples.
    ReplayLayout {
        end: 0x27,
        legacy_async: false,
        shutdown: 10,
        shutdown_last: 21,
        char_write: 22,
        char_read_all: 23,
        char_read_all_error: 24,
        audio_out: 25,
        audio_in: 26,
        random: 27,
        clock: 28,
        clock_last: 29,
        checkpoint: 30,
        checkpoint_last: 38,
        input: InputLayout::KeyValue {
            kinds: 5,
            buttons: 10,
            qcodes: 162,
        },
        framed_audio_in: true,
    },
    // 11.1 and 11.2: QemuInputEvent input records.
    ReplayLayout {
        end: 0x27,
        legacy_async: false,
        shutdown: 10,
        shutdown_last: 21,
        char_write: 22,
        char_read_all: 23,
        char_read_all_error: 24,
        audio_out: 25,
        audio_in: 26,
        random: 27,
        clock: 28,
        clock_last: 29,
        checkpoint: 30,
        checkpoint_last: 38,
        input: InputLayout::Qemu {
            kinds: 5,
            buttons: 10,
        },
        framed_audio_in: true,
    },
];

fn replay_layout(format: (u32, u8), qemu_version: &str) -> Option<ReplayLayout> {
    let index = match format {
        (0x00e0_200a, 0x20) => 0,
        (0x00e0_200c, 0x26) => 1,
        (0x00e0_200c, 0x27) => 2,
        (0x00e0_200d, 0x27) => 3,
        (0x00e0_200e, 0x27) => 4,
        _ => return None,
    };
    let mut layout = REPLAY_LAYOUTS[index];
    if let Some(input) = replay_input_layout(index, qemu_version) {
        layout.input = input;
    }
    Some(layout)
}

fn replay_branch(qemu_version: &str) -> Option<(u32, u32)> {
    let release = qemu_version.strip_prefix("QEMU emulator version ")?;
    let mut parts = release.splitn(3, '.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

fn replay_input_layout(index: usize, qemu_version: &str) -> Option<InputLayout> {
    // Development builds report the previous branch (8.0.90 is 8.1 rc0).
    replay_format(qemu_version)?;
    let branch = replay_branch(qemu_version)?;
    match (index, branch) {
        (0, (6, 1)) | (0, (6, 2)) => Some(InputLayout::KeyValue {
            kinds: 4,
            buttons: 7,
            qcodes: 150,
        }),
        (0, (5, _)) | (0, (6, 0)) => Some(InputLayout::KeyValue {
            kinds: 4,
            buttons: 7,
            qcodes: 148,
        }),
        (0, (7, _)) | (2, (7, _)) => Some(InputLayout::KeyValue {
            kinds: 4,
            buttons: 9,
            qcodes: 150,
        }),
        (2, (8, 0)) => Some(InputLayout::KeyValue {
            kinds: 4,
            buttons: 9,
            qcodes: 162,
        }),
        _ => None,
    }
}

struct ReplayCursor<'a> {
    file: &'a File,
    deadline: Deadline,
    end: u64,
    pos: u64,
    buf_start: u64,
    buf_len: usize,
    buf: Vec<u8>,
}

impl<'a> ReplayCursor<'a> {
    fn new(file: &'a File, start: u64, end: u64, deadline: Deadline) -> Self {
        Self {
            file,
            deadline,
            end,
            pos: start,
            buf_start: 0,
            buf_len: 0,
            buf: vec![0; LOG_BUFFER],
        }
    }

    fn position(&self) -> u64 {
        self.pos
    }

    fn fill(&mut self) -> Result<()> {
        if self.buf_len != 0
            && self.pos >= self.buf_start
            && self.pos < self.buf_start + self.buf_len as u64
        {
            return Ok(());
        }
        if self.pos >= self.end {
            return Err(Error::InvalidImage);
        }
        self.deadline.remaining()?;
        let len = (self.end - self.pos).min(self.buf.len() as u64) as usize;
        self.file.read_exact_at(&mut self.buf[..len], self.pos)?;
        self.buf_start = self.pos;
        self.buf_len = len;
        Ok(())
    }

    fn byte(&mut self) -> Result<u8> {
        if self.pos >= self.end {
            return Err(Error::InvalidImage);
        }
        self.fill()?;
        let index = (self.pos - self.buf_start) as usize;
        let byte = self.buf[index];
        self.pos += 1;
        Ok(byte)
    }

    fn flag(&mut self) -> Result<()> {
        if self.byte()? > 1 {
            return Err(Error::InvalidImage);
        }
        Ok(())
    }

    fn dword(&mut self) -> Result<u32> {
        let mut bytes = [0; 4];
        for byte in &mut bytes {
            *byte = self.byte()?;
        }
        Ok(u32::from_be_bytes(bytes))
    }

    fn qword(&mut self) -> Result<u64> {
        let mut bytes = [0; 8];
        for byte in &mut bytes {
            *byte = self.byte()?;
        }
        Ok(u64::from_be_bytes(bytes))
    }

    fn skip(&mut self, count: u64) -> Result<()> {
        let Some(next) = self.pos.checked_add(count) else {
            return Err(Error::InvalidImage);
        };
        if next > self.end {
            return Err(Error::InvalidImage);
        }
        self.deadline.remaining()?;
        self.pos = next;
        Ok(())
    }

    fn array(&mut self) -> Result<()> {
        let len = u64::from(self.dword()?);
        self.skip(len)
    }
}

fn check_replay_event(event: u8, layout: &ReplayLayout, cursor: &mut ReplayCursor) -> Result<()> {
    if event == 0 {
        let count = cursor.dword()?;
        if count == 0 || count > i32::MAX as u32 {
            return Err(Error::InvalidImage);
        }
    } else if event == 1 || event == 2 {
        // Interrupt and exception events carry no payload.
    } else if layout.legacy_async && event == 3 {
        // 5.2 through 7.0 prefix every async event with checkpoint and kind.
        let checkpoint = cursor.byte()?;
        if checkpoint >= LOG_CHECKPOINTS {
            return Err(Error::InvalidImage);
        }
        let kind = cursor.byte()?;
        check_async_event(kind, layout, cursor)?;
    } else if !layout.legacy_async && (3..=9).contains(&event) {
        check_async_event(event - 3, layout, cursor)?;
    } else if (layout.shutdown..layout.shutdown_last).contains(&event) {
        // EVENT_SHUTDOWN_LAST is a sentinel; the cause is encoded in the code.
    } else if event == layout.char_write {
        cursor.dword()?;
        cursor.dword()?;
    } else if event == layout.char_read_all {
        cursor.array()?;
    } else if event == layout.char_read_all_error {
        // QEMU asserts the recorded error result is negative.
        if cursor.dword()? & 0x8000_0000 == 0 {
            return Err(Error::InvalidImage);
        }
    } else if event == layout.audio_out {
        cursor.qword()?;
    } else if event == layout.audio_in {
        check_audio_in(layout, cursor)?;
    } else if event == layout.random {
        cursor.dword()?;
        cursor.array()?;
    } else if (layout.clock..=layout.clock_last).contains(&event) {
        cursor.qword()?;
    } else if (layout.checkpoint..=layout.checkpoint_last).contains(&event) {
        // The checkpoint id is encoded in the event code.
    } else {
        return Err(Error::InvalidImage);
    }
    Ok(())
}

fn check_async_event(kind: u8, layout: &ReplayLayout, cursor: &mut ReplayCursor) -> Result<()> {
    match kind {
        // Bottom halves and block requests carry their request id.
        0 | 1 | 5 => cursor.qword().map(|_| ()),
        2 => check_input_event(layout.input, cursor),
        // Input sync carries no payload.
        3 => Ok(()),
        // Character reads need a replay chardev driver and simbox registers
        // none with -nodefaults -display none -nic none.
        4 => Err(Error::InvalidImage),
        // Network packets need an attached filter and simbox uses -nic none,
        // so a valid recording from this machine cannot contain one.
        6 => Err(Error::InvalidImage),
        _ => Err(Error::InvalidImage),
    }
}

fn check_input_event(input: InputLayout, cursor: &mut ReplayCursor) -> Result<()> {
    let kind = cursor.dword()?;
    match input {
        InputLayout::KeyValue {
            kinds,
            buttons,
            qcodes,
        } => {
            if kind >= u32::from(kinds) {
                return Err(Error::InvalidImage);
            }
            match kind {
                0 => match cursor.dword()? {
                    0 => {
                        cursor.qword()?;
                        cursor.flag()?;
                    }
                    1 => {
                        if cursor.dword()? >= u32::from(qcodes) {
                            return Err(Error::InvalidImage);
                        }
                        cursor.flag()?;
                    }
                    _ => return Err(Error::InvalidImage),
                },
                1 => {
                    check_button(buttons, cursor)?;
                    cursor.flag()?;
                }
                2 | 3 => check_axis_value(cursor)?,
                4 => check_multitouch(cursor)?,
                _ => return Err(Error::InvalidImage),
            }
        }
        InputLayout::Qemu { kinds, buttons } => {
            if kind >= u32::from(kinds) {
                return Err(Error::InvalidImage);
            }
            match kind {
                0 => {
                    cursor.dword()?;
                    cursor.flag()?;
                }
                1 => {
                    check_button(buttons, cursor)?;
                    cursor.flag()?;
                }
                2 | 3 => check_axis_value(cursor)?,
                4 => check_multitouch(cursor)?,
                _ => return Err(Error::InvalidImage),
            }
        }
    }
    Ok(())
}

fn check_button(buttons: u8, cursor: &mut ReplayCursor) -> Result<()> {
    if cursor.dword()? >= u32::from(buttons) {
        return Err(Error::InvalidImage);
    }
    Ok(())
}

fn check_axis_value(cursor: &mut ReplayCursor) -> Result<()> {
    if cursor.dword()? >= INPUT_AXES {
        return Err(Error::InvalidImage);
    }
    cursor.qword().map(|_| ())
}

fn check_multitouch(cursor: &mut ReplayCursor) -> Result<()> {
    if cursor.dword()? >= INPUT_MULTITOUCH_TYPES {
        return Err(Error::InvalidImage);
    }
    cursor.qword()?;
    cursor.qword()?;
    if cursor.dword()? >= INPUT_AXES {
        return Err(Error::InvalidImage);
    }
    cursor.qword().map(|_| ())
}

fn check_audio_in(layout: &ReplayLayout, cursor: &mut ReplayCursor) -> Result<()> {
    if !layout.framed_audio_in {
        // Before QEMU 11.0 the audio-in record was framed by runtime ring-buffer
        // state rather than the log. The fixed simbox machine exposes no audio
        // device, so refuse a legacy recording that cannot be fully checked.
        return Err(Error::InvalidImage);
    }
    let samples = cursor.qword()?;
    let bytes = samples.checked_mul(16).ok_or(Error::InvalidImage)?;
    cursor.skip(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArtifactState {
    dev: u64,
    ino: u64,
    nlink: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl ArtifactState {
    fn capture(file: &File) -> Result<Self> {
        let meta = file.metadata()?;
        let state = Self::from_metadata(&meta);
        // Unnamed temporary files have no directory link. They remain stable
        // file descriptors, while a link count above one permits replacement
        // through an alternate pathname during the operation.
        if state.nlink > 1 {
            return Err(Error::InputChanged);
        }
        Ok(state)
    }

    fn from_metadata(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            nlink: meta.nlink(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }

    fn check(&self, file: &File) -> io::Result<()> {
        if Self::from_metadata(&file.metadata()?) != *self {
            return Err(crate::invalid("artifact changed during operation"));
        }
        Ok(())
    }

    fn verify(&self, file: &File) -> Result<()> {
        self.check(file).map_err(|_| Error::InputChanged)
    }
}

// Read exactly the preflighted extent, even if a source grows during the run.
fn chunks(
    mut file: &File,
    size: u64,
    mut check: impl FnMut() -> io::Result<()>,
    mut consume: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut buf = [0; 64 * 1024];
    let mut left = size;
    while left != 0 {
        check()?;
        let n = left.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        check()?;
        consume(&buf[..n])?;
        left -= n as u64;
    }
    check()?;
    if file.metadata()?.len() != size {
        return Err(crate::invalid("artifact size changed during read"));
    }
    Ok(())
}

fn clone_artifact(
    src: &File,
    dir: &File,
    name: &str,
    max: u64,
    mode: CopyMode,
    mut check: impl FnMut() -> io::Result<()>,
) -> Result<(File, CloneMethod, ArtifactState)> {
    let state = ArtifactState::capture(src)?;
    check()?;
    let size = artifact_size(src, max)?;
    state.verify(src)?;
    let transfer = cow::clone_into_with(
        src,
        dir,
        name.as_ref(),
        mode == CopyMode::Auto,
        |src, out, current| {
            state.check(src)?;
            if current != size {
                return Err(crate::invalid("artifact size changed before copy"));
            }
            chunks(
                src,
                size,
                || {
                    state.check(src)?;
                    check()
                },
                |buf| out.write_all(buf),
            )
        },
    );
    // The fallback callback can only return io::Error. Check the source
    // even on failure so a mid-copy change retains its domain error.
    state.verify(src)?;
    let (copy, method) = transfer?;
    check()?;
    if copy.metadata()?.len() != size {
        return Err(Error::InputChanged);
    }
    Ok((copy, method, state))
}

fn digest_file(mut file: &File, max: u64, deadline: Deadline) -> Result<Sha256Digest> {
    deadline.remaining()?;
    let size = artifact_size(file, max)?;
    // A fallback copy leaves its output cursor at EOF, unlike a reflink.
    file.rewind()?;
    let mut hasher = Sha256::new();
    chunks(
        file,
        size,
        || deadline.check(),
        |buf| {
            hasher.update(buf);
            Ok(())
        },
    )?;
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

// Keep the descriptor alive until publication or launch. Checking only its
// metadata would miss a different inode installed under the same name.
struct StagedArtifact {
    name: &'static str,
    file: File,
    state: ArtifactState,
}

impl StagedArtifact {
    fn pin(name: &'static str, file: File) -> Result<Self> {
        let state = ArtifactState::capture(&file)?;
        if state.nlink != 1 {
            return Err(Error::InputChanged);
        }
        Ok(Self { name, file, state })
    }

    fn open(dir: &File, name: &'static str) -> Result<Self> {
        let file = cow::regular(dir, name.as_ref()).map_err(|_| Error::InputChanged)?;
        Self::pin(name, file)
    }

    fn verify_entry(&self, dir: &File) -> Result<()> {
        let named = cow::regular(dir, self.name.as_ref()).map_err(|_| Error::InputChanged)?;
        self.state.verify(&named)
    }

    fn digest(&self, max: u64, deadline: Deadline) -> Result<Sha256Digest> {
        let result = digest_file(&self.file, max, deadline);
        self.state.verify(&self.file)?;
        result
    }

    fn seal(&self, max: u64, deadline: Deadline) -> Result<Sha256Digest> {
        deadline.remaining()?;
        self.file.sync_all()?;
        self.digest(max, deadline)
    }
}

fn verify_entries(dir: &File, artifacts: &[StagedArtifact], deadline: Deadline) -> Result<()> {
    for artifact in artifacts {
        artifact.verify_entry(dir)?;
    }
    deadline.remaining()?;
    Ok(())
}

// Consume the command so the parent closes its copies of the QMP socket
// endpoints immediately after spawning, including on early child exit.
fn spawn_checked(
    mut cmd: Command,
    dir: &File,
    inputs: &[StagedArtifact],
    deadline: Deadline,
) -> Result<Process> {
    verify_entries(dir, inputs, deadline)?;
    Ok(Process(cmd.spawn()?))
}

fn publish_recording(
    stage: &mut Stage,
    name: &OsStr,
    artifacts: &[StagedArtifact],
    deadline: Deadline,
) -> Result<()> {
    stage.publish_checked(name, |dir| verify_entries(dir, artifacts, deadline))
}

pub struct Controller {
    home: File,
    binary: PathBuf,
    timeout: Duration,
    copy_mode: CopyMode,
}

impl Controller {
    /// The home must be owned by the effective user and deny group/other writes.
    /// The tool path is trusted host configuration, separate from bundle data.
    /// Each probe/operation shares one wall-clock budget across child processes.
    pub fn new(home: &Path, binary: &Path, timeout: Duration) -> Result<Self> {
        Self::new_with_copy_mode(home, binary, timeout, CopyMode::from_env())
    }

    pub fn new_with_copy_mode(
        home: &Path,
        binary: &Path,
        timeout: Duration,
        copy_mode: CopyMode,
    ) -> Result<Self> {
        if !home.is_absolute() || home == Path::new("/") {
            return Err(Error::UnsafePath);
        }
        if timeout.is_zero() || timeout > Duration::from_secs(600) {
            return Err(Error::InvalidConfig);
        }
        let home = cow::directory(home, false).map_err(|_| Error::UnsafePath)?;
        private_directory(&home)?;
        Ok(Self {
            home,
            binary: binary.to_owned(),
            timeout,
            copy_mode,
        })
    }

    fn deadline(&self) -> Deadline {
        Deadline(Instant::now() + self.timeout)
    }

    /// Remove abandoned, unpublished staging directories in `home`.
    /// Returns `Error::Io(WouldBlock)` if another controller holds an active stage.
    pub fn recover_staging(&self) -> Result<usize> {
        private_directory(&self.home)?;
        let deadline = self.deadline();
        cow::recover_dir_checked(&self.home, &|| deadline.check()).map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut {
                Error::Timeout
            } else {
                Error::Io(e)
            }
        })
    }

    /// Advertised flags only. Successful startup also requires a live
    /// query-replay response naming the requested mode and log.
    pub fn probe(&self) -> Result<Capabilities> {
        self.probe_until(self.deadline())
    }

    fn probe_until(&self, deadline: Deadline) -> Result<Capabilities> {
        private_directory(&self.home)?;
        executable(&self.binary, Error::MissingQemu)?;
        let accels = capture(&self.binary, &["-accel", "help"], &self.home, deadline)?;
        if !accels.lines().any(|s| s.trim() == "tcg") {
            return Err(Error::NoTcg);
        }
        let help = capture(&self.binary, &["-help"], &self.home, deadline)?;
        if !help.lines().any(|s| {
            s.starts_with("-icount ")
                && s.contains("rr=record|replay")
                && s.contains("rrfile=")
                && s.contains("rrsnapshot=")
        }) {
            return Err(Error::NoIcountReplay);
        }
        let machines = capture(&self.binary, &["-machine", "help"], &self.home, deadline)?;
        if !machines
            .lines()
            .any(|line| line.split_whitespace().next() == Some("pc"))
        {
            return Err(Error::NoPcMachine);
        }
        let version = capture(&self.binary, &["--version"], &self.home, deadline)?;
        let version = version
            .lines()
            .next()
            .filter(|v| v.starts_with("QEMU emulator version ") && v.len() <= 256)
            .ok_or(Error::Protocol)?
            .to_owned();
        Ok(Capabilities {
            version,
            accelerator: Accelerator::Tcg,
            limits: vec![
                Limit::DisklessX86PcOnly,
                Limit::NoNetworkOrPassthrough,
                Limit::ExternalEffectsUncontrolled,
                Limit::UnsampledMemoryAndDevicesUnverified,
            ],
        })
    }

    pub fn record(&self, config: &RecordConfig) -> Result<ReplayConfig> {
        let args = config.argv()?;
        // Avoid starting another VM for a completed bundle. Stage::publish
        // still enforces no replacement if two recorders race this check.
        match cow::kind(&self.home, segment(&config.bundle)?) {
            Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists).into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let deadline = self.deadline();
        let capabilities = self.probe_until(deadline)?;
        let img = self.binary.with_file_name("qemu-img");
        executable(&img, Error::MissingQemuImg)?;
        let source = cow::regular(&self.home, segment(&config.firmware)?)
            .map_err(|_| Error::InvalidImage)?;
        let source_state = ArtifactState::capture(&source)?;
        check_image(&source)?;
        let (_guard, mut stage) = stage(&self.home, deadline)?;
        let dir = &stage.dir;
        let (boot, boot_method, _) =
            clone_artifact(&source, dir, BOOT, MAX_BOOT, self.copy_mode, || {
                deadline.check()
            })?;
        let boot = StagedArtifact::pin(BOOT, boot)?;
        check_image(&boot.file)?;
        let firmware = boot.seal(MAX_BOOT, deadline)?;
        deadline.remaining()?;
        Process(
            staged(&img, dir)?
                .args(["create", "-f", "qcow2", SNAPSHOT, "2M"])
                .spawn()?,
        )
        .wait(deadline)?;
        let initial = StagedArtifact::open(dir, SNAPSHOT)?;
        QcowReader::new(&initial.file, deadline)?.validate(false)?;
        let log = cow::create_file(dir, LOG.as_ref())?;
        initial.verify_entry(dir)?;
        boot.verify_entry(dir)?;
        let checkpoints = self.run(dir, args, config.shift, config.checkpoints, None, deadline)?;
        source_state.verify(&source)?;
        boot.verify_entry(dir)?;
        // QEMU writes both outputs in place. Refresh metadata on the original
        // descriptors so replacements cannot become the new baseline.
        let snapshot = StagedArtifact::pin(SNAPSHOT, initial.file)?;
        snapshot.verify_entry(dir)?;
        let log = StagedArtifact::pin(LOG, log)?;
        log.verify_entry(dir)?;
        if boot.digest(MAX_BOOT, deadline)? != firmware {
            return Err(Error::InputChanged);
        }
        QcowReader::new(&snapshot.file, deadline)?.validate(true)?;
        check_replay_log(&log.file, &capabilities.version, deadline)?;
        let replay = ReplayConfig {
            bundle: config.bundle.clone(),
            capabilities,
            shift: config.shift,
            firmware,
            snapshot: snapshot.seal(MAX_ARTIFACT, deadline)?,
            rrfile: log.seal(MAX_ARTIFACT, deadline)?,
            checkpoints,
            copy_strategy: Some(match boot_method {
                CloneMethod::Reflink => CopyStrategy::Reflink,
                CloneMethod::Copy => CopyStrategy::Copy,
            }),
        };
        replay.validate()?;
        deadline.remaining()?;
        let mut manifest = cow::create_file(dir, "ledger.json".as_ref())?;
        serde_json::to_writer(&mut manifest, &replay).map_err(io::Error::other)?;
        manifest.sync_all()?;
        let ledger = StagedArtifact::pin("ledger.json", manifest)?;
        deadline.remaining()?;
        publish_recording(
            &mut stage,
            segment(&config.bundle)?,
            &[boot, snapshot, log, ledger],
            deadline,
        )?;
        Ok(replay)
    }

    /// Supply the trusted record receipt, including when retrying a divergence.
    /// The copy-on-write stage is discarded even on QMP or process failure.
    pub fn replay(&self, config: &ReplayConfig) -> Result<Outcome> {
        let args = config.argv()?;
        let deadline = self.deadline();
        if self.probe_until(deadline)? != config.capabilities {
            return Err(Error::InputChanged);
        }
        let bundle = cow::subdir(&self.home, segment(&config.bundle)?)?;
        let (_guard, stage) = stage(&self.home, deadline)?;
        let mut artifacts = Vec::with_capacity(3);
        for (name, digest, max) in [
            (BOOT, config.firmware, MAX_BOOT),
            (SNAPSHOT, config.snapshot, MAX_ARTIFACT),
            (LOG, config.rrfile, MAX_ARTIFACT),
        ] {
            let src = cow::regular(&bundle, name.as_ref())?;
            let (copy, _, _) = clone_artifact(&src, &stage.dir, name, max, self.copy_mode, || {
                deadline.check()
            })?;
            let artifact = StagedArtifact::pin(name, copy)?;
            if artifact.digest(max, deadline)? != digest {
                return Err(Error::InputChanged);
            }
            match name {
                BOOT => check_image(&artifact.file)?,
                SNAPSHOT => QcowReader::new(&artifact.file, deadline)?.validate(true)?,
                LOG => check_replay_log(&artifact.file, &config.capabilities.version, deadline)?,
                _ => (),
            }
            artifacts.push(artifact);
        }
        let observed = self.run(
            &stage.dir,
            args,
            config.shift,
            config.checkpoints.len(),
            Some((config, &artifacts)),
            deadline,
        )?;
        config.compare(&observed)
    }

    fn run(
        &self,
        dir: &File,
        args: Vec<String>,
        shift: u8,
        steps: usize,
        replay: Option<(&ReplayConfig, &[StagedArtifact])>,
        deadline: Deadline,
    ) -> Result<Vec<Checkpoint>> {
        use std::os::fd::OwnedFd;
        deadline.remaining()?;
        let (stream, socket) = UnixStream::pair()?;
        let channel = Channel::new(stream, deadline)?;
        let mut cmd = staged(&self.binary, dir)?;
        cmd.args(args)
            .stdin(OwnedFd::from(socket.try_clone()?))
            .stdout(OwnedFd::from(socket));
        let inputs = replay.map_or(&[][..], |(_, inputs)| inputs);
        let process = spawn_checked(cmd, dir, inputs, deadline)?;
        let replay = replay.map(|(plan, _)| plan);
        let mut qmp = Qmp {
            reader: BufReader::new(channel),
            id: 0,
            events: vec![],
            truncated: false,
        };
        let is_disconnect = |error: &Error| {
            matches!(
                error,
                Error::Io(e) if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::WriteZero
                )
            )
        };
        let map_disconnect = |error: Error, truncated: bool| -> Error {
            if (is_disconnect(&error) || (truncated && matches!(error, Error::Protocol)))
                && let Some(failed) = process.reap_failure(deadline)
            {
                failed
            } else {
                error
            }
        };
        let handshake = (|| -> Result<()> {
            if !qmp.frame()?["QMP"].is_object() {
                return Err(Error::Protocol);
            }
            qmp.call("qmp_capabilities", json!({}))?;
            Ok(())
        })();
        if let Err(error) = handshake {
            return Err(map_disconnect(error, qmp.truncated));
        }
        let mode = if replay.is_some() {
            Mode::Replay
        } else {
            Mode::Record
        };
        let mut result = Vec::with_capacity(steps);
        let session = (|| -> Result<()> {
            if qmp.running()? || qmp.count(mode)? != 0 {
                return Err(Error::MissingObservation);
            }
            let mut last = 0;
            for step in 0..steps {
                let expected = replay.and_then(|plan| plan.checkpoints.get(step));
                let target = expected.map_or(last, |c| c.icount);
                let actual = qmp.observe(mode, shift, target)?;
                last = actual.icount;
                let mismatch = expected.is_some_and(|c| c != &actual);
                result.push(actual);
                if mismatch {
                    break;
                }
            }
            Ok(())
        })();
        if let Err(error) = session {
            return Err(map_disconnect(error, qmp.truncated));
        }
        let shutdown = match qmp.call("quit", json!({})) {
            Ok(_) => process.wait(deadline),
            Err(error) => Err(map_disconnect(error, qmp.truncated)),
        };
        if let Err(error) = shutdown {
            if let Some(plan) = replay
                && let Outcome::Diverged(divergence) = plan.compare(&result)?
            {
                return Err(Error::DivergedDuringShutdown {
                    divergence,
                    shutdown: Box::new(error),
                });
            }
            return Err(error);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn stage_replacement_cannot_redirect_child_writes_or_publish() {
        let home = tempfile::tempdir().unwrap();
        let root = File::open(home.path()).unwrap();
        let mut stage = Stage::new(&root).unwrap();
        let mut cmd = staged(Path::new("/bin/sh"), &stage.dir).unwrap();
        cmd.args(["-c", "printf original > disk.qcow2"]);

        let path = fs::read_dir(home.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let original = home.path().join("moved");
        fs::rename(&path, &original).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join(SNAPSHOT), b"replacement").unwrap();
        Process(cmd.spawn().unwrap())
            .wait(Deadline(Instant::now() + Duration::from_secs(5)))
            .unwrap();
        assert_eq!(fs::read(original.join(SNAPSHOT)).unwrap(), b"original");
        assert!(stage.publish("run".as_ref()).is_err());
        drop(stage);
        assert!(!home.path().join("run").exists());
        assert_eq!(fs::read(path.join(SNAPSHOT)).unwrap(), b"replacement");
    }

    #[test]
    fn replacing_verified_firmware_while_sealing_blocks_launch_and_publication() {
        let home = tempfile::tempdir().unwrap();
        let root = File::open(home.path()).unwrap();
        let deadline = Deadline(Instant::now() + Duration::from_secs(5));
        let mut stage = Stage::new(&root).unwrap();
        let dir = &stage.dir;
        let create = |name: &'static str| {
            let mut file = cow::create_file(dir, name.as_ref()).unwrap();
            file.write_all(b"identical bytes").unwrap();
            StagedArtifact::pin(name, file).unwrap()
        };
        let boot = create(BOOT);
        let disk = create(SNAPSHOT);
        let log = create(LOG);
        boot.seal(MAX_BOOT, deadline).unwrap();
        boot.verify_entry(dir).unwrap();
        disk.seal(MAX_ARTIFACT, deadline).unwrap();
        // Replace the already verified name between the two later seals.
        create("replacement");
        rustix::fs::renameat(dir, "replacement", dir, BOOT).unwrap();
        log.seal(MAX_ARTIFACT, deadline).unwrap();
        let inputs = [boot, disk, log];
        let mut cmd = staged(Path::new("/bin/sh"), dir).unwrap();
        cmd.args(["-c", "touch launched"]);
        assert!(matches!(
            spawn_checked(cmd, dir, &inputs, deadline),
            Err(Error::InputChanged)
        ));
        assert!(cow::kind(dir, "launched".as_ref()).is_err());
        assert!(matches!(
            publish_recording(&mut stage, "run".as_ref(), &inputs, deadline),
            Err(Error::InputChanged)
        ));
        drop(stage);
        assert!(!home.path().join("run").exists());
        assert!(cow::names(&root).unwrap().is_empty());
    }

    #[test]
    fn refcount_table_cannot_exceed_eight_mib_even_when_it_fits() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(1024 + (8 << 20) + 512).unwrap();
        file.write_all_at(b"QFI\xfb", 0).unwrap();
        for (offset, value) in [(4, 2u32), (20, 9), (36, 1), (56, 16384)] {
            file.write_all_at(&value.to_be_bytes(), offset).unwrap();
        }
        for (offset, value) in [(24, 512u64), (40, 512), (48, 1024)] {
            file.write_all_at(&value.to_be_bytes(), offset).unwrap();
        }
        let deadline = Deadline(Instant::now() + Duration::from_secs(5));
        let reader = QcowReader::new(&file, deadline).unwrap();
        reader.validate(false).unwrap();
        file.write_all_at(&16385u32.to_be_bytes(), 56).unwrap();
        assert!(matches!(reader.validate(false), Err(Error::InvalidImage)));
    }

    #[test]
    fn snapshot_table_limit_counts_all_records_and_padding() {
        let mut file = tempfile::tempfile().unwrap();
        let layout = QcowLayout {
            cluster: 512,
            disk: 512,
            l2_entry_size: 8,
        };
        // Each valid record uses 2041 bytes rounded up to 2048. The first
        // 32768 records exactly fill 64 MiB. One more still fits the file.
        let mut record = [0; 2048];
        record[..8].copy_from_slice(&512u64.to_be_bytes());
        record[8..12].copy_from_slice(&1u32.to_be_bytes());
        record[12..14].copy_from_slice(&1000u16.to_be_bytes());
        record[14..16].copy_from_slice(&1001u16.to_be_bytes());
        record[40..2041].fill(b'a');
        file.write_all(&[0; 1024]).unwrap();
        for _ in 0..=32768 {
            file.write_all(&record).unwrap();
        }
        let deadline = Deadline(Instant::now() + Duration::from_secs(30));
        let reader = QcowReader::new(&file, deadline).unwrap();
        reader.snapshots(1024, 32768, layout, false).unwrap();
        assert!(matches!(
            reader.snapshots(1024, 32769, layout, false),
            Err(Error::InvalidImage)
        ));
    }

    #[test]
    fn replay_log_distinguishes_stable_and_prerelease_formats() {
        let file = tempfile::tempfile().unwrap();
        let deadline = Deadline(Instant::now() + Duration::from_secs(5));
        file.write_all_at(&[0x27], 12).unwrap();
        for (release, accepts_old, accepts_new) in [
            ("11.0.49", true, false),
            ("11.0.50", true, true),
            ("11.0.90", true, true), // 11.1.0-rc0
            ("11.1.0-rc0", true, true),
            ("11.1.0 (v11.1.0-rc1)", true, true),
            ("11.1.0 (prerelease)", true, true),
            ("11.1.3 (distribution build)", false, true),
            ("11.2.0", false, true),
        ] {
            let qemu = format!("QEMU emulator version {release}");
            for (version, accepted) in [
                (0x00e0_200du32, accepts_old),
                (0x00e0_200e, accepts_new),
                (0x00e0_200f, false),
            ] {
                file.write_all_at(&version.to_be_bytes(), 0).unwrap();
                let result = check_replay_log(&file, &qemu, deadline);
                if accepted {
                    result.unwrap();
                } else {
                    assert!(
                        matches!(result, Err(Error::InvalidImage)),
                        "{qemu} {version:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn replay_log_checks_version_specific_end_byte_deadline_and_size() {
        let file = tempfile::tempfile().unwrap();
        let deadline = Deadline(Instant::now() + Duration::from_secs(5));
        for (release, version, end) in [
            ("5.2.0", 0x00e0_200au32, 0x20),
            ("6.2.0", 0x00e0_200a, 0x20),
            ("7.0.0", 0x00e0_200a, 0x20),
            ("7.1.0", 0x00e0_200c, 0x26),
            ("7.2.0", 0x00e0_200c, 0x27),
            ("8.1.0", 0x00e0_200c, 0x27),
            ("9.0.0", 0x00e0_200c, 0x27),
            ("10.2.0 (distribution build)", 0x00e0_200c, 0x27),
            ("11.0.0", 0x00e0_200d, 0x27),
            ("11.1.3", 0x00e0_200e, 0x27),
        ] {
            let qemu = format!("QEMU emulator version {release}");
            file.write_all_at(&version.to_be_bytes(), 0).unwrap();
            file.write_all_at(&[end], 12).unwrap();
            check_replay_log(&file, &qemu, deadline).unwrap();
            check_replay_log(&file, "QEMU emulator version fixture", deadline).unwrap();
            let incompatible = if version == 0x00e0_200e {
                "QEMU emulator version 11.0.0"
            } else {
                "QEMU emulator version 11.1.3"
            };
            assert!(matches!(
                check_replay_log(&file, incompatible, deadline),
                Err(Error::InvalidImage)
            ));
            file.write_all_at(&[end ^ 1], 12).unwrap();
            assert!(matches!(
                check_replay_log(&file, &qemu, deadline),
                Err(Error::InvalidImage)
            ));
        }
        let qemu = "QEMU emulator version 11.1.3";
        file.write_all_at(&[0x27], 12).unwrap();
        assert!(matches!(
            check_replay_log(&file, qemu, Deadline(Instant::now())),
            Err(Error::Timeout)
        ));
        file.write_all_at(&[0x27], MAX_ARTIFACT).unwrap();
        assert!(matches!(
            check_replay_log(&file, qemu, deadline),
            Err(Error::InvalidImage)
        ));
    }

    fn push_dword(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn push_qword(bytes: &mut Vec<u8>, value: u64) {
        bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn push_async(body: &mut Vec<u8>, layout: &ReplayLayout, kind: u8, payload: &[u8]) {
        if layout.legacy_async {
            body.extend_from_slice(&[3, 7, kind]);
        } else {
            body.push(3 + kind);
        }
        body.extend_from_slice(payload);
    }

    fn push_input_key(payload: &mut Vec<u8>, layout: &ReplayLayout) {
        push_dword(payload, 0);
        match layout.input {
            InputLayout::KeyValue { .. } => {
                push_dword(payload, 0);
                push_qword(payload, 30);
            }
            InputLayout::Qemu { .. } => push_dword(payload, 30),
        }
        payload.push(1);
    }

    fn replay_log_file(version: u32, body: &[u8], end: u8) -> File {
        let file = tempfile::tempfile().unwrap();
        let mut log = Vec::from(version.to_be_bytes());
        log.extend_from_slice(&[0; 8]);
        log.extend_from_slice(body);
        log.push(end);
        file.write_all_at(&log, 0).unwrap();
        file
    }

    fn layout_for(release: &str) -> ReplayLayout {
        let qemu = format!("QEMU emulator version {release}");
        let format = replay_format(&qemu).unwrap_or((0x00e0_200c, 0x27));
        replay_layout(format, &qemu).unwrap()
    }

    fn valid_log_body(layout: &ReplayLayout) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(0);
        push_dword(&mut body, 12);
        body.push(1);
        body.push(2);
        body.push(layout.checkpoint + 7);
        body.push(layout.clock + 1);
        push_qword(&mut body, 34);
        body.push(layout.char_write);
        push_dword(&mut body, 3);
        push_dword(&mut body, 4);
        body.push(layout.char_read_all);
        push_dword(&mut body, 2);
        body.extend_from_slice(&[0xaa, 0xbb]);
        body.push(layout.char_read_all_error);
        push_dword(&mut body, (-5i32) as u32);
        body.push(layout.audio_out);
        push_qword(&mut body, 6);
        body.push(layout.random);
        push_dword(&mut body, 1);
        push_dword(&mut body, 1);
        body.push(0x11);
        let mut payload = Vec::new();
        push_input_key(&mut payload, layout);
        push_async(&mut body, layout, 2, &payload);
        push_async(&mut body, layout, 3, &[]);
        push_async(&mut body, layout, 0, &7u64.to_be_bytes());
        push_async(&mut body, layout, 1, &8u64.to_be_bytes());
        push_async(&mut body, layout, 5, &9u64.to_be_bytes());
        let kinds = match layout.input {
            InputLayout::KeyValue { kinds, .. } | InputLayout::Qemu { kinds, .. } => kinds,
        };
        if kinds >= 5 {
            let mut payload = Vec::new();
            push_dword(&mut payload, 4);
            push_dword(&mut payload, 0);
            push_qword(&mut payload, 2);
            push_qword(&mut payload, 3);
            push_dword(&mut payload, 1);
            push_qword(&mut payload, 4);
            push_async(&mut body, layout, 2, &payload);
        }
        if layout.framed_audio_in {
            body.push(layout.audio_in);
            push_qword(&mut body, 2);
            body.extend_from_slice(&[0; 32]);
        }
        body.push(layout.shutdown + 1);
        body
    }

    #[test]
    fn replay_log_uses_release_specific_input_tables() {
        let deadline = Deadline(Instant::now() + Duration::from_secs(5));
        let valid = |release: &str, body: &[u8]| {
            let qemu = format!("QEMU emulator version {release}");
            let (version, end) = replay_format(&qemu).unwrap_or((0x00e0_200c, 0x27));
            let file = replay_log_file(version, body, end);
            assert!(check_replay_log(&file, &qemu, deadline).is_ok(), "{qemu}");
        };
        let invalid = |release: &str, body: &[u8]| {
            let qemu = format!("QEMU emulator version {release}");
            let (version, end) = replay_format(&qemu).unwrap_or((0x00e0_200c, 0x27));
            let file = replay_log_file(version, body, end);
            assert!(matches!(
                check_replay_log(&file, &qemu, deadline),
                Err(Error::InvalidImage)
            ));
        };
        let input = |release: &str, kind: u8, payload: &[u8]| {
            let layout = layout_for(release);
            let mut body = if layout.legacy_async {
                vec![3, 7, kind]
            } else {
                vec![3 + kind]
            };
            body.extend_from_slice(payload);
            body
        };
        let key = |release: &str, value_kind: u32, value: u32| {
            let mut payload = Vec::new();
            push_dword(&mut payload, 0);
            push_dword(&mut payload, value_kind);
            push_dword(&mut payload, value);
            payload.push(1);
            input(release, 2, &payload)
        };
        let button = |release: &str, value: u32| {
            let mut payload = Vec::new();
            push_dword(&mut payload, 1);
            push_dword(&mut payload, value);
            payload.push(1);
            input(release, 2, &payload)
        };
        let multitouch = |release: &str| {
            let mut payload = Vec::new();
            push_dword(&mut payload, 4);
            push_dword(&mut payload, 0);
            push_qword(&mut payload, 2);
            push_qword(&mut payload, 3);
            push_dword(&mut payload, 1);
            push_qword(&mut payload, 4);
            input(release, 2, &payload)
        };
        valid("5.2.0", &key("5.2.0", 1, 147));
        invalid("5.2.0", &key("5.2.0", 1, 148));
        valid("6.1.0", &key("6.1.0", 1, 149));
        invalid("6.1.0", &key("6.1.0", 1, 150));
        valid("7.0.0", &button("7.0.0", 8));
        invalid("7.0.0", &button("7.0.0", 9));
        valid("8.0.0", &key("8.0.0", 1, 161));
        invalid("8.0.0", &key("8.0.0", 1, 162));
        invalid("8.0.0", &multitouch("8.0.0"));
        valid("8.0.90", &multitouch("8.0.90"));
        valid("8.1.0", &button("8.1.0", 9));
        invalid("8.1.0", &button("8.1.0", 10));
        valid("8.1.0", &multitouch("8.1.0"));
    }

    #[test]
    fn replay_log_decodes_every_record_for_each_layout() {
        let deadline = Deadline(Instant::now() + Duration::from_secs(5));
        for release in [
            "5.2.0", "6.0.0", "6.1.0", "7.0.0", "7.1.0", "7.2.0", "8.0.0", "8.1.0", "11.0.0",
            "11.1.3",
        ] {
            let qemu = format!("QEMU emulator version {release}");
            let layout = layout_for(release);
            let format = replay_format(&qemu).unwrap();
            let body = valid_log_body(&layout);
            let file = replay_log_file(format.0, &body, layout.end);
            check_replay_log(&file, &qemu, deadline).unwrap();
            let file = replay_log_file(format.0, &body, layout.end);
            file.write_all_at(&[0], body.len() as u64 + 13).unwrap();
            assert!(matches!(
                check_replay_log(&file, &qemu, deadline),
                Err(Error::InvalidImage)
            ));
        }
    }

    #[test]
    fn replay_log_rejects_malformed_records() {
        let deadline = Deadline(Instant::now() + Duration::from_secs(5));
        let qemu = "QEMU emulator version 11.1.3";
        let (version, end) = replay_format(qemu).unwrap();
        let layout = replay_layout((version, end), qemu).unwrap();
        let invalid = |body: &[u8], qemu: &str, version: u32, end: u8| {
            let file = replay_log_file(version, body, end);
            assert!(matches!(
                check_replay_log(&file, qemu, deadline),
                Err(Error::InvalidImage)
            ));
        };
        invalid(&[0x28], qemu, version, end);
        let mut zero = vec![0];
        push_dword(&mut zero, 0);
        invalid(&zero, qemu, version, end);
        let mut huge = vec![0];
        push_dword(&mut huge, 0x8000_0000);
        invalid(&huge, qemu, version, end);
        invalid(&[0, 0, 0, 0], qemu, version, end);
        let mut input = vec![5];
        push_dword(&mut input, 5);
        invalid(&input, qemu, version, end);
        let mut down = vec![5];
        push_dword(&mut down, 0);
        push_dword(&mut down, 30);
        down.push(2);
        invalid(&down, qemu, version, end);
        let mut array = vec![layout.char_read_all];
        push_dword(&mut array, 1000);
        array.push(0);
        invalid(&array, qemu, version, end);
        let mut audio = vec![layout.audio_in];
        push_qword(&mut audio, 2);
        audio.extend_from_slice(&[0; 16]);
        invalid(&audio, qemu, version, end);
        invalid(&[layout.end], qemu, version, end);
        invalid(&[layout.shutdown_last], qemu, version, end);
        let mut char_error = vec![layout.char_read_all_error];
        push_dword(&mut char_error, 5);
        invalid(&char_error, qemu, version, end);
        let mut char_zero = vec![layout.char_read_all_error];
        push_dword(&mut char_zero, 0);
        invalid(&char_zero, qemu, version, end);
        let mut net = vec![3 + 6];
        net.push(1);
        push_dword(&mut net, 0);
        push_dword(&mut net, 1);
        net.push(0x55);
        invalid(&net, qemu, version, end);
        let mut char_read = vec![3 + 4];
        char_read.push(2);
        push_dword(&mut char_read, 1);
        char_read.push(0x33);
        invalid(&char_read, qemu, version, end);

        let legacy_qemu = "QEMU emulator version 5.2.0";
        let (legacy_version, legacy_end) = replay_format(legacy_qemu).unwrap();
        let legacy = layout_for("5.2.0");
        invalid(&[legacy.audio_in], legacy_qemu, legacy_version, legacy_end);
        invalid(&[3, 9, 3], legacy_qemu, legacy_version, legacy_end);
        let old_qemu = "QEMU emulator version 7.2.0";
        let (old_version, old_end) = replay_format(old_qemu).unwrap();
        let mut keyvalue = vec![3 + 2];
        push_dword(&mut keyvalue, 0);
        push_dword(&mut keyvalue, 2);
        invalid(&keyvalue, old_qemu, old_version, old_end);
        let mut multitouch = vec![3 + 2];
        push_dword(&mut multitouch, 4);
        invalid(
            &multitouch,
            "QEMU emulator version 7.1.0",
            0x00e0_200c,
            0x26,
        );
        invalid(&multitouch, old_qemu, old_version, old_end);
        let mut qcode = vec![3 + 2];
        push_dword(&mut qcode, 0);
        push_dword(&mut qcode, 1);
        push_dword(&mut qcode, 150);
        qcode.push(1);
        invalid(&qcode, old_qemu, old_version, old_end);
        let new_qemu = "QEMU emulator version 8.1.0";
        let (new_version, new_end) = replay_format(new_qemu).unwrap();
        let mut button = vec![3 + 2];
        push_dword(&mut button, 1);
        push_dword(&mut button, 10);
        button.push(1);
        invalid(&button, new_qemu, new_version, new_end);
        let mut axis = vec![3 + 2];
        push_dword(&mut axis, 2);
        push_dword(&mut axis, 2);
        push_qword(&mut axis, 0);
        invalid(&axis, new_qemu, new_version, new_end);
        let mut touch_type = vec![3 + 2];
        push_dword(&mut touch_type, 4);
        push_dword(&mut touch_type, 5);
        invalid(&touch_type, new_qemu, new_version, new_end);
    }

    #[test]
    fn snapshot_validation_checks_deadline_and_size_before_parsing() {
        let home = tempfile::tempdir().unwrap();
        let dir = File::open(home.path()).unwrap();
        let file = cow::create_file(&dir, SNAPSHOT.as_ref()).unwrap();
        let expired = Deadline(Instant::now());
        file.set_len(MAX_ARTIFACT).unwrap();
        let reader = QcowReader::new(&file, expired).unwrap();
        assert!(matches!(
            reader.snapshots(
                512,
                MAX_SNAPSHOTS,
                QcowLayout {
                    cluster: 512,
                    disk: 512,
                    l2_entry_size: 8
                },
                true
            ),
            Err(Error::Timeout)
        ));
        file.set_len(MAX_ARTIFACT + 1).unwrap();
        assert!(matches!(
            QcowReader::new(&file, Deadline(Instant::now() + Duration::from_secs(5))),
            Err(Error::InvalidImage)
        ));
    }

    #[test]
    fn fallback_copy_reports_source_changes_between_chunks() {
        let home = tempfile::tempdir().unwrap();
        let dir = File::open(home.path()).unwrap();
        let src = tempfile::tempfile().unwrap();
        src.set_len(3 * 65536).unwrap();
        let output = home.path().join(LOG);
        let result = clone_artifact(&src, &dir, LOG, MAX_ARTIFACT, CopyMode::ForceCopy, || {
            if output.try_exists()? && output.metadata()?.len() != 0 {
                src.set_len(4 * 65536)?;
            }
            Ok(())
        });
        assert!(matches!(result, Err(Error::InputChanged)));
        assert_eq!(output.metadata().unwrap().len(), 65536);
    }

    #[test]
    fn fallback_copy_times_out_between_chunks() {
        let home = tempfile::tempdir().unwrap();
        let dir = File::open(home.path()).unwrap();
        let src = tempfile::tempfile().unwrap();
        src.set_len(3 * 65536).unwrap();
        let output = home.path().join(LOG);
        let expired = Deadline(Instant::now());
        // Expire exactly when the first chunk is on disk, independent of host speed.
        let result = clone_artifact(&src, &dir, LOG, MAX_ARTIFACT, CopyMode::ForceCopy, || {
            if output.try_exists()? && output.metadata()?.len() != 0 {
                expired.check()?;
            }
            Ok(())
        });
        assert!(matches!(result, Err(Error::Timeout)));
        assert_eq!(output.metadata().unwrap().len(), 65536);
        (&src).rewind().unwrap();
        let (copy, _, _) = clone_artifact(
            &src,
            &dir,
            SNAPSHOT,
            MAX_ARTIFACT,
            CopyMode::ForceCopy,
            || Ok(()),
        )
        .unwrap();
        assert_eq!(copy.metadata().unwrap().len(), 3 * 65536);
    }
}

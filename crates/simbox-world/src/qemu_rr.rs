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
}

impl Qmp {
    fn frame(&mut self) -> Result<Value> {
        let mut line = Vec::new();
        self.reader
            .by_ref()
            .take(MAX_FRAME as u64)
            .read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\n") {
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
    // SAFETY: Only fchdir and setrlimit run between fork and exec. Both are
    // direct OS calls on Linux and Darwin. The captured CLOEXEC descriptor
    // is owned by the command, above stdio, and no allocation or lock is used.
    unsafe {
        cmd.pre_exec(move || {
            process::fchdir(&cwd)?;
            process::setrlimit(Resource::Fsize, limit)?;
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

fn staged_artifact(dir: &File, name: &str) -> Result<File> {
    let file = cow::regular(dir, name.as_ref()).map_err(|_| Error::InputChanged)?;
    if file.metadata()?.nlink() != 1 {
        return Err(Error::InputChanged);
    }
    Ok(file)
}

fn snapshot_file(dir: &File, require_init: bool, deadline: Deadline) -> Result<File> {
    deadline.remaining()?;
    let file = staged_artifact(dir, SNAPSHOT)?;
    QcowReader::new(&file, deadline)?.validate(require_init)?;
    Ok(file)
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

    fn check_l1(&self, offset: u64, entries: u64, cluster: u64, disk: u64, vm: u64) -> Result<()> {
        // Each standard L2 table maps cluster / 8 clusters. VM state starts
        // at the next L1 entry beyond the virtual disk, and QEMU can grow
        // either table geometrically when saving it.
        let coverage = cluster * (cluster / 8);
        if vm > MAX_ARTIFACT
            || entries < disk.div_ceil(coverage) + vm.div_ceil(coverage)
            || entries > MAX_L1_ENTRIES
            || !aligned_range(offset, entries * 8, cluster, self.len)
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
        if version == 3 {
            let length = be_u32(&header, 100)? as usize;
            if header[72..96] != [0; 24]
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
        self.check_l1(
            be_u64(&header, 40)?,
            be_u32(&header, 36)? as u64,
            cluster,
            virtual_size,
            0,
        )?;
        let refcount_clusters = be_u32(&header, 56)? as u64;
        if !(1..=1 << 20).contains(&refcount_clusters)
            || !aligned_range(
                be_u64(&header, 48)?,
                refcount_clusters * cluster,
                cluster,
                self.len,
            )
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
        self.snapshots(offset, count, cluster, virtual_size, require_init)
    }

    fn snapshots(
        &self,
        mut position: u64,
        count: u32,
        cluster: u64,
        disk: u64,
        require_init: bool,
    ) -> Result<()> {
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
            let mut data = vec![0; extra + id_len + name_len];
            self.read(position + 40, &mut data)?;
            position = (position + 40 + data.len() as u64).next_multiple_of(8);

            // QCowSnapshotExtraData holds large VM size, disk size and
            // instruction count, in that order. The first overrides the u32.
            let vm = if extra >= 8 {
                be_u64(&data, 0)?
            } else {
                be_u32(&record, 32)? as u64
            };
            if extra >= 16 && be_u64(&data, 8)? != disk {
                return Err(Error::InvalidImage);
            }
            self.check_l1(
                be_u64(&record, 0)?,
                be_u32(&record, 8)? as u64,
                cluster,
                disk,
                vm,
            )?;
            let id = &data[extra..extra + id_len];
            let name = &data[extra + id_len..];
            if id.contains(&0) || name.contains(&0) || (id == b"init" && name != id) {
                return Err(Error::InvalidImage);
            }
            if name == b"init" {
                if found_init || vm == 0 {
                    return Err(Error::InvalidImage);
                }
                found_init = true;
            }
        }
        if require_init && !found_init {
            return Err(Error::InvalidImage);
        }
        Ok(())
    }
}

fn stage(home: &File) -> Result<Stage> {
    private_directory(home)?;
    let space = rustix::fs::fstatvfs(home).map_err(io::Error::from)?;
    // Check headroom for both the snapshot and the log, plus boot and ledger.
    if space.f_bavail.saturating_mul(space.f_frsize) < 2 * MAX_ARTIFACT + MAX_BOOT + (1 << 20) {
        return Err(io::Error::from(io::ErrorKind::StorageFull).into());
    }
    Ok(Stage::new(home)?)
}

fn artifact_size(file: &File, max: u64) -> Result<u64> {
    let size = file.metadata()?.len();
    if !(1..=max).contains(&size) {
        return Err(Error::InvalidImage);
    }
    Ok(size)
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

fn seal(file: &File, max: u64, deadline: Deadline) -> Result<Sha256Digest> {
    deadline.remaining()?;
    file.sync_all()?;
    digest_file(file, max, deadline)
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
        let mut stage = stage(&self.home)?;
        let dir = &stage.dir;
        let (boot, boot_method, _) =
            clone_artifact(&source, dir, BOOT, MAX_BOOT, self.copy_mode, || {
                deadline.check()
            })?;
        check_image(&boot)?;
        let boot_state = ArtifactState::capture(&boot)?;
        let firmware = seal(&boot, MAX_BOOT, deadline)?;
        deadline.remaining()?;
        Process(
            staged(&img, dir)?
                .args(["create", "-f", "qcow2", SNAPSHOT, "2M"])
                .spawn()?,
        )
        .wait(deadline)?;
        snapshot_file(dir, false, deadline)?;
        let checkpoints = self.run(dir, args, config.shift, config.checkpoints, None, deadline)?;
        source_state.verify(&source)?;
        let named_boot = staged_artifact(dir, BOOT)?;
        boot_state.verify(&named_boot)?;
        if digest_file(&named_boot, MAX_BOOT, deadline)? != firmware {
            return Err(Error::InputChanged);
        }
        let snapshot = snapshot_file(dir, true, deadline)?;
        let log = staged_artifact(dir, LOG)?;
        let replay = ReplayConfig {
            bundle: config.bundle.clone(),
            capabilities,
            shift: config.shift,
            firmware,
            snapshot: seal(&snapshot, MAX_ARTIFACT, deadline)?,
            rrfile: seal(&log, MAX_ARTIFACT, deadline)?,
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
        deadline.remaining()?;
        stage.publish(segment(&config.bundle)?)?;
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
        let stage = stage(&self.home)?;
        for (name, digest, max) in [
            (BOOT, config.firmware, MAX_BOOT),
            (SNAPSHOT, config.snapshot, MAX_ARTIFACT),
            (LOG, config.rrfile, MAX_ARTIFACT),
        ] {
            let src = cow::regular(&bundle, name.as_ref())?;
            let (copy, _, _) = clone_artifact(&src, &stage.dir, name, max, self.copy_mode, || {
                deadline.check()
            })?;
            if digest_file(&copy, max, deadline)? != digest {
                return Err(Error::InputChanged);
            }
        }
        check_image(&cow::regular(&stage.dir, BOOT.as_ref())?)?;
        snapshot_file(&stage.dir, true, deadline)?;
        let observed = self.run(
            &stage.dir,
            args,
            config.shift,
            config.checkpoints.len(),
            Some(config),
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
        replay: Option<&ReplayConfig>,
        deadline: Deadline,
    ) -> Result<Vec<Checkpoint>> {
        use std::os::fd::OwnedFd;
        deadline.remaining()?;
        let (stream, socket) = UnixStream::pair()?;
        let channel = Channel::new(stream, deadline)?;
        let process = Process(
            staged(&self.binary, dir)?
                .args(args)
                .stdin(OwnedFd::from(socket.try_clone()?))
                .stdout(OwnedFd::from(socket))
                .spawn()?,
        );
        let mut qmp = Qmp {
            reader: BufReader::new(channel),
            id: 0,
            events: vec![],
        };
        if !qmp.frame()?["QMP"].is_object() {
            return Err(Error::Protocol);
        }
        qmp.call("qmp_capabilities", json!({}))?;
        let mode = if replay.is_some() {
            Mode::Replay
        } else {
            Mode::Record
        };
        if qmp.running()? || qmp.count(mode)? != 0 {
            return Err(Error::MissingObservation);
        }
        let mut result = Vec::with_capacity(steps);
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
        let shutdown = qmp
            .call("quit", json!({}))
            .and_then(|_| process.wait(deadline));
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
    fn snapshot_validation_checks_deadline_and_size_before_parsing() {
        let home = tempfile::tempdir().unwrap();
        let dir = File::open(home.path()).unwrap();
        let file = cow::create_file(&dir, SNAPSHOT.as_ref()).unwrap();
        let expired = Deadline(Instant::now());
        file.set_len(MAX_ARTIFACT).unwrap();
        let reader = QcowReader::new(&file, expired).unwrap();
        assert!(matches!(
            reader.snapshots(512, MAX_SNAPSHOTS, 512, 512, true),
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

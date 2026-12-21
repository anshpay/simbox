//! A persistent store for snapshots and a per-client HTTP proxy with logical time.
//! No runtime or filesystem effects until a world operation is requested.
pub mod drivers;

use crate::{
    Error, Result, invalid, runner,
    world::{home, outside_world},
};
use serde::Serialize;
use simbox_world::{
    CopyStats, CopyStrategy, Event, Fault, FaultProxy, Fired, TimelineEvent, VirtualClock,
    WorldStore,
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::runtime::{Builder, Runtime};

fn store_path() -> Result<PathBuf> {
    let home = home().ok_or_else(|| invalid("set SIMBOX_HOME to store worlds"))?;
    Ok(home.join("worlds"))
}

fn open_store(root: &Path) -> Result<WorldStore> {
    WorldStore::open(root).map_err(|e| Error::World("open world store", e))
}

pub fn recover_staging() -> Result<usize> {
    open_store(&store_path()?)?
        .recover_staging()
        .map_err(|e| Error::World("recover abandoned stages", e))
}

// Only interpret a snapshot path as a store reference when it names the
// actual sealed object. Never silently substitute a same-named directory.
fn snapshot_id(path: &Path) -> Result<Option<String>> {
    let is_digest = |s: &str| s.parse::<drivers::Sha256Digest>().is_ok();
    if let Some(id) = path.to_str().filter(|s| is_digest(s)) {
        return Ok(Some(id.to_owned()));
    }
    let dir = if path.ends_with("data") {
        path.parent().unwrap_or(path)
    } else {
        path
    };
    let Some(filename) = dir.file_name().and_then(|n| n.to_str()) else {
        return Ok(None);
    };
    let Some(id) = filename.strip_suffix(".simworld").filter(|s| is_digest(s)) else {
        return Ok(None);
    };
    // A bare store filename is also a convenient shorthand. An existing
    // path must still identify this store's object.
    if dir.parent() == Some(Path::new("")) {
        // A trailing slash or /. would force even lstat to follow a symlink.
        match Path::new(filename).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Some(id.to_owned())),
            Err(e) => return Err(Error::World("inspect local snapshot reference", e)),
            Ok(_) => {}
        }
    }
    let expected = snapshot_data(id)?;
    let selected = if dir == path {
        path.join("data")
    } else {
        path.to_owned()
    };
    let selected = selected
        .canonicalize()
        .map_err(|e| Error::World("resolve local snapshot reference", e))?;
    if selected != expected.canonicalize()? {
        return Err(invalid("snapshot path is outside the active world store"));
    }
    Ok(Some(id.to_owned()))
}

fn snapshot_data(id: &str) -> Result<PathBuf> {
    Ok(store_path()?
        .join("snapshots")
        .join(format!("{id}.simworld"))
        .join("data"))
}

pub fn resolve_world(path: &Path) -> Result<PathBuf> {
    let Some(id) = snapshot_id(path)? else {
        return Ok(path.to_owned());
    };
    open_store(&store_path()?)?
        .inspect(&id)
        .map_err(|e| Error::World("validate snapshot digest in SIMBOX_HOME", e))?;
    snapshot_data(&id)
}

#[derive(Serialize)]
pub struct Snapshot {
    pub digest: String,
    pub epoch_ms: i64,
    pub entries: usize,
    pub copy_stats: CopyStats,
    pub copy_strategy: Option<CopyStrategy>,
}

pub fn snap(world: &Path, epoch_ms: i64) -> Result<Snapshot> {
    let root = store_path()?;
    let input = world
        .canonicalize()
        .map_err(|e| Error::World("resolve snapshot source", e))?;
    outside_world(&input, &root)?;
    if !input.is_dir() {
        return Err(invalid("select a directory outside the snapshot store"));
    }
    let (snapshot, copy_stats) = open_store(&root)?
        .snap_with_metadata_and_stats(world, epoch_ms, Default::default())
        .map_err(|e| Error::World("capture snapshot", e))?;
    Ok(Snapshot {
        digest: snapshot.digest,
        epoch_ms,
        entries: snapshot.manifest.entries.len(),
        copy_stats,
        copy_strategy: copy_stats.strategy(),
    })
}

#[derive(Serialize)]
pub struct Fork {
    pub path: PathBuf,
    pub parent_digest: String,
    pub copy_stats: CopyStats,
    pub copy_strategy: Option<CopyStrategy>,
    pub epoch_ms: i64,
}

pub fn fork(digest: &str, label: &str) -> Result<Fork> {
    let digest = snapshot_id(Path::new(digest))?
        .ok_or_else(|| invalid("expected snapshot digest or sealed .simworld path"))?;
    let handle = open_store(&store_path()?)?
        .fork_world(&digest, label)
        .map_err(|e| Error::World("fork snapshot", e))?;
    Ok(Fork {
        path: handle.path().into(),
        parent_digest: handle.parent_digest,
        copy_stats: handle.copy_stats,
        copy_strategy: handle.copy_stats.strategy(),
        epoch_ms: handle.epoch_ms,
    })
}

pub struct Rule {
    pub upstream: SocketAddr,
    pub path_prefix: String,
    pub method: String,
    pub count: u32,
    pub seed: u64,
    pub epoch_ms: i64,
}

#[derive(Serialize)]
pub struct Endpoint {
    pub proxy: SocketAddr,
    pub epoch_ms: i64,
    pub seed: u64,
    pub replay: bool,
}

pub struct Session {
    runtime: Runtime,
    clock: VirtualClock,
    proxy: Option<FaultProxy>,
    seed: u64,
    replay: bool,
}

impl Session {
    pub fn arm(rule: Rule) -> Result<Self> {
        let clock = VirtualClock::new(rule.epoch_ms);
        clock.freeze();
        // Stdio and trusted child processes are synchronous. A worker keeps
        // servicing requests while the client is blocked waiting for a reply.
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let proxy = runtime.block_on(FaultProxy::http(rule.upstream, rule.seed, clock.clone()))?;
        let control = proxy.control();
        control.start_recording()?;
        control.arm(Fault::DropAfterCommit {
            method: rule.method,
            path_prefix: rule.path_prefix,
            count: rule.count,
        })?;
        Ok(Self {
            runtime,
            clock,
            proxy: Some(proxy),
            seed: rule.seed,
            replay: false,
        })
    }

    fn active(&self) -> Result<&FaultProxy> {
        self.proxy
            .as_ref()
            .ok_or_else(|| invalid("no active proxy"))
    }

    pub fn endpoint(&self) -> Result<Endpoint> {
        Ok(Endpoint {
            proxy: self.active()?.local_addr(),
            epoch_ms: self.clock.now(),
            seed: self.seed,
            replay: self.replay,
        })
    }

    pub fn advance(&self, millis: u64, expected_ms: i64) -> Result<i64> {
        if self.clock.now() != expected_ms {
            return Err(invalid("stale clock value"));
        }
        if i128::from(expected_ms) + i128::from(millis) > i128::from(i64::MAX) {
            return Err(invalid("clock overflow"));
        }
        Ok(self.clock.advance(Duration::from_millis(millis)))
    }

    pub fn events(&self, cursor: u64) -> Result<Vec<TimelineEvent>> {
        let rows = self.active()?.control().events_after(cursor);
        if rows
            .first()
            .is_some_and(|e| e.cursor != cursor.saturating_add(1))
        {
            return Err(invalid("proxy history expired"));
        }
        Ok(rows)
    }

    pub fn replay(&mut self) -> Result<Endpoint> {
        let tape = self.active()?.control().cassette()?;
        if tape.is_empty() {
            return Err(invalid("no recorded exchanges"));
        }
        let replay =
            self.runtime
                .block_on(FaultProxy::replay(tape, self.seed, self.clock.clone()))?;
        self.close();
        self.proxy = Some(replay);
        self.replay = true;
        self.endpoint()
    }

    fn close(&mut self) {
        if let Some(proxy) = self.proxy.take() {
            self.runtime.block_on(proxy.shutdown());
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Serialize)]
pub struct Chaos {
    pub passed: bool,
    pub seed: u64,
    pub exit_code: i32,
    pub drops: usize,
    pub events: Vec<TimelineEvent>,
}

pub fn chaos(rule: Rule, cmd: &[String]) -> Result<Chaos> {
    let expected = rule.count;
    let session = Session::arm(rule)?;
    let proxy = session.endpoint()?.proxy;
    let exit_code = runner::run_proxy(cmd, session.seed, proxy)?;
    let events = session.events(0)?;
    let drops = events
        .iter()
        .filter(|e| e.event == Event::Fault(Fired::DropAfterCommit))
        .count();
    Ok(Chaos {
        passed: exit_code == 0 && drops == expected as usize,
        seed: session.seed,
        exit_code,
        drops,
        events,
    })
}

/// Pin the deterministic snapshot evaluation, never the provenance of its inputs.
#[derive(Serialize)]
pub struct VerifiedSnapshot {
    #[serde(flatten)]
    pub receipt: crate::oracle::VerificationReceipt,
    pub kernel_receipt: simbox_world::EvidenceReceipt,
    pub kernel_pin: drivers::Sha256Digest,
}

pub fn verify(
    spec: &crate::spec::PinnedSpec,
    world: &Path,
    before: Option<&Path>,
) -> Result<VerifiedSnapshot> {
    let receipt = crate::oracle::verify(spec, world, before)?;
    let digest = |value: &str| value.parse().map_err(|_| invalid("invalid receipt digest"));
    let kernel_receipt = simbox_world::EvidenceReceipt {
        parent_world_sha256: digest(
            receipt
                .checkpoint_sha256
                .as_deref()
                .unwrap_or(&receipt.world_sha256),
        )?,
        spec_sha256: digest(&receipt.spec_sha256)?,
        candidate_sha256: digest(&receipt.candidate_sha256)?,
        seed_summary: drivers::Sha256Digest::of(&serde_json::to_vec(&receipt)?),
        evidence_tier: simbox_world::EvidenceTier::DeterministicSim,
    };
    let kernel_pin = kernel_receipt.pin().map_err(|e| invalid(e.to_string()))?;
    Ok(VerifiedSnapshot {
        receipt,
        kernel_receipt,
        kernel_pin,
    })
}

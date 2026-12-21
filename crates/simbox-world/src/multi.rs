//! One generation per coordinated cut. The sole commit point is a no-replace
//! rename of a complete, verified directory. There is no separate HEAD to repair.
//!
//! Use a dedicated private store outside all enrolled trees. All mutators,
//! including SQLite connections and WAL checkpoint workers, must participate
//! in the pause protocol. A pause must also exclude new same-process opens.
//! Only local files are captured. In-flight messages and outside services are
//! uncontrolled unless the driver drains them before granting its pause.
//!
//! Deadlines are cooperative between filesystem operations. A blocked syscall
//! cannot be preempted. This path uses bounded full copies so the deadline
//! also applies between reads on filesystems without clone support.
//! After a lost acknowledgement, inspect the intended
//! generation and compare the operation ID before attempting another capture.

use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsStr,
    fs::{File, Metadata, TryLockError},
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Instant,
};

use rustix::fs::{self, AtFlags, FileType, Mode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use simbox_kernel::{MonotonicGen, RunId, SafeRelPath, SafeSegment, Sha256Digest, WorldId};

use crate::{
    cow, invalid,
    manifest::{Entry, MANIFEST_LIMIT, WORLD_LIMIT},
    open_files::OpenFiles,
};

pub const MAX_PARTICIPANTS: usize = 32;
const MAX_GENERATIONS: usize = 4096;
// A private, read/search-only directory with the sticky bit marks an
// interrupted seal check. A second crash must not make a partial check look
// like a sealed generation, or authorize recovery of arbitrary writable cuts.
const VERIFYING: Mode = Mode::RUSR.union(Mode::XUSR).union(Mode::SVTX);
const CUT_BYTES: u64 = 16 * 1024;

/// Dropping the guard releases the pause, on both success and failure.
/// Drivers must keep writers fenced even if the paused service dies.
pub trait Pause {
    /// Check the original service incarnation is still paused and alive.
    fn check(&self, deadline: Instant) -> io::Result<()>;
}

pub trait Driver {
    /// Return None if the requested boundary cannot be established.
    fn pause(&self, root: &File, deadline: Instant) -> io::Result<Option<Box<dyn Pause + '_>>>;
}

/// For cooperating local applications only. Every writer must hold a shared
/// flock on the root directory for the entire lifetime of its writable state.
pub struct Cooperative;

struct Locked(File);

impl Drop for Locked {
    fn drop(&mut self) {
        // Explicitly unlock the open file description before closing so a
        // concurrent fork/posix_spawn child holding a duplicated CLOEXEC
        // descriptor cannot keep the flock alive until exec.
        let _ = self.0.unlock();
    }
}

#[derive(Debug)]
struct WriterLock(File);

impl WriterLock {
    fn acquire(root: &File) -> io::Result<Self> {
        // A fresh open file description also excludes threads sharing this handle.
        let lock = cow::subdir(root, ".".as_ref())?;
        lock.try_lock().map_err(io::Error::from)?;
        Ok(Self(lock))
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl Pause for Locked {
    fn check(&self, deadline: Instant) -> io::Result<()> {
        self.0.metadata()?;
        check_time(deadline)
    }
}

impl Driver for Cooperative {
    fn pause(&self, root: &File, deadline: Instant) -> io::Result<Option<Box<dyn Pause + '_>>> {
        check_time(deadline)?;
        let lock = cow::subdir(root, ".".as_ref())?;
        match lock.try_lock() {
            Ok(()) => Ok(Some(Box::new(Locked(lock)))),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }
}

pub struct Participant<'a> {
    pub id: SafeSegment,
    pub root: &'a Path,
    /// None for an unenrolled or uncontrolled writer.
    pub driver: Option<&'a dyn Driver>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub expected: MonotonicGen,
    pub operation: RunId,
    pub epoch_ms: i64,
    pub seed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub world: WorldId,
    pub generation: MonotonicGen,
    pub request: Request,
    pub participants: BTreeMap<SafeSegment, Sha256Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub digest: Sha256Digest,
    pub manifest: Manifest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum Cut {
    ConsistentCut(Snapshot),
    /// No world was published. Retry after enrolling or pausing this writer.
    InconsistentLimitation {
        participant: SafeSegment,
    },
}

pub struct Fork {
    world_root: File,
    path: PathBuf,
    stage: cow::Stage,
    pub parent: Sha256Digest,
}

impl Fork {
    /// Each participant has a writable directory under its validated ID.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retry on WouldBlock if another writer is inspecting or changing the store.
    pub fn cleanup(&self) -> io::Result<()> {
        let _writer = WriterLock::acquire(&self.world_root)?;
        self.stage.cleanup_published()
    }
}

pub struct MultiWorld {
    id: WorldId,
    path: PathBuf,
    root: File,
    cuts: File,
    forks: File,
}

fn check_time(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn same_dir(a: &File, b: &File) -> io::Result<()> {
    let (a, b) = (a.metadata()?, b.metadata()?);
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Err(invalid("directory replaced"));
    }
    Ok(())
}

fn private(parent: &File, name: &str) -> io::Result<File> {
    let dir = match cow::mkdir(parent, name.as_ref()) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            cow::tree_subdir(parent, name.as_ref())?
        }
        result => result?,
    };
    if dir.metadata()?.mode() & 0o077 != 0 {
        return Err(invalid("expected private world directory"));
    }
    parent.sync_all()?;
    Ok(dir)
}

fn cut_name(generation: MonotonicGen, digest: Sha256Digest) -> String {
    format!("{:020}-{digest}", generation.get())
}

impl MultiWorld {
    /// Use a private home reserved for coordinated worlds.
    pub fn open(home: impl AsRef<Path>, id: WorldId) -> io::Result<Self> {
        let home_dir = cow::directory(home.as_ref(), true)?;
        if home_dir.metadata()?.mode() & 0o022 != 0 {
            return Err(invalid("world home writable by others"));
        }
        let root = private(&home_dir, id.as_str())?;
        let path = home.as_ref().canonicalize()?.join(id.as_str());
        let world = Self {
            cuts: private(&root, "cuts")?,
            forks: private(&root, "forks")?,
            id,
            path,
            root,
        };
        world.check_store()?;
        Ok(world)
    }

    fn check_store(&self) -> io::Result<()> {
        same_dir(&self.root, &cow::directory(&self.path, false)?)?;
        cow::ensure_owned(&self.root, "cuts".as_ref(), &self.cuts)?;
        cow::ensure_owned(&self.root, "forks".as_ref(), &self.forks)?;
        for dir in [&self.root, &self.cuts, &self.forks] {
            if dir.metadata()?.mode() & 0o077 != 0 {
                return Err(invalid("world permissions changed"));
            }
        }
        Ok(())
    }

    fn writer(&self, deadline: Instant) -> io::Result<WriterLock> {
        check_time(deadline)?;
        self.check_store()?;
        WriterLock::acquire(&self.root)
    }

    // Refuse gaps, aliases and duplicate generations. A stage is never a cut.
    fn history(&self, deadline: Instant) -> io::Result<Vec<Sha256Digest>> {
        check_time(deadline)?;
        self.check_store()?;
        let mut history = Vec::new();
        for name in cow::names(&self.cuts)? {
            check_time(deadline)?;
            let name = name.to_str().ok_or_else(|| invalid("invalid cut name"))?;
            if cow::StageName::parse(name).is_some() {
                continue;
            }
            let (_, hash) = name
                .split_once('-')
                .ok_or_else(|| invalid("invalid cut name"))?;
            let digest = hash.parse().map_err(|_| invalid("invalid cut digest"))?;
            let generation = MonotonicGen::new(history.len() as u64 + 1);
            if name != cut_name(generation, digest)
                || history.len() >= MAX_GENERATIONS
                || cow::kind(&self.cuts, name.as_ref())? != FileType::Directory
            {
                return Err(invalid("ambiguous world history"));
            }
            history.push(digest);
        }
        Ok(history)
    }

    // Normal readers take no lock. Only the writer may repair a rename
    // interrupted between the macOS permission change and the final seal.
    fn open_cut(
        &self,
        generation: MonotonicGen,
        digest: Sha256Digest,
        deadline: Instant,
        writer: Option<&WriterLock>,
    ) -> io::Result<File> {
        let name = cut_name(generation, digest);
        let before = fs::statat(&self.cuts, &name, AtFlags::SYMLINK_NOFOLLOW)?;
        let access = Mode::from_raw_mode(before.st_mode);
        if access == Mode::WUSR || access == VERIFYING {
            if writer.is_none() {
                let lock = self.writer(deadline)?;
                // Another writer may have finished the repair. Recheck under lock.
                return self.open_cut(generation, digest, deadline, Some(&lock));
            }
            if before.st_dev as u64 != self.cuts.metadata()?.dev() {
                return Err(invalid("cut changed filesystem"));
            }
            let dir = cow::restore_access(&self.cuts, name.as_ref(), &before, VERIFYING)?;
            self.verify(&dir, generation, digest, deadline, None)?;
            cow::ensure_owned(&self.cuts, name.as_ref(), &dir)?;
            cow::set_mode(&dir, 0o500)?;
            self.cuts.sync_all()?;
            return Ok(dir);
        }
        let dir = cow::checked_subdir(&self.cuts, name.as_ref(), &before)?;
        if mode(&dir)? != 0o500 {
            return Err(invalid("unsealed cut"));
        }
        Ok(dir)
    }

    pub fn generation(&self, deadline: Instant) -> io::Result<MonotonicGen> {
        self.current(deadline, None)
    }

    fn current(&self, deadline: Instant, writer: Option<&WriterLock>) -> io::Result<MonotonicGen> {
        let history = self.history(deadline)?;
        let generation = MonotonicGen::new(history.len() as u64);
        if let Some(&digest) = history.last() {
            let dir = self.open_cut(generation, digest, deadline, writer)?;
            self.header(&dir, generation, digest)?;
        }
        check_time(deadline)?;
        Ok(generation)
    }

    /// All drivers pause before the first tree is read. None resume before
    /// publication or abandonment. A failed check never downgrades to a live copy.
    pub fn snapshot(
        &self,
        request: Request,
        participants: &[Participant<'_>],
        deadline: Instant,
    ) -> io::Result<Cut> {
        let writer = self.writer(deadline)?;
        let history = self.history(deadline)?;
        let current = MonotonicGen::new(history.len() as u64);
        if current != request.expected || current.get() >= MAX_GENERATIONS as u64 {
            return Err(invalid("stale or exhausted generation"));
        }
        for (index, &digest) in history.iter().enumerate() {
            check_time(deadline)?;
            let prior_gen = MonotonicGen::new(index as u64 + 1);
            let dir = self.open_cut(prior_gen, digest, deadline, Some(&writer))?;
            let (manifest, _) = self.header(&dir, prior_gen, digest)?;
            if manifest.request.operation == request.operation {
                return Err(invalid("duplicate operation id"));
            }
        }
        let generation = current
            .next()
            .ok_or_else(|| invalid("generation overflow"))?;
        if !(2..=MAX_PARTICIPANTS).contains(&participants.len()) {
            return Err(invalid("expected 2 to 32 participants"));
        }
        let mut sources: BTreeMap<SafeSegment, (PathBuf, File)> = BTreeMap::new();
        let mut root_ids: HashSet<(u64, u64)> = HashSet::new();
        for dir in [&self.root, &self.cuts, &self.forks] {
            let meta = dir.metadata()?;
            root_ids.insert((meta.dev(), meta.ino()));
        }
        for p in participants {
            check_time(deadline)?;
            let root = cow::directory(p.root, false)?;
            let meta = root.metadata()?;
            if !root_ids.insert((meta.dev(), meta.ino())) {
                return Err(invalid("source and destination overlap"));
            }
            cow::reject_overlap(p.root, &self.path)?;
            for (path, _) in sources.values() {
                cow::reject_overlap(p.root, path)?;
            }
            let canonical = p.root.canonicalize()?;
            if sources.insert(p.id.clone(), (canonical, root)).is_some() {
                return Err(invalid("duplicate participant"));
            }
        }
        #[cfg(target_os = "linux")]
        self.check_participant_mounts(&sources)?;
        // Never spend participant pause time reclaiming an earlier attempt.
        recover(&self.cuts, deadline)?;
        let mut pauses = Vec::new();
        for p in participants {
            check_time(deadline)?;
            let pause = match p.driver {
                Some(driver) => driver.pause(&sources[&p.id].1, deadline)?,
                None => None,
            };
            check_time(deadline)?;
            let Some(pause) = pause else {
                return Ok(Cut::InconsistentLimitation {
                    participant: p.id.clone(),
                });
            };
            pauses.push((&p.id, pause));
        }

        let result = self.capture(request, generation, &sources, &pauses, deadline);
        drop(pauses);
        // Do not spend an expired deadline on deletion. A subsequent fenced
        // writer resumes interrupted cleanup before asking anyone to pause.
        if result.is_err() && Instant::now() < deadline {
            let _ = recover(&self.cuts, deadline);
        }
        result
    }

    #[cfg(target_os = "linux")]
    fn check_participant_mounts(
        &self,
        sources: &BTreeMap<SafeSegment, (PathBuf, File)>,
    ) -> io::Result<()> {
        let participants: Vec<(&File, &Path)> = sources
            .values()
            .map(|(path, file)| (file, path.as_path()))
            .collect();
        cow::check_disjoint_mounts(&self.root, &self.path, &participants)
    }

    fn capture(
        &self,
        request: Request,
        generation: MonotonicGen,
        sources: &BTreeMap<SafeSegment, (PathBuf, File)>,
        pauses: &[(&SafeSegment, Box<dyn Pause + '_>)],
        deadline: Instant,
    ) -> io::Result<Cut> {
        let mut stage = cow::Stage::coordinated(&self.cuts)?;
        let data = cow::mkdir(&stage.dir, "data".as_ref())?;
        let mut manifest = Manifest {
            format: 1,
            world: self.id.clone(),
            generation,
            request,
            participants: BTreeMap::new(),
        };
        let mut budget = Budget::sources(self, deadline)?;
        let protected = OpenFiles::current()?;
        for &(id, ref pause) in pauses {
            pause.check(deadline)?;
            let source = &sources[id].1;
            let tree = budget.scan(source, &protected, false)?;
            let dest = cow::mkdir(&data, id.as_str().as_ref())?;
            tree.copy(source, &dest, &protected, true, deadline)?;
            manifest.participants.insert(id.clone(), tree.digest()?);
        }
        #[cfg(target_os = "linux")]
        {
            self.check_participant_mounts(sources)?;
            budget.check_store_mounts(self)?;
        }
        cow::set_mode(&data, 0o500)?;
        let bytes = serde_json::to_vec(&manifest)?;
        if bytes.len() as u64 > CUT_BYTES {
            return Err(invalid("cut manifest too large"));
        }
        let digest = Sha256Digest::of(&bytes);
        let mut file = cow::create_file(&stage.dir, "manifest.json".as_ref())?;
        file.write_all(&bytes)?;
        cow::set_mode(&file, 0o400)?;
        cow::set_mode(&stage.dir, 0o500)?;
        let snapshot = self.verify(&stage.dir, generation, digest, deadline, None)?;

        // Detect a writer that changed an earlier participant while later
        // participants were being staged. The guards supply the actual barrier.
        let mut budget = Budget::sources(self, deadline)?;
        let protected = OpenFiles::current()?;
        for (id, (path, root)) in sources {
            same_dir(root, &cow::directory(path, false)?)?;
            if budget.scan(root, &protected, false)?.digest()? != manifest.participants[id] {
                return Err(invalid("participant changed during coordinated cut"));
            }
        }
        #[cfg(target_os = "linux")]
        {
            self.check_participant_mounts(sources)?;
            budget.check_store_mounts(self)?;
        }
        // A directory sync can outlast the pause. Check again after it and
        // before each rename, including the write-only retry on macOS.
        stage.publish_snapshot_checked(
            cut_name(generation, digest).as_ref(),
            File::sync_all,
            |_| {
                for (_, pause) in pauses {
                    check_time(deadline)?;
                    pause.check(deadline)?;
                }
                self.check_store()?;
                check_time(deadline)
            },
        )?;
        Ok(Cut::ConsistentCut(snapshot))
    }

    pub fn inspect(&self, generation: MonotonicGen, deadline: Instant) -> io::Result<Snapshot> {
        self.read(generation, deadline, None, None)
    }

    fn read(
        &self,
        generation: MonotonicGen,
        deadline: Instant,
        fork: Option<&File>,
        writer: Option<&WriterLock>,
    ) -> io::Result<Snapshot> {
        let index = generation
            .get()
            .checked_sub(1)
            .ok_or_else(|| invalid("no generation zero"))?;
        let digest = *self
            .history(deadline)?
            .get(index as usize)
            .ok_or(io::ErrorKind::NotFound)?;
        let dir = self.open_cut(generation, digest, deadline, writer)?;
        let snapshot = self.verify(&dir, generation, digest, deadline, fork)?;
        dir.sync_all()?;
        self.cuts.sync_all()?;
        Ok(snapshot)
    }

    /// Fence the destination against the current generation. The immutable
    /// parent may be historical. All writable roots appear in one rename.
    pub fn fork(
        &self,
        expected: MonotonicGen,
        parent: &Snapshot,
        label: SafeSegment,
        deadline: Instant,
    ) -> io::Result<Fork> {
        let writer = self.writer(deadline)?;
        if self.current(deadline, Some(&writer))? != expected {
            return Err(invalid("stale generation"));
        }
        if parent.manifest.world != self.id
            || parent.manifest.generation > expected
            || parent.manifest.participants.len() > MAX_PARTICIPANTS
            || Sha256Digest::of(&serde_json::to_vec(&parent.manifest)?) != parent.digest
        {
            return Err(invalid("wrong fork parent"));
        }
        let world_root = self.root.try_clone()?;
        let stage = self.stage_fork(&writer, &label, deadline, |dir| {
            let verified = self.read(
                parent.manifest.generation,
                deadline,
                Some(dir),
                Some(&writer),
            )?;
            if verified != *parent {
                return Err(invalid("wrong fork parent"));
            }
            Ok(())
        })?;
        Ok(Fork {
            world_root,
            path: self.path.join("forks").join(label.as_str()),
            stage,
            parent: parent.digest,
        })
    }

    fn stage_fork(
        &self,
        _writer: &WriterLock,
        label: &SafeSegment,
        deadline: Instant,
        populate: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<cow::Stage> {
        recover(&self.forks, deadline)?;
        let mut stage = cow::Stage::coordinated(&self.forks)?;
        let result = populate(&stage.dir).and_then(|()| {
            stage.publish_coordinated_fork(
                label.as_str().as_ref(),
                File::sync_all,
                |_| {
                    self.check_store()?;
                    check_time(deadline)
                },
                &|| check_time(deadline),
            )
        });
        if let Err(error) = result {
            // A timed-out copy or retracted publication leaves its inode
            // claim for the next writer.
            if error.kind() != io::ErrorKind::TimedOut && Instant::now() < deadline {
                let _ = recover(&self.forks, deadline);
            }
            return Err(error);
        }
        Ok(stage)
    }

    fn header(
        &self,
        dir: &File,
        generation: MonotonicGen,
        digest: Sha256Digest,
    ) -> io::Result<(Manifest, File)> {
        let file = open_source(dir, "manifest.json".as_ref(), &OpenFiles::default())?;
        let data = cow::tree_subdir(dir, "data".as_ref())?;
        if cow::names(dir)?.len() != 2
            || mode(&data)? != 0o500
            || mode(&file)? != 0o400
            || file.metadata()?.nlink() != 1
        {
            return Err(invalid("unsealed cut"));
        }
        let mut bytes = Vec::new();
        file.take(CUT_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > CUT_BYTES || Sha256Digest::of(&bytes) != digest {
            return Err(invalid("cut digest mismatch"));
        }
        let manifest: Manifest = serde_json::from_slice(&bytes)?;
        if manifest.format != 1
            || manifest.world != self.id
            || manifest.generation != generation
            || manifest.request.expected.next() != Some(generation)
            || !(2..=MAX_PARTICIPANTS).contains(&manifest.participants.len())
            || cow::names(&data)?
                .iter()
                .map(|n| n.to_str())
                .ne(manifest.participants.keys().map(|id| Some(id.as_str())))
            || serde_json::to_vec(&manifest)? != bytes
        {
            return Err(invalid("invalid cut manifest or participant set"));
        }
        Ok((manifest, data))
    }

    fn verify(
        &self,
        dir: &File,
        generation: MonotonicGen,
        digest: Sha256Digest,
        deadline: Instant,
        fork: Option<&File>,
    ) -> io::Result<Snapshot> {
        let (manifest, data) = self.header(dir, generation, digest)?;
        let mut budget = Budget::new(deadline);
        let protected = OpenFiles::default();
        for (id, hash) in &manifest.participants {
            let root = cow::tree_subdir(&data, id.as_str().as_ref())?;
            let tree = budget.scan(&root, &protected, true)?;
            if tree.digest()? != *hash {
                return Err(invalid("participant digest mismatch"));
            }
            if let Some(fork) = fork {
                let dest = cow::mkdir(fork, id.as_str().as_ref())?;
                tree.copy(&root, &dest, &protected, false, deadline)?;
            }
        }
        check_time(deadline)?;
        Ok(Snapshot { digest, manifest })
    }
}

fn mode(file: &File) -> io::Result<u32> {
    Ok(file.metadata()?.mode() & 0o7777)
}

// One shared budget per pass, including empty directories. Keep only one
// participant's inventory in memory. Private copies retain owner execution
// and strip special bits and all group/other permissions.
struct Budget {
    deadline: Instant,
    bytes: u64,
    paths: usize,
    entries: usize,
    identities: HashSet<(u64, u64)>,
}

impl Budget {
    fn new(deadline: Instant) -> Self {
        Self {
            deadline,
            bytes: WORLD_LIMIT,
            paths: MANIFEST_LIMIT as usize,
            entries: cow::MAX_ENTRIES,
            identities: HashSet::new(),
        }
    }

    fn sources(world: &MultiWorld, deadline: Instant) -> io::Result<Self> {
        let mut budget = Self::new(deadline);
        for dir in [&world.root, &world.cuts, &world.forks] {
            budget.visit(&dir.metadata()?)?;
        }
        Ok(budget)
    }

    #[cfg(target_os = "linux")]
    fn check_store_mounts(&self, world: &MultiWorld) -> io::Result<()> {
        // A bind mount can sit below either store root even when both
        // roots and every source share a mount ID. Walk immutable cuts
        // directly, and inspect Linux mountinfo for live writable forks
        // so concurrent churn, chmod 0o000 dirs, deep trees, or large
        // entry counts inside independent forks never break snapshots.
        // Allow data/, manifest.json, the participant roots and a prefix
        // of "data/<128-byte id>/" on each source-relative path.
        let entries = cow::MAX_ENTRIES + MAX_PARTICIPANTS + 2;
        let paths = MANIFEST_LIMIT as usize + entries * (5 + 128 + 1);
        self.check_stored_trees(&world.cuts, entries, paths)?;
        cow::check_no_submounts(&world.forks, &world.path.join("forks"))
    }

    #[cfg(target_os = "linux")]
    fn check_stored_trees(&self, root: &File, entries: usize, path_bytes: usize) -> io::Result<()> {
        // Stream one generation or fork at a time. Retain only the joint
        // source identities, regardless of the size of the store history.
        check_time(self.deadline)?;
        for label in cow::names(root)? {
            check_time(self.deadline)?;
            let tree = cow::tree_subdir(root, &label)?;
            let mut pending = vec![PathBuf::new()];
            let mut remaining = entries;
            let mut paths = path_bytes;
            while let Some(path) = pending.pop() {
                check_time(self.deadline)?;
                let dir = cow::descend(&tree, &path)?;
                let meta = dir.metadata()?;
                if self.identities.contains(&(meta.dev(), meta.ino())) {
                    return Err(invalid("aliased store directory"));
                }
                let mount = cow::mount_id(&dir, "".as_ref())?;
                for name in cow::names(&dir)? {
                    check_time(self.deadline)?;
                    remaining = remaining
                        .checked_sub(1)
                        .ok_or_else(|| invalid("store alias scan limit"))?;
                    // Do not open and close a stored file here. It may carry
                    // a same-process SQLite record lock.
                    let stat = fs::statat(&dir, &name, AtFlags::SYMLINK_NOFOLLOW)?;
                    let kind = FileType::from_raw_mode(stat.st_mode);
                    if kind == FileType::RegularFile {
                        if self
                            .identities
                            .contains(&(stat.st_dev as u64, stat.st_ino as u64))
                        {
                            return Err(invalid("aliased store file"));
                        }
                        if cow::mount_id(&dir, &name)? != mount {
                            return Err(invalid("mounted store file"));
                        }
                    } else if kind == FileType::Directory {
                        let child = path.join(name);
                        paths = paths
                            .checked_sub(child.as_os_str().len())
                            .ok_or_else(|| invalid("store alias path limit"))?;
                        if child.components().count() > 258 {
                            return Err(invalid("store alias depth limit"));
                        }
                        pending.push(child);
                    }
                }
            }
        }
        Ok(())
    }

    // One identity set spans all participants in this pass. Bind mounts can
    // present an already visited inode under another name with nlink == 1.
    fn visit(&mut self, meta: &Metadata) -> io::Result<()> {
        if !self.identities.insert((meta.dev(), meta.ino())) {
            return Err(invalid("entry aliases another participant or the store"));
        }
        Ok(())
    }

    fn scan(&mut self, root: &File, protected: &OpenFiles, sealed: bool) -> io::Result<Tree> {
        if sealed && mode(root)? != 0o500 {
            return Err(invalid("unsealed participant"));
        }
        let mut entries = Vec::new();
        let mut pending = vec![PathBuf::new()];
        while let Some(path) = pending.pop() {
            check_time(self.deadline)?;
            let dir = cow::descend(root, &path)?;
            self.visit(&dir.metadata()?)?;
            for name in cow::names(&dir)? {
                check_time(self.deadline)?;
                let path = path.join(&name);
                let text = path
                    .to_str()
                    .ok_or_else(|| invalid("non-UTF-8 participant path"))?;
                SafeRelPath::new(text).map_err(|_| invalid("unsafe participant path"))?;
                if path.components().count() > 256 || self.entries == 0 || self.paths < text.len() {
                    return Err(invalid("coordinated tree limit exceeded"));
                }
                self.entries -= 1;
                self.paths -= text.len();
                let (file, size, sha256, sealed_mode) = match cow::kind(&dir, &name)? {
                    FileType::Directory => {
                        pending.push(path.clone());
                        (cow::tree_subdir(&dir, &name)?, 0, None, 0o500)
                    }
                    FileType::RegularFile => {
                        let file = open_source(&dir, &name, protected)?;
                        let meta = file.metadata()?;
                        if meta.nlink() != 1 {
                            return Err(invalid("participant hard link"));
                        }
                        self.visit(&meta)?;
                        self.bytes = self
                            .bytes
                            .checked_sub(meta.len())
                            .ok_or_else(|| invalid("coordinated world exceeds 64 GiB"))?;
                        let hash = hash(&file, meta.len(), self.deadline)?;
                        (file, meta.len(), Some(hash), 0o400 | (meta.mode() & 0o100))
                    }
                    _ => return Err(invalid("symlink or special file in participant")),
                };
                if sealed && mode(&file)? != sealed_mode {
                    return Err(invalid("unsealed participant entry"));
                }
                entries.push(Entry {
                    path,
                    mode: sealed_mode,
                    size,
                    sha256,
                });
            }
        }
        Ok(Tree(entries))
    }
}

// Check the pinned file on both the inventory and copy passes.
fn open_source(dir: &File, name: &OsStr, protected: &OpenFiles) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    cow::check_entry_mount(dir, name)?;
    let file = cow::open_source(dir, name, protected)?;
    cow::same_mount(dir, &file)?;
    Ok(file)
}

// Bound reads by the preflight length even if a writer ignores its pause.
// The final one-byte probe detects growth without streaming an expanding file.
fn chunks(
    input: &File,
    size: u64,
    deadline: Instant,
    mut consume: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut reader = input.take(size.saturating_add(1));
    let mut buf = [0; 64 * 1024];
    loop {
        check_time(deadline)?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return if reader.limit() == 1 {
                Ok(())
            } else {
                Err(invalid("participant size changed during read"))
            };
        }
        if reader.limit() == 0 {
            return Err(invalid("participant grew during read"));
        }
        consume(&buf[..n])?;
    }
}

fn hash(file: &File, size: u64, deadline: Instant) -> io::Result<Sha256Digest> {
    let mut sha = Sha256::new();
    chunks(file, size, deadline, |bytes| {
        sha.update(bytes);
        Ok(())
    })?;
    Ok(Sha256Digest::from_bytes(sha.finalize().into()))
}

struct Tree(Vec<Entry>);

impl Tree {
    fn digest(&self) -> io::Result<Sha256Digest> {
        Ok(Sha256Digest::of(&serde_json::to_vec(&self.0)?))
    }

    fn copy(
        &self,
        root: &File,
        dest: &File,
        protected: &OpenFiles,
        seal: bool,
        deadline: Instant,
    ) -> io::Result<()> {
        let space = fs::fstatvfs(dest)?;
        if self.0.iter().map(|e| e.size).sum::<u64>()
            > space.f_bavail.saturating_mul(space.f_frsize)
        {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let write = if seal { 0 } else { 0o200 };
        for entry in &self.0 {
            check_time(deadline)?;
            let parent = cow::parent(dest, &entry.path)?;
            let name = entry
                .path
                .file_name()
                .ok_or_else(|| invalid("missing entry name"))?;
            if let Some(expected) = entry.sha256 {
                let src = open_source(&cow::parent(root, &entry.path)?, name, protected)?;
                if src.metadata()?.len() != entry.size {
                    return Err(invalid("participant size changed"));
                }
                let mut out = cow::create_file(&parent, name)?;
                chunks(&src, entry.size, deadline, |bytes| {
                    check_time(deadline)?;
                    out.write_all(bytes)
                })?;
                cow::set_mode(&out, entry.mode | write)?;
                // Snapshot verification scans the entire sealed stage. Check
                // writable forks here, reopening at offset zero after copy.
                if !seal && hash(&cow::regular(&parent, name)?, entry.size, deadline)? != expected {
                    return Err(invalid("participant copy mismatch"));
                }
            } else {
                cow::mkdir(&parent, name)?;
            }
        }
        for entry in self.0.iter().rev().filter(|e| e.sha256.is_none()) {
            check_time(deadline)?;
            cow::set_mode(&cow::descend(dest, &entry.path)?, entry.mode | write)?;
        }
        cow::set_mode(dest, 0o500 | write)
    }
}

// Abandonment can leave a stage behind. Reap only the reserved scratch namespace
// under the exclusive world lock. No published label may begin with a dot.
fn recover(parent: &File, deadline: Instant) -> io::Result<()> {
    let device = parent.metadata()?.dev();
    let mut remaining = cow::MAX_ENTRIES + MAX_PARTICIPANTS + 4;
    for name in cow::names(parent)? {
        check_time(deadline)?;
        let Some(claim) = name.to_str().and_then(cow::StageName::parse) else {
            continue;
        };
        let cow::StageName::Claimed(inode) = claim else {
            fs::unlinkat(parent, &name, AtFlags::REMOVEDIR)?;
            parent.sync_all()?;
            continue;
        };
        let before = fs::statat(parent, &name, AtFlags::SYMLINK_NOFOLLOW)?;
        if before.st_dev as u64 != device
            || before.st_ino as u64 != inode
            || FileType::from_raw_mode(before.st_mode) != FileType::Directory
        {
            return Err(invalid("invalid scratch directory"));
        }
        #[cfg(target_os = "linux")]
        let mount = cow::mount_id(parent, "".as_ref())?;
        #[cfg(target_os = "linux")]
        if cow::mount_id(parent, &name)? != mount {
            return Err(invalid("mounted scratch directory"));
        }
        let scratch = if Mode::from_raw_mode(before.st_mode) == Mode::WUSR {
            cow::restore_access(parent, &name, &before, Mode::RWXU)?
        } else {
            cow::checked_subdir(parent, &name, &before)?
        };
        // A fork rollback may have expired immediately after renaming
        // back to scratch. Persist that rename before removing any payload.
        parent.sync_all()?;
        let mut pending = vec![(PathBuf::new(), false)];
        while let Some((path, visited)) = pending.pop() {
            check_time(deadline)?;
            let dir = cow::descend(&scratch, &path)?;
            if dir.metadata()?.dev() != device {
                return Err(invalid("scratch directory changed filesystem"));
            }
            #[cfg(target_os = "linux")]
            if cow::mount_id(&dir, "".as_ref())? != mount {
                return Err(invalid("mounted scratch directory"));
            }
            if visited {
                if path.as_os_str().is_empty() {
                    cow::ensure_owned(parent, &name, &scratch)?;
                    fs::unlinkat(parent, &name, AtFlags::REMOVEDIR)?;
                    continue;
                }
                let base = cow::parent(&scratch, &path)?;
                let name = path
                    .file_name()
                    .ok_or_else(|| invalid("missing stage name"))?;
                cow::ensure_owned(&base, name, &dir)?;
                fs::unlinkat(&base, name, AtFlags::REMOVEDIR)?;
                continue;
            }
            cow::set_mode(&dir, 0o700)?;
            pending.push((path.clone(), true));
            for child in cow::names(&dir)? {
                check_time(deadline)?;
                remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| invalid("scratch entry limit"))?;
                match cow::kind(&dir, &child)? {
                    FileType::Directory if path.components().count() < 258 => {
                        pending.push((path.join(child), false));
                    }
                    FileType::RegularFile => fs::unlinkat(&dir, child, AtFlags::empty())?,
                    _ => return Err(invalid("unexpected scratch entry")),
                }
            }
        }
        parent.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_unlock_releases_flock_even_with_cloned_descriptor() {
        let tmp = tempfile::tempdir().unwrap();
        let world = MultiWorld::open(tmp.path(), "expenses".parse().unwrap()).unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let writer = world.writer(deadline).unwrap();
        let inherited = writer.0.try_clone().unwrap();
        assert_eq!(
            world.writer(deadline).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(writer);
        let _next = world.writer(deadline).unwrap();
        drop(inherited);

        let root = cow::mkdir(&File::open(tmp.path()).unwrap(), "participant".as_ref()).unwrap();
        let lock = cow::subdir(&root, ".".as_ref()).unwrap();
        lock.try_lock().unwrap();
        let inherited = lock.try_clone().unwrap();
        let guard = Locked(lock);
        assert!(Cooperative.pause(&root, deadline).unwrap().is_none());
        drop(guard);
        assert!(Cooperative.pause(&root, deadline).unwrap().is_some());
        drop(inherited);
    }

    #[test]
    fn joint_walk_rejects_reopened_children_and_store_aliases() {
        let tmp = tempfile::tempdir().unwrap();
        let base = File::open(tmp.path()).unwrap();
        let a = cow::mkdir(&base, "a".as_ref()).unwrap();
        let b = cow::mkdir(&base, "b".as_ref()).unwrap();
        let child = cow::mkdir(&a, "child".as_ref()).unwrap();
        let world = MultiWorld::open(tmp.path(), "expenses".parse().unwrap()).unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let protected = OpenFiles::default();
        // Exercise the same open directory identities as bind mounts without
        // needing a mount namespace or passing through lexical overlap checks.
        for alias in [&child, &world.root, &world.cuts, &world.forks] {
            let mut budget = Budget::sources(&world, deadline).unwrap();
            budget.scan(&a, &protected, false).unwrap();
            budget.scan(&b, &protected, false).unwrap();
            let reopened = cow::subdir(alias, ".".as_ref()).unwrap();
            assert!(budget.scan(&reopened, &protected, false).is_err());
        }
    }

    #[test]
    fn single_link_file_cannot_reappear_in_another_participant() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let base = File::open(tmp.path())?;
        let a = cow::mkdir(&base, "a".as_ref())?;
        let b = cow::mkdir(&base, "b".as_ref())?;
        cow::create_file(&a, "first".as_ref())?;
        let mut budget = Budget::new(Instant::now() + std::time::Duration::from_secs(10));
        let protected = OpenFiles::default();
        budget.scan(&a, &protected, false)?;
        // Replay a file bind mount's identity without mount privileges.
        fs::renameat(&a, "first", &b, "second")?;
        assert_eq!(cow::regular(&b, "second".as_ref())?.metadata()?.nlink(), 1);
        assert!(budget.scan(&b, &protected, false).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn store_walk_rejects_single_link_file_aliases() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let world = MultiWorld::open(tmp.path(), "expenses".parse().unwrap())?;
        let source = cow::mkdir(&File::open(tmp.path())?, "client".as_ref())?;
        cow::create_file(&source, "db".as_ref())?;
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let mut budget = Budget::sources(&world, deadline)?;
        budget.scan(&source, &OpenFiles::default(), false)?;
        let tree = cow::mkdir(&world.cuts, "work".as_ref())?;
        let child = cow::mkdir(&tree, "nested".as_ref())?;
        fs::renameat(&source, "db", &child, "alias")?;
        assert_eq!(
            budget.check_store_mounts(&world).unwrap_err().to_string(),
            "aliased store file"
        );
        fs::renameat(&child, "alias", &source, "db")?;
        budget.check_store_mounts(&world)?;
        Ok(())
    }

    #[test]
    fn interrupted_fork_rollback_reclaims_only_the_failed_publication() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let world = MultiWorld::open(tmp.path(), "expenses".parse().unwrap())?;
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let roots = ["client", "backend"].map(|id| (id, tmp.path().join(id)));
        for (_, root) in &roots {
            std::fs::create_dir(root)?;
        }
        let participants = roots.each_ref().map(|(id, root)| Participant {
            id: id.parse().unwrap(),
            root,
            driver: Some(&Cooperative),
        });
        let request = Request {
            expected: MonotonicGen::new(0),
            operation: "capture".parse().unwrap(),
            epoch_ms: 0,
            seed: 1,
        };
        let Cut::ConsistentCut(parent) = world.snapshot(request, &participants, deadline)? else {
            return Err(io::Error::other("expected a consistent cut"));
        };
        let generation = parent.manifest.generation;
        let live = world.fork(generation, &parent, "live".parse().unwrap(), deadline)?;
        std::fs::write(live.path().join("client/keep"), b"live")?;

        // Expire during the sync or after exactly one unlink, independent
        // of host speed and directory iteration order.
        for remaining in [3, 2] {
            let writer = world.writer(deadline)?;
            let name = OsStr::new("work");
            let mut stage = cow::Stage::coordinated(&world.forks)?;
            let client = cow::mkdir(&stage.dir, "client".as_ref())?;
            for entry in ["a", "b", "c"] {
                cow::create_file(&client, entry.as_ref())?;
            }
            let error = stage
                .publish_coordinated_fork(
                    name,
                    |parent| {
                        assert!(cow::tree_subdir(parent, name).is_ok());
                        Err(io::ErrorKind::StorageFull.into())
                    },
                    |_| Ok(()),
                    &|| {
                        if cow::names(&client)?.len() <= remaining {
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                        Ok(())
                    },
                )
                .unwrap_err();
            let failure = error
                .get_ref()
                .unwrap()
                .downcast_ref::<cow::RollbackUnconfirmed>()
                .unwrap();
            assert_eq!(failure.destination, name);
            assert_eq!(failure.sync.kind(), io::ErrorKind::StorageFull);
            assert_eq!(failure.rollback.kind(), io::ErrorKind::TimedOut);
            drop(stage);
            drop(writer);
            assert_eq!(cow::names(&client)?.len(), remaining);
            assert_eq!(
                cow::subdir(&world.forks, name).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );

            let retry = world.fork(generation, &parent, "work".parse().unwrap(), deadline)?;
            assert_eq!(cow::names(&world.forks)?, ["live", "work"]);
            assert_eq!(std::fs::read_dir(retry.path().join("client"))?.count(), 0);
            cow::ensure_owned(&world.forks, "live".as_ref(), &live.stage.dir)?;
            assert_eq!(std::fs::read(live.path().join("client/keep"))?, b"live");
            retry.cleanup()?;
        }
        live.cleanup()?;

        // Let the temporary directory remove the sealed fixture.
        let cut = cow::tree_subdir(&world.cuts, cut_name(generation, parent.digest).as_ref())?;
        cow::set_mode(&cut, 0o700)?;
        cow::set_mode(&cow::tree_subdir(&cut, "data".as_ref())?, 0o700)?;
        tmp.close()
    }

    #[test]
    fn populated_fork_timeout_defers_cleanup_to_the_next_writer() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let world = MultiWorld::open(tmp.path(), "expenses".parse().unwrap())?;
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let label = "work".parse().unwrap();
        let writer = world.writer(deadline)?;
        let until = Instant::now() + std::time::Duration::from_millis(50);
        let result = world.stage_fork(&writer, &label, until, |dir| {
            let child = cow::mkdir(dir, "client".as_ref())?;
            cow::create_file(&child, "db".as_ref())?.write_all(b"partial")?;
            // Expire the real publication deadline after the final write.
            std::thread::sleep(until.saturating_duration_since(Instant::now()));
            Ok(())
        });
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
        drop(writer);
        let names = cow::names(&world.forks)?;
        assert_eq!(names.len(), 1);
        let scratch = cow::subdir(&world.forks, &names[0])?;
        let inode = scratch.metadata()?.ino();
        assert!(matches!(names[0].to_str().and_then(cow::StageName::parse),
            Some(cow::StageName::Claimed(id)) if id == inode));
        let client = cow::subdir(&scratch, "client".as_ref())?;
        assert_eq!(cow::regular(&client, "db".as_ref())?.metadata()?.len(), 7);

        let next = world.writer(deadline)?;
        let mut published = world.stage_fork(&next, &label, deadline, |_| Ok(()))?;
        assert_eq!(cow::names(&world.forks)?, [OsStr::new("work")]);
        published.cleanup()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn equal_root_mounts_reject_nested_cut_alias() {
        let tmp = tempfile::tempdir().unwrap();
        let world = MultiWorld::open(tmp.path(), "expenses".parse().unwrap()).unwrap();
        let cut = cow::mkdir(&world.cuts, "work".as_ref()).unwrap();
        let child = cow::mkdir(&cut, "client".as_ref()).unwrap();
        let other = cow::mkdir(&File::open(tmp.path()).unwrap(), "disjoint".as_ref()).unwrap();
        let mut budget =
            Budget::sources(&world, Instant::now() + std::time::Duration::from_secs(10)).unwrap();
        let control = cow::mkdir(&world.cuts, "control".as_ref()).unwrap();
        cow::mkdir(&control, "ledger".as_ref()).unwrap();
        budget.scan(&other, &OpenFiles::default(), false).unwrap();
        // Two separate trees can each use the full entry and path budgets.
        budget.check_stored_trees(&world.cuts, 1, 6).unwrap();
        assert!(budget.check_stored_trees(&world.cuts, 1, 5).is_err());
        // The source and store roots have the same known mount ID. Reopen
        // the nested child to reproduce the repeated inode without a mount
        // namespace or CAP_SYS_ADMIN. A disjoint source must still pass.
        let source = cow::subdir(&child, ".".as_ref()).unwrap();
        let mount = cow::mount_id(&source, "".as_ref()).unwrap();
        for dir in [&other, &world.root, &world.cuts, &world.forks] {
            assert_eq!(cow::mount_id(dir, "".as_ref()).unwrap(), mount);
        }
        budget.check_store_mounts(&world).unwrap();
        budget.scan(&source, &OpenFiles::default(), false).unwrap();
        let error = budget.check_store_mounts(&world).unwrap_err();
        assert_eq!(error.to_string(), "aliased store directory");
    }
}

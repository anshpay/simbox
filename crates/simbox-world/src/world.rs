//! Immutable, content-addressed worlds. Publication is a single directory rename.
//!
//! Quiesce the application's writers for the duration of capture. Close same-process
//! handles first. A quiescent SQLite WAL in a separate process is fine. The whole tree is checked against the staged bytes.
//! No snapshot operation opens SQLite itself or checkpoints the original DB.

use std::{
    collections::BTreeMap,
    env,
    fmt::Write as _,
    fs::{File, Metadata},
    io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use rustix::fs::FileType;
use simbox_kernel::{SafeSegment, Sha256Digest};

pub use crate::manifest::{Entry, Manifest};
use crate::{
    CopyMode, CopyStats, cow, invalid,
    manifest::{MANIFEST_LIMIT, WORLD_LIMIT},
    open_files::OpenFiles,
};

/// Native world storage, device leases and recovery records share one root.
/// XDG_DATA_HOME can change where x86sim finds devices, never their fences.
pub fn home() -> Option<PathBuf> {
    env::var_os("SIMBOX_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".local/share/simbox"))
        })
}

#[cfg(test)]
mod gates;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldSnapshot {
    pub digest: String,
    pub manifest: Manifest,
}

pub struct WorldFork {
    path: PathBuf,
    stage: cow::Stage,
    pub copy_stats: CopyStats,
    // Preserve the public display string. Only the validated private digest
    // can establish lineage when this handle is captured again.
    pub parent_digest: String,
    parent: Sha256Digest,
    pub epoch_ms: i64,
}

impl WorldFork {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Delete only this fork. Dropping a handle leaves its workspace intact.
    pub fn cleanup(mut self) -> io::Result<()> {
        self.stage.cleanup()
    }
}

#[derive(PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    ctime: (i64, i64),
    mtime: (i64, i64),
}

impl From<&Metadata> for Stamp {
    fn from(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            ctime: (m.ctime(), m.ctime_nsec()),
            mtime: (m.mtime(), m.mtime_nsec()),
        }
    }
}

// Only reuse a previously verified hash on an unchanged inode in the private
// store. Bound memory by caching the most recently opened tree.
type Cache = BTreeMap<PathBuf, (Stamp, Sha256Digest)>;

fn escaped_path(path: &Path) -> String {
    let mut out = String::new();
    for chunk in path.as_os_str().as_bytes().utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch == '\\' {
                out.push_str("\\\\");
            } else if ch.is_ascii_graphic() || ch == ' ' {
                out.push(ch);
            } else {
                out.extend(ch.escape_default());
            }
        }
        for &byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

fn inventory(root: &File, cache: &Cache, protected: &OpenFiles) -> io::Result<(Vec<Entry>, Cache)> {
    let mut path_budget = MANIFEST_LIMIT as usize;
    let mut remaining = WORLD_LIMIT;
    let mut entries = Vec::new();
    let mut stamps = Cache::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(path) = pending.pop() {
        let dir = cow::descend(root, &path)?;
        for name in cow::names(&dir)? {
            let path = path.join(&name);
            path_budget = path_budget
                .checked_sub(path.as_os_str().len())
                .ok_or_else(|| invalid("world paths too large"))?;
            if entries.len() >= cow::MAX_ENTRIES {
                return Err(invalid("world exceeds entry limit"));
            }
            if path.components().count() > 256 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("world exceeds depth limit: {}", escaped_path(&path)),
                ));
            }
            if path.to_str().is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid UTF-8 path in world: {}", escaped_path(&path)),
                ));
            }
            let entry = match cow::kind(&dir, &name)? {
                FileType::Directory => {
                    let child = cow::subdir(&dir, &name)?;
                    pending.push(path.clone());
                    Entry {
                        path,
                        mode: child.metadata()?.mode() & 0o777,
                        size: 0,
                        sha256: None,
                    }
                }
                FileType::RegularFile => {
                    let file = cow::open_source(&dir, &name, protected)?;
                    let meta = file.metadata()?;
                    if meta.nlink() > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("hard link in world: {}", escaped_path(&path)),
                        ));
                    }
                    if meta.nlink() == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("file changed during capture: {}", escaped_path(&path)),
                        ));
                    }
                    remaining = remaining
                        .checked_sub(meta.len())
                        .ok_or_else(|| invalid("world exceeds 64 GiB"))?;
                    let stamp = Stamp::from(&meta);
                    let hash = match cache.get(&path) {
                        Some((old, hash)) if old == &stamp => *hash,
                        _ => cow::hash(&file)?,
                    };
                    if stamp != Stamp::from(&file.metadata()?) {
                        return Err(invalid("file changed during capture"));
                    }
                    stamps.insert(path.clone(), (stamp, hash));
                    Entry {
                        path,
                        mode: meta.mode() & 0o777,
                        size: meta.len(),
                        sha256: Some(hash),
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("symlink or special file in world: {}", escaped_path(&path)),
                    ));
                }
            };
            entries.push(entry);
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((entries, stamps))
}

pub(crate) struct Image {
    id: Sha256Digest,
    data: File,
    stamps: Arc<Cache>,
    pub manifest: Manifest,
}

impl Image {
    fn recheck_source(&self) -> io::Result<()> {
        if inventory(&self.data, &self.stamps, &OpenFiles::current()?)?.0 != self.manifest.entries {
            return Err(invalid("source changed during capture"));
        }
        Ok(())
    }

    pub(crate) fn file(&self, path: &Path) -> io::Result<File> {
        let file = cow::regular(
            &cow::parent(&self.data, path)?,
            path.file_name()
                .ok_or_else(|| invalid("missing file name"))?,
        )?;
        self.check_file(path, &file)?;
        Ok(file)
    }

    fn check_file(&self, path: &Path, file: &File) -> io::Result<()> {
        let actual = Stamp::from(&file.metadata()?);
        if self
            .stamps
            .get(path)
            .is_none_or(|(stamp, _)| *stamp != actual)
        {
            return Err(invalid("file changed after verification"));
        }
        Ok(())
    }
}

pub(crate) struct Material<'a> {
    pub source: &'a Image,
    pub entry: &'a Entry,
    pub truncate: Option<u64>,
}

pub(crate) type Layout<'a> = BTreeMap<PathBuf, Material<'a>>;

impl Image {
    pub(crate) fn layout(&self) -> Layout<'_> {
        self.manifest
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.path.clone(),
                    Material {
                        source: self,
                        entry,
                        truncate: None,
                    },
                )
            })
            .collect()
    }
}

pub struct WorldStore {
    root: PathBuf,
    snapshots: File,
    copy_mode: CopyMode,
    forks: File,
    cache: Mutex<Arc<Cache>>,
    transfer: cow::Transfer,
    wait_for_seal: fn(&Path),
    #[cfg(test)]
    pub(crate) before_snapshot_sync: fn(&Path, &str) -> io::Result<()>,
}

fn sealed_mode(entry: &Entry) -> u32 {
    if entry.sha256.is_some() { 0o400 } else { 0o500 }
}

fn verify(data: &File, manifest: &Manifest, cache: &Cache) -> io::Result<Cache> {
    let (actual, stamps) = inventory(data, cache, &OpenFiles::default())?;
    if actual.len() != manifest.entries.len()
        || actual.iter().zip(&manifest.entries).any(|(a, b)| {
            a.path != b.path || a.mode != sealed_mode(b) || a.size != b.size || a.sha256 != b.sha256
        })
    {
        return Err(invalid("snapshot contents do not match manifest"));
    }
    Ok(stamps)
}

impl WorldStore {
    /// Use a dedicated store outside the application tree.
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_copy_mode(root, CopyMode::from_env())
    }

    pub fn copy_mode(&self) -> CopyMode {
        self.copy_mode
    }

    pub fn open_with_copy_mode(root: impl AsRef<Path>, copy_mode: CopyMode) -> io::Result<Self> {
        let dir = cow::directory(root.as_ref(), true)?;
        let root = root.as_ref().canonicalize()?;
        let child = |name: &str| match cow::mkdir(&dir, name.as_ref()) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => cow::subdir(&dir, name.as_ref()),
            result => result,
        };
        let store = Self {
            copy_mode,
            snapshots: child("snapshots")?,
            forks: child("forks")?,
            root,
            cache: Mutex::default(),
            transfer: cow::clone_into,
            wait_for_seal: |_| thread::sleep(Duration::from_millis(1)),
            #[cfg(test)]
            before_snapshot_sync: |_, _| Ok(()),
        };
        dir.sync_all()?;
        store.check_storage()?;
        Ok(store)
    }

    /// Disable native clones for every new snapshot and fork made by this
    /// handle, including crash prefixes. Existing snapshots are still reused.
    #[must_use]
    pub fn with_full_copy(mut self) -> Self {
        self.copy_mode = CopyMode::ForceCopy;
        self
    }

    /// Remove abandoned, unpublished stages in this private store. A live
    /// publisher or recovery returns WouldBlock without removing anything.
    /// No published digest or fork label is a candidate for removal.
    pub fn recover_staging(&self) -> io::Result<usize> {
        self.check_storage()?;
        cow::recover(&self.snapshots, &self.forks)
    }

    fn check_storage(&self) -> io::Result<()> {
        let root = cow::directory(&self.root, false)?;
        cow::ensure_owned(&root, "snapshots".as_ref(), &self.snapshots)?;
        cow::ensure_owned(&root, "forks".as_ref(), &self.forks)?;
        for dir in [&root, &self.snapshots, &self.forks] {
            if dir.metadata()?.mode() & 0o022 != 0 {
                return Err(invalid("store must not be writable by other users"));
            }
        }
        Ok(())
    }

    pub fn snap_dir(&self, path: impl AsRef<Path>, epoch_ms: i64) -> io::Result<WorldSnapshot> {
        self.snap_with_metadata(path, epoch_ms, BTreeMap::new())
    }

    pub fn snap_with_metadata(
        &self,
        path: impl AsRef<Path>,
        epoch_ms: i64,
        metadata: BTreeMap<String, String>,
    ) -> io::Result<WorldSnapshot> {
        self.snap_with_metadata_and_stats(path, epoch_ms, metadata)
            .map(|(snapshot, _)| snapshot)
    }

    /// Per-operation counts stay outside snapshot identity. Reusing a verified
    /// snapshot performs no clones and returns zero counts.
    pub fn snap_with_metadata_and_stats(
        &self,
        path: impl AsRef<Path>,
        epoch_ms: i64,
        metadata: BTreeMap<String, String>,
    ) -> io::Result<(WorldSnapshot, CopyStats)> {
        self.capture(path.as_ref(), epoch_ms, metadata, None, File::sync_all)
    }

    /// Capture an owned, quiescent fork and record its immutable parent.
    pub fn snap_fork(&self, fork: &WorldFork, epoch_ms: i64) -> io::Result<WorldSnapshot> {
        self.snap_fork_with_metadata(fork, epoch_ms, BTreeMap::new())
    }

    /// Bind driver metadata to a captured fork without sacrificing verified lineage.
    pub fn snap_fork_with_metadata(
        &self,
        fork: &WorldFork,
        epoch_ms: i64,
        metadata: BTreeMap<String, String>,
    ) -> io::Result<WorldSnapshot> {
        self.capture(fork.path(), epoch_ms, metadata, Some(fork), File::sync_all)
            .map(|(snapshot, _)| snapshot)
    }

    fn capture(
        &self,
        path: &Path,
        epoch_ms: i64,
        metadata: BTreeMap<String, String>,
        fork: Option<&WorldFork>,
        sync_parent: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<(WorldSnapshot, CopyStats)> {
        self.check_storage()?;
        if metadata.len() > 1024
            || metadata
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
                > 1024 * 1024
        {
            return Err(invalid("excessive snapshot metadata"));
        }
        let data = cow::directory(path, false)?;
        let parent_world_sha256 = if let Some(fork) = fork {
            let label = path
                .file_name()
                .ok_or_else(|| invalid("missing fork label"))?;
            cow::ensure_owned(&self.forks, label, &fork.stage.dir)?;
            cow::ensure_owned(&self.forks, label, &data)?;
            Some(fork.parent)
        } else {
            // A path-only capture has no trusted lineage. Never mistake
            // an unpublished stage or the fork namespace for a fork.
            if let Ok(relative) = path.canonicalize()?.strip_prefix(self.root.join("forks")) {
                let label = relative.iter().next().and_then(|s| s.to_str());
                if label.is_none_or(|s| SafeSegment::new(s).is_err()) {
                    return Err(invalid("expected a published fork label"));
                }
            } else {
                cow::reject_overlap(path, &self.root)?;
            }
            None
        };
        let (entries, stamps) = inventory(&data, &Cache::new(), &OpenFiles::current()?)?;
        let manifest = Manifest {
            format: 1,
            epoch_ms,
            metadata,
            parent_world_sha256,
            entries,
        };
        let encoded = manifest.encode()?;
        let image = Image {
            id: encoded.digest(),
            data,
            stamps: Arc::new(stamps),
            manifest,
        };
        let digest = image.id.to_string();
        let name = format!("{digest}.simworld");
        // A retry must be able to verify an existing snapshot even when
        // there is no space to stage another copy. Only a missing top-level
        // entry permits staging. Missing contents are a verification error.
        match cow::kind(&self.snapshots, name.as_ref()) {
            Ok(_) => {
                drop(encoded);
                let manifest = self.inspect(&digest)?;
                image.recheck_source()?;
                return Ok((WorldSnapshot { digest, manifest }, CopyStats::default()));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let (_guard, mut stage) = cow::Stage::for_store(&self.snapshots)?;
        encoded.write(&stage.dir)?;
        let tree = cow::mkdir(&stage.dir, "data".as_ref())?;
        let stats = assemble(&tree, image.layout(), true, self.transfer, self.copy_mode)?;
        let stamps = verify(&tree, &image.manifest, &Cache::new())?;
        image.recheck_source()?;
        cow::set_mode(&stage.dir, 0o500)?;
        self.check_storage()?;
        #[cfg(test)]
        let sync_parent = |dir: &File| {
            (self.before_snapshot_sync)(&self.root, &digest)?;
            sync_parent(dir)
        };
        match stage.publish_snapshot(name.as_ref(), sync_parent) {
            Ok(()) => {
                *self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(stamps)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                self.image(&digest)?;
            }
            Err(e) => return Err(e),
        }
        Ok((
            WorldSnapshot {
                digest,
                manifest: image.manifest,
            },
            stats,
        ))
    }

    pub fn inspect(&self, digest: &str) -> io::Result<Manifest> {
        Ok(self.image(digest)?.manifest)
    }

    pub(crate) fn image(&self, id: &str) -> io::Result<Image> {
        self.check_storage()?;
        let id = id
            .parse::<Sha256Digest>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let wait = || (self.wait_for_seal)(&self.root);
        let dir = cow::published(&self.snapshots, format!("{id}.simworld").as_ref(), wait)?;
        let data = cow::subdir(&dir, "data".as_ref())?;
        if dir.metadata()?.mode() & 0o7777 != 0o500
            || data.metadata()?.mode() & 0o7777 != 0o500
            || cow::names(&dir)?.len() != 3
        {
            return Err(invalid("unsealed snapshot"));
        }
        // A racing publisher may still be syncing this entry, or its sync
        // may have failed. Darwin can apply the seal after the rename.
        #[cfg(target_os = "macos")]
        dir.sync_all()?;
        self.snapshots.sync_all()?;
        let manifest = Manifest::read(&dir, id)?;
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *cache = Arc::new(verify(&data, &manifest, &cache)?);
        Ok(Image {
            id,
            data,
            manifest,
            stamps: Arc::clone(&cache),
        })
    }

    pub fn fork_world(&self, parent_digest: &str, label: &str) -> io::Result<WorldFork> {
        let image = self.image(parent_digest)?;
        self.branch(&image, label, image.layout())
    }

    pub(crate) fn branch(
        &self,
        source: &Image,
        label: &str,
        layout: Layout<'_>,
    ) -> io::Result<WorldFork> {
        let label =
            SafeSegment::new(label).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let label = label.as_str();
        self.check_storage()?;
        let (_guard, mut stage) = cow::Stage::for_store(&self.forks)?;
        let copy_stats = assemble(&stage.dir, layout, false, self.transfer, self.copy_mode)?;
        self.check_storage()?;
        stage.publish(label.as_ref())?;
        Ok(WorldFork {
            path: self.root.join("forks").join(label),
            stage,
            copy_stats,
            parent_digest: source.id.to_string(),
            parent: source.id,
            epoch_ms: source.manifest.epoch_ms,
        })
    }
}

fn assemble(
    root: &File,
    layout: Layout<'_>,
    seal: bool,
    transfer: cow::Transfer,
    mode: CopyMode,
) -> io::Result<CopyStats> {
    let mut stats = CopyStats::default();
    let mut directories = Vec::new();
    for (path, material) in layout {
        let parent = cow::parent(root, &path)?;
        let name = path
            .file_name()
            .ok_or_else(|| invalid("missing file name"))?;
        let entry = material.entry;
        if entry.sha256.is_none() {
            cow::mkdir(&parent, name)?;
            directories.push((path, if seal { 0o500 } else { entry.mode | 0o700 }));
        } else {
            let src = material.source.file(&entry.path)?;
            // Truncated WALs need a writable handle. Use the original
            // exclusive creation descriptor even on APFS, never reopen by name.
            let mode = if material.truncate.is_some() {
                CopyMode::ForceCopy
            } else {
                mode
            };
            let (out, method) = transfer(&src, &parent, name, mode)?;
            stats.record(method);
            material.source.check_file(&entry.path, &src)?;
            if let Some(len) = material.truncate {
                out.set_len(len)?;
            }
            cow::set_mode(&out, if seal { 0o400 } else { entry.mode | 0o600 })?;
        }
    }
    for (path, mode) in directories.into_iter().rev() {
        cow::set_mode(&cow::descend(root, &path)?, mode)?;
    }
    cow::set_mode(root, if seal { 0o500 } else { 0o700 })?;
    Ok(stats)
}

#[test]
fn failed_publisher_cannot_retract_a_snapshot_accepted_by_a_peer() {
    use std::fs;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let app = tmp.path().join("app");
    fs::create_dir(&app).unwrap();
    fs::write(app.join("payload"), b"original").unwrap();
    let publisher = WorldStore::open(&root).unwrap();
    let peer = WorldStore::open(&root).unwrap();
    let mut accepted = None;
    // Interleave deterministically after the no-replace rename and before
    // the first publisher learns its directory sync failed.
    let error = publisher
        .capture(&app, 12, BTreeMap::new(), None, |_| {
            accepted = Some(peer.snap_dir(&app, 12)?);
            Err(io::ErrorKind::StorageFull.into())
        })
        .unwrap_err();
    assert!(error.get_ref().unwrap().is::<cow::DurabilityUnconfirmed>());
    let snapshot = accepted.unwrap();
    assert_eq!(peer.inspect(&snapshot.digest).unwrap(), snapshot.manifest);
    let fork = publisher.fork_world(&snapshot.digest, "retry").unwrap();
    assert_eq!(fs::read(fork.path().join("payload")).unwrap(), b"original");
    fork.cleanup().unwrap();
    let dir = root.join(format!("snapshots/{}.simworld", snapshot.digest));
    for path in [dir.join("data"), dir] {
        cow::set_mode(&File::open(path).unwrap(), 0o700).unwrap();
    }
}

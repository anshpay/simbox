//! Descriptor-relative, no-clobber cloning for Linux and macOS.
//! Source trees must be quiescent. Symlinks and special files are rejected.

use std::{
    ffi::{OsStr, OsString},
    fs::{File, Permissions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use simbox_kernel::Sha256Digest;

use crate::{invalid, open_files::OpenFiles};

#[cfg(target_os = "linux")]
mod mount;
#[cfg(target_os = "linux")]
pub(crate) use mount::{check_disjoint_mounts, check_no_submounts, mount_id};
mod recovery;
pub(crate) use recovery::{StageName, recover, recover_dir_checked};

pub(crate) const MAX_ENTRIES: usize = 100_000;
/// How many times a reader waits for a publisher to seal what it has just renamed.
const SEAL_WAITS: usize = 2_000;
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);
const DIR: OFlags = READ.union(OFlags::DIRECTORY);
const SEARCH: OFlags = {
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    // rustix does not expose Darwin's O_SEARCH as a named flag.
    #[cfg(target_os = "macos")]
    let access = OFlags::from_bits_retain(nix::libc::O_SEARCH as _);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let access = OFlags::RDONLY;
    access
        .union(OFlags::DIRECTORY)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NOFOLLOW)
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneMethod {
    Reflink,
    Copy,
}

/// Explicit copy policy threaded into `WorldStore::open_with_copy_mode` and `cow::clone_into`
/// (Stage 1). CLI/test harnesses map `SIMBOX_FORCE_COPY=1` to `CopyMode::ForceCopy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyMode {
    #[default]
    Auto,
    ForceCopy,
}

/// Serializable observed copy strategy aggregated from `cow::clone_into` (`world.rs:454`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyStrategy {
    Reflink,
    Copy,
    Mixed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyStats {
    pub reflink_files: usize,
    pub copy_files: usize,
}

impl CopyStats {
    pub fn record(&mut self, method: CloneMethod) {
        match method {
            CloneMethod::Reflink => self.reflink_files += 1,
            CloneMethod::Copy => self.copy_files += 1,
        }
    }

    pub fn strategy(&self) -> Option<CopyStrategy> {
        match (self.reflink_files, self.copy_files) {
            (0, 0) => None,
            (_, 0) => Some(CopyStrategy::Reflink),
            (0, _) => Some(CopyStrategy::Copy),
            (_, _) => Some(CopyStrategy::Mixed),
        }
    }
}

impl CopyMode {
    pub fn from_env() -> Self {
        if std::env::var_os("SIMBOX_FORCE_COPY").as_deref() == Some(OsStr::new("1")) {
            Self::ForceCopy
        } else {
            Self::Auto
        }
    }
}

/// The destination was installed, but a directory sync failed.
/// Callers can inspect `io::Error::get_ref` for this type before retrying.
#[derive(Debug)]
pub struct DurabilityUnconfirmed(pub io::Error);

impl std::fmt::Display for DurabilityUnconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "destination installed, directory sync failed: {}",
            self.0
        )
    }
}

impl std::error::Error for DurabilityUnconfirmed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// A directory was installed and its rollback could not be confirmed.
/// `destination` is the requested label, even if rollback moved the directory.
/// For a coordinated fork, retry [`crate::multi::MultiWorld::fork`] with a
/// fresh deadline. Under the writer lock it reclaims inode-claimed scratch
/// before publishing. If retraction itself failed, the label may still exist.
/// Recovery never removes published labels. Do not delete one by name.
/// For other tree clones, inspect the destination for a partial tree.
#[derive(Debug)]
pub struct RollbackUnconfirmed {
    pub destination: OsString,
    pub sync: io::Error,
    pub rollback: io::Error,
}

impl std::fmt::Display for RollbackUnconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "installed {:?}, publication failed: {}, rollback unconfirmed: {}",
            self.destination, self.sync, self.rollback
        )
    }
}

impl std::error::Error for RollbackUnconfirmed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.sync)
    }
}

fn unconfirmed(error: io::Error) -> io::Error {
    io::Error::other(DurabilityUnconfirmed(error))
}

pub(crate) fn directory(path: &Path, create: bool) -> io::Result<File> {
    // Darwin exposes the system temp directories through root-owned aliases.
    // Open their real locations directly so O_NOFOLLOW stays enabled everywhere.
    #[cfg(target_os = "macos")]
    let expanded = ["/tmp", "/var"].into_iter().find_map(|prefix| {
        path.strip_prefix(prefix)
            .ok()
            .map(|tail| PathBuf::from(format!("/private{prefix}")).join(tail))
    });
    #[cfg(target_os = "macos")]
    let path = expanded.as_deref().unwrap_or(path);
    let start = if path.is_absolute() { "/" } else { "." };
    let mut dir: File = fs::open(start, SEARCH, Mode::empty())?.into();
    for part in path.components() {
        match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => {
                dir = if create {
                    create_or_open(&dir, name, File::sync_all)?
                } else {
                    search(&dir, name)?
                };
            }
            _ => return Err(invalid("use a path without parent components")),
        }
    }
    // Only the final directory needs to be readable. Reopen the pinned inode.
    subdir(&dir, OsStr::new("."))
}

fn search(parent: &File, name: &OsStr) -> rustix::io::Result<File> {
    Ok(fs::openat(parent, name, SEARCH, Mode::empty())?.into())
}

fn create_or_open(
    parent: &File,
    name: &OsStr,
    sync_parent: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<File> {
    use rustix::io::Errno;

    let child = match search(parent, name) {
        Err(Errno::NOENT) => {
            // Get a syncable descriptor before making any change. A parent
            // may grant write and search access without granting read access.
            let dir = subdir(parent, OsStr::new("."))?;
            match fs::mkdirat(&dir, name, Mode::RWXU) {
                Ok(()) => {
                    let child = search(&dir, name)?;
                    sync_parent(&dir)?;
                    return Ok(child);
                }
                // A concurrent creator may have won. Some filesystems check
                // write access before reporting that the name already exists.
                Err(e @ (Errno::EXIST | Errno::ACCESS | Errno::ROFS)) => {
                    search(&dir, name).map_err(|_| e)?
                }
                Err(e) => return Err(e.into()),
            }
        }
        result => result?,
    };
    // An earlier mkdir may have succeeded before its sync failed. Retry on
    // parents where we could have created the entry and synced it.
    let access = fs::Access::READ_OK | fs::Access::WRITE_OK;
    match fs::accessat(parent, ".", access, AtFlags::EACCESS) {
        Ok(()) => sync_parent(&subdir(parent, OsStr::new("."))?)?,
        Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => (),
        Err(e) => return Err(e.into()),
    }
    Ok(child)
}

pub(crate) fn subdir(dir: &File, name: &OsStr) -> io::Result<File> {
    Ok(fs::openat(dir, name, DIR, Mode::empty())?.into())
}

/// Open a published directory. On macOS its publisher may have to rename it
/// write-only and seal it just afterwards, so give that moment time to pass.
/// A publisher that died in between still ends in the original refusal.
pub(crate) fn published(parent: &File, name: &OsStr, wait: impl Fn()) -> io::Result<File> {
    for _ in 0..SEAL_WAITS {
        match subdir(parent, name) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => (),
            result => return result,
        }
        let entry = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if Mode::from_raw_mode(entry.st_mode) != Mode::WUSR {
            break;
        }
        wait();
    }
    // The seal may have landed between the last refusal and that look.
    subdir(parent, name)
}

// Once a tree root is pinned, check every edge, including components reopened
// during copy or recovery. This keeps every descendant on the root's mount.
pub(crate) fn tree_subdir(parent: &File, name: &OsStr) -> io::Result<File> {
    let child = subdir(parent, name)?;
    same_mount(parent, &child)?;
    Ok(child)
}

pub(crate) fn mkdir(dir: &File, name: &OsStr) -> io::Result<File> {
    fs::mkdirat(dir, name, Mode::RWXU)?;
    tree_subdir(dir, name).inspect_err(|_| {
        let _ = fs::unlinkat(dir, name, AtFlags::REMOVEDIR);
    })
}

pub(crate) fn regular(dir: &File, name: &OsStr) -> io::Result<File> {
    open_source(dir, name, &OpenFiles::default())
}

pub(crate) fn open_source(dir: &File, name: &OsStr, protected: &OpenFiles) -> io::Result<File> {
    let prior = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    protected.check(&prior)?;
    if FileType::from_raw_mode(prior.st_mode) != FileType::RegularFile {
        return Err(invalid("expected a regular file"));
    }
    let file: File = fs::openat(dir, name, READ, Mode::empty())?.into();
    let opened = fs::fstat(&file)?;
    if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
        || opened.st_dev != prior.st_dev
        || opened.st_ino != prior.st_ino
    {
        return Err(invalid("file changed during open"));
    }
    Ok(file)
}

pub(crate) fn create_file(dir: &File, name: &OsStr) -> io::Result<File> {
    Ok(fs::openat(
        dir,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )?
    .into())
}

pub(crate) fn set_mode(file: &File, mode: u32) -> io::Result<()> {
    file.set_permissions(Permissions::from_mode(mode & 0o777))?;
    file.sync_all()
}

pub(crate) fn names(dir: &File) -> io::Result<Vec<OsString>> {
    names_checked(dir, NO_DEADLINE)
}

pub(crate) fn names_checked(
    dir: &File,
    check_deadline: CheckDeadline<'_>,
) -> io::Result<Vec<OsString>> {
    check_deadline()?;
    let mut names = Vec::new();
    for entry in fs::Dir::read_from(dir)? {
        check_deadline()?;
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            if names.len() == MAX_ENTRIES {
                return Err(invalid("directory exceeds entry limit"));
            }
            names.push(OsStr::from_bytes(name).to_owned());
        }
    }
    names.sort();
    Ok(names)
}

pub(crate) fn kind(dir: &File, name: &OsStr) -> io::Result<FileType> {
    let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(FileType::from_raw_mode(stat.st_mode))
}

fn unique() -> OsString {
    format!(".simbox-{:032x}", rand::random::<u128>()).into()
}

pub(crate) fn ensure_owned(parent: &File, name: &OsStr, file: &File) -> io::Result<()> {
    let stat = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    let held = file.metadata()?;
    if stat.st_dev as u64 != held.dev() || stat.st_ino as u64 != held.ino() {
        return Err(invalid("directory entry replaced"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn check_entry_mount(parent: &File, name: &OsStr) -> io::Result<()> {
    if mount_id(parent, name)? != mount_id(parent, OsStr::new(""))? {
        return Err(invalid("refusing to cross a mount boundary"));
    }
    Ok(())
}

pub(crate) fn same_mount(parent: &File, child: &File) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let same = mount_id(parent, OsStr::new(""))? == mount_id(child, OsStr::new(""))?;
    #[cfg(not(target_os = "linux"))]
    let same = fs::fstat(parent)?.st_dev == fs::fstat(child)?.st_dev;
    // Compare Darwin's full filesystem IDs on the pinned descriptors. Never
    // fall back to the device number alone if either query fails.
    #[cfg(target_os = "macos")]
    let same = same && fs::fstatfs(parent)?.f_fsid == fs::fstatfs(child)?.f_fsid;
    if !same {
        return Err(invalid("refusing to cross a mount boundary"));
    }
    Ok(())
}

pub(crate) type CheckDeadline<'a> = &'a dyn Fn() -> io::Result<()>;
pub(crate) const NO_DEADLINE: CheckDeadline<'static> = &|| Ok(());

// A writable fork can outgrow the capture limits. Stream files in small batches,
// rescanning after mutations since directory offsets can change on deletion.
fn drain_files(dir: &File, check_deadline: CheckDeadline<'_>) -> io::Result<Option<OsString>> {
    loop {
        check_deadline()?;
        let mut removed = 0;
        for entry in fs::Dir::read_from(dir)? {
            check_deadline()?;
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            let name = OsStr::from_bytes(name);
            if kind(dir, name)? == FileType::Directory {
                return Ok(Some(name.to_owned()));
            }
            fs::unlinkat(dir, name, AtFlags::empty())?;
            removed += 1;
            if removed == 256 {
                break;
            }
        }
        if removed == 0 {
            return Ok(None);
        }
    }
}

// Reopen an unreadable directory without ever following a user-controlled
// symlink. The caller holds the private parent's writer fence during recovery.
pub(crate) fn restore_access(
    parent: &File,
    name: &OsStr,
    before: &fs::Stat,
    mode: Mode,
) -> io::Result<File> {
    if FileType::from_raw_mode(before.st_mode) != FileType::Directory {
        return Err(invalid("expected an inaccessible directory"));
    }
    #[cfg(target_os = "linux")]
    {
        // O_PATH pins even a write-only directory. Follow only the kernel's
        // link to that descriptor, never a link in the application tree.
        use std::os::fd::AsRawFd;
        let pinned = search(parent, name)?;
        check_identity(&pinned, before)?;
        same_mount(parent, &pinned)?;
        let fds = crate::open_files::proc_fds()?;
        fs::chmodat(&fds, pinned.as_raw_fd().to_string(), mode, AtFlags::empty())?;
    }
    #[cfg(not(target_os = "linux"))]
    fs::chmodat(parent, name, mode, AtFlags::SYMLINK_NOFOLLOW)?;
    checked_subdir(parent, name, before)
}

pub(crate) fn checked_subdir(parent: &File, name: &OsStr, before: &fs::Stat) -> io::Result<File> {
    let child = tree_subdir(parent, name)?;
    check_identity(&child, before)?;
    ensure_owned(parent, name, &child)?;
    Ok(child)
}

fn check_identity(child: &File, before: &fs::Stat) -> io::Result<()> {
    let opened = fs::fstat(child)?;
    if opened.st_dev != before.st_dev || opened.st_ino != before.st_ino {
        return Err(invalid("directory replaced during open"));
    }
    Ok(())
}

fn cleanup_child(
    parent: &File,
    name: &OsStr,
    device: u64,
    expected: Option<u64>,
) -> io::Result<File> {
    let before = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if before.st_dev as u64 != device
        || expected.is_some_and(|ino| before.st_ino as u64 != ino)
        || FileType::from_raw_mode(before.st_mode) != FileType::Directory
    {
        return Err(invalid(
            "refusing to clean a replaced directory or another filesystem",
        ));
    }
    #[cfg(target_os = "linux")]
    check_entry_mount(parent, name)?;
    let child = match subdir(parent, name) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            restore_access(parent, name, &before, Mode::RWXU)?
        }
        result => result?,
    };
    check_identity(&child, &before)?;
    same_mount(parent, &child)?;
    child.set_permissions(Permissions::from_mode(0o700))?;
    Ok(child)
}

fn remove_contents(root: &File, check_deadline: CheckDeadline<'_>) -> io::Result<()> {
    let device = root.metadata()?.dev();
    let mut dir = root.try_clone()?;
    let mut ancestors = Vec::new();
    dir.set_permissions(Permissions::from_mode(0o700))?;
    loop {
        if let Some(name) = drain_files(&dir, check_deadline)? {
            check_deadline()?;
            let child = cleanup_child(&dir, &name, device, None)?;
            ancestors.push((dir.metadata()?.ino(), name));
            dir = child;
            continue;
        }
        let Some((inode, name)) = ancestors.pop() else {
            return Ok(());
        };
        // Avoid holding a descriptor per level. Check both sides of the link
        // before using a reopened parent, in case the child was moved.
        check_deadline()?;
        let parent = subdir(&dir, OsStr::new(".."))?;
        let meta = parent.metadata()?;
        if meta.dev() != device || meta.ino() != inode {
            return Err(invalid("cleanup parent replaced"));
        }
        same_mount(&dir, &parent)?;
        ensure_owned(&parent, &name, &dir)?;
        fs::unlinkat(&parent, &name, AtFlags::REMOVEDIR)?;
        dir = parent;
    }
}

pub(crate) struct Stage {
    parent: File,
    name: OsString,
    pub dir: File,
    remove: bool,
}

enum Publication<'a> {
    Snapshot,
    Tree,
    CoordinatedFork {
        claim: OsString,
        check_deadline: CheckDeadline<'a>,
    },
}

impl Stage {
    pub fn new(parent: &File) -> io::Result<Self> {
        Self::create(parent, unique())
    }

    fn create(parent: &File, name: OsString) -> io::Result<Self> {
        // Drop needs both named and descriptor mount IDs. Probe both before
        // allocating scratch, including for standalone clones without recovery.
        #[cfg(target_os = "linux")]
        check_entry_mount(parent, OsStr::new("."))?;
        let parent = parent.try_clone()?;
        let dir = mkdir(&parent, &name)?;
        Ok(Self {
            parent,
            name,
            dir,
            remove: true,
        })
    }

    // Coordinated cuts and forks reclaim scratch under the writer fence
    // and deadline. Drop must never walk either tree.
    pub(crate) fn coordinated(parent: &File) -> io::Result<Self> {
        let mut stage = Self::claimed(parent)?;
        stage.remove = false;
        Ok(stage)
    }

    fn rename(&mut self, name: &OsStr) -> io::Result<()> {
        ensure_owned(&self.parent, &self.name, &self.dir)?;
        publish(&self.parent, &self.name, &self.parent, name, true)?;
        self.name = name.into();
        // From here on, rollback must be explicit and report any failure.
        self.remove = false;
        Ok(())
    }

    fn rollback(
        &mut self,
        error: io::Error,
        claim: Option<&OsStr>,
        check_deadline: CheckDeadline<'_>,
    ) -> io::Result<()> {
        let destination = self.name.clone();
        // Retract a coordinated fork under the writer lock even if the
        // publication sync exhausted the deadline. Never start deleting at
        // the public label or overwrite a replacement at either name.
        let retract = match claim {
            Some(name) => self.rename(name).and_then(|()| {
                check_deadline()?;
                self.parent.sync_all()
            }),
            None => Ok(()),
        };
        match retract.and_then(|()| self.cleanup_checked(check_deadline)) {
            Ok(()) => Err(error),
            Err(rollback) => Err(io::Error::other(RollbackUnconfirmed {
                destination,
                sync: error,
                rollback,
            })),
        }
    }

    // macOS 15 can require write access even within one parent. Deny both
    // listing and traversal while granting that right on the pinned stage.
    #[cfg(any(target_os = "macos", test))]
    fn rename_write_only<E: From<io::Error>>(
        &mut self,
        name: &OsStr,
        denied: io::Error,
        verify: impl FnOnce(&File) -> Result<(), E>,
    ) -> Result<(), E> {
        let mode = self.dir.metadata()?.permissions();
        if mode.mode() & 0o200 != 0 {
            return Err(denied.into());
        }
        let deferred = !self.remove;
        ensure_owned(&self.parent, &self.name, &self.dir)?;
        self.dir.set_permissions(Permissions::from_mode(0o200))?;
        verify(&self.dir)?;
        self.rename(name)?;
        if let Err(e) = self.dir.set_permissions(mode) {
            // A coordinated generation is committed by rename. Recovery
            // will verify it and restore the seal under the writer lock.
            if deferred {
                return Err(unconfirmed(e).into());
            }
            return self.rollback(e, None, NO_DEADLINE).map_err(E::from);
        }
        Ok(())
    }

    fn install<E: From<io::Error>>(
        &mut self,
        name: &OsStr,
        publication: Publication<'_>,
        sync_parent: impl FnOnce(&File) -> io::Result<()>,
        verify: impl Fn(&File) -> Result<(), E>,
    ) -> Result<(), E> {
        self.dir.sync_all()?;
        verify(&self.dir)?;
        let sync = match self.rename(name) {
            Ok(()) => Ok(()),
            #[cfg(target_os = "macos")]
            Err(e) if e.raw_os_error() == Some(nix::libc::EACCES) => {
                self.rename_write_only(name, e, verify)?;
                self.dir.sync_all()
            }
            Err(e) => return Err(e.into()),
        };
        match sync.and_then(|()| sync_parent(&self.parent)) {
            Ok(()) => Ok(()),
            // Another reader can already hold the sealed snapshot. Never
            // retract it, even if syncing the seal or parent failed.
            Err(e) => match publication {
                Publication::Snapshot => Err(unconfirmed(e).into()),
                Publication::Tree => self.rollback(e, None, NO_DEADLINE).map_err(E::from),
                Publication::CoordinatedFork {
                    claim,
                    check_deadline,
                } => self
                    .rollback(e, Some(&claim), check_deadline)
                    .map_err(E::from),
            },
        }
    }

    pub fn publish_snapshot(
        &mut self,
        name: &OsStr,
        sync_parent: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        self.publish_snapshot_checked(name, sync_parent, |_| Ok(()))
    }

    pub(crate) fn publish_snapshot_checked(
        &mut self,
        name: &OsStr,
        sync_parent: impl FnOnce(&File) -> io::Result<()>,
        verify: impl Fn(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        self.install(name, Publication::Snapshot, sync_parent, verify)
    }

    pub fn publish(&mut self, name: &OsStr) -> io::Result<()> {
        self.publish_checked(name, |_| Ok(()))
    }

    /// Recheck staged inputs after the directory sync, just before each rename.
    pub fn publish_checked<E: From<io::Error>>(
        &mut self,
        name: &OsStr,
        verify: impl Fn(&File) -> Result<(), E>,
    ) -> Result<(), E> {
        self.install(name, Publication::Tree, File::sync_all, verify)
    }

    pub(crate) fn publish_coordinated_fork(
        &mut self,
        name: &OsStr,
        sync_parent: impl FnOnce(&File) -> io::Result<()>,
        verify: impl Fn(&File) -> io::Result<()>,
        check_deadline: CheckDeadline<'_>,
    ) -> io::Result<()> {
        let publication = Publication::CoordinatedFork {
            claim: self.name.clone(),
            check_deadline,
        };
        self.install(name, publication, sync_parent, verify)
    }

    pub fn cleanup(&mut self) -> io::Result<()> {
        self.cleanup_checked(NO_DEADLINE)
    }

    fn cleanup_checked(&mut self, check_deadline: CheckDeadline<'_>) -> io::Result<()> {
        check_deadline()?;
        ensure_owned(&self.parent, &self.name, &self.dir)?;
        self.remove_owned(check_deadline)?;
        self.remove = false;
        check_deadline()?;
        self.parent.sync_all()
    }

    pub(crate) fn cleanup_published(&self) -> io::Result<()> {
        // Only absence of the original label is idempotent. Never swallow
        // NotFound from a traversal interrupted by another mutation.
        match ensure_owned(&self.parent, &self.name, &self.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
            Ok(()) => self.remove_owned(NO_DEADLINE)?,
        }
        self.parent.sync_all()
    }

    fn remove_owned(&self, check_deadline: CheckDeadline<'_>) -> io::Result<()> {
        same_mount(&self.parent, &self.dir)?;
        #[cfg(target_os = "linux")]
        check_entry_mount(&self.parent, &self.name)?;
        remove_contents(&self.dir, check_deadline)?;
        check_deadline()?;
        ensure_owned(&self.parent, &self.name, &self.dir)?;
        fs::unlinkat(&self.parent, &self.name, AtFlags::REMOVEDIR)?;
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if self.remove {
            let _ = self.cleanup();
        }
    }
}

fn publish(from: &File, old: &OsStr, to: &File, new: &OsStr, directory: bool) -> io::Result<()> {
    use rustix::io::Errno;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    match fs::renameat_with(from, old, to, new, fs::RenameFlags::NOREPLACE) {
        Ok(()) => return Ok(()),
        Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => (),
        Err(e) => return Err(e.into()),
    }
    if !directory {
        fs::linkat(from, old, to, new, AtFlags::empty())?;
        return Ok(());
    }
    // A check followed by rename can clobber another publisher's empty
    // directory. A lock cannot exclude non-cooperating writers.
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "filesystem lacks atomic no-replace directory rename",
    ))
}

pub(crate) type Transfer = fn(&File, &File, &OsStr, CopyMode) -> io::Result<(File, CloneMethod)>;

pub(crate) fn clone_into(
    src: &File,
    dest: &File,
    name: &OsStr,
    mode: CopyMode,
) -> io::Result<(File, CloneMethod)> {
    clone_into_with(src, dest, name, mode == CopyMode::Auto, |src, out, size| {
        copy_bytes_known(src, size, out)
    })
}

pub(crate) fn clone_into_with(
    src: &File,
    dest: &File,
    name: &OsStr,
    accelerate: bool,
    copy: impl FnOnce(&File, &mut File, u64) -> io::Result<()>,
) -> io::Result<(File, CloneMethod)> {
    #[cfg(target_os = "macos")]
    if accelerate && fs::fclonefileat(src, dest, name, fs::CloneFlags::NOOWNERCOPY).is_ok() {
        return Ok((regular(dest, name)?, CloneMethod::Reflink));
    }
    let mut out = create_file(dest, name)?;
    #[cfg(target_os = "linux")]
    if accelerate && fs::ioctl_ficlone(&out, src).is_ok() {
        return Ok((out, CloneMethod::Reflink));
    }
    let size = src.metadata()?.len();
    ensure_space(dest, size)?;
    out.set_len(0)?;
    copy(src, &mut out, size)?;
    if src.metadata()?.len() != size {
        return Err(invalid("source changed while copying"));
    }
    Ok((out, CloneMethod::Copy))
}

fn read_retry(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

// A File-to-File io::copy can use copy_file_range, which can itself
// reflink. Explicit reads and writes exercise the full allocation path.
fn ensure_space(dest: &File, size: u64) -> io::Result<()> {
    let space = fs::fstatvfs(dest)?;
    if size > space.f_bavail.saturating_mul(space.f_frsize) {
        return Err(io::ErrorKind::StorageFull.into());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn copy_bytes(src: &File, dest: &File, out: impl Write) -> io::Result<()> {
    let size = src.metadata()?.len();
    ensure_space(dest, size)?;
    copy_bytes_known(src, size, out)
}

pub(crate) fn copy_bytes_known(src: &File, size: u64, mut out: impl Write) -> io::Result<()> {
    let mut reader = src.take(size);
    let mut buf = [0; 64 * 1024];
    while reader.limit() > 0 {
        let n = read_retry(&mut reader, &mut buf)?;
        if n == 0 {
            return Err(invalid("source changed while copying"));
        }
        out.write_all(&buf[..n])?;
    }
    // Take stops at its budget even when the file still has readable
    // bytes (including zero-sized procfs files). Probe the original fd.
    if read_retry(&mut reader.into_inner(), &mut buf[..1])? != 0 || src.metadata()?.len() != size {
        return Err(invalid("source changed while copying"));
    }
    Ok(())
}

fn split(path: &Path) -> io::Result<(File, &OsStr)> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("expected a file name"))?;
    Ok((
        directory(
            path.parent().ok_or_else(|| invalid("missing parent"))?,
            false,
        )?,
        name,
    ))
}

/// Atomically publish a new, independent inode. Existing destinations are errors.
/// A [DurabilityUnconfirmed] error leaves the installed file in place.
pub fn clone_file_cow(source: impl AsRef<Path>, dest: impl AsRef<Path>) -> io::Result<CloneMethod> {
    clone_file_with(source.as_ref(), dest.as_ref(), File::sync_all)
}

fn clone_file_with(
    source: &Path,
    dest: &Path,
    sync_parent: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<CloneMethod> {
    let (src_dir, src_name) = split(source)?;
    let src = open_source(&src_dir, src_name, &OpenFiles::current()?)?;
    let prior = src.metadata()?;
    let (parent, name) = split(dest)?;
    let stage = Stage::new(&parent)?;
    let tmp = OsStr::new("data");
    let (out, method) = clone_into(&src, &stage.dir, tmp, CopyMode::from_env())?;
    let current = src.metadata()?;
    if prior.len() != current.len()
        || prior.ctime() != current.ctime()
        || prior.ctime_nsec() != current.ctime_nsec()
    {
        return Err(invalid("source changed during clone"));
    }
    set_mode(&out, prior.mode())?;
    stage.dir.sync_all()?;
    ensure_owned(&stage.dir, tmp, &out)?;
    publish(&stage.dir, tmp, &parent, name, false)?;
    sync_parent(&parent).map_err(unconfirmed)?;
    Ok(method)
}

pub(crate) fn reject_overlap(a: &Path, b: &Path) -> io::Result<()> {
    let a = a.canonicalize()?;
    let b = b.canonicalize()?;
    if a.starts_with(&b) || b.starts_with(&a) {
        return Err(invalid("source and destination overlap"));
    }
    Ok(())
}

pub(crate) fn hash(file: &File) -> io::Result<Sha256Digest> {
    let mut hasher = Sha256::new();
    let mut bytes = [0; 64 * 1024];
    let mut reader = file.take(file.metadata()?.len().saturating_add(1));
    loop {
        let n = reader.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        hasher.update(&bytes[..n]);
    }
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

pub(crate) fn descend(root: &File, relative: &Path) -> io::Result<File> {
    let mut dir = root.try_clone()?;
    for part in relative.components() {
        let Component::Normal(name) = part else {
            return Err(invalid("expected a relative path"));
        };
        dir = tree_subdir(&dir, name)?;
    }
    Ok(dir)
}

/// Fsync a directory tree bottom-up. Directory creation and entry publication
/// are separate operations, so syncing only the leaf containing a file does not
/// make deeper parent names durable after a crash.
pub(crate) fn sync_tree(root: &File) -> io::Result<()> {
    fn sync_dir(dir: &File) -> io::Result<()> {
        for name in names(dir)? {
            if kind(dir, &name)? == FileType::Directory {
                let child = tree_subdir(dir, &name)?;
                sync_dir(&child)?;
            }
        }
        dir.sync_all()
    }

    sync_dir(root)
}

pub(crate) fn parent(root: &File, path: &Path) -> io::Result<File> {
    descend(
        root,
        path.parent()
            .ok_or_else(|| invalid("expected a child path"))?,
    )
}

/// Publish a complete tree, including SQLite journals and sidecars, in one rename.
pub fn clone_tree_cow(source: impl AsRef<Path>, dest: impl AsRef<Path>) -> io::Result<()> {
    let src = directory(source.as_ref(), false)?;
    let (out, name) = split(dest.as_ref())?;
    let target: PathBuf = std::path::absolute(dest.as_ref())?
        .parent()
        .ok_or_else(|| invalid("missing parent"))?
        .canonicalize()?
        .join(name);
    if target.starts_with(source.as_ref().canonicalize()?) {
        return Err(invalid("destination inside source"));
    }
    let mut stage = Stage::new(&out)?;
    let mut budget = MAX_ENTRIES;
    clone_children(
        &src,
        &stage.dir,
        0,
        &mut budget,
        &OpenFiles::current()?,
        CopyMode::from_env(),
    )?;
    set_mode(&stage.dir, src.metadata()?.mode())?;
    stage.publish(name)
}

fn clone_children(
    src: &File,
    out: &File,
    depth: usize,
    budget: &mut usize,
    protected: &OpenFiles,
    mode: CopyMode,
) -> io::Result<()> {
    if depth > 256 {
        return Err(invalid("tree too deep"));
    }
    for name in names(src)? {
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| invalid("tree exceeds entry limit"))?;
        match kind(src, &name)? {
            FileType::Directory => {
                let dir = tree_subdir(src, &name)?;
                let child = mkdir(out, &name)?;
                clone_children(&dir, &child, depth + 1, budget, protected, mode)?;
                set_mode(&child, dir.metadata()?.mode())?;
            }
            FileType::RegularFile => {
                let file = open_source(src, &name, protected)?;
                let meta = file.metadata()?;
                if meta.nlink() > 1 {
                    return Err(invalid("hard link in tree"));
                }
                let (child, _) = clone_into(&file, out, &name, mode)?;
                set_mode(&child, meta.mode())?;
            }
            _ => return Err(invalid("symlink or special file in tree")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn tree_subdir_rejects_a_different_filesystem() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let parent = File::open(tmp.path())?;
        std::fs::create_dir(tmp.path().join("child"))?;
        let child = tree_subdir(&parent, "child".as_ref())?;
        ensure_owned(&parent, "child".as_ref(), &child)?;

        // procfs on Linux and devfs on Darwin are real unprivileged boundaries.
        let root = File::open("/")?;
        #[cfg(target_os = "linux")]
        let name = OsStr::new("proc");
        #[cfg(target_os = "macos")]
        let name = OsStr::new("dev");
        let mounted = subdir(&root, name)?;
        assert_ne!(root.metadata()?.dev(), mounted.metadata()?.dev());
        assert_eq!(
            tree_subdir(&root, name).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unshared_files_restore_access_only_to_the_workers_pinned_directory() -> io::Result<()> {
        use nix::sched::{CloneFlags, unshare};
        use std::os::fd::AsRawFd;

        let tmp = tempfile::tempdir()?;
        let parent = File::open(tmp.path())?;
        let name = OsStr::new("stage");
        let stage = mkdir(&parent, name)?;
        set_mode(&stage, 0o200)?;
        let before = fs::fstat(&stage)?;
        let unrelated = create_file(&parent, "unrelated".as_ref())?;
        set_mode(&unrelated, 0o600)?;
        let slot = unrelated.as_raw_fd();

        let restored = std::thread::scope(|scope| {
            scope
                .spawn(|| -> io::Result<()> {
                    unshare(CloneFlags::CLONE_FILES)?;
                    // Free only the worker's copy. Fill lower gaps left by parallel
                    // tests so the next open in restore_access must reuse this slot.
                    nix::unistd::close(slot)?;
                    let mut lower = Vec::new();
                    loop {
                        let probe = parent.try_clone()?;
                        if probe.as_raw_fd() == slot {
                            break;
                        }
                        assert!(probe.as_raw_fd() < slot);
                        lower.push(probe);
                    }
                    restore_access(&parent, name, &before, Mode::RWXU)?;
                    Ok(())
                })
                .join()
                .unwrap()
        });

        assert_eq!(unrelated.metadata()?.mode() & 0o777, 0o600);
        restored?;
        assert_eq!(stage.metadata()?.mode() & 0o777, 0o700);
        Ok(())
    }

    #[test]
    fn publishes_writable_and_sealed_directories_without_clobbering() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = File::open(tmp.path()).unwrap();
        for mode in [0o700, 0o500, 0o555] {
            let name = OsStr::new("published");
            let mut stage = Stage::new(&parent).unwrap();
            set_mode(&stage.dir, mode).unwrap();
            stage
                .publish(name)
                .unwrap_or_else(|e| panic!("install mode {mode:o}: {e}"));
            let installed = subdir(&parent, name).unwrap();
            assert_eq!(installed.metadata().unwrap().mode() & 0o777, mode);
            let mut rival = Stage::new(&parent).unwrap();
            set_mode(&rival.dir, mode).unwrap();
            assert_eq!(
                rival.publish(name).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            ensure_owned(&parent, name, &installed).unwrap();
            stage.cleanup().unwrap();
        }
    }

    #[test]
    fn write_only_retry_checks_the_fence_before_renaming() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let parent = directory(tmp.path(), false)?;
        let mut stage = Stage::coordinated(&parent)?;
        set_mode(&stage.dir, 0o500)?;
        let result = stage.rename_write_only::<io::Error>(
            OsStr::new("generation"),
            io::ErrorKind::PermissionDenied.into(),
            |dir| {
                assert_eq!(dir.metadata()?.mode() & 0o7777, 0o200);
                Err(io::ErrorKind::TimedOut.into())
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(!tmp.path().join("generation").exists());
        stage.cleanup()
    }

    #[test]
    fn write_only_rename_fallback_restores_the_coordinated_seal() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = directory(tmp.path(), false).unwrap();
        let mut stage = Stage::coordinated(&parent).unwrap();
        set_mode(&stage.dir, 0o500).unwrap();
        let name = OsStr::new("generation");
        stage
            .rename_write_only::<io::Error>(
                name,
                io::ErrorKind::PermissionDenied.into(),
                |_| Ok(()),
            )
            .unwrap();
        ensure_owned(&parent, name, &stage.dir).unwrap();
        assert_eq!(stage.dir.metadata().unwrap().mode() & 0o7777, 0o500);
        stage.cleanup().unwrap();
    }

    #[test]
    fn creation_retries_sync_even_when_the_directory_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = directory(tmp.path(), false).unwrap();
        let name = OsStr::new("store");
        for _ in 0..2 {
            let error = create_or_open(&parent, name, |_| Err(io::ErrorKind::StorageFull.into()))
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::StorageFull);
            assert!(tmp.path().join(name).is_dir());
        }
        let child = create_or_open(&parent, name, File::sync_all).unwrap();
        ensure_owned(&parent, name, &child).unwrap();
    }

    #[test]
    fn failed_parent_sync_removes_only_the_just_published_stage() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = directory(tmp.path(), false).unwrap();
        let name = OsStr::new("fork");
        let mut stage = Stage::new(&parent).unwrap();
        let entry = create_file(&stage.dir, "entry".as_ref()).unwrap();
        set_mode(&entry, 0o400).unwrap();
        set_mode(&stage.dir, 0o500).unwrap();
        let error = stage
            .install(
                name,
                Publication::Tree,
                |_| {
                    assert!(tmp.path().join(name).exists());
                    Err(io::ErrorKind::StorageFull.into())
                },
                |_| Ok::<_, io::Error>(()),
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        assert!(names(&parent).unwrap().is_empty());
    }

    #[test]
    fn failed_rollback_reports_the_label_and_preserves_its_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = directory(tmp.path(), false).unwrap();
        let mut stage = Stage::new(&parent).unwrap();
        let name = OsStr::new("fork");
        let error = stage
            .install(
                name,
                Publication::Tree,
                |dir| {
                    fs::renameat(dir, name, dir, "moved")?;
                    mkdir(dir, name)?;
                    Err(io::ErrorKind::StorageFull.into())
                },
                |_| Ok::<_, io::Error>(()),
            )
            .unwrap_err();
        let failure = error
            .get_ref()
            .unwrap()
            .downcast_ref::<RollbackUnconfirmed>()
            .unwrap();
        assert_eq!(failure.destination, name);
        assert_eq!(failure.sync.kind(), io::ErrorKind::StorageFull);
        assert_eq!(failure.rollback.kind(), io::ErrorKind::InvalidInput);
        drop(stage);
        assert!(tmp.path().join(name).is_dir());
        assert!(tmp.path().join("moved").is_dir());
    }

    #[test]
    fn forced_copy_is_independent_even_on_reflink_filesystems() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = directory(tmp.path(), false).unwrap();
        std::fs::write(tmp.path().join("src"), b"prior").unwrap();
        let src = regular(&parent, "src".as_ref()).unwrap();
        let (out, method) =
            clone_into(&src, &parent, "copy".as_ref(), CopyMode::ForceCopy).unwrap();
        assert_eq!(method, CloneMethod::Copy);
        assert_eq!(std::fs::read(tmp.path().join("copy")).unwrap(), b"prior");
        out.set_len(1).unwrap();
        assert_eq!(src.metadata().unwrap().len(), 5);

        let empty = create_file(&parent, "empty".as_ref()).unwrap();
        let (out, method) =
            clone_into(&empty, &parent, "empty-copy".as_ref(), CopyMode::ForceCopy).unwrap();
        assert_eq!(method, CloneMethod::Copy);
        assert_eq!(out.metadata().unwrap().len(), 0);
    }

    #[test]
    fn failed_file_sync_reports_an_installed_clone() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("copy");
        std::fs::write(&src, b"original").unwrap();
        let error =
            clone_file_with(&src, &dst, |_| Err(io::ErrorKind::StorageFull.into())).unwrap_err();
        let failure = error
            .get_ref()
            .unwrap()
            .downcast_ref::<DurabilityUnconfirmed>()
            .unwrap();
        assert_eq!(failure.0.kind(), io::ErrorKind::StorageFull);
        assert_eq!(std::fs::read(&dst).unwrap(), b"original");
        assert_eq!(
            clone_file_cow(&src, &dst).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 2);
    }
}

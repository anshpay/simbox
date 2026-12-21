//! Only the dedicated store reserves these names. Standalone clones in
//! arbitrary user directories never authorize a recovery sweep.
use super::{
    CheckDeadline, NO_DEADLINE, Stage, cleanup_child, ensure_owned, names_checked, publish, subdir,
};
use std::{ffi::OsStr, fs::File, io, os::unix::fs::MetadataExt};

const NEW: &str = ".simbox-new-v1-";
const STAGED: &str = ".simbox-stage-v1-";

impl Stage {
    /// Hold the independent shared lock through cleanup or publication,
    /// never for the lifetime of a returned fork.
    pub(crate) fn for_store(parent: &File) -> io::Result<(File, Self)> {
        // A dup would share the store's open file description and lock.
        let guard = subdir(parent, OsStr::new("."))?;
        guard.try_lock_shared()?;
        Ok((guard, Self::claimed(parent)?))
    }

    /// The caller holds either the store guard or the coordinated writer lock.
    pub(crate) fn claimed(parent: &File) -> io::Result<Self> {
        let nonce = rand::random::<u128>();
        let mut stage = Self::create(parent, format!("{NEW}{nonce:032x}").into())?;
        // Bind the reserved name to this inode before writing any payload.
        // A crash before this rename leaves at most an empty directory.
        let ino = stage.dir.metadata()?.ino();
        let claimed = format!("{STAGED}{ino:016x}-{nonce:032x}");
        ensure_owned(parent, &stage.name, &stage.dir)?;
        publish(parent, &stage.name, parent, claimed.as_ref(), true)?;
        stage.name = claimed.into();
        Ok(stage)
    }
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(crate) enum StageName {
    Empty,
    Claimed(u64),
}

impl StageName {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        if text.strip_prefix(NEW).is_some_and(|n| hex(n, 32)) {
            return Some(Self::Empty);
        }
        let (id, nonce) = text.strip_prefix(STAGED)?.split_once('-')?;
        if !hex(id, 16) || !hex(nonce, 32) {
            return None;
        }
        Some(Self::Claimed(u64::from_str_radix(id, 16).ok()?))
    }
}

fn reap(parent: &File, check_deadline: CheckDeadline<'_>) -> io::Result<usize> {
    check_deadline()?;
    let device = parent.metadata()?.dev();
    let mut removed = 0;
    for name in names_checked(parent, check_deadline)? {
        check_deadline()?;
        let Some(claim) = name.to_str().and_then(StageName::parse) else {
            continue;
        };
        let StageName::Claimed(ino) = claim else {
            // Never descend into a directory without an inode claim.
            rustix::fs::unlinkat(parent, &name, rustix::fs::AtFlags::REMOVEDIR)?;
            removed += 1;
            continue;
        };
        let dir = cleanup_child(parent, &name, device, Some(ino))?;
        let mut stage = Stage {
            parent: parent.try_clone()?,
            dir,
            name,
            remove: false,
        };
        stage.cleanup_checked(check_deadline)?;
        removed += 1;
    }
    check_deadline()?;
    parent.sync_all()?;
    Ok(removed)
}

pub(crate) fn recover_dir_checked(
    dir: &File,
    check_deadline: CheckDeadline<'_>,
) -> io::Result<usize> {
    check_deadline()?;
    let lock = subdir(dir, OsStr::new("."))?;
    lock.try_lock()?;
    let result = reap(&lock, check_deadline);
    let _ = lock.unlock();
    result
}

pub(crate) fn recover(snapshots: &File, forks: &File) -> io::Result<usize> {
    // Acquire both before mutating either. Competing publishers and
    // recoveries get WouldBlock instead of waiting for unbounded I/O.
    let snapshots = subdir(snapshots, OsStr::new("."))?;
    let forks = subdir(forks, OsStr::new("."))?;
    snapshots.try_lock()?;
    forks.try_lock()?;
    Ok(reap(&snapshots, NO_DEADLINE)? + reap(&forks, NO_DEADLINE)?)
}

#[test]
fn empty_reservations_and_inaccessible_stages_are_recoverable() -> io::Result<()> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let store = crate::WorldStore::open(tmp.path())?;
    let forks = tmp.path().join("forks");
    let empty = forks.join(format!("{NEW}{:032x}", 1));
    fs::create_dir(&empty)?;
    fs::write(empty.join("keep"), b"unclaimed")?;
    let parent = File::open(&forks)?;
    assert_eq!(
        reap(&parent, NO_DEADLINE).unwrap_err().kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    fs::remove_file(empty.join("keep"))?;
    let (guard, mut stage) = Stage::for_store(&parent)?;
    super::create_file(&stage.dir, "partial".as_ref())?;
    stage
        .dir
        .set_permissions(fs::Permissions::from_mode(0o200))?;
    stage.remove = false;
    drop(stage);
    // A concurrent test can fork before close, retaining the shared lock
    // until exec. End this simulated writer explicitly before recovery.
    guard.unlock()?;
    assert_eq!(store.recover_staging()?, 2);
    assert!(super::names(&parent)?.is_empty());
    Ok(())
}

#[test]
fn recover_dir_checked_preserves_claim_on_timeout_and_resumes() -> io::Result<()> {
    use std::cell::Cell;

    let tmp = tempfile::tempdir()?;
    let parent = File::open(tmp.path())?;
    let (guard, mut stage) = Stage::for_store(&parent)?;
    for name in ["a", "b", "c"] {
        super::create_file(&stage.dir, name.as_ref())?;
    }
    let stage_name = stage.name.clone();
    stage.remove = false;
    drop(stage);
    guard.unlock()?;

    // Timeout during directory enumeration must preserve the claim.
    let enum_calls = Cell::new(0usize);
    let err = recover_dir_checked(&parent, &|| {
        let n = enum_calls.get();
        enum_calls.set(n + 1);
        if n >= 3 {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(super::names(&parent)?, std::slice::from_ref(&stage_name));

    // Timeout mid-cleanup after enumeration must also preserve the claim.
    let cleanup_calls = Cell::new(0usize);
    let err = recover_dir_checked(&parent, &|| {
        let n = cleanup_calls.get();
        cleanup_calls.set(n + 1);
        if n >= 10 {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(super::names(&parent)?, [stage_name]);
    assert_eq!(recover_dir_checked(&parent, NO_DEADLINE)?, 1);
    assert!(super::names(&parent)?.is_empty());
    Ok(())
}

//! Only the dedicated store reserves these names. Standalone clones in
//! arbitrary user directories never authorize a recovery sweep.
use super::{Stage, cleanup_child, ensure_owned, names, publish, subdir};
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
        let nonce = rand::random::<u128>();
        let mut stage = Self::create(parent, format!("{NEW}{nonce:032x}").into())?;
        // Bind the reserved name to this inode before writing any payload.
        // A crash before this rename leaves at most an empty directory.
        let ino = stage.dir.metadata()?.ino();
        let claimed = format!("{STAGED}{ino:016x}-{nonce:032x}");
        ensure_owned(parent, &stage.name, &stage.dir)?;
        publish(parent, &stage.name, parent, claimed.as_ref(), true)?;
        stage.name = claimed.into();
        Ok((guard, stage))
    }
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn reap(parent: &File) -> io::Result<usize> {
    let device = parent.metadata()?.dev();
    let mut removed = 0;
    for name in names(parent)? {
        let Some(text) = name.to_str() else { continue };
        if text.strip_prefix(NEW).is_some_and(|n| hex(n, 32)) {
            // Never descend into a directory without an inode claim.
            rustix::fs::unlinkat(parent, &name, rustix::fs::AtFlags::REMOVEDIR)?;
        } else if let Some((id, _)) = text
            .strip_prefix(STAGED)
            .and_then(|s| s.split_once('-'))
            .filter(|(id, nonce)| hex(id, 16) && hex(nonce, 32))
        {
            let ino = u64::from_str_radix(id, 16).map_err(io::Error::other)?;
            let dir = cleanup_child(parent, &name, device, Some(ino))?;
            let mut stage = Stage {
                parent: parent.try_clone()?,
                dir,
                name,
                remove: false,
            };
            stage.cleanup()?;
        } else {
            continue;
        }
        removed += 1;
    }
    parent.sync_all()?;
    Ok(removed)
}

pub(crate) fn recover(snapshots: &File, forks: &File) -> io::Result<usize> {
    // Acquire both before mutating either. Competing publishers and
    // recoveries get WouldBlock instead of waiting for unbounded I/O.
    let snapshots = subdir(snapshots, OsStr::new("."))?;
    let forks = subdir(forks, OsStr::new("."))?;
    snapshots.try_lock()?;
    forks.try_lock()?;
    Ok(reap(&snapshots)? + reap(&forks)?)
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
        reap(&parent).unwrap_err().kind(),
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
    assert!(names(&parent)?.is_empty());
    Ok(())
}

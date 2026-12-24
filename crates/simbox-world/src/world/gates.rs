//! Drive the production publication paths. The only injected boundary is
//! the per-file transfer, after the parent and private stage are pinned.
use super::{File, WorldStore, cow, io};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

#[path = "../../tests/common/mod.rs"]
mod common;

mod measurements;

fn only(dir: &Path) -> std::path::PathBuf {
    let mut entries = fs::read_dir(dir).unwrap();
    let first = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    first
}

const CHILD: &str = "SIMBOX_TEST_INTERRUPT_TRANSFER";

fn interrupt(operation: &str) -> io::Result<()> {
    let mut store = WorldStore::open("store")?;
    store.transfer = |src, parent, name, _| {
        let mut out = cow::create_file(parent, name)?;
        let mut first = [0; 17];
        src.take(17).read_exact(&mut first)?;
        out.write_all(&first)?;
        out.sync_all()?;
        File::create_new("ready")?;
        // The parent can now inspect the incomplete stage and kill us.
        std::thread::sleep(Duration::from_secs(20));
        Err(io::ErrorKind::TimedOut.into())
    };
    if operation == "snap" {
        store.snap_dir("source", 18)?;
    } else {
        store.fork_world(operation, "retry")?;
    }
    Err(io::Error::other("transfer never interrupted"))
}

#[test]
fn kill_during_copy_then_recover() -> io::Result<()> {
    if let Ok(operation) = std::env::var(CHILD) {
        return interrupt(&operation);
    }
    let tmp = common::Fixture::new();
    let root = tmp.path().join("store");
    let app = tmp.path().join("source");
    fs::create_dir(&app)?;
    let data = vec![42; 131_073];
    fs::write(app.join("payload"), &data)?;
    let store = WorldStore::open(&root)?.with_full_copy();
    let snapshot = store.snap_dir(&app, 17)?;
    let sealed = only(&root.join("snapshots"));
    let held = store.fork_world(&snapshot.digest, "held")?;
    for (operation, directory) in [("snap", "snapshots"), (snapshot.digest.as_str(), "forks")] {
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--exact", "world::gates::kill_during_copy_then_recover"])
            .env(CHILD, operation)
            .current_dir(tmp.path())
            .spawn()?;
        let end = Instant::now() + Duration::from_secs(10);
        let ready = tmp.path().join("ready");
        let observed = (|| -> io::Result<()> {
            while !ready.try_exists()? {
                if child.try_wait()?.is_some() || Instant::now() >= end {
                    return Err(io::Error::other("child failed to reach the partial write"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let stage = fs::read_dir(root.join(directory))?
                .collect::<io::Result<Vec<_>>>()?
                .into_iter()
                .find(|e| {
                    e.file_name()
                        .as_encoded_bytes()
                        .starts_with(b".simbox-stage-v1-")
                })
                .ok_or_else(|| io::Error::other("missing private stage"))?
                .path();
            let partial = if operation == "snap" {
                stage.join("data")
            } else {
                stage
            };
            if fs::read(partial.join("payload"))? != data[..17]
                || store.snap_dir(&partial, 0).is_ok()
                || !matches!(store.recover_staging(), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
            {
                return Err(io::Error::other("live stage was not protected"));
            }
            Ok(())
        })();
        let killed = child.kill();
        let status = child.wait()?;
        observed?;
        killed?;
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(nix::libc::SIGKILL)
        );
        fs::remove_file(ready)?;
        let reopened = WorldStore::open(&root)?.with_full_copy();
        assert_eq!(reopened.recover_staging()?, 1);
        assert_eq!(reopened.recover_staging()?, 0);
        assert_eq!(only(&root.join("snapshots")), sealed);
        assert_eq!(only(&root.join("forks")).canonicalize()?, held.path());
        assert_eq!(reopened.inspect(&snapshot.digest)?, snapshot.manifest);
        assert_eq!(fs::read(held.path().join("payload"))?, data);
        assert_eq!(fs::read(app.join("payload"))?, data);
    }
    let retry = store.fork_world(&snapshot.digest, "retry")?;
    fs::write(retry.path().join("payload"), b"changed")?;
    assert_eq!(fs::read(sealed.join("data/payload"))?, data);
    assert_eq!(fs::read(held.path().join("payload"))?, data);
    retry.cleanup()?;
    held.cleanup()?;
    let retried = store.snap_dir(&app, 18)?;
    assert_ne!(snapshot.digest, retried.digest);
    assert_eq!(store.inspect(&retried.digest)?, retried.manifest);
    Ok(())
}

#[test]
fn recovery_ignores_lookalikes_and_refuses_replacements() -> io::Result<()> {
    let tmp = common::Fixture::new();
    let store = WorldStore::open(tmp.path())?;
    let forks = tmp.path().join("forks");
    let (guard, stage) = cow::Stage::for_store(&store.forks)?;
    let name = only(&forks);
    fs::rename(&name, forks.join("moved"))?;
    drop(stage);
    drop(guard);
    let moved = forks.join("moved");
    fs::write(moved.join("keep"), b"keep")?;
    fs::set_permissions(&moved, fs::Permissions::from_mode(0o500))?;
    symlink(&moved, &name)?;
    assert!(store.recover_staging().is_err());
    assert_eq!(moved.metadata()?.mode() & 0o777, 0o500);
    fs::remove_file(&name)?;
    fs::create_dir(&name)?;
    fs::write(name.join("precious"), b"unrelated")?;
    assert!(store.recover_staging().is_err());
    assert_eq!(fs::read(name.join("precious"))?, b"unrelated");
    fs::rename(&name, forks.join(".simbox-stage-v1-invalid"))?;
    assert_eq!(store.recover_staging()?, 0);
    assert_eq!(fs::read(moved.join("keep"))?, b"keep");
    Ok(())
}

struct Full(File);

impl Write for Full {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0.metadata()?.len() == 0 {
            return self.0.write(&bytes[..bytes.len().min(17)]);
        }
        #[cfg(target_os = "linux")]
        return File::options().write(true).open("/dev/full")?.write(bytes);
        #[cfg(not(target_os = "linux"))]
        Err(io::Error::from_raw_os_error(nix::libc::ENOSPC))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[test]
fn disk_full_mid_copy_never_publishes_a_partial_world() -> io::Result<()> {
    let tmp = common::Fixture::new();
    let app = tmp.path().join("source");
    fs::create_dir(&app)?;
    let data = vec![7; 131_073];
    fs::write(app.join("file"), &data)?;
    let root = tmp.path().join("store");
    let store = WorldStore::open(&root)?.with_full_copy();
    let snapshot = store.snap_dir(&app, 1)?;
    let sealed = only(&root.join("snapshots"));
    let mut full = WorldStore::open(&root)?;
    full.transfer = |src, dest, name, _| {
        cow::copy_bytes(src, dest, Full(cow::create_file(dest, name)?))?;
        Err(io::Error::other("disk unexpectedly accepted the write"))
    };
    let snap_error = full.snap_dir(&app, 2).unwrap_err();
    let fork_error = full.fork_world(&snapshot.digest, "retry").err().unwrap();
    for error in [snap_error, fork_error] {
        assert_eq!(error.raw_os_error(), Some(nix::libc::ENOSPC));
    }
    assert_eq!(only(&root.join("snapshots")), sealed);
    assert!(fs::read_dir(root.join("forks"))?.next().is_none());
    assert_eq!(full.snap_dir(&app, 1)?, snapshot);
    assert_eq!(fs::read(sealed.join("data/file"))?, data);
    assert_eq!(fs::read(app.join("file"))?, data);
    let retry = store.snap_dir(&app, 2)?;
    let fork = store.fork_world(&retry.digest, "retry")?;
    assert_eq!(fs::read(fork.path().join("file"))?, data);
    fork.cleanup()
}

#[test]
fn concurrent_writers_reuse_one_sealed_snapshot() -> io::Result<()> {
    use std::{sync::Barrier, thread};
    let tmp = common::Fixture::new();
    let root = tmp.path().join("store");
    let app = tmp.path().join("source");
    fs::create_dir(&app)?;
    common::wal_batch(
        app.join("ledger"),
        "PRAGMA journal_mode=WAL; CREATE TABLE data AS SELECT 42 AS id;",
    );
    let left = WorldStore::open(&root)?.with_full_copy();
    let right = WorldStore::open(&root)?;
    // Independent source inodes avoid the same-process SQLite lock guard.
    let other = tmp.path().join("other");
    cow::clone_tree_cow(&app, &other)?;
    let barrier = Barrier::new(2);
    let [a, b] = thread::scope(|s| {
        [(&left, &app), (&right, &other)]
            .map(|(store, source)| {
                let barrier = &barrier;
                s.spawn(move || {
                    barrier.wait();
                    store.snap_dir(source, 91)
                })
            })
            .map(|worker| worker.join().unwrap())
    });
    let snapshot = a?;
    assert_eq!(snapshot, b?);
    assert_eq!(
        only(&root.join("snapshots"))
            .file_name()
            .unwrap()
            .to_str()
            .unwrap(),
        format!("{}.simworld", snapshot.digest)
    );
    let fork = left.fork_world(&snapshot.digest, "writable")?;
    let db = rusqlite::Connection::open(fork.path().join("ledger")).unwrap();
    let id: i64 = db
        .query_row("SELECT id FROM data", [], |row| row.get(0))
        .unwrap();
    assert_eq!(id, 42);
    db.execute_batch("DELETE FROM data").unwrap();
    drop(db);
    fork.cleanup()?;
    assert_eq!(right.inspect(&snapshot.digest)?, snapshot.manifest);
    Ok(())
}

#[test]
fn a_snapshot_is_readable_once_its_publisher_has_sealed_it() -> io::Result<()> {
    let tmp = common::Fixture::new();
    let root = tmp.path().join("store");
    let app = tmp.path().join("source");
    fs::create_dir(&app)?;
    fs::write(app.join("file"), b"saved")?;
    let mut store = WorldStore::open(&root)?;
    let snapshot = store.snap_dir(&app, 1)?;
    let sealed = only(&root.join("snapshots"));
    // Where macOS leaves a published snapshot between the rename and the seal.
    let write_only = || fs::set_permissions(&sealed, fs::Permissions::from_mode(0o200));
    write_only()?;
    store.wait_for_seal = |root| {
        let sealed = only(&root.join("snapshots"));
        fs::set_permissions(sealed, fs::Permissions::from_mode(0o500)).unwrap();
    };
    // Root is never refused, so it would find the folder unsealed instead of waiting.
    if rustix::process::geteuid().is_root() {
        (store.wait_for_seal)(&root);
    }
    assert_eq!(store.snap_dir(&app, 1)?, snapshot);

    // A publisher that died there never seals it, so the refusal has to come back.
    write_only()?;
    store.wait_for_seal = |_| ();
    let abandoned = store.inspect(&snapshot.digest);
    fs::set_permissions(&sealed, fs::Permissions::from_mode(0o500))?;
    assert!(abandoned.is_err());
    assert_eq!(store.inspect(&snapshot.digest)?, snapshot.manifest);
    Ok(())
}

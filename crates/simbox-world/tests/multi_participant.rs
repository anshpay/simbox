#![cfg(test)]

mod common;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fs::{self, File},
    io,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{self, Child, Command, ExitStatus},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use rand::{SeedableRng, seq::SliceRandom};
use rand_chacha::ChaCha8Rng;
use rusqlite::Connection;
use simbox_kernel::{MonotonicGen as Gen, SafeSegment, Sha256Digest};
use simbox_world::multi::{
    Cooperative, Cut, Driver, MultiWorld, Participant, Pause, Request, Snapshot,
};

const SEED: u64 = 20261220;
const TIMEOUT: Duration = Duration::from_secs(15);
const IDS: [&str; 3] = ["client", "backend", "ledger"];

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}

fn world(base: &Path) -> MultiWorld {
    MultiWorld::open(base.join("home"), "expenses".parse().unwrap()).unwrap()
}

fn cuts(base: &Path) -> PathBuf {
    base.join("home/expenses/cuts")
}

fn only_cut_entry(base: &Path) -> PathBuf {
    let mut entries = fs::read_dir(cuts(base)).unwrap();
    let path = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    path
}

fn request(expected: u64) -> Request {
    Request {
        expected: Gen::new(expected),
        operation: format!("upload-{expected}").parse().unwrap(),
        epoch_ms: 12345,
        seed: SEED,
    }
}

fn roots(base: &Path) -> [PathBuf; 3] {
    IDS.map(|id| base.join(id))
}

fn setup(base: &Path) -> [PathBuf; 3] {
    let paths = roots(base);
    for (i, path) in paths.iter().enumerate() {
        fs::create_dir_all(path.join("state/empty")).unwrap();
        fs::write(path.join("state/token"), i.to_string()).unwrap();
        // Cover EOF at zero, exactly on a chunk boundary and in a later chunk.
        fs::write(
            path.join("state/payload"),
            vec![0x55; [0, 65536, 131073][i]],
        )
        .unwrap();
        common::wal_batch(
            path.join("db"),
            &format!("PRAGMA journal_mode=WAL; CREATE TABLE balance AS SELECT {i} AS amount;"),
        );
        assert!(path.join("db-wal").is_file());
    }
    paths
}

fn enrolled(paths: &[PathBuf; 3]) -> [Participant<'_>; 3] {
    std::array::from_fn(|i| Participant {
        id: IDS[i].parse().unwrap(),
        root: &paths[i],
        driver: Some(&Cooperative),
    })
}

fn committed(cut: Cut) -> Snapshot {
    let Cut::ConsistentCut(snapshot) = cut else {
        panic!("unexpected limitation, seed {SEED}");
    };
    snapshot
}

fn bytes(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut result = BTreeMap::new();
    let mut todo = vec![root.to_owned()];
    while let Some(dir) = todo.pop() {
        for item in fs::read_dir(dir).unwrap() {
            let path = item.unwrap().path();
            let name = path.strip_prefix(root).unwrap().to_owned();
            if path.is_dir() {
                todo.push(path);
                result.insert(name, None);
            } else {
                result.insert(name, Some(fs::read(path).unwrap()));
            }
        }
    }
    result
}

// This driver freezes an already idle service. Its health probe runs just
// before copying that root and once more immediately before publication.
struct Probe<F>(F);

impl<F: Fn() -> io::Result<()>> Driver for Probe<F> {
    fn pause(&self, _: &File, _: Instant) -> io::Result<Option<Box<dyn Pause + '_>>> {
        Ok(Some(Box::new(self)))
    }
}

impl<F: Fn() -> io::Result<()>> Pause for &Probe<F> {
    fn check(&self, _: Instant) -> io::Result<()> {
        (self.0)()
    }
}

struct Worker(Child);

impl Worker {
    fn spawn(base: &Path, mode: &str) -> Self {
        Self(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "worker", "--nocapture"])
                .env("SIMBOX_TEST_MULTI_WORKER", mode)
                .env("SIMBOX_TEST_MULTI_BASE", base)
                .env("LC_ALL", "C")
                .spawn()
                .unwrap(),
        )
    }

    fn backend(base: &Path) -> Self {
        let ready = base.join("ready");
        let mut worker = Self::spawn(base, "backend");
        let until = deadline();
        while !ready.is_file() {
            assert!(Instant::now() < until && worker.0.try_wait().unwrap().is_none());
            thread::sleep(Duration::from_millis(5));
        }
        fs::remove_file(ready).unwrap();
        worker
    }

    fn wait(&mut self) -> ExitStatus {
        let until = deadline();
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < until, "worker timeout, seed {SEED}");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn worker() {
    let Ok(mode) = std::env::var("SIMBOX_TEST_MULTI_WORKER") else {
        return;
    };
    let base = PathBuf::from(std::env::var_os("SIMBOX_TEST_MULTI_BASE").unwrap());
    #[cfg(target_os = "linux")]
    if mode == "mounts" {
        check_bind_mounts(&base);
        process::exit(0);
    }
    #[cfg(target_os = "linux")]
    if mode == "unshared-sqlite" {
        thread::spawn(move || check_worker_sqlite(&base))
            .join()
            .unwrap();
        return;
    }
    if mode == "backend" {
        // Keep the participant database and its uncheckpointed WAL open,
        // without changing any bytes on restart or on a forced exit.
        let _db = File::open(base.join("backend/db")).unwrap();
        let _wal = File::open(base.join("backend/db-wal")).unwrap();
        fs::write(base.join("ready"), b"paused").unwrap();
        thread::sleep(TIMEOUT * 2);
        process::exit(90);
    }
    let paths = roots(&base);
    let mut members = enrolled(&paths);
    let crash = Probe(|| -> io::Result<()> { process::exit(71) });
    // Inject both interruption points into a real, verified stage on every
    // OS. Exit while the coordinator still owns the fence and all pauses.
    let checked = Cell::new(false);
    let interrupt = Probe(|| {
        if !checked.replace(true) {
            return Ok(());
        }
        let stage = only_cut_entry(&base);
        let digest = Sha256Digest::of(&fs::read(stage.join("manifest.json"))?);
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o200))?;
        if mode == "post-rename" {
            fs::rename(stage, cuts(&base).join(format!("{:020}-{digest}", 1)))?;
        }
        process::exit(73);
    });
    if mode == "before" {
        members[1].driver = Some(&crash);
    } else if matches!(mode.as_str(), "pre-rename" | "post-rename") {
        members[2].driver = Some(&interrupt);
    }
    let _snapshot = committed(
        world(&base)
            .snapshot(request(0), &members, deadline())
            .unwrap(),
    );
    // Lose the response after commit. No Rust destructors run in either case.
    process::exit(72);
}

#[cfg(target_os = "linux")]
#[test]
fn unshared_files_capture_refuses_a_worker_only_sqlite_connection() {
    // Isolate the leader's table so parallel tests cannot accidentally
    // populate the same descriptor numbers as the worker's SQLite handles.
    let tmp = common::Fixture::new();
    assert!(
        Worker::spawn(tmp.path(), "unshared-sqlite")
            .wait()
            .success()
    );
}

#[cfg(target_os = "linux")]
fn check_worker_sqlite(base: &Path) {
    use nix::sched::{CloneFlags, unshare};

    unshare(CloneFlags::CLONE_FILES).unwrap();
    let paths = setup(base);
    let store = world(base);
    let db = Connection::open(paths[0].join("db")).unwrap();
    db.execute_batch("BEGIN IMMEDIATE; UPDATE balance SET amount = 1;")
        .unwrap();
    let capture = || store.snapshot(request(0), &enrolled(&paths), deadline());
    assert_eq!(capture().unwrap_err().kind(), io::ErrorKind::ResourceBusy);
    assert_eq!(store.generation(deadline()).unwrap(), Gen::ZERO);
    db.execute_batch("COMMIT;").unwrap();
    drop(db);
    committed(capture().unwrap());
}

#[test]
fn participant_dies_after_client_staging_then_restarts_with_wal_intact() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    let store = world(base);
    let first = committed(
        store
            .snapshot(request(0), &enrolled(&paths), deadline())
            .unwrap(),
    );
    fs::write(paths[0].join("state/token"), "pending").unwrap();
    let originals = paths.each_ref().map(|p| bytes(p));
    let previous = bytes(&cuts(base));
    let backend = RefCell::new(Worker::backend(base));
    let kill = Probe(|| {
        let scratch = fs::read_dir(cuts(base))?
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with(".simbox-")
            })
            .unwrap();
        assert_eq!(bytes(&scratch.join("data/client")), originals[0]);
        assert!(!scratch.join("data/backend").exists());
        assert_eq!(store.generation(deadline())?, Gen::new(1));
        assert!(store.inspect(Gen::new(2), deadline()).is_err());
        let mut child = backend.borrow_mut();
        child.0.kill()?;
        assert!(!child.wait().success());
        Err(io::ErrorKind::ConnectionAborted.into())
    });
    let mut members = enrolled(&paths);
    members[1].driver = Some(&kill);
    assert_eq!(
        store
            .snapshot(request(1), &members, deadline())
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!(bytes(&cuts(base)), previous);
    assert_eq!(paths.each_ref().map(|p| bytes(p)), originals);
    assert_eq!(store.inspect(Gen::new(1), deadline()).unwrap(), first);

    backend.replace(Worker::backend(base));
    let alive = Probe(|| {
        assert!(backend.borrow_mut().0.try_wait()?.is_none());
        Ok(())
    });
    members[1].driver = Some(&alive);
    let reopened = world(base);
    let second = committed(reopened.snapshot(request(1), &members, deadline()).unwrap());
    assert_eq!(second.manifest.participants.len(), 3);
    assert_eq!(reopened.inspect(Gen::new(2), deadline()).unwrap(), second);
    let immutable = bytes(&cuts(base));
    let fork = |name: &str| {
        reopened
            .fork(Gen::new(2), &second, name.parse().unwrap(), deadline())
            .unwrap()
    };
    let control = fork("control");
    let retry = fork("retry");
    assert_eq!(retry.parent, second.digest);
    for (i, id) in IDS.iter().enumerate() {
        let work = retry.path().join(id);
        let other = control.path().join(id);
        assert_eq!(bytes(&work), originals[i]);
        assert_ne!(
            work.join("db").metadata().unwrap().ino(),
            other.join("db").metadata().unwrap().ino()
        );
        let db = Connection::open(work.join("db")).unwrap();
        assert_eq!(
            db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert_eq!(
            db.query_row("SELECT amount FROM balance", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            i as i64
        );
        db.execute("UPDATE balance SET amount = amount + 1", [])
            .unwrap();
        fs::write(work.join("state/token"), "delivered").unwrap();
        drop(db);
        assert_eq!(bytes(&other), originals[i]);
    }
    assert_eq!(bytes(&cuts(base)), immutable);
    assert_eq!(paths.each_ref().map(|p| bytes(p)), originals);
    assert_eq!(reopened.inspect(Gen::new(1), deadline()).unwrap(), first);
    control.cleanup().unwrap();
    retry.cleanup().unwrap();
}

#[test]
fn abrupt_coordinator_exit_before_and_after_commit_replays_the_same_cut() {
    let mut expected = None;
    // Reuse the same SQLite bytes, including randomized WAL salts.
    let fixture = common::Fixture::new();
    let inputs = setup(fixture.path());
    let mut modes = ["before", "after"];
    modes.shuffle(&mut ChaCha8Rng::seed_from_u64(SEED));
    for mode in modes {
        let tmp = common::Fixture::new();
        let base = tmp.path();
        let paths = roots(base);
        for (input, path) in inputs.iter().zip(&paths) {
            simbox_world::cow::clone_tree_cow(input, path).unwrap();
        }
        let original = paths.each_ref().map(|p| bytes(p));
        let status = Worker::spawn(base, mode).wait();
        let store = world(base);
        let members = enrolled(&paths);
        if mode == "before" {
            assert_eq!(status.code(), Some(71));
            assert_eq!(store.generation(deadline()).unwrap(), Gen::ZERO);
            assert!(store.inspect(Gen::new(1), deadline()).is_err());
            assert_eq!(fs::read_dir(cuts(base)).unwrap().count(), 1);
            let _retry = committed(store.snapshot(request(0), &members, deadline()).unwrap());
        } else {
            assert_eq!(status.code(), Some(72));
        }
        let verified = store.inspect(Gen::new(1), deadline()).unwrap();
        assert_eq!(verified.manifest.request, request(0));
        assert!(store.snapshot(request(0), &members, deadline()).is_err());
        assert_eq!(fs::read_dir(cuts(base)).unwrap().count(), 1);
        assert_eq!(paths.each_ref().map(|p| bytes(p)), original);
        if let Some(prior) = expected {
            assert_eq!(verified, prior, "seed {SEED}");
        }
        expected = Some(verified);
    }
}

#[test]
fn recovery_refuses_a_replacement_at_an_abandoned_stage_name() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    assert_eq!(Worker::spawn(base, "before").wait().code(), Some(71));
    let scratch = only_cut_entry(base);
    let saved = base.join("saved");
    fs::rename(&scratch, &saved).unwrap();
    fs::create_dir(&scratch).unwrap();
    let keep = scratch.join("keep");
    fs::write(&keep, b"unrelated").unwrap();

    let store = world(base);
    let retry = || store.snapshot(request(0), &enrolled(&paths), deadline());
    assert!(retry().is_err());
    assert_eq!(fs::read(&keep).unwrap(), b"unrelated");
    assert_eq!(store.generation(deadline()).unwrap(), Gen::ZERO);
    fs::remove_dir_all(&scratch).unwrap();
    fs::rename(&saved, &scratch).unwrap();
    let _cut = committed(retry().unwrap());
    assert!(!scratch.exists());
}

#[test]
fn interrupted_write_only_stage_is_reaped_before_pausing() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    assert_eq!(Worker::spawn(base, "pre-rename").wait().code(), Some(73));
    let scratch = only_cut_entry(base);
    assert_eq!(scratch.metadata().unwrap().mode() & 0o7777, 0o200);
    let store = world(base);
    assert_eq!(store.generation(deadline()).unwrap(), Gen::ZERO);
    let retry = committed(
        store
            .snapshot(request(0), &enrolled(&paths), deadline())
            .unwrap(),
    );
    assert!(!scratch.exists());
    assert_eq!(store.inspect(Gen::new(1), deadline()).unwrap(), retry);
}

#[test]
fn interrupted_write_only_generation_needs_fence_and_full_verification() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    assert_eq!(Worker::spawn(base, "post-rename").wait().code(), Some(73));
    let dir = only_cut_entry(base);
    let store = world(base);
    let writer = File::open(base.join("home/expenses")).unwrap();
    writer.try_lock().unwrap();
    assert_eq!(
        store.generation(deadline()).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(dir.metadata().unwrap().mode() & 0o7777, 0o200);
    writer.unlock().unwrap();
    drop(writer);
    let first = store.inspect(Gen::new(1), deadline()).unwrap();
    assert_eq!(first.manifest.request, request(0));
    assert_eq!(dir.metadata().unwrap().mode() & 0o7777, 0o500);

    // Corruption with intact header and modes must fail even on another
    // restart during verification. Generation alone must not bless the cut.
    let token = dir.join("data/ledger/state/token");
    let replace = |value| {
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&token, value).unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o400)).unwrap();
    };
    replace("x");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o200)).unwrap();
    assert!(store.generation(deadline()).is_err());
    assert_ne!(dir.metadata().unwrap().mode() & 0o7777, 0o500);
    assert!(
        world(base)
            .snapshot(request(1), &enrolled(&paths), deadline())
            .is_err()
    );
    replace("2");
    let _next = committed(
        store
            .snapshot(request(1), &enrolled(&paths), deadline())
            .unwrap(),
    );
    assert_eq!(store.inspect(Gen::new(1), deadline()).unwrap(), first);
    assert_eq!(dir.metadata().unwrap().mode() & 0o7777, 0o500);
}

#[test]
fn final_deadline_releases_pauses_and_defers_populated_stage() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    let store = world(base);
    let mut members = enrolled(&paths);
    let until = Instant::now() + Duration::from_secs(3);
    let checked = Cell::new(false);
    let expire = Probe(|| {
        if checked.replace(true) {
            let stage = only_cut_entry(base);
            assert!(stage.join("manifest.json").is_file());
            assert!(File::open(&paths[0])?.try_lock_shared().is_err());
            thread::sleep(until.saturating_duration_since(Instant::now()));
        }
        Ok(())
    });
    members[2].driver = Some(&expire);
    assert_eq!(
        store
            .snapshot(request(0), &members, until)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    for path in &paths {
        let probe = File::open(path).unwrap();
        probe.try_lock_shared().unwrap();
        probe.unlock().unwrap();
    }
    // No recursive deletion on timeout. Assert the exact remaining work
    // instead of relying on a timing threshold for slow filesystems.
    let scratch = only_cut_entry(base);
    for (path, id) in paths.iter().zip(IDS) {
        assert_eq!(bytes(&scratch.join("data").join(id)), bytes(path));
    }
    assert_eq!(store.generation(deadline()).unwrap(), Gen::ZERO);
    let _retry = committed(
        store
            .snapshot(request(0), &enrolled(&paths), deadline())
            .unwrap(),
    );
    assert!(!scratch.exists());
}

#[test]
fn seeded_writer_interleavings_fence_the_world_and_release_all_pauses() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    let store = world(base);
    let peer = world(base);
    let mut members = enrolled(&paths);
    let mut rng = ChaCha8Rng::seed_from_u64(SEED);
    members.shuffle(&mut rng);
    let busy = File::open(members[2].root).unwrap();
    busy.try_lock_shared().unwrap();
    assert_eq!(
        store.snapshot(request(0), &members, deadline()).unwrap(),
        Cut::InconsistentLimitation {
            participant: members[2].id.clone()
        }
    );
    busy.unlock().unwrap();
    drop(busy);
    for p in &members {
        let probe = File::open(p.root).unwrap();
        probe.try_lock_shared().unwrap();
        probe.unlock().unwrap();
    }
    let (start, run) = mpsc::channel();
    let (done, wait) = mpsc::channel();
    let path = members[0].root;
    thread::scope(|scope| {
        let paths_ref = &paths;
        let peer_ref = &peer;
        scope.spawn(move || {
            run.recv_timeout(TIMEOUT).unwrap();
            let error = peer_ref
                .snapshot(request(0), &enrolled(paths_ref), deadline())
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            assert!(File::open(path).unwrap().try_lock_shared().is_err());
            assert_eq!(peer_ref.generation(deadline()).unwrap(), Gen::ZERO);
            done.send(()).unwrap();
        });
        let once = std::sync::Once::new();
        let gate = Probe(|| {
            once.call_once(|| {
                start.send(()).unwrap();
                wait.recv_timeout(TIMEOUT).unwrap();
            });
            Ok(())
        });
        let mut members = members;
        members[2].driver = Some(&gate);
        let _snapshot = committed(store.snapshot(request(0), &members, deadline()).unwrap());
    });
    assert!(
        peer.snapshot(request(0), &enrolled(&paths), deadline())
            .is_err()
    );
    let _control = committed(
        peer.snapshot(request(1), &enrolled(&paths), deadline())
            .unwrap(),
    );
}

#[test]
fn changed_earlier_source_fails_the_joint_recheck() {
    let tmp = common::Fixture::new();
    let paths = setup(tmp.path());
    let store = world(tmp.path());
    let mutate = Probe(|| fs::write(paths[0].join("state/token"), "racing"));
    let mut members = enrolled(&paths);
    members[1].driver = Some(&mutate);
    assert!(store.snapshot(request(0), &members, deadline()).is_err());
    assert_eq!(fs::read_dir(cuts(tmp.path())).unwrap().count(), 0);
    let _control = committed(
        store
            .snapshot(request(0), &enrolled(&paths), deadline())
            .unwrap(),
    );
}

#[test]
fn refuses_uncontrolled_ambiguous_oversized_and_escaping_inputs() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    let store = world(base);
    let mut members = enrolled(&paths);
    members[1].driver = None;
    assert_eq!(
        store.snapshot(request(0), &members, deadline()).unwrap(),
        Cut::InconsistentLimitation {
            participant: "backend".parse().unwrap()
        }
    );
    let reject = |group: &[Participant<'_>]| {
        assert!(store.snapshot(request(0), group, deadline()).is_err());
        assert_eq!(store.generation(deadline()).unwrap(), Gen::ZERO);
    };
    let mut members = enrolled(&paths);
    reject(&members[..1]);
    let excessive: Vec<_> = (0..33)
        .map(|_| enrolled(&paths).into_iter().next().unwrap())
        .collect();
    reject(&excessive);
    assert_eq!(
        store
            .snapshot(request(0), &members, Instant::now())
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    members[1].id = members[0].id.clone();
    reject(&members);
    for name in ["../escape", "a/b", ".simbox-123", "a..b"] {
        assert!(SafeSegment::new(name).is_err());
    }
    let alias = base.join("alias");
    symlink(&paths[0], &alias).unwrap();
    for path in [
        alias,
        paths[0].join("state"),
        base.join("home/expenses"),
        paths[0].join("../backend"),
    ] {
        let mut group = enrolled(&paths);
        group[1].root = &path;
        reject(&group);
    }
    let members = enrolled(&paths);
    let fake = cuts(base).join(format!("{:020}-{}", 1, "0".repeat(64)));
    symlink(&paths[0], &fake).unwrap();
    assert!(store.generation(deadline()).is_err());
    assert!(store.snapshot(request(1), &members, deadline()).is_err());
    fs::remove_file(fake).unwrap();
    let file = paths[1].join("escape");
    let token = paths[0].join("state/token");
    symlink(&token, &file).unwrap();
    reject(&members);
    fs::remove_file(&file).unwrap();
    fs::hard_link(&token, &file).unwrap();
    reject(&members);
    fs::remove_file(&file).unwrap();
    File::create(&file)
        .unwrap()
        .set_len(64 * 1024 * 1024 * 1024 + 1)
        .unwrap();
    reject(&members);
    fs::remove_file(&file).unwrap();
    let held = File::open(&token).unwrap();
    reject(&members);
    drop(held);
    let _control = committed(
        store
            .snapshot(request(0), &members[..2], deadline())
            .unwrap(),
    );
}

#[test]
fn tampering_and_stale_forks_never_publish_partial_workspaces() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    let store = world(base);
    let cut = committed(
        store
            .snapshot(request(0), &enrolled(&paths), deadline())
            .unwrap(),
    );
    let fork = |expected| store.fork(expected, &cut, "work".parse().unwrap(), deadline());
    assert!(fork(Gen::ZERO).is_err());
    let work = fork(Gen::new(1)).unwrap();
    assert!(fork(Gen::new(1)).is_err());
    work.cleanup().unwrap();
    let dir = fs::read_dir(cuts(base))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let file = dir.join("data/ledger/state/token");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&file, "x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(store.inspect(Gen::new(1), deadline()).is_err());
    assert!(fork(Gen::new(1)).is_err());
    assert_eq!(
        fs::read_dir(base.join("home/expenses/forks"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn cleanup_takes_the_world_writer_lock_and_can_be_retried() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    let store = world(base);
    let cut = committed(
        store
            .snapshot(request(0), &enrolled(&paths), deadline())
            .unwrap(),
    );
    let fork = store
        .fork(Gen::new(1), &cut, "work".parse().unwrap(), deadline())
        .unwrap();
    let mut members = enrolled(&paths);
    let attempted = Cell::new(false);
    let probe = Probe(|| {
        assert_eq!(
            fork.cleanup().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(fork.path().join("client/state/token").is_file());
        attempted.set(true);
        Ok(())
    });
    members[0].driver = Some(&probe);
    let _next = committed(
        world(base)
            .snapshot(request(1), &members, deadline())
            .unwrap(),
    );
    assert!(attempted.get());
    fork.cleanup().unwrap();
    assert!(!fork.path().exists());
    fork.cleanup().unwrap();
    fs::create_dir(fork.path()).unwrap();
    assert!(fork.cleanup().is_err());
    assert!(fork.path().is_dir());
}

#[cfg(target_os = "linux")]
#[test]
fn same_device_bind_mounts_cannot_cross_fork_or_participant_boundaries() {
    // Run in a private namespace. The parent owns fixture teardown, after
    // all mounts have vanished, even if the child fails an assertion.
    let namespace = || {
        let mut cmd = Command::new("unshare");
        cmd.args([
            "--user",
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
        ]);
        cmd
    };
    if !namespace().arg("true").status().is_ok_and(|s| s.success()) {
        eprintln!("user mount namespaces unavailable");
        return;
    }
    let tmp = common::Fixture::new();
    let mut worker = Worker(
        namespace()
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "worker", "--nocapture"])
            .env("SIMBOX_TEST_MULTI_WORKER", "mounts")
            .env("SIMBOX_TEST_MULTI_BASE", tmp.path())
            .env("LC_ALL", "C")
            .spawn()
            .unwrap(),
    );
    assert!(worker.wait().success());
}

#[cfg(target_os = "linux")]
fn check_bind_mounts(base: &Path) {
    let paths = setup(base);
    let store = world(base);
    let cut = committed(
        store
            .snapshot(request(0), &enrolled(&paths), deadline())
            .unwrap(),
    );
    let fork = store
        .fork(Gen::new(1), &cut, "work".parse().unwrap(), deadline())
        .unwrap();
    let bind = |source: &Path, target: &Path| {
        let mut cmd = Command::new("mount");
        assert!(
            cmd.arg("--bind")
                .arg(source)
                .arg(target)
                .status()
                .unwrap()
                .success()
        );
    };
    let unmount = |target: &Path| {
        assert!(
            Command::new("umount")
                .arg(target)
                .status()
                .unwrap()
                .success()
        );
    };
    let source = paths[0].join("state/token");
    let outside = base.join("outside");
    fs::create_dir(&outside).unwrap();
    let keep = outside.join("keep");
    fs::write(&keep, "untouched").unwrap();
    let participant_file = paths[1].join("state/token");
    let fork_file = fork.path().join("client/state/token");
    for (from, target) in [
        (&source, &participant_file),
        (&source, &fork_file),
        (&keep, &participant_file),
        (&keep, &fork_file),
    ] {
        bind(from, target);
        assert_eq!(target.metadata().unwrap().nlink(), 1);
        let error = store
            .snapshot(request(1), &enrolled(&paths), deadline())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        unmount(target);
    }

    // Neither the directory nor its file aliases any participant or store inode.
    let target = fork.path().join("client/state/empty");
    for nested in [paths[0].join("state/empty"), target.clone()] {
        bind(&outside, &nested);
        let error = store
            .snapshot(request(1), &enrolled(&paths), deadline())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(store.generation(deadline()).unwrap(), Gen::new(1));
        unmount(&nested);
    }
    let next = committed(
        store
            .snapshot(request(1), &enrolled(&paths), deadline())
            .unwrap(),
    );
    assert_eq!(next.manifest.generation, Gen::new(2));

    // Binding an ancestor of the store and enrolling a live fork through that
    // alias must be rejected before pausing participants.
    let alias = base.join("alias");
    fs::create_dir(&alias).unwrap();
    bind(&base.join("home"), &alias);
    let aliased_fork = alias.join("expenses/forks/work/client");
    struct PauseRecorder<'a>(&'a Cell<bool>);
    impl Driver for PauseRecorder<'_> {
        fn pause(&self, _: &File, _: Instant) -> io::Result<Option<Box<dyn Pause + '_>>> {
            self.0.set(true);
            Ok(None)
        }
    }
    let paused = Cell::new(false);
    let recorder = PauseRecorder(&paused);
    let mut aliased = enrolled(&paths);
    aliased[0].root = &aliased_fork;
    aliased[1].driver = Some(&recorder);
    let error = store
        .snapshot(request(2), &aliased, deadline())
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(!paused.get());
    unmount(&alias);

    bind(&outside, &target);
    for mode in [0o500, 0o000] {
        fs::set_permissions(&outside, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            fork.cleanup().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(outside.metadata().unwrap().mode() & 0o777, mode);
    }
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::read(keep).unwrap(), b"untouched");
    unmount(&target);
    fork.cleanup().unwrap();
}

#[test]
fn live_fork_churn_perms_and_depth_do_not_break_snapshots() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    let store = world(base);
    let cut = committed(
        store
            .snapshot(request(0), &enrolled(&paths), deadline())
            .unwrap(),
    );
    let fork = store
        .fork(Gen::new(1), &cut, "live".parse().unwrap(), deadline())
        .unwrap();

    // Unreadable directory and >258-deep directory inside a live fork.
    let locked = fork.path().join("client/locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let mut cur = rustix::fs::open(
        fork.path().join("backend"),
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    for i in 0..260 {
        let name = format!("d{i}");
        rustix::fs::mkdirat(&cur, &name, rustix::fs::Mode::RWXU).unwrap();
        cur = rustix::fs::openat(
            &cur,
            &name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
    }
    drop(cur);
    let _gen2 = committed(
        store
            .snapshot(request(1), &enrolled(&paths), deadline())
            .unwrap(),
    );
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir(&locked).unwrap();

    // Concurrent file/directory churn inside the live fork.
    let churn_dir = fork.path().join("client/churn");
    fs::create_dir(&churn_dir).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut i = 0usize;
        while !stop_worker.load(Ordering::Relaxed) {
            let d = churn_dir.join(format!("d-{}", i % 16));
            let _ = fs::create_dir(&d);
            let f = d.join("tmp");
            let _ = fs::write(&f, b"x");
            let _ = fs::remove_file(&f);
            let _ = fs::remove_dir(&d);
            i += 1;
        }
    });
    for generation in 2..12u64 {
        let _ = committed(
            store
                .snapshot(request(generation), &enrolled(&paths), deadline())
                .unwrap(),
        );
    }
    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
    fork.cleanup().unwrap();
}

#[test]
fn duplicate_operation_id_across_generations_is_rejected() {
    let tmp = common::Fixture::new();
    let base = tmp.path();
    let paths = setup(base);
    let store = world(base);
    let first = Request {
        expected: Gen::new(0),
        operation: "op-unique".parse().unwrap(),
        epoch_ms: 12345,
        seed: SEED,
    };
    let _ = committed(
        store
            .snapshot(first, &enrolled(&paths), deadline())
            .unwrap(),
    );
    let dup = Request {
        expected: Gen::new(1),
        operation: "op-unique".parse().unwrap(),
        epoch_ms: 12346,
        seed: SEED,
    };
    let err = store
        .snapshot(dup, &enrolled(&paths), deadline())
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("duplicate operation"), "{err}");
    assert_eq!(store.generation(deadline()).unwrap(), Gen::new(1));

    let fresh = Request {
        expected: Gen::new(1),
        operation: "op-next".parse().unwrap(),
        epoch_ms: 12347,
        seed: SEED,
    };
    let s2 = committed(
        store
            .snapshot(fresh, &enrolled(&paths), deadline())
            .unwrap(),
    );
    assert_eq!(s2.manifest.generation, Gen::new(2));
}

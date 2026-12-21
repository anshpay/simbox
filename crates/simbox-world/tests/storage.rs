#![cfg(test)]

mod common;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
};

use rusqlite::Connection;
use simbox_world::{
    CrashPlan, CrashPrefix, WorldStore,
    cow::{clone_file_cow, clone_tree_cow},
};

fn names(path: &Path) -> Vec<String> {
    fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn snapshot_and_fork_below_restricted_ancestors() {
    for mode in [0o111, 0o555, 0o311] {
        let tmp = common::Fixture::new();
        let ancestor = tmp.path().join("restricted");
        let child = ancestor.join("writable");
        let app = child.join("app");
        let root = child.join("store");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("data"), b"original").unwrap();
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(mode)).unwrap();

        let store = WorldStore::open(&root).unwrap();
        let snap = store.snap_dir(&app, 17).unwrap();
        let fork = store.fork_world(&snap.digest, "test").unwrap();
        fs::write(fork.path().join("data"), b"changed").unwrap();
        assert_eq!(fs::read(app.join("data")).unwrap(), b"original");
        let reopened = WorldStore::open(&root).unwrap();
        assert_eq!(reopened.snap_dir(&app, 17).unwrap(), snap);
        assert_eq!(ancestor.metadata().unwrap().mode() & 0o777, mode);
    }
}

#[test]
fn store_and_source_refuse_symlink_ancestors() {
    let tmp = common::Fixture::new();
    let real = tmp.path().join("real");
    let alias = tmp.path().join("alias");
    fs::create_dir_all(real.join("app")).unwrap();
    symlink(&real, &alias).unwrap();
    assert!(WorldStore::open(alias.join("store")).is_err());
    assert!(!real.join("store").exists());
    let store = WorldStore::open(real.join("store")).unwrap();
    assert!(store.snap_dir(alias.join("app"), 0).is_err());
    store.snap_dir(real.join("app"), 0).unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn buffered_clone_rejects_data_beyond_reported_size_but_allows_empty_files() {
    use std::io::{ErrorKind, Read};

    let tmp = common::Fixture::new();
    let dest = tmp.path().join("copy");
    // This regular procfs file has a stable zero st_size but yields data.
    let source = Path::new("/proc/version");
    assert_eq!(fs::metadata(source).unwrap().len(), 0);
    fs::File::open(source)
        .unwrap()
        .read_exact(&mut [0])
        .unwrap();
    assert_eq!(
        clone_file_cow(source, &dest).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert!(names(tmp.path()).is_empty());

    let empty = tmp.path().join("empty");
    fs::write(&empty, []).unwrap();
    clone_file_cow(&empty, &dest).unwrap();
    assert_eq!(fs::metadata(&dest).unwrap().len(), 0);
}

#[test]
fn private_inodes_safe_modes_and_no_clobber() {
    let tmp = common::Fixture::new();
    let src = tmp.path().join("src");
    let file = src.join("data");
    fs::create_dir(&src).unwrap();
    fs::write(&file, "data").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o6751)).unwrap();
    let out = tmp.path().join("out");
    let method = clone_file_cow(&file, &out).unwrap();
    eprintln!("clone method {method:?}");
    assert_ne!(
        file.metadata().unwrap().ino(),
        out.metadata().unwrap().ino()
    );
    assert_eq!(out.metadata().unwrap().mode() & 0o7777, 0o751);
    fs::write(&out, "changed").unwrap();
    assert!(clone_file_cow(&file, &out).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "data");
    assert_eq!(fs::read_to_string(&out).unwrap(), "changed");
    assert!(clone_tree_cow(&src, src.join("child")).is_err());
    let dest = tmp.path().join("copy");
    clone_tree_cow(&src, &dest).unwrap();
    assert_eq!(fs::read_to_string(dest.join("data")).unwrap(), "data");
    assert!(clone_tree_cow(&src, &dest).is_err());
}

#[test]
fn symlinks_are_refused_and_replaced_forks_are_never_cleaned() {
    let tmp = common::Fixture::new();
    let app = tmp.path().join("app");
    let secret = tmp.path().join("other");
    let root = tmp.path().join("store");
    let store = WorldStore::open(&root).unwrap();
    fs::create_dir(&app).unwrap();
    fs::write(&secret, b"private").unwrap();
    symlink(&secret, app.join("escape")).unwrap();
    assert!(store.snap_dir(&app, 0).is_err());
    assert!(clone_file_cow(app.join("escape"), tmp.path().join("leak")).is_err());
    assert!(clone_tree_cow(&app, tmp.path().join("tree")).is_err());
    assert!(!tmp.path().join("tree").exists());
    assert!(names(&root.join("snapshots")).is_empty());
    fs::remove_file(app.join("escape")).unwrap();
    let snap = store.snap_dir(&app, 0).unwrap();
    assert!(store.fork_world(&snap.digest, "../danger").is_err());
    assert!(store.fork_world("../../etc", "bad").is_err());
    let fork = store.fork_world(&snap.digest, "test").unwrap();
    let path = fork.path().to_path_buf();
    fs::rename(&path, tmp.path().join("moved")).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("precious"), "keep").unwrap();
    assert!(fork.cleanup().is_err());
    assert!(path.join("precious").exists());
    let fork = store.fork_world(&snap.digest, "second").unwrap();
    symlink(&secret, fork.path().join("link")).unwrap();
    fork.cleanup().unwrap();
    assert_eq!(fs::read_to_string(&secret).unwrap(), "private");
}

#[test]
fn stable_digest_duplicate_publication_and_tampering() {
    let tmp = common::Fixture::new();
    let src = tmp.path().join("src");
    let root = tmp.path().join("store");
    let store = WorldStore::open(&root).unwrap();
    fs::create_dir_all(src.join("nested/empty")).unwrap();
    fs::write(src.join("nested/a"), b"old").unwrap();
    let snapshot = store.snap_dir(&src, 12).unwrap();
    // A read-only store rules out even creating a temporary staging directory.
    let snapshots = root.join("snapshots");
    fs::set_permissions(&snapshots, fs::Permissions::from_mode(0o500)).unwrap();
    assert_eq!(snapshot, store.snap_dir(&src, 12).unwrap());
    fs::set_permissions(&snapshots, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(names(&root.join("snapshots")).len(), 1);
    assert_ne!(snapshot.digest, store.snap_dir(&src, 13).unwrap().digest);
    let id = &snapshot.digest;
    let fork = store.fork_world(id, "a").unwrap();
    assert!(fork.path().join("nested/empty").exists());
    assert!(store.fork_world(id, "a").is_err());
    assert_eq!(names(&root.join("forks")), ["a"]);
    fs::write(fork.path().join("nested/a"), b"new").unwrap();
    assert_ne!(store.snap_dir(fork.path(), 12).unwrap().digest, *id);
    let data = root.join(format!("snapshots/{id}.simworld/data/nested/a"));
    fs::set_permissions(&data, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&data, "bad").unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(store.fork_world(id, "bad").is_err());
    assert!(store.snap_dir(&src, 12).is_err());
    assert!(
        names(&root.join("snapshots"))
            .iter()
            .all(|p| p.ends_with(".simworld"))
    );
}

#[test]
fn boot_every_crash_prefix_with_real_sqlite() {
    let tmp = common::Fixture::new();
    let app = tmp.path().join("app");
    fs::create_dir(&app).unwrap();
    fs::write(app.join("cfg"), "v1").unwrap();
    let db_path = app.join("ledger.db");
    common::wal_batch(
        &db_path,
        "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
        CREATE TABLE ledger (value INTEGER); INSERT INTO ledger VALUES(1);",
    );
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    let plan = CrashPlan::capture(&store, &app, 0, 123, || {
        common::wal_batch(&db_path, "BEGIN; INSERT INTO ledger VALUES(2),(3); COMMIT;");
        fs::write(app.join("cfg.tmp"), "v2")?;
        fs::rename(app.join("cfg.tmp"), app.join("cfg"))?;
        fs::write(app.join("extra.tmp"), "draft")
    })
    .unwrap();
    let (before, after) = plan.snapshots();
    assert_eq!(
        plan.prefixes(),
        CrashPlan::between(&store, before, after, 123)
            .unwrap()
            .prefixes()
    );
    assert_ne!(
        plan.prefixes(),
        CrashPlan::between(&store, before, after, 124)
            .unwrap()
            .prefixes()
    );
    let mut seen = (false, false, false);
    for (index, prefix) in plan.prefixes().iter().enumerate() {
        let fork = plan.materialize(index, "case").unwrap();
        if let CrashPrefix::Wal { bytes, .. } = prefix {
            seen.0 = true;
            assert_eq!(
                fork.path().join("ledger.db-wal").metadata().unwrap().len(),
                *bytes
            );
            assert!(!fork.path().join("ledger.db-shm").exists());
        }
        if let CrashPrefix::PendingRename { path, temp } = prefix
            && *path == Path::new("cfg")
        {
            seen.1 = true;
            assert_eq!(fs::read_to_string(fork.path().join("cfg")).unwrap(), "v1");
            assert_eq!(fs::read_to_string(fork.path().join(temp)).unwrap(), "v2");
        }
        if matches!(prefix, CrashPrefix::Upgrade { .. }) {
            seen.2 = true;
        }
        let reopened = Connection::open(fork.path().join("ledger.db")).unwrap();
        let integrity: String = reopened
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok", "{prefix:?}");
        let count: i32 = reopened
            .query_row("SELECT COUNT(*) FROM ledger", [], |r| r.get(0))
            .unwrap();
        assert!(matches!(count, 1 | 3), "{prefix:?}");
        match prefix {
            CrashPrefix::Before | CrashPrefix::Wal { .. } => assert_eq!(count, 1),
            CrashPrefix::After => assert_eq!(count, 3),
            _ => (),
        }
        drop(reopened);
        fork.cleanup().unwrap();
    }
    assert_eq!(seen, (true, true, true));
}

#[test]
fn refuse_same_process_sqlite_locks_before_opening_source() {
    let tmp = common::Fixture::new();
    let src = tmp.path().join("app");
    fs::create_dir(&src).unwrap();
    let db = Connection::open(src.join("state")).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE t(id); BEGIN IMMEDIATE; INSERT INTO t VALUES(1);",
    )
    .unwrap();
    let store = WorldStore::open(tmp.path().join("store")).unwrap();
    assert_eq!(
        store.snap_dir(&src, 0).unwrap_err().kind(),
        std::io::ErrorKind::ResourceBusy
    );
    assert!(clone_file_cow(src.join("state"), tmp.path().join("copy")).is_err());
    assert!(clone_tree_cow(&src, tmp.path().join("tree")).is_err());
    db.execute_batch("COMMIT;").unwrap();
    drop(db);
    store.snap_dir(&src, 0).unwrap();
}

#[test]
fn reject_replaced_store_and_oversized_sparse_file_without_staging() {
    let tmp = common::Fixture::new();
    let root = tmp.path().join("store");
    let store = WorldStore::open(&root).unwrap();
    let app = tmp.path().join("app");
    fs::create_dir(&app).unwrap();
    let snap = store.snap_dir(&app, 100).unwrap();
    fs::File::create(app.join("sparse"))
        .unwrap()
        .set_len(65 * 1024 * 1024 * 1024)
        .unwrap();
    assert!(store.snap_dir(&app, 0).is_err());
    assert_eq!(names(&root.join("snapshots")).len(), 1);
    fs::rename(root.join("forks"), root.join("hidden")).unwrap();
    symlink(&app, root.join("forks")).unwrap();
    assert!(store.fork_world(&snap.digest, "fork").is_err());
    assert!(names(&root.join("hidden")).is_empty());
    assert_eq!(names(&app), ["sparse"]);
}

#[test]
fn kernel_manifest_pins_content_clock_and_fork_lineage() {
    use simbox_kernel::{
        Sha256Digest,
        manifest::{ArchiveLimits, Manifest},
    };

    let tmp = common::Fixture::new();
    let root = tmp.path().join("store");
    let store = WorldStore::open(&root).unwrap();
    let app = tmp.path().join("app");
    fs::create_dir_all(app.join("empty")).unwrap();
    fs::write(app.join("data.db"), b"original").unwrap();
    let root_snapshot = store
        .snap_with_metadata(&app, 7, [("user".into(), "demo".into())].into())
        .unwrap();
    let fork = store.fork_world(&root_snapshot.digest, "retry-1").unwrap();
    let child = store.snap_fork(&fork, 8).unwrap();
    let parent = root_snapshot.digest.parse::<Sha256Digest>().unwrap();
    let limits = ArchiveLimits {
        max_members: 2,
        max_bytes: 4096,
    };
    for (snapshot, lineage) in [(&root_snapshot, None), (&child, Some(parent))] {
        let dir = root.join(format!("snapshots/{}.simworld", snapshot.digest));
        let bytes = fs::read(dir.join("manifest.json")).unwrap();
        let manifest: Manifest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(manifest.canonical_bytes(limits).unwrap(), bytes);
        assert_eq!(
            manifest.digest(limits).unwrap().to_string(),
            snapshot.digest
        );
        let Manifest::World {
            parent_world_sha256,
            files,
            ..
        } = manifest
        else {
            panic!("expected simworld.v1");
        };
        assert_eq!(parent_world_sha256, lineage);
        assert_eq!(files.len(), 2);
        for file in files {
            let data = fs::read(dir.join(file.path.as_str())).unwrap();
            assert_eq!(data.len() as u64, file.bytes);
            assert_eq!(Sha256Digest::of(&data), file.sha256);
        }
        assert_eq!(store.inspect(&snapshot.digest).unwrap(), snapshot.manifest);
    }
    let next = store.fork_world(&child.digest, "retry-2").unwrap();
    assert!(next.path().join("empty").is_dir());
    assert_eq!(next.epoch_ms, 8);
    next.cleanup().unwrap();
    let meta = root.join(format!("snapshots/{}.simworld/metadata.json", child.digest));
    let mut changed = child.manifest.clone();
    changed.epoch_ms += 1;
    fs::set_permissions(&meta, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&meta, serde_json::to_vec(&changed).unwrap()).unwrap();
    fs::set_permissions(&meta, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(store.inspect(&child.digest).is_err());
    assert!(store.inspect(&root_snapshot.digest).is_ok());
    fork.cleanup().unwrap();
}

#[test]
fn kernel_rejects_noncanonical_paths_labels_and_digests_before_publication() {
    let tmp = common::Fixture::new();
    let root = tmp.path().join("store");
    let store = WorldStore::open(&root).unwrap();
    let app = tmp.path().join("app");
    fs::create_dir_all(app.join("bad..name")).unwrap();
    assert!(store.snap_dir(&app, 0).is_err());
    assert!(names(&root.join("snapshots")).is_empty());
    fs::rename(app.join("bad..name"), app.join("good.name")).unwrap();
    let snapshot = store.snap_dir(&app, 0).unwrap();
    let err = store
        .inspect(&snapshot.digest.to_ascii_uppercase())
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(store.fork_world(&snapshot.digest, "bad..label").is_err());
    assert!(names(&root.join("forks")).is_empty());
    let fork = store.fork_world(&snapshot.digest, "good.label").unwrap();
    fs::rename(fork.path(), tmp.path().join("moved")).unwrap();
    fs::create_dir(fork.path()).unwrap();
    assert!(store.snap_fork(&fork, 1).is_err());
    assert_eq!(names(&root.join("snapshots")).len(), 1);
}

#[test]
fn snap_and_tree_clone_reject_hard_links_with_path() {
    let tmp = common::Fixture::new();
    let root = tmp.path().join("store");
    let store = WorldStore::open(&root).unwrap();
    let app = tmp.path().join("app");
    fs::create_dir_all(app.join("nested")).unwrap();

    // Intra-world hardlink.
    fs::write(app.join("alpha_link.txt"), b"old").unwrap();
    fs::hard_link(app.join("alpha_link.txt"), app.join("nested/beta_link.txt")).unwrap();
    let err = store.snap_dir(&app, 0).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let msg = err.to_string();
    assert!(
        msg == "hard link in world: alpha_link.txt"
            || msg == "hard link in world: nested/beta_link.txt",
        "{msg}"
    );
    assert!(clone_tree_cow(&app, tmp.path().join("tree")).is_err());
    assert!(names(&root.join("snapshots")).is_empty());
    fs::remove_file(app.join("nested/beta_link.txt")).unwrap();

    // External hardlink pointing outside the world root.
    let outside = tmp.path().join("secret.txt");
    fs::write(&outside, b"canary").unwrap();
    fs::hard_link(&outside, app.join("nested/hard_canary.txt")).unwrap();
    let err = store.snap_dir(&app, 0).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let msg = err.to_string();
    assert_eq!(msg, "hard link in world: nested/hard_canary.txt");
    assert!(names(&root.join("snapshots")).is_empty());
}

#[test]
fn snap_errors_include_escaped_relative_paths() {
    let tmp = common::Fixture::new();
    let root = tmp.path().join("store");
    let store = WorldStore::open(&root).unwrap();
    let app = tmp.path().join("app");
    fs::create_dir_all(&app).unwrap();

    for (bad_name, expected) in [("a b", "a b"), ("a\nb", "a\\nb"), ("\u{00e9}", "\\u{e9}")] {
        let path = app.join(bad_name);
        fs::write(&path, b"x").unwrap();
        let err = store.snap_dir(&app, 0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains(expected),
            "expected {expected:?} in: {err}"
        );
        fs::remove_file(&path).unwrap();
    }

    let bin_dir = app.join("node_modules/.bin");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::write(app.join("node_modules/local.js"), b"export const x = 1;").unwrap();
    symlink("../local.js", bin_dir.join("demo")).unwrap();
    let err = store.snap_dir(&app, 0).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let msg = err.to_string();
    assert!(msg.contains("symlink"), "{msg}");
    assert!(msg.contains("node_modules/.bin/demo"), "{msg}");
}

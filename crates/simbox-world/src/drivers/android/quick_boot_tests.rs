use super::*;
use std::{cell::RefCell, collections::VecDeque, net::TcpListener, os::unix::fs::FileExt};

#[path = "../../../tests/common/android_quick_boot.rs"]
mod fixture;
use fixture::*;

struct ScheduledWrite {
    tag: &'static str,
    disk: &'static str,
    target: PathBuf,
    offset: usize,
}

thread_local! {
    static WRITES: RefCell<VecDeque<ScheduledWrite>> = const { RefCell::new(VecDeque::new()) };
}

// Run synchronously after the saved data has been read, before the digest
// is finalized. Each pass consumes at most one scheduled write.
pub(super) fn after_saved_read(tag: &SafeSegment, path: &Path) {
    let change = WRITES.with_borrow_mut(|writes| {
        writes.pop_front_if(|write| {
            tag.as_str() == write.tag && path.file_name() == Some(OsStr::new(write.disk))
        })
    });
    if let Some(ScheduledWrite { target, offset, .. }) = change {
        let file = fs::OpenOptions::new().write(true).open(target).unwrap();
        let old = file.metadata().unwrap().modified().unwrap();
        file.write_all_at(&[0x55], offset as u64).unwrap();
        // Make even back-to-back writes visible on coarse filesystems.
        file.set_modified(old + Duration::from_secs(1)).unwrap();
    }
}

struct Adb {
    serial: String,
}

impl ToolRunner for Adb {
    fn which(&self, name: &str) -> Option<PathBuf> {
        (name == "adb").then(|| PathBuf::from("adb"))
    }

    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput> {
        let stdout = if spec.args == ["devices", "-l"] {
            format!("{} device transport_id:9\n", self.serial).into_bytes()
        } else if spec.args == ["-s", &self.serial, "emu", "avd", "name"] {
            b"pixel9\nOK\n".to_vec()
        } else if spec.args == ["-t", "9", "shell", "am", "force-stop", "com.example.demo"] {
            vec![]
        } else {
            assert_eq!(
                spec.args,
                ["-t", "9", "shell", "getprop", "sys.boot_completed"]
            );
            b"1\n".to_vec()
        };
        Ok(CommandOutput {
            status_code: Some(0),
            stdout,
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }
}

#[test]
fn quick_boot_keeps_checkpoint_accepted_by_peer_before_sync_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let sdk = root.join("sdk");
    let image = sdk.join(IMAGE_DIR);
    write_boot_files(&image);
    let avd = root.join("avds/pixel9.avd");
    fs::create_dir_all(&avd).unwrap();
    fs::write(
        avd.join("config.ini"),
        format!("abi.type=x86_64\nimage.sysdir.1={IMAGE_DIR}/\n"),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let serial = format!("emulator-{}", listener.local_addr().unwrap().port());
    let driver = AndroidDriver::with_config(
        SafeSegment::new("android").unwrap(),
        Arc::new(Adb { serial }),
        AndroidDriverConfig {
            host_arch: "x86_64".into(),
            avd_home_dirs: Some(vec![root.join("avds")]),
            sdk_roots: Some(vec![sdk]),
            simbox_home: Some(root.join("simbox-home")),
            ..AndroidDriverConfig::default()
        },
    );
    let mut store = WorldStore::open(root.join("store")).unwrap();
    store.before_snapshot_sync = |root, digest| {
        let peer = WorldStore::open(root).unwrap();
        let manifest = peer.inspect(digest).unwrap();
        assert_eq!(
            manifest.metadata["simbox.driver.android.qb_tag"],
            "retained"
        );
        Err(io::ErrorKind::StorageFull.into())
    };
    let snap = avd.join("snapshots/retained");
    let server = thread::spawn(move || {
        let (mut stream, mut commands) = accept_console(&listener);
        stream.write_all(b"OK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd name");
        stream.write_all(b"pixel9\nOK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd snapshot list");
        stream.write_all(b"OK\n").unwrap();
        assert_eq!(
            commands.next().unwrap().unwrap(),
            "avd snapshot save retained"
        );
        let disk = snap.join("userdata-qemu.img");
        fs::write(&disk, b"raw-disk").unwrap();
        fs::write(snap.join("snapshot.pb"), snapshot_metadata(&image, &disk)).unwrap();
        fs::write(snap.join("ram.bin"), b"ram").unwrap();
        stream.write_all(b"OK\n").unwrap();
        for command in ["avd stop", "avd start"] {
            assert_eq!(commands.next().unwrap().unwrap(), command);
            stream.write_all(b"OK\n").unwrap();
        }
        assert!(
            commands.next().is_none(),
            "unexpected rollback after publication"
        );
    });
    let req = CaptureRequest {
        selector: DeviceSelector {
            name: SafeSegment::new("pixel9").unwrap(),
            expected_identity: None,
        },
        bundle_id: "com.example.demo".into(),
        epoch_ms: 500,
        device_snapshot_tag: Some("retained".into()),
        quiesce_timeout: Duration::from_secs(5),
        timeout: Duration::from_secs(5),
    };
    let error = driver.capture(&store, &req).unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code, DriverErrorCode::UnconfirmedEffect);
    assert!(error.ownership_unconfirmed && error.requires_reconciliation());
    assert!(error.message.contains("retained"));
    let source = error.source.unwrap().downcast::<io::Error>().unwrap();
    assert!(source.get_ref().unwrap().is::<cow::DurabilityUnconfirmed>());
    let tag = SafeSegment::new("retained").unwrap();
    driver
        .quick_boot_pin(
            &avd,
            &tag,
            L1Digest::Normalized,
            Instant::now() + req.timeout,
        )
        .unwrap();
}

fn restore_with_writes(writes: &[(&'static str, &str, usize)], expect_load: bool) {
    let writes: Vec<_> = writes
        .iter()
        .map(|&(disk, file, at)| ("paired", disk, file, at))
        .collect();
    restore_chain_with_writes(&writes, false, L1Digest::Normalized, expect_load);
}

fn restore_chain_with_writes(
    writes: &[(&'static str, &'static str, &str, usize)],
    chained: bool,
    mode: L1Digest,
    expect_load: bool,
) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let sdk = root.join("sdk");
    write_boot_files(&sdk.join(IMAGE_DIR));
    let avd = paired_layout(&root);
    fs::write(
        avd.join("config.ini"),
        format!("abi.type=x86_64\nimage.sysdir.1={IMAGE_DIR}/\n"),
    )
    .unwrap();
    // Cache sorts before userdata and has its own internal snapshot.
    let cache = avd.join("cache.img");
    fs::write(&cache, [0x88; 1024]).unwrap();
    fs::write(
        avd.join("cache.img.qcow2"),
        overlay_bytes("cache.img", "paired"),
    )
    .unwrap();
    let metadata = avd.join("snapshots/paired/snapshot.pb");
    let mut pb = fs::read(&metadata).unwrap();
    pb.extend(encode_images([(8, cache)]));
    if chained {
        let parent = avd.join("snapshots/second");
        fs::create_dir(&parent).unwrap();
        fs::write(parent.join("ram.bin"), b"parent").unwrap();
        fs::write(parent.join("snapshot.pb"), &pb).unwrap();
        pb.extend(b"\x6a\x06second");
        for file in ["cache.img.qcow2", "userdata-qemu.img.qcow2"] {
            let path = avd.join(file);
            let mut disk = fs::read(&path).unwrap();
            save_second_mapping(&mut disk);
            fs::write(path, disk).unwrap();
        }
    }
    fs::write(metadata, pb).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let serial = format!("emulator-{}", listener.local_addr().unwrap().port());
    let server = if expect_load {
        quick_boot_console(listener.try_clone().unwrap(), "paired", || "pixel9")
    } else {
        pin_console(&listener)
    };
    let seg = |name: &str| SafeSegment::new(name).unwrap();
    let driver = AndroidDriver::with_config(
        seg("android"),
        Arc::new(Adb {
            serial: serial.clone(),
        }),
        AndroidDriverConfig {
            host_arch: "x86_64".into(),
            avd_home_dirs: Some(vec![root.join("avds")]),
            sdk_roots: Some(vec![sdk]),
            simbox_home: Some(root.join("simbox-home")),
            ..AndroidDriverConfig::default()
        },
    );
    let device = ResolvedEmulator {
        avd_name: seg("pixel9"),
        serial,
        transport_id: "9".into(),
        state: "device".into(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    if mode == L1Digest::Legacy {
        let path = avd.join("cache.img.qcow2");
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.write_all_at(&[0x80], (5 * CLUSTER) as u64).unwrap();
    }
    let pin = driver
        .quick_boot_pin(&avd, &seg("paired"), mode, deadline)
        .unwrap();
    if mode == L1Digest::Legacy {
        // v0.4.1 digest for this saved cache mapping with L1 COPIED set.
        assert_eq!(
            pin.payloads[&SafeRelPath::new("avd/cache.img.qcow2").unwrap()].to_string(),
            "84d06f8952b04666aaa7f398798f206f997d4753b45959de6414f736116c925c"
        );
        let normalized = driver
            .quick_boot_pin(&avd, &seg("paired"), L1Digest::Normalized, deadline)
            .unwrap();
        assert_ne!(normalized.payloads, pin.payloads);
        assert_ne!(normalized.qb_payload_sha256, pin.qb_payload_sha256);
    }
    WRITES.set(
        writes
            .iter()
            .map(|&(tag, disk, file, offset)| ScheduledWrite {
                tag,
                disk,
                target: avd.join(file),
                offset,
            })
            .collect(),
    );
    let result = driver.restore_mode_b(
        Path::new("adb"),
        &device,
        &pin,
        PermissionsReport::default(),
        vec![],
        deadline,
    );
    assert!(WRITES.take().is_empty());
    server.join().unwrap();
    if expect_load {
        result.unwrap();
    } else {
        let error = result.unwrap_err();
        assert_eq!(error.code, DriverErrorCode::InvalidArtifact);
        assert!(!error.requires_reconciliation());
    }
    assert_no_console_connection(listener);
}

#[test]
fn quick_boot_restores_legacy_l1_pin() {
    restore_chain_with_writes(&[], false, L1Digest::Legacy, true);
}

#[test]
fn quick_boot_rejects_changed_legacy_payload() {
    let saved = ("paired", "cache.img", "cache.img.qcow2", 7 * CLUSTER);
    restore_chain_with_writes(&[saved], false, L1Digest::Legacy, false);
}

#[test]
fn quick_boot_rechecks_earlier_pair_while_hashing_second_overlay() {
    let second = "userdata-qemu.img";
    let live = (second, "cache.img.qcow2", 9 * CLUSTER);
    restore_with_writes(&[live], true);
    restore_with_writes(&[(second, "cache.img.qcow2", 7 * CLUSTER)], false);
    restore_with_writes(&[(second, "cache.img", 123)], false);

    // Rehashing cache must also invalidate an earlier check of userdata.
    let during_retry = ("cache.img", "userdata-qemu.img.qcow2", 7 * CLUSTER);
    restore_with_writes(&[live, during_retry], false);
}

#[test]
fn quick_boot_rechecks_saved_cluster_changed_during_restore_hash() {
    let live = ("userdata-qemu.img", "userdata-qemu.img.qcow2", 9 * CLUSTER);
    let saved = ("userdata-qemu.img", "userdata-qemu.img.qcow2", 7 * CLUSTER);
    restore_with_writes(&[live], true);
    restore_with_writes(&[saved], false);
    restore_with_writes(&[live, saved], false);
}

#[test]
fn quick_boot_never_pins_without_acknowledged_stop_and_resumes_after_expiry() {
    for (reply, expected, uncertain) in [
        (
            Some("KO: already stopped\n"),
            DriverErrorCode::QuiescenceFailed,
            false,
        ),
        (None, DriverErrorCode::UnconfirmedEffect, true),
        (Some(""), DriverErrorCode::Timeout, true),
        (Some("OK\n"), DriverErrorCode::Timeout, false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let serial = format!("emulator-{}", listener.local_addr().unwrap().port());
        let driver = AndroidDriver::with_runner(
            SafeSegment::new("android").unwrap(),
            Arc::new(Adb {
                serial: serial.clone(),
            }),
        );
        let dev = ResolvedEmulator {
            avd_name: SafeSegment::new("pixel9").unwrap(),
            serial,
            transport_id: "9".into(),
            state: "device".into(),
        };
        let stopped = reply == Some("OK\n");
        let server = thread::spawn(move || {
            let (mut stream, mut commands) = accept_console(&listener);
            stream.write_all(b"OK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd name");
            stream.write_all(b"pixel9\nOK\n").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "avd stop");
            let Some(reply) = reply else { return };
            stream.write_all(reply.as_bytes()).unwrap();
            if stopped {
                assert_eq!(commands.next().unwrap().unwrap(), "avd start");
                stream.write_all(b"OK\n").unwrap();
            }
            assert!(commands.next().is_none());
        });
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut pinned = false;
        let mut console = driver
            .bind_console(Path::new("adb"), &dev, deadline)
            .unwrap();
        let error = driver
            .quiesced_quick_boot_pin(&mut console, &dev, deadline, || {
                pinned = true;
                thread::sleep(deadline.saturating_duration_since(Instant::now()));
                remaining_budget(deadline, Duration::MAX)?;
                unreachable!()
            })
            .unwrap_err();
        drop(console);
        server.join().unwrap();
        assert_eq!(pinned, stopped);
        assert_eq!(error.code, expected);
        assert_eq!(error.ownership_unconfirmed, uncertain);
        assert_eq!(error.requires_reconciliation(), uncertain);
    }
}

#[test]
fn snapshot_parent_is_one_optional_safe_tag() {
    for bytes in [b"".as_slice(), b"\x6a\x00"] {
        assert!(snapshot_images(bytes).unwrap().parent.is_none());
    }
    assert_eq!(
        snapshot_images(b"\x6a\x03qb1")
            .unwrap()
            .parent
            .unwrap()
            .as_str(),
        "qb1"
    );
    for bytes in [
        b"\x6a\x03../".as_slice(),
        b"\x6a\x03a/b",
        b"\x6a\x011",
        b"\x6a\x02x",
        b"\x6a\x01\xff",
        b"\x6a\x00\x6a\x01a",
        b"\x6a\x01a\x6a\x01b",
    ] {
        assert!(snapshot_images(bytes).is_none());
    }
}

#[test]
fn child_rehash_rechecks_parent_mappings_across_the_entire_chain() {
    // Dirty the child's userdata pin just before the parent userdata read.
    // During the resulting child rehash, change only the parent's cache.
    let live = (
        "second",
        "cache.img",
        "userdata-qemu.img.qcow2",
        9 * CLUSTER,
    );
    let parent_write = |cluster| {
        (
            "paired",
            "userdata-qemu.img",
            "cache.img.qcow2",
            cluster * CLUSTER,
        )
    };
    restore_chain_with_writes(&[live, parent_write(9)], true, L1Digest::Normalized, true);
    restore_chain_with_writes(&[live, parent_write(12)], true, L1Digest::Normalized, false);
}

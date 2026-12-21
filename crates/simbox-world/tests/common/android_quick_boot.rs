use std::{
    fs,
    io::{BufRead, BufReader, Lines, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub const IMAGE_DIR: &str = "system-images/android-35/google_apis/x86_64";

pub fn write_boot_files(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    for file in ["system.img", "ramdisk.img", "kernel-ranchu"] {
        fs::write(dir.join(file), file).unwrap();
    }
}

// AOSP Snapshot.images with explicit Image.type, path and present.
pub fn snapshot_metadata(sdk: &Path, disk: &Path) -> Vec<u8> {
    encode_images([
        (2, sdk.join("kernel-ranchu")),
        (3, sdk.join("system.img")),
        (7, sdk.join("ramdisk.img")),
        (6, disk.to_owned()),
    ])
}

pub fn encode_images(images: impl IntoIterator<Item = (u8, PathBuf)>) -> Vec<u8> {
    fn length(out: &mut Vec<u8>, mut n: usize) {
        while n >= 128 {
            out.push(n as u8 | 128);
            n >>= 7;
        }
        out.push(n as u8);
    }
    let mut pb = Vec::new();
    for (kind, file) in images {
        let path = file.to_str().unwrap().as_bytes();
        let mut entry = vec![8, kind, 18];
        length(&mut entry, path.len());
        entry.extend(path);
        entry.extend([24, 1]);
        if file.is_file() {
            entry.push(32);
            length(&mut entry, file.metadata().unwrap().len() as usize);
        }
        pb.push(26);
        length(&mut pb, entry.len());
        pb.extend(entry);
    }
    pb
}

// QCOW2 v3, one active mapping and a separate internal snapshot. Keep
// refcounts out of the digest, just as when the emulator allocates live data.
pub const CLUSTER: usize = 512;
pub fn overlay_bytes(backing: &str, tag: &str) -> Vec<u8> {
    let mut b = vec![0; 10 * CLUSTER];
    b[..4].copy_from_slice(b"QFI\xfb");
    for (at, value) in [
        (4, 3u32),
        (16, backing.len() as u32),
        (20, 9),
        (36, 1),
        (56, 1),
        (60, 1),
        (96, 4),
        (100, 104),
        (4 * CLUSTER + 8, 1),
        (4 * CLUSTER + 36, 16),
    ] {
        b[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }
    for (at, value) in [
        (8, 160u64),
        (24, 1024),
        (40, 512),
        (48, 1024),
        (64, 2048),
        (CLUSTER, 8 * 512),
        (2 * CLUSTER, 3 * 512),
        (4 * CLUSTER, 5 * 512),
        (4 * CLUSTER + 48, 1024),
        (5 * CLUSTER, 6 * 512),
        (6 * CLUSTER, 7 * 512),
        (6 * CLUSTER + 8, 1), // v3 zero cluster
        (8 * CLUSTER, 9 * 512),
    ] {
        b[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }
    for n in 0..10 {
        b[3 * CLUSTER + 2 * n + 1] = 1;
    }
    if !backing.is_empty() {
        b[104..115].copy_from_slice(b"\xe2\x79\x2a\xca\0\0\0\x03raw");
        b[160..160 + backing.len()].copy_from_slice(backing.as_bytes());
    }
    let record = &mut b[4 * CLUSTER..5 * CLUSTER];
    record[12..14].copy_from_slice(&1u16.to_be_bytes());
    record[14..16].copy_from_slice(&(tag.len() as u16).to_be_bytes());
    record[56] = b'1';
    record[57..57 + tag.len()].copy_from_slice(tag.as_bytes());
    b[7 * CLUSTER..8 * CLUSTER].fill(0xab);
    b
}

// Add a distinct saved root for "second" using the active data cluster.
pub fn save_second_mapping(disk: &mut Vec<u8>) {
    disk[63] = 2;
    let record = 4 * CLUSTER;
    disk.copy_within(record..record + 64, record + 64);
    let second = record + 64;
    disk[second..second + 8].copy_from_slice(&(10 * CLUSTER as u64).to_be_bytes());
    disk[second + 56..second + 63].copy_from_slice(b"2second");
    disk.extend_from_within(5 * CLUSTER..7 * CLUSTER);
    disk.extend_from_within(9 * CLUSTER..10 * CLUSTER);
    for cluster in [10, 11] {
        disk[cluster * CLUSTER..cluster * CLUSTER + 8]
            .copy_from_slice(&(((cluster + 1) * CLUSTER) as u64).to_be_bytes());
    }
}

pub fn paired_layout(root: &Path) -> PathBuf {
    let avd = root.join("avds/pixel9.avd");
    let snap = avd.join("snapshots/paired");
    fs::create_dir_all(&snap).unwrap();
    let sdk = root.join("sdk").join(IMAGE_DIR).join(".//");
    let disk = root.join("avds/../avds/pixel9.avd/userdata-qemu.img");
    fs::write(&disk, [0x88; 1024]).unwrap();
    fs::write(snap.join("snapshot.pb"), snapshot_metadata(&sdk, &disk)).unwrap();
    fs::write(snap.join("ram.bin"), b"ram").unwrap();
    fs::write(
        avd.join("userdata-qemu.img.qcow2"),
        overlay_bytes("userdata-qemu.img", "paired"),
    )
    .unwrap();
    avd
}

/// Bound both accept and reads so a missing command fails the test.
pub fn accept_console(listener: &TcpListener) -> (TcpStream, Lines<BufReader<TcpStream>>) {
    let timeout = Duration::from_secs(5);
    let deadline = Instant::now() + timeout;
    listener.set_nonblocking(true).unwrap();
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("expected console connection: {e}"),
        }
    };
    listener.set_nonblocking(false).unwrap();
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    let commands = BufReader::new(stream.try_clone().unwrap()).lines();
    (stream, commands)
}

/// Rejected restores must resume and disconnect without loading.
pub fn pin_console(listener: &TcpListener) -> thread::JoinHandle<()> {
    serve_console(listener.try_clone().unwrap(), None, || unreachable!())
}

/// Serve one in-place load. A reconnect cannot satisfy the post-load queries.
pub fn quick_boot_console(
    listener: TcpListener,
    tag: &'static str,
    on_load: impl FnOnce() -> &'static str + Send + 'static,
) -> thread::JoinHandle<()> {
    serve_console(listener, Some(tag), on_load)
}

fn serve_console(
    listener: TcpListener,
    load: Option<&'static str>,
    on_load: impl FnOnce() -> &'static str + Send + 'static,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut stream, mut commands) = accept_console(&listener);
        stream.write_all(b"OK\n").unwrap();
        assert_eq!(commands.next().unwrap().unwrap(), "avd name");
        stream.write_all(b"pixel9\nOK\n").unwrap();
        for expected in ["avd stop", "avd start"] {
            assert_eq!(commands.next().unwrap().unwrap(), expected);
            stream.write_all(b"OK\n").unwrap();
        }
        let Some(tag) = load else {
            assert!(commands.next().is_none(), "unexpected command after resume");
            return;
        };
        assert_eq!(
            commands.next().unwrap().unwrap(),
            format!("avd snapshot load {tag}")
        );
        let avd = on_load();
        stream.write_all(b"OK\n").unwrap();
        for command in commands {
            assert_eq!(command.unwrap(), "avd name");
            writeln!(stream, "{avd}\nOK").unwrap();
        }
    })
}

pub fn assert_no_console_connection(listener: TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

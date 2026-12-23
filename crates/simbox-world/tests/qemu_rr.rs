#![cfg(test)]

use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use simbox_kernel::Sha256Digest;
use simbox_world::qemu_rr::{
    Accelerator, Checkpoint, Controller, Error, Limit, Outcome, RecordConfig, ReplayConfig,
};
use simbox_world::{CopyMode, CopyStrategy};
use tempfile::TempDir;

fn config() -> RecordConfig {
    RecordConfig {
        bundle: "run-1".into(),
        firmware: "tiny.bin".into(),
        accelerator: Accelerator::Tcg,
        shift: 3,
        checkpoints: 2,
    }
}

/// Another process writes the script. If this one did, a test that forks at that
/// moment could hold it open, and running it would fail with "Text file busy".
fn script(path: &Path, body: &str) {
    let status = Command::new("/bin/sh")
        .args(["-c", r#"printf '%s' "$1" > "$0" && chmod 700 "$0""#])
        .arg(path)
        .arg(format!("#!/bin/sh\nset -eu\n{body}\n"))
        .status()
        .unwrap();
    assert!(status.success());
}

fn controller(home: &Path, binary: &Path) -> Controller {
    Controller::new(home, binary, Duration::from_secs(10)).unwrap()
}

// The fake monitor checks the wire format and request IDs before answering.
// The optional live test below independently exercises the same Rust path.
const MONITOR: &str = r#"
test "$LC_ALL" = C
test "$HOME" = .
test "$TMPDIR" = .
test "$PATH" = /usr/bin:/bin
test -z "${XDG_DATA_HOME+x}"
case "$1 ${2:-}" in
"-accel help") echo tcg; exit ;;
"-machine help") echo pc; exit ;;
"-help "*) echo '-icount [shift=N,rr=record|replay,rrfile=log,rrsnapshot=name]'; exit ;;
"--version "*) echo 'QEMU emulator version 11.1.3'; exit ;;
esac
case "$*" in
  *rr=record,*) mode=record; cp "$0.recorded" disk.qcow2; cp "$0.log" events.rr ;;
  *rr=replay,*) mode=play; test -s events.rr ;;
  *) exit 2 ;;
esac
test -s boot.bin && test -s disk.qcow2
echo '{"QMP":{"version":{}}}'
count=0
id=0
cr=$(printf '\r')
while IFS= read -r msg; do
    id=$((id+1))
    case "$msg" in *'"id":'"$id}""$cr") ;; *) exit 3 ;; esac
    reply='{}'
    case "$msg" in
      *'"execute":"qmp_capabilities"'*) test "$id" = 1 ;;
      *'"execute":"query-status"'*) reply='{"running":false}' ;;
      *'"execute":"query-replay"'*) reply="{\"filename\":\"events.rr\",\"mode\":\"$mode\",\"icount\":$count}" ;;
      *'"execute":"cont"'*) count=$((count+7)); echo '{"event":"RESUME","timestamp":{"seconds":1}}' ;;
      *'"execute":"stop"'*) echo '{"event":"STOP"}' ;;
      *'"execute":"replay-seek"'*)
        count=$((count+7))
        case "$msg" in *'"icount":'"$count}"*) ;; *) exit 4 ;; esac
        echo '{"event":"RESUME","timestamp":{"seconds":2}}'
        echo '{"event":"STOP"}' ;;
      *'"command-line":"info registers"'*) reply='"EIP=123"' ;;
      *'"execute":"quit"'*) echo "{\"return\":{},\"id\":$id}"; exit ;;
      *) exit 5 ;;
    esac
    printf '{"return":%s,"id":%s}\r\n' "$reply" "$id"
done
"#;

fn private_home() -> TempDir {
    private_home_in("/tmp")
}

fn private_home_in(parent: impl AsRef<Path>) -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .unwrap()
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

const INIT: usize = 3 * 512;
const VM_L1_ENTRY: usize = 4 * 512 + 64 * 8;
const VM_L2: usize = 8 * 512;
const VM_DATA: usize = 9 * 512;
const ENTRY_LEN: usize = 40 + 24 + 1 + 4;

fn qcow2(include_init: bool) -> Vec<u8> {
    let cluster = 512u64;
    let virtual_size = 2 * 1024 * 1024u64;
    let l1_size = virtual_size / (cluster * (cluster / 8));
    let mut bytes = vec![0; 4096];
    bytes[..4].copy_from_slice(b"QFI\xfb");
    put_u32(&mut bytes, 4, 3);
    put_u32(&mut bytes, 20, 9);
    put_u64(&mut bytes, 24, virtual_size);
    put_u32(&mut bytes, 36, l1_size as u32);
    put_u64(&mut bytes, 40, cluster);
    put_u64(&mut bytes, 48, cluster * 2);
    put_u32(&mut bytes, 56, 1);
    put_u32(&mut bytes, 60, u32::from(include_init));
    put_u32(&mut bytes, 96, 4);
    put_u32(&mut bytes, 100, 104);
    if include_init {
        // VM state starts beyond the virtual disk, growing both L1 tables.
        bytes.resize(VM_DATA + 512, 0);
        put_u64(&mut bytes, VM_L1_ENTRY, VM_L2 as u64);
        put_u64(&mut bytes, VM_L2, VM_DATA as u64);
        bytes[VM_DATA..VM_DATA + 8].copy_from_slice(b"QEVM\0\0\0\x03");
        let expanded = (l1_size + l1_size / 2) as u32;
        put_u32(&mut bytes, 36, expanded);
        put_u64(&mut bytes, 40, cluster * 6);
        put_u64(&mut bytes, 64, INIT as u64);
        put_u32(&mut bytes, 100, 112);
        put_u64(&mut bytes, INIT, cluster * 4);
        put_u32(&mut bytes, INIT + 8, expanded);
        bytes[INIT + 12..INIT + 14].copy_from_slice(&1u16.to_be_bytes());
        bytes[INIT + 14..INIT + 16].copy_from_slice(&4u16.to_be_bytes());
        put_u32(&mut bytes, INIT + 32, 512);
        put_u32(&mut bytes, INIT + 36, 24);
        put_u64(&mut bytes, INIT + 40, 512);
        put_u64(&mut bytes, INIT + 48, virtual_size);
        bytes[INIT + 64..INIT + ENTRY_LEN].copy_from_slice(b"1init");
    }
    bytes
}

// QEMU 11.1.3 header, init, reset, a clock read and seven instructions before
// each of the monitor's two stops, QMP quit, host signal and EVENT_END.
const FINALIZED_LOG: &[u8] = b"\x00\xe0\x20\x0e\0\0\0\0\0\0\0\0\x25\x26\
    \x1d\0\0\0\0\0\x07\x2e\x92\0\0\0\0\x07\x1f\x22\
    \x1d\0\0\0\0\0\x07\x2e\x93\0\0\0\0\x07\x1f\x22\x0c\x0e\x27";

fn fixture() -> (TempDir, Controller) {
    let tmp = private_home();
    let home = tmp.path().canonicalize().unwrap();
    let binary = home.join("qemu-system-x86_64");
    script(&binary, MONITOR);
    fs::write(binary.with_extension("log"), FINALIZED_LOG).unwrap();
    fs::write(binary.with_extension("recorded"), qcow2(true)).unwrap();
    fs::write(home.join("qemu-img.template"), qcow2(false)).unwrap();
    script(&home.join("qemu-img"), r#"cp "$0.template" disk.qcow2"#);
    fs::write(home.join("tiny.bin"), vec![0; 65536]).unwrap();
    (tmp, controller(&home, &binary))
}

#[test]
fn fixed_argv_and_framed_qmp_record_seek_and_publish_once() {
    let (tmp, vm) = fixture();
    let record = config();
    let args = record.argv().unwrap();
    for pair in [
        ["-accel", "tcg,thread=single"],
        ["-smp", "1"],
        ["-qmp", "stdio"],
        [
            "-icount",
            "shift=3,rr=record,rrfile=events.rr,rrsnapshot=init",
        ],
        ["-nic", "none"],
    ] {
        assert!(args.windows(2).any(|w| w == pair));
    }
    let replay = vm.record(&record).unwrap();
    let saved = tmp.path().join("run-1/ledger.json");
    assert_eq!(
        serde_json::from_slice::<ReplayConfig>(&fs::read(&saved).unwrap()).unwrap(),
        replay
    );
    for (name, expected) in [
        ("boot.bin", replay.firmware),
        ("disk.qcow2", replay.snapshot),
        ("events.rr", replay.rrfile),
    ] {
        let bytes = fs::read(tmp.path().join("run-1").join(name)).unwrap();
        assert_eq!(expected, Sha256Digest::of(&bytes));
    }
    assert_eq!(replay.checkpoints[1].icount, 14);
    assert_eq!(replay.checkpoints[1].instruction_ns, 112);
    assert!(replay.copy_strategy.is_some());
    assert!(
        replay
            .capabilities
            .limits
            .contains(&Limit::ExternalEffectsUncontrolled)
    );
    let mut expected = args;
    let index = expected
        .iter()
        .position(|s| s.contains("rr=record"))
        .unwrap();
    expected[index] = expected[index].replace("rr=record", "rr=replay");
    assert_eq!(replay.argv().unwrap(), expected);
    assert!(vm.record(&record).is_err());
    assert_eq!(
        vm.replay(&replay).unwrap(),
        Outcome::Matched {
            digest: replay.digest().unwrap(),
            limits: replay.capabilities.limits.clone()
        }
    );
    assert!(!fs::read_dir(tmp.path()).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".simbox-")
    }));
}

#[test]
fn force_copy_is_reported_through_public_record_api() {
    let (tmp, _) = fixture();
    let home = tmp.path().canonicalize().unwrap();
    let vm = Controller::new_with_copy_mode(
        &home,
        &home.join("qemu-system-x86_64"),
        Duration::from_secs(10),
        CopyMode::ForceCopy,
    )
    .unwrap();
    let replay = vm.record(&config()).unwrap();
    assert_eq!(replay.copy_strategy, Some(CopyStrategy::Copy));
}

fn assert_unpublished(home: &Path) {
    assert!(!home.join("run-1").exists());
    assert_no_stage(home);
}

fn assert_no_stage(home: &Path) {
    assert!(!fs::read_dir(home).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".simbox-")
    }));
}

fn reject_recording_mutation(command: &str) {
    let (tmp, vm) = fixture();
    let tool = tmp.path().join("qemu-system-x86_64");
    let marker = "test -s boot.bin && test -s disk.qcow2";
    script(
        &tool,
        &MONITOR.replace(marker, &format!("{marker}\n{command}")),
    );
    let result = vm.record(&config());
    assert!(
        matches!(result, Err(Error::InputChanged)),
        "{command}: {result:?}"
    );
    assert_unpublished(tmp.path());
}

#[test]
fn firmware_same_size_mutation_is_rejected_before_publication() {
    reject_recording_mutation(
        r#"printf X | dd of="$(dirname "$0")/tiny.bin" bs=1 seek=0 conv=notrunc 2>/dev/null"#,
    );
}

#[test]
fn replaced_staged_firmware_is_rejected_even_with_identical_bytes() {
    reject_recording_mutation("cp boot.bin replacement && mv replacement boot.bin");
    reject_recording_mutation("rm boot.bin && ln -s ../tiny.bin boot.bin");
}

#[test]
fn recording_rejects_a_replaced_snapshot_even_with_identical_bytes() {
    reject_recording_mutation("cp disk.qcow2 replacement && mv replacement disk.qcow2");
}

#[test]
fn recording_rejects_a_replaced_log_even_with_identical_bytes() {
    reject_recording_mutation("cp events.rr replacement && mv replacement events.rr");
}

#[test]
fn recording_rejects_hard_linked_outputs() {
    for name in ["boot.bin", "disk.qcow2", "events.rr"] {
        reject_recording_mutation(&format!("ln {name} ../alias"));
    }
}

#[test]
fn invalid_logs_are_never_published_or_launched_even_with_matching_digests() {
    let (tmp, vm) = fixture();
    let tool = tmp.path().join("qemu-system-x86_64");
    let mut zero_version = FINALIZED_LOG.to_vec();
    let mut unknown_version = FINALIZED_LOG.to_vec();
    let mut incompatible_version = FINALIZED_LOG.to_vec();
    let mut reserved = FINALIZED_LOG.to_vec();
    put_u32(&mut zero_version, 0, 0);
    put_u32(&mut unknown_version, 0, 0x00e0_200f);
    // QEMU 11.0 has the same EVENT_END as 11.1, but a different header.
    put_u32(&mut incompatible_version, 0, 0x00e0_200d);
    reserved[11] = 1;
    // Interior damage behind intact markers: an undefined event, a changed
    // instruction count, a clock that runs backwards and an early quit.
    let interior = |offset: usize, value: u8| {
        let mut log = FINALIZED_LOG.to_vec();
        assert_ne!(log[offset], value);
        log[offset] = value;
        log
    };
    let bad_logs: &[&[u8]] = &[
        &interior(12, 0xda),
        &interior(27, 8),
        &interior(21, 0x2f),
        &interior(28, 0x0c),
        b"rr\n",
        &FINALIZED_LOG[..12],
        &zero_version,
        &unknown_version,
        &incompatible_version,
        &reserved,
        &FINALIZED_LOG[..FINALIZED_LOG.len() - 1],
        &[FINALIZED_LOG, b"\0"].concat(),
    ];
    for log in bad_logs {
        fs::write(tool.with_extension("log"), log).unwrap();
        let result = vm.record(&config());
        assert!(
            matches!(result, Err(Error::InvalidImage)),
            "{log:x?}: {result:?}"
        );
        assert_unpublished(tmp.path());
    }

    fs::write(tool.with_extension("log"), FINALIZED_LOG).unwrap();
    let mut plan = vm.record(&config()).unwrap();
    script(
        &tool,
        &MONITOR.replace("mode=play", r#"touch "$0.launched"; mode=play"#),
    );
    for log in bad_logs {
        fs::write(tmp.path().join("run-1/events.rr"), log).unwrap();
        plan.rrfile = Sha256Digest::of(log);
        let result = vm.replay(&plan);
        assert!(
            matches!(result, Err(Error::InvalidImage)),
            "{log:x?}: {result:?}"
        );
        assert!(!tool.with_extension("launched").exists());
        assert_no_stage(tmp.path());
    }
}

// A well-formed log can still name an event the guest never produces. QEMU
// then answers QMP forever without executing another instruction.
#[test]
fn replay_that_stops_counting_is_an_invalid_log_but_a_slow_one_times_out() {
    std::thread::scope(|scope| {
        for (step, stalled) in [(0, true), (1, false)] {
            scope.spawn(move || {
                let (tmp, vm) = fixture();
                let plan = vm.record(&config()).unwrap();
                let tool = tmp.path().canonicalize().unwrap().join("qemu-system-x86_64");
                let monitor = MONITOR
                    .replace("mode=play;", "mode=play; seeking=false;")
                    .replace("replay-seek\"'*)", "replay-seek\"'*) seeking=true")
                    .replace(
                        r#"reply='{"running":false}'"#,
                        &format!(
                            r#"reply="{{\"running\":$seeking}}"; if $seeking; then count=$((count+{step})); fi"#
                        ),
                    );
                script(&tool, &monitor);
                let vm = Controller::new(tool.parent().unwrap(), &tool, Duration::from_secs(4))
                    .unwrap();
                let result = vm.replay(&plan);
                assert!(
                    if stalled {
                        matches!(result, Err(Error::InvalidImage))
                    } else {
                        matches!(result, Err(Error::Timeout))
                    },
                    "stalled={stalled}: {result:?}"
                );
                assert_no_stage(tmp.path());
            });
        }
    });
}

#[test]
fn qcow2_header_geometry_is_checked_before_arithmetic() {
    let (tmp, vm) = fixture();
    let template = tmp.path().join("qemu-img.template");
    let reject = |bytes: &[u8]| {
        fs::write(&template, bytes).unwrap();
        assert!(matches!(vm.record(&config()), Err(Error::InvalidImage)));
        assert_unpublished(tmp.path());
    };
    reject(&[0; 80]);
    reject(&[0; 104]);
    for bits in [0, 1, 2, 8, 22, 64] {
        let mut bytes = qcow2(false);
        put_u32(&mut bytes, 20, bits);
        reject(&bytes);
    }
    for entries in [63, 513, u32::MAX] {
        let mut bytes = qcow2(false);
        put_u32(&mut bytes, 36, entries);
        reject(&bytes);
    }
    let mut bytes = qcow2(false);
    put_u32(&mut bytes, 100, 112);
    bytes[104] = 1;
    reject(&bytes);
}

#[test]
fn init_requires_a_unique_vm_snapshot_with_a_bounded_l1_table() {
    let (tmp, vm) = fixture();
    let reject = |bytes: &[u8]| {
        fs::write(tmp.path().join("qemu-system-x86_64.recorded"), bytes).unwrap();
        assert!(matches!(vm.record(&config()), Err(Error::InvalidImage)));
        assert_unpublished(tmp.path());
    };
    reject(&qcow2(false));
    for offset in [0, 2049, 3584, u64::MAX] {
        let mut bytes = qcow2(true);
        put_u64(&mut bytes, INIT, offset);
        reject(&bytes);
    }
    for entries in [0, 64, 385, u32::MAX] {
        let mut bytes = qcow2(true);
        put_u32(&mut bytes, INIT + 8, entries);
        reject(&bytes);
    }
    let mut bytes = qcow2(true);
    put_u32(&mut bytes, INIT + 36, 25);
    reject(&bytes);
    let mut bytes = qcow2(true);
    put_u64(&mut bytes, INIT + 48, 1024);
    reject(&bytes);
    let mut bytes = qcow2(true);
    put_u64(&mut bytes, INIT + 40, u64::MAX);
    reject(&bytes);
    put_u64(&mut bytes, INIT + 40, 0); // Overrides the nonzero legacy size.
    reject(&bytes);
    put_u32(&mut bytes, INIT + 32, 0);
    reject(&bytes);
    put_u32(&mut bytes, INIT + 36, 0);
    bytes.copy_within(INIT + 64..INIT + ENTRY_LEN, INIT + 40);
    reject(&bytes);

    let mut bytes = qcow2(true);
    put_u32(&mut bytes, 60, 2);
    let second = INIT + ENTRY_LEN.next_multiple_of(8);
    bytes.copy_within(INIT..INIT + ENTRY_LEN, second);
    bytes[second + 64] = b'2';
    reject(&bytes);
}

#[test]
fn init_requires_mapped_vm_state_with_a_migration_header() {
    let (tmp, vm) = fixture();
    let reject = |bytes: &[u8]| {
        fs::write(tmp.path().join("qemu-system-x86_64.recorded"), bytes).unwrap();
        assert!(matches!(vm.record(&config()), Err(Error::InvalidImage)));
        assert_unpublished(tmp.path());
    };
    for (field, value) in [
        (VM_L1_ENTRY, 0), // The entire snapshot L1 is now empty.
        (VM_L1_ENTRY, 5120),
        (VM_L1_ENTRY, VM_L2 as u64 | 2),
        (VM_L2, 0),
        (VM_L2, VM_DATA as u64 | 1), // Reads as zero despite the data offset.
        (VM_L2, 5120),
        (VM_L2, (1 << 62) | 5120),
        (VM_L2, (1 << 62) | VM_DATA as u64), // Raw header is not a deflate stream.
        (INIT + 40, 7),
        (VM_DATA, 3),
        (VM_DATA, 0x5145_564d_0000_0002),
    ] {
        let mut bytes = qcow2(true);
        put_u64(&mut bytes, field, value);
        reject(&bytes);
    }
    let mut truncated = qcow2(true);
    truncated.pop();
    reject(&truncated);
}

fn multi_cluster_state(clusters: usize) -> Vec<u8> {
    let mut bytes = qcow2(true);
    put_u32(&mut bytes, INIT + 32, (clusters * 512) as u32);
    put_u64(&mut bytes, INIT + 40, (clusters * 512) as u64);
    let mut table = VM_L2;
    for index in 1..clusters {
        if index % 64 == 0 {
            table = bytes.len();
            bytes.resize(table + 512, 0);
            put_u64(&mut bytes, VM_L1_ENTRY + index / 64 * 8, table as u64);
        }
        let data = bytes.len();
        bytes.resize(data + 512, 0);
        put_u64(&mut bytes, table + index % 64 * 8, data as u64);
    }
    bytes
}

#[test]
fn init_checks_every_vm_state_mapping_across_l1_boundaries() {
    let (tmp, vm) = fixture();
    let recorded = tmp.path().join("qemu-system-x86_64.recorded");
    let reject = |mut bytes: Vec<u8>, field, value| {
        put_u64(&mut bytes, field, value);
        fs::write(&recorded, bytes).unwrap();
        assert!(matches!(vm.record(&config()), Err(Error::InvalidImage)));
        assert_unpublished(tmp.path());
    };
    let two = multi_cluster_state(2);
    let eof = two.len() as u64;
    for entry in [eof, 0, (eof - 512) | 1, (1 << 62) | eof] {
        reject(two.clone(), VM_L2 + 8, entry);
    }

    let crossing = multi_cluster_state(65);
    let eof = crossing.len() as u64;
    for entry in [0, eof, VM_L2 as u64 | 2] {
        reject(crossing.clone(), VM_L1_ENTRY + 8, entry);
    }
    reject(crossing.clone(), VM_L2 + 31 * 8, 0);
    let second_table = VM_DATA + 64 * 512;
    reject(crossing.clone(), second_table, eof);
    fs::write(&recorded, crossing).unwrap();
    let replay = vm.record(&config()).unwrap();
    assert!(matches!(
        vm.replay(&replay).unwrap(),
        Outcome::Matched { .. }
    ));
}

#[test]
fn compressed_vm_state_checks_the_decompressed_header() {
    let (tmp, vm) = fixture();
    let recorded = tmp.path().join("qemu-system-x86_64.recorded");
    let mut bytes = multi_cluster_state(2);
    for i in 0..2 {
        let data = VM_DATA + i * 512;
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&bytes[data..data + 512]).unwrap();
        let compressed = encoder.finish().unwrap();
        let offset = data + 13;
        bytes[data..data + 512].fill(0);
        bytes[offset..offset + compressed.len()].copy_from_slice(&compressed);
        put_u64(&mut bytes, VM_L2 + i * 8, (1 << 62) | offset as u64);
    }
    let tail = (1 << 62) | (VM_DATA + 512 + 13) as u64;
    for (field, entry) in [
        (VM_L2, tail),                 // Valid deflate stream without a migration header.
        (VM_L2 + 8, tail | (1 << 61)), // Extra sector past EOF.
    ] {
        let mut invalid = bytes.clone();
        put_u64(&mut invalid, field, entry);
        fs::write(&recorded, invalid).unwrap();
        assert!(matches!(vm.record(&config()), Err(Error::InvalidImage)));
        assert_unpublished(tmp.path());
    }
    fs::write(&recorded, bytes).unwrap();
    vm.record(&config()).unwrap();
}

#[test]
fn extended_l2_requires_all_subclusters_covered_by_vm_state() {
    let (tmp, vm) = fixture();
    let recorded = tmp.path().join("qemu-system-x86_64.recorded");
    let cluster = 1 << 14;
    let mut bytes = qcow2(true);
    bytes.resize(8 * cluster, 0);
    put_u32(&mut bytes, 20, 14);
    put_u32(&mut bytes, 36, 2);
    put_u64(&mut bytes, 40, cluster as u64);
    put_u64(&mut bytes, 48, (2 * cluster) as u64);
    put_u64(&mut bytes, 64, (3 * cluster) as u64);
    put_u64(&mut bytes, 72, 1 << 4);
    bytes.copy_within(INIT..INIT + ENTRY_LEN, 3 * cluster);
    put_u64(&mut bytes, 3 * cluster, (4 * cluster) as u64);
    put_u32(&mut bytes, 3 * cluster + 8, 2);
    put_u64(
        &mut bytes,
        4 * cluster + 8,
        (1 << 63) | (5 * cluster) as u64,
    );
    put_u64(&mut bytes, 5 * cluster, (1 << 63) | (6 * cluster) as u64);
    bytes[6 * cluster..6 * cluster + 8].copy_from_slice(b"QEVM\0\0\0\x03");
    // All 32 subclusters in the first cluster and two in the partial tail.
    put_u64(&mut bytes, 3 * cluster + 40, (cluster + 513) as u64);
    put_u64(&mut bytes, 5 * cluster + 16, (7 * cluster) as u64);
    let full = u64::from(u32::MAX);
    for (first, last) in [(0, 3), (1, 3), (full, 1), (full, 2), (full, (2 << 32) | 3)] {
        put_u64(&mut bytes, 5 * cluster + 8, first);
        put_u64(&mut bytes, 5 * cluster + 24, last);
        fs::write(&recorded, &bytes).unwrap();
        assert!(matches!(vm.record(&config()), Err(Error::InvalidImage)));
        assert_unpublished(tmp.path());
    }
    put_u64(&mut bytes, 5 * cluster + 8, full);
    put_u64(&mut bytes, 5 * cluster + 24, 3);
    fs::write(&recorded, bytes).unwrap();
    vm.record(&config()).unwrap();
}

#[test]
fn vm_state_size_uses_the_extended_field_when_present() {
    for extra in [0, 8, 16, 24] {
        let (tmp, vm) = fixture();
        let mut bytes = qcow2(true);
        put_u32(&mut bytes, INIT + 36, extra);
        if extra != 0 {
            put_u32(&mut bytes, INIT + 32, 0);
        }
        bytes.copy_within(INIT + 64..INIT + ENTRY_LEN, INIT + 40 + extra as usize);
        fs::write(tmp.path().join("qemu-system-x86_64.recorded"), bytes).unwrap();
        vm.record(&config()).unwrap();
    }
}

#[test]
fn hard_linked_firmware_is_refused() {
    let (tmp, vm) = fixture();
    let home = tmp.path().canonicalize().unwrap();
    fs::hard_link(home.join("tiny.bin"), home.join("hard.bin")).unwrap();
    let mut record = config();
    record.firmware = "hard.bin".into();
    assert!(matches!(vm.record(&record), Err(Error::InputChanged)));
}

#[test]
fn child_environment_is_controlled_even_when_host_values_are_poisoned() {
    let (tmp, _) = fixture();
    let home = tmp.path().canonicalize().unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_environment_probe", "--nocapture"])
        .env("SIMBOX_ENV_PROBE", "1")
        .env("HOME", "/poisoned-home")
        .env("TMPDIR", "/poisoned-tmp")
        .env("PATH", "/poisoned-path")
        .env("XDG_DATA_HOME", "/poisoned-xdg")
        .env("SIMBOX_ENV_HOME", home)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn child_environment_probe() {
    if std::env::var_os("SIMBOX_ENV_PROBE").as_deref() != Some("1".as_ref()) {
        return;
    }
    let home = PathBuf::from(std::env::var_os("SIMBOX_ENV_HOME").unwrap());
    let vm = Controller::new(
        &home,
        &home.join("qemu-system-x86_64"),
        Duration::from_secs(10),
    )
    .unwrap();
    vm.probe().unwrap();
}

#[test]
fn first_mismatch_retains_the_seek_plan_and_replay_inputs() {
    let (_tmp, vm) = fixture();
    let replay = vm.record(&config()).unwrap();
    let altered = Sha256Digest::of(b"different");
    for change in 0..3 {
        let mut actual = replay.checkpoints.clone();
        match change {
            0 => actual[1].events = altered,
            1 => actual[1].icount += 1,
            _ => actual[1].registers = altered,
        }
        let outcome = replay.compare(&actual).unwrap();
        let bytes = serde_json::to_vec(&outcome).unwrap();
        let Outcome::Diverged(diff) = serde_json::from_slice(&bytes).unwrap() else {
            panic!()
        };
        assert_eq!(diff.step, 1);
        assert_eq!(diff.observed, actual[1]);
        assert_eq!(diff.replay, replay);
    }
    assert_eq!(
        replay.compare(&replay.checkpoints[..1]).unwrap(),
        Outcome::Inconclusive { step: 1 }
    );
    let mut changed = replay.clone();
    changed.snapshot = altered;
    assert_ne!(changed.digest().unwrap(), replay.digest().unwrap());
    assert!(matches!(vm.replay(&changed), Err(Error::InputChanged)));
    changed = replay.clone();
    changed.checkpoints[1].registers = altered;
    assert_ne!(changed.digest().unwrap(), replay.digest().unwrap());
    let Outcome::Diverged(diff) = vm.replay(&changed).unwrap() else {
        panic!()
    };
    assert_eq!(diff.step, 1);
    assert_eq!(diff.replay, changed);
    assert_eq!(diff.observed, replay.checkpoints[1]);
}

#[test]
fn reject_traversal_symlinks_and_changed_inputs() {
    let (tmp, vm) = fixture();
    for name in [
        "",
        "../outside",
        "a/b",
        "/absolute",
        "file,rr=replay",
        "-x",
        "dir\\file",
        ".",
    ] {
        let mut bad = config();
        bad.bundle = name.into();
        assert!(matches!(vm.record(&bad), Err(Error::UnsafePath)));
        bad = config();
        bad.firmware = name.into();
        assert!(matches!(vm.record(&bad), Err(Error::UnsafePath)));
    }
    let alias = tmp.path().join("alias");
    symlink(tmp.path(), &alias).unwrap();
    assert!(matches!(
        Controller::new(&alias, Path::new("/absent"), Duration::from_secs(1)),
        Err(Error::UnsafePath)
    ));
    let mut replay = vm.record(&config()).unwrap();
    let boot = tmp.path().join("tiny.bin");
    fs::remove_file(&boot).unwrap();
    symlink("run-1/boot.bin", &boot).unwrap();
    let mut other = config();
    other.bundle = "new".into();
    assert!(matches!(vm.record(&other), Err(Error::InvalidImage)));
    let snapshot = tmp.path().join("run-1/disk.qcow2");
    let mut bytes = fs::read(&snapshot).unwrap();
    bytes[15] = 80; // A nonzero qcow2 backing file offset must fail even with a matching digest.
    fs::write(&snapshot, &bytes).unwrap();
    let mut unsafe_plan = replay.clone();
    unsafe_plan.snapshot = Sha256Digest::of(&bytes);
    assert!(matches!(vm.replay(&unsafe_plan), Err(Error::InvalidImage)));
    bytes[15] = 0;
    fs::write(&snapshot, &bytes).unwrap();
    let log = tmp.path().join("run-1/events.rr");
    fs::write(&log, "tampered").unwrap();
    assert!(matches!(vm.replay(&replay), Err(Error::InputChanged)));
    fs::remove_file(&log).unwrap();
    symlink("boot.bin", &log).unwrap();
    assert!(vm.replay(&replay).is_err());
    replay.bundle = "../run-1".into();
    assert!(matches!(vm.replay(&replay), Err(Error::UnsafePath)));
}

#[test]
fn hardware_image_and_deadline_refusals() {
    let (tmp, vm) = fixture();
    let home = tmp.path().canonicalize().unwrap();
    let tool = home.join("absent");
    assert!(matches!(
        controller(&home, &tool).probe(),
        Err(Error::MissingQemu)
    ));
    let mut bad = config();
    bad.accelerator = Accelerator::Kvm;
    assert!(matches!(vm.record(&bad), Err(Error::KvmConflict)));
    bad = config();
    bad.shift = 11;
    assert!(matches!(vm.record(&bad), Err(Error::InvalidConfig)));
    assert!(
        Checkpoint::new(
            i64::MAX as u64,
            10,
            Sha256Digest::of(b""),
            Sha256Digest::of(b"")
        )
        .is_err()
    );
    fs::remove_file(home.join("tiny.bin")).unwrap();
    assert!(matches!(vm.record(&config()), Err(Error::InvalidImage)));
    fs::remove_file(home.join("qemu-img")).unwrap();
    assert!(matches!(vm.record(&config()), Err(Error::MissingQemuImg)));
    script(&tool, "echo kvm");
    assert!(matches!(
        controller(&home, &tool).probe(),
        Err(Error::NoTcg)
    ));
    script(&tool, "echo tcg");
    assert!(matches!(
        controller(&home, &tool).probe(),
        Err(Error::NoIcountReplay)
    ));
    script(&tool, &MONITOR.replace("echo pc", "echo virt"));
    assert!(matches!(
        controller(&home, &tool).probe(),
        Err(Error::NoPcMachine)
    ));
}

fn cleanup_witness(tool: &Path) -> fs::File {
    let fifo = tool.with_extension("ready");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    fs::File::from(
        rustix::fs::open(
            &fifo,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap(),
    )
}

fn assert_writers_exited(mut reader: fs::File, expected: &[u8]) {
    let mut ready = vec![0; expected.len()];
    reader.read_exact(&mut ready).unwrap();
    assert_eq!(ready, expected);
    let mut byte = [0];
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(5));
            }
            result => panic!("helper did not close its descriptor: {result:?}"),
        }
    }
}

#[test]
fn timeout_kills_the_socket_holding_helper_after_launcher_exit() {
    let (tmp, _) = fixture();
    let home = tmp.path().canonicalize().unwrap();
    let tool = home.join("launcher");
    let reader = cleanup_witness(&tool);
    // Only the helper holds the FIFO writer and the probe socket. Ignore TERM
    // to require escalation. EOF proves exit even if init hasn't reaped it yet.
    script(
        &tool,
        r#"
        (trap '' TERM; exec 3>"$0.ready"; printf R >&3; exec sleep 30) &
        exit 0
    "#,
    );
    assert!(matches!(
        Controller::new(&home, &tool, Duration::from_millis(500))
            .unwrap()
            .probe(),
        Err(Error::Timeout)
    ));
    assert_writers_exited(reader, b"R");
}

#[test]
fn shared_home_is_refused_even_if_permissions_change_after_open() {
    let (tmp, vm) = fixture();
    let home = tmp.path().canonicalize().unwrap();
    for mode in [0o770, 0o707] {
        fs::set_permissions(&home, fs::Permissions::from_mode(mode)).unwrap();
        assert!(matches!(
            Controller::new(
                &home,
                &home.join("qemu-system-x86_64"),
                Duration::from_secs(1)
            ),
            Err(Error::UnsafePath)
        ));
        assert!(matches!(vm.probe(), Err(Error::UnsafePath)));
        assert!(matches!(vm.record(&config()), Err(Error::UnsafePath)));
    }
    assert!(!home.join("run-1").exists());
}

#[test]
fn oversized_log_write_fails_before_recording_finishes() {
    let (tmp, vm) = fixture();
    let tool = tmp.path().join("qemu-system-x86_64");
    script(
        &tool,
        &MONITOR.replace(
            r#"cp "$0.log" events.rr"#,
            r#"
        if dd if=/dev/zero of=events.rr bs=1 seek=268435456 count=1 conv=notrunc; then
            touch "$0.oversized"
        else
            touch "$0.limited"
            exit 1
        fi
    "#,
        ),
    );
    assert!(matches!(
        vm.record(&config()),
        Err(Error::ProcessFailed(Some(1)))
    ));
    assert!(tool.with_extension("limited").exists());
    assert!(!tool.with_extension("oversized").exists());
    assert!(!tmp.path().join("run-1").exists());
}

#[test]
fn replay_preserves_first_mismatch_on_quit_and_exit_failure() {
    let (tmp, vm) = fixture();
    let plan = vm.record(&config()).unwrap();
    let tool = tmp.path().join("qemu-system-x86_64");
    for reject in [true, false] {
        let shutdown = if reject {
            r#"echo "{\"error\":{},\"id\":$id}"; exit"#
        } else {
            r#"echo "{\"return\":{},\"id\":$id}"; exit 19"#
        };
        let monitor = MONITOR.replace(r#"echo "{\"return\":{},\"id\":$id}"; exit"#, shutdown);
        script(&tool, &monitor.replace("EIP=123", "EIP=456"));
        let Error::DivergedDuringShutdown {
            divergence,
            shutdown,
        } = vm.replay(&plan).unwrap_err()
        else {
            panic!("missing divergence");
        };
        assert_eq!(divergence.step, 0);
        assert_eq!(divergence.replay, plan);
        let mut observed = plan.checkpoints[0].clone();
        observed.registers = Sha256Digest::of(b"EIP=456");
        assert_eq!(divergence.observed, observed);
        if reject {
            assert!(matches!(*shutdown, Error::CommandRejected("quit")));
        } else {
            assert!(matches!(*shutdown, Error::ProcessFailed(Some(19))));
        }
        script(&tool, &monitor);
        assert!(matches!(
            vm.replay(&plan),
            Err(Error::CommandRejected("quit") | Error::ProcessFailed(Some(19)))
        ));
    }
}

#[test]
fn wrong_qmp_id_never_publishes_partial_recording() {
    let (tmp, vm) = fixture();
    script(
        &tmp.path().join("qemu-system-x86_64"),
        &MONITOR.replace("test \"$id\" = 1", "id=9"),
    );
    assert!(matches!(vm.record(&config()), Err(Error::Protocol)));
    assert!(!tmp.path().join("run-1").exists());
}

#[test]
fn oversized_and_truncated_qmp_frames_are_rejected() {
    let (tmp, vm) = fixture();
    let tool = tmp.path().join("qemu-system-x86_64");
    script(
        &tool,
        &MONITOR.replace(
            r#"echo '{"QMP":{"version":{}}}'"#,
            "dd if=/dev/zero bs=65537 count=1 2>/dev/null",
        ),
    );
    assert!(matches!(vm.record(&config()), Err(Error::Protocol)));
    assert!(!tmp.path().join("run-1").exists());

    script(
        &tool,
        &MONITOR.replace(
            r#"echo '{"QMP":{"version":{}}}'"#,
            "printf '{\\\"QMP\\\":'; exit 0",
        ),
    );
    assert!(matches!(vm.record(&config()), Err(Error::Protocol)));
    assert!(!tmp.path().join("run-1").exists());
}

#[test]
fn stalled_qmp_shutdown_times_out_and_reaps_the_process_group() {
    let (tmp, vm) = fixture();
    let plan = vm.record(&config()).unwrap();
    let home = tmp.path().canonicalize().unwrap();
    let tool = home.join("qemu-system-x86_64");
    let reader = cleanup_witness(&tool);
    // Both processes hold fd 3 and ignore TERM. Require both readiness
    // markers before accepting EOF as evidence of group cleanup.
    script(
        &tool,
        &MONITOR.replace(
            r#"*'"execute":"quit"'*) echo "{\"return\":{},\"id\":$id}"; exit ;;"#,
            r#"*'"execute":"quit"'*)
                trap '' TERM
                exec 3>"$0.ready"
                printf L >&3
                (printf H >&3; exec sleep 30) &
                wait ;;"#,
        ),
    );
    let short = Controller::new(&home, &tool, Duration::from_secs(1)).unwrap();
    assert!(matches!(short.replay(&plan), Err(Error::Timeout)));
    assert_writers_exited(reader, b"LH");
}

#[test]
fn replay_schema_rejects_unknown_fields() {
    let (_tmp, vm) = fixture();
    let plan = vm.record(&config()).unwrap();
    let mut val = serde_json::to_value(&plan).unwrap();
    val.as_object_mut()
        .unwrap()
        .insert("unexpected".into(), serde_json::json!(1));
    assert!(serde_json::from_value::<ReplayConfig>(val).is_err());

    let mut cap = serde_json::to_value(&plan.capabilities).unwrap();
    cap.as_object_mut()
        .unwrap()
        .insert("extra".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<simbox_world::qemu_rr::Capabilities>(cap).is_err());

    let mut cp = serde_json::to_value(&plan.checkpoints[0]).unwrap();
    cp.as_object_mut()
        .unwrap()
        .insert("extra".into(), serde_json::json!(0));
    assert!(serde_json::from_value::<Checkpoint>(cp).is_err());

    let div = simbox_world::qemu_rr::Divergence {
        step: 0,
        replay: plan.clone(),
        observed: plan.checkpoints[0].clone(),
    };
    let mut div_val = serde_json::to_value(&div).unwrap();
    div_val
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), serde_json::json!("x"));
    assert!(serde_json::from_value::<simbox_world::qemu_rr::Divergence>(div_val).is_err());
}

#[test]
fn eof_before_greeting_and_on_quit_surface_process_failure() {
    let (tmp, vm) = fixture();
    let plan = vm.record(&config()).unwrap();
    let tool = tmp.path().join("qemu-system-x86_64");

    // Non-zero exit with clean EOF before the QMP greeting.
    script(
        &tool,
        &MONITOR.replace(r#"echo '{"QMP":{"version":{}}}'"#, "exit 42"),
    );
    let mut fresh = config();
    fresh.bundle = "run-eof-greeting".into();
    assert!(matches!(
        vm.record(&fresh),
        Err(Error::ProcessFailed(Some(42)))
    ));
    assert!(!tmp.path().join("run-eof-greeting").exists());
    assert_no_stage(tmp.path());

    // Non-zero exit with truncated QMP greeting surfaces ProcessFailed.
    script(
        &tool,
        &MONITOR.replace(
            r#"echo '{"QMP":{"version":{}}}'"#,
            r#"printf '{"QMP":'; exit 43"#,
        ),
    );
    let mut fresh_trunc = config();
    fresh_trunc.bundle = "run-trunc-greeting".into();
    assert!(matches!(
        vm.record(&fresh_trunc),
        Err(Error::ProcessFailed(Some(43)))
    ));
    assert!(!tmp.path().join("run-trunc-greeting").exists());
    assert_no_stage(tmp.path());

    // Non-zero exit with truncated QMP frame on quit surfaces ProcessFailed.
    script(
        &tool,
        &MONITOR.replace(
            r#"echo "{\"return\":{},\"id\":$id}"; exit"#,
            r#"printf '{"return":'; exit 24"#,
        ),
    );
    assert!(matches!(
        vm.replay(&plan),
        Err(Error::ProcessFailed(Some(24)))
    ));
    assert_no_stage(tmp.path());

    // Non-zero exit with clean EOF on quit (no divergence).
    let quit_eof = MONITOR.replace(r#"echo "{\"return\":{},\"id\":$id}"; exit"#, "exit 23");
    script(&tool, &quit_eof);
    assert!(matches!(
        vm.replay(&plan),
        Err(Error::ProcessFailed(Some(23)))
    ));
    assert_no_stage(tmp.path());

    // Non-zero exit with clean EOF on quit after a divergence preserves the divergence.
    script(&tool, &quit_eof.replace("EIP=123", "EIP=456"));
    let Error::DivergedDuringShutdown {
        divergence,
        shutdown,
    } = vm.replay(&plan).unwrap_err()
    else {
        panic!("missing divergence");
    };
    assert_eq!(divergence.step, 0);
    assert!(matches!(*shutdown, Error::ProcessFailed(Some(23))));
    assert_no_stage(tmp.path());
}

#[test]
fn replay_surfaces_process_failure_when_qemu_aborts_mid_session() {
    let (tmp, vm) = fixture();
    let plan = vm.record(&config()).unwrap();
    let tool = tmp.path().join("qemu-system-x86_64");
    script(
        &tool,
        &MONITOR.replace(
            r#"*'"execute":"replay-seek"'*)"#,
            r#"*'"execute":"replay-seek"'*) exit 134 ;; _unused)"#,
        ),
    );
    assert!(matches!(
        vm.replay(&plan),
        Err(Error::ProcessFailed(Some(134)))
    ));
    assert_no_stage(tmp.path());
}

#[cfg(target_os = "linux")]
#[test]
fn sigkill_kills_qemu_child_and_next_operation_reaps_stage() {
    if std::env::var_os("SIMBOX_QEMU_KILL_WORKER").as_deref() == Some("1".as_ref()) {
        let home = PathBuf::from(std::env::var_os("SIMBOX_QEMU_KILL_HOME").unwrap());
        let tool = PathBuf::from(std::env::var_os("SIMBOX_QEMU_KILL_TOOL").unwrap());
        let vm = Controller::new(&home, &tool, Duration::from_secs(30)).unwrap();
        let _ = vm.record(&config());
        return;
    }
    let (tmp, vm) = fixture();
    let home = tmp.path().canonicalize().unwrap();
    let tool = home.join("qemu-system-x86_64");
    let reader = cleanup_witness(&tool);
    script(
        &tool,
        &MONITOR.replace(
            r#"echo '{"QMP":{"version":{}}}'"#,
            r#"trap '' TERM; exec 3>"$0.ready"; printf Q >&3; exec sleep 30"#,
        ),
    );
    let mut worker = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sigkill_kills_qemu_child_and_next_operation_reaps_stage",
        ])
        .env("SIMBOX_QEMU_KILL_WORKER", "1")
        .env("SIMBOX_QEMU_KILL_HOME", &home)
        .env("SIMBOX_QEMU_KILL_TOOL", &tool)
        .spawn()
        .unwrap();
    let mut ready = [0u8; 1];
    let mut reader = reader;
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match reader.read(&mut ready) {
            Ok(1) => break,
            Ok(0) if Instant::now() < until => {
                assert!(worker.try_wait().unwrap().is_none(), "worker exited early");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(5));
            }
            other => panic!("expected readiness byte: {other:?}"),
        }
    }
    assert_eq!(&ready, b"Q");
    // Live worker holds the shared stage lock, so recovery must refuse with WouldBlock.
    assert!(matches!(
        vm.recover_staging(),
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock
    ));
    worker.kill().unwrap();
    worker.wait().unwrap();
    // PR_SET_PDEATHSIG must terminate the child immediately after parent SIGKILL.
    let mut eof = [0u8; 1];
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match reader.read(&mut eof) {
            Ok(0) => break,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(5));
            }
            other => panic!("child survived parent SIGKILL: {other:?}"),
        }
    }
    // Abandoned claimed stage is present and automatically reaped by next operation.
    assert!(fs::read_dir(&home).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".simbox-stage-v1-")
    }));
    script(&tool, MONITOR);
    vm.record(&config()).unwrap();
    assert_no_stage(&home);
}

// Offsets of the event codes in a log recorded on the fixed machine. Payload
// bytes can hold any value, so the codes cannot be found by searching.
fn event_offsets(log: &[u8]) -> Vec<usize> {
    let end = log[log.len() - 1];
    let legacy = end == 0x20;
    let mut offsets = Vec::new();
    let mut at = 12;
    while at < log.len() {
        offsets.push(at);
        at += 1 + match log[at] {
            0 => 4,                                               // instruction run
            3 if legacy => 10,                                    // checkpoint, kind and ID
            3 | 4 if !legacy => 8,                                // bottom-half ID
            event if event == end - 10 || event == end - 11 => 8, // clock
            _ => 0,
        };
    }
    assert_eq!(at, log.len());
    assert_eq!(offsets.last(), Some(&(log.len() - 1)));
    offsets
}

/// Set SIMBOX_QEMU to a real, absolute qemu-system-x86_64 with sibling qemu-img.
#[test]
#[ignore = "requires a local x86 QEMU TCG/rr installation"]
fn live_tiny_guest() {
    let binary = PathBuf::from(std::env::var_os("SIMBOX_QEMU").unwrap());
    // Allow TMPDIR to select a reflink-capable filesystem for live runs.
    let tmp = private_home_in(std::env::temp_dir());
    let mut rom = vec![0; 65536];
    // Reset vector: inc ax; jmp short -3.
    rom[65520..65523].copy_from_slice(&[0x40, 0xeb, 0xfd]);
    fs::write(tmp.path().join("tiny.bin"), rom).unwrap();
    let vm = controller(&tmp.path().canonicalize().unwrap(), &binary);
    let replay = vm.record(&config()).unwrap();
    eprintln!("{}", serde_json::to_string(&replay).unwrap());
    if CopyMode::from_env() == CopyMode::ForceCopy {
        assert_eq!(replay.copy_strategy, Some(CopyStrategy::Copy));
    }
    for _ in 0..2 {
        let outcome = vm.replay(&replay).unwrap();
        assert!(matches!(outcome, Outcome::Matched { .. }), "{outcome:?}");
    }
    let mut negative_control = replay.clone();
    negative_control.checkpoints[1].registers = Sha256Digest::of(b"injected mismatch");
    let Outcome::Diverged(diff) = vm.replay(&negative_control).unwrap() else {
        panic!()
    };
    assert_eq!(diff.step, 1);
    assert_eq!(diff.observed, replay.checkpoints[1]);
    assert_eq!(diff.replay, negative_control);

    // Damage the log and its receipt together. The first event becomes an
    // unknown kind. Swapping a checkpoint stays well formed but stalls QEMU.
    let path = tmp.path().join("run-1/events.rr");
    let log = fs::read(&path).unwrap();
    let end = log[log.len() - 1];
    let events = event_offsets(&log);
    // Choose a virtual-clock checkpoint that replay must pass before its final
    // instruction run, so the swap cannot land after the last observation.
    let last_run = events.iter().rposition(|&at| log[at] == 0).unwrap();
    let swapped = *events[..last_run]
        .iter()
        .rfind(|&&at| log[at] == end - 5)
        .unwrap();
    for (offset, value) in [(12, 0xda), (swapped, end - 4)] {
        let mut damaged = log.clone();
        damaged[offset] = value;
        fs::write(&path, &damaged).unwrap();
        let mut plan = replay.clone();
        plan.rrfile = Sha256Digest::of(&damaged);
        let result = vm.replay(&plan);
        assert!(
            matches!(result, Err(Error::InvalidImage)),
            "offset {offset}: {result:?}"
        );
    }
}

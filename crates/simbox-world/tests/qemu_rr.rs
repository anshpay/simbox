#![cfg(test)]

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::Duration,
};

use simbox_kernel::Sha256Digest;
use simbox_world::qemu_rr::{
    Accelerator, Checkpoint, Controller, Error, Limit, Outcome, RecordConfig, ReplayConfig,
};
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

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn controller(home: &Path, binary: &Path) -> Controller {
    Controller::new(home, binary, Duration::from_secs(10)).unwrap()
}

// The fake monitor checks the wire format and request IDs before answering.
// The optional live test below independently exercises the same Rust path.
const MONITOR: &str = r#"
test "$LC_ALL" = C
case "$1 ${2:-}" in
"-accel help") echo tcg; exit ;;
"-machine help") echo pc; exit ;;
"-help "*) echo '-icount [shift=N,rr=record|replay,rrfile=log,rrsnapshot=name]'; exit ;;
"--version "*) echo 'QEMU emulator version fixture'; exit ;;
esac
case "$*" in
  *rr=record,*) mode=record; echo rr > events.rr ;;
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

fn fixture() -> (TempDir, Controller) {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().canonicalize().unwrap();
    let binary = home.join("qemu-system-x86_64");
    script(&binary, MONITOR);
    script(
        &home.join("qemu-img"),
        r#"
        printf 'QFI\373\000\000\000\003' > disk.qcow2
        i=0
        while test "$i" -lt 72; do printf '\000' >> disk.qcow2; i=$((i+1)); done
    "#,
    );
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
    script(&tool, "exec sleep 10");
    assert!(matches!(
        Controller::new(&home, &tool, Duration::from_millis(50))
            .unwrap()
            .probe(),
        Err(Error::Timeout)
    ));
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

/// Set SIMBOX_QEMU to a real, absolute qemu-system-x86_64 with sibling qemu-img.
#[test]
#[ignore = "requires a local x86 QEMU TCG/rr installation"]
fn live_tiny_guest() {
    let binary = PathBuf::from(std::env::var_os("SIMBOX_QEMU").unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let mut rom = vec![0; 65536];
    // Reset vector: inc ax; jmp short -3.
    rom[65520..65523].copy_from_slice(&[0x40, 0xeb, 0xfd]);
    fs::write(tmp.path().join("tiny.bin"), rom).unwrap();
    let vm = controller(tmp.path(), &binary);
    let replay = vm.record(&config()).unwrap();
    eprintln!("{}", serde_json::to_string(&replay).unwrap());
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
}

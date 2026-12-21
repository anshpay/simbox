use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::thread;

use super::*;
use grant::*;
use lease::*;
use manifest::*;
use provenance::*;
use receipt::*;

fn segment(value: &str) -> SafeSegment {
    value.parse().unwrap()
}

fn test_path(name: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("{name}-{}.jsonl", std::process::id()));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    path
}

#[test]
fn digest_text_is_canonical() {
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let digest = Sha256Digest::of(b"abc");
    assert_eq!(expected.parse::<Sha256Digest>().unwrap(), digest);
    assert_eq!(digest.to_string(), expected);
    for wrong in [
        expected.to_uppercase(),
        "0".repeat(63),
        "f".repeat(65),
        "g".repeat(64),
    ] {
        assert!(wrong.parse::<Sha256Digest>().is_err());
        assert!(serde_json::from_value::<Sha256Digest>(wrong.into()).is_err());
    }
}

#[test]
fn constructors_and_deserialization_share_checks() {
    for bad in [
        "", ".", "..", "a..b", "a b", "a\n", "\0", "-x", "_x", "A:", "è", "a\\b", "/x", "a//b",
        "x/../z", "x/./z", "x/",
    ] {
        assert!(SafeRelPath::new(bad).is_err(), "{bad:?}");
        assert!(serde_json::from_value::<SafeRelPath>(bad.into()).is_err());
        assert!(serde_json::from_value::<WorldId>(bad.into()).is_err());
        assert!(serde_json::from_value::<RunId>(bad.into()).is_err());
    }
    assert!(SafeSegment::new("x".repeat(128)).is_ok());
    assert!(SafeSegment::new("x".repeat(129)).is_err());
    assert!(SafeRelPath::new("x/".repeat(2048) + "z").is_err());
    assert_eq!(SafeRelPath::new("a/A-1.2_b").unwrap().as_str(), "a/A-1.2_b");
    assert_eq!(MonotonicGen::new(u64::MAX).next(), None);
}

#[test]
fn mandatory_floor_is_independent_of_configuration() {
    use StepKind::*;
    let steps = vec![Sign, Archive, Release, KmpLink, XcodeAsset, Test];
    let node = |backend, provenance| NodeCapabilities {
        id: segment("n"),
        backend,
        provenance,
        ready: true,
        supported_steps: steps.clone(),
    };
    let mut nodes = [
        node(BackendKind::LinuxKvmVm, HardwareProvenance::LinuxKvm),
        node(BackendKind::LinuxX86Sim, HardwareProvenance::AppleHardware),
        node(BackendKind::MacNative, HardwareProvenance::AppleHardware),
        node(BackendKind::PhysicalIos, HardwareProvenance::PhysicalDevice),
    ];
    let mut policy: PolicyConfig =
        serde_json::from_str(r#"{"require_apple_hardware_for":[]}"#).unwrap();
    for &step in &steps[..5] {
        assert!(route_step(step, &policy, &nodes[..2]).is_err());
        assert_eq!(
            route_step(step, &policy, &nodes).unwrap().backend,
            BackendKind::MacNative
        );
    }
    nodes[2].ready = false;
    assert_eq!(
        route_step(Sign, &policy, &nodes).unwrap().backend,
        BackendKind::PhysicalIos
    );
    assert_eq!(
        route_step(Test, &policy, &nodes).unwrap().backend,
        BackendKind::LinuxKvmVm
    );
    policy.require_apple_hardware_for.push(Test);
    assert!(route_step(Test, &policy, &nodes[..3]).is_err());
    policy.deny.push(Archive);
    assert!(matches!(
        route_step(Archive, &policy, &nodes),
        Err(RouteError::Denied)
    ));
}

#[test]
fn routing_checks_claims_on_unrestricted_steps_and_preserves_preference() {
    use BackendKind::*;
    use HardwareProvenance::*;
    use StepKind::*;
    let node = |id, backend, provenance| NodeCapabilities {
        id: segment(id),
        backend,
        provenance,
        ready: true,
        supported_steps: vec![Boot, Sign],
    };
    let policy = PolicyConfig::default();
    let mut nodes = [
        node("a", Android, LinuxKvm),
        node("b", LinuxX86Sim, LinuxKvm),
    ];
    assert!(matches!(
        route_step(Boot, &policy, &nodes),
        Err(RouteError::Unavailable)
    ));
    nodes[1].provenance = LinuxEmulated;
    assert_eq!(route_step(Boot, &policy, &nodes).unwrap().id.as_str(), "b");

    // Two otherwise identical signers must still respect caller preference.
    let mut signers = [
        node("a", MacNative, AppleHardware),
        node("b", MacNative, AppleHardware),
    ];
    assert_eq!(
        route_step(Sign, &policy, &signers).unwrap().id.as_str(),
        "a"
    );
    signers.swap(0, 1);
    assert_eq!(
        route_step(Sign, &policy, &signers).unwrap().id.as_str(),
        "b"
    );
    signers[0].provenance = PhysicalDevice;
    assert_eq!(
        route_step(Sign, &policy, &signers).unwrap().id.as_str(),
        "a"
    );
}

#[test]
fn capability_expiry_and_revocation_are_exclusive() {
    let scope = || Scope {
        project: segment("project"),
        target: segment("target"),
        role: GrantRole::Fork,
    };
    let token = [7; 32];
    assert!(Grant::issue(&token, scope(), 10, 10).is_err());
    let mut grant = Grant::issue(&token, scope(), 10, 11).unwrap();
    assert!(grant.verify(&token, &scope(), 9).is_err());
    assert!(grant.verify(&token, &scope(), 10).is_ok());
    assert!(grant.verify(&token, &scope(), 11).is_err());
    assert!(grant.verify(&[8; 32], &scope(), 10).is_err());
    let mut wrong = scope();
    wrong.role = GrantRole::Control;
    assert!(grant.verify(&token, &wrong, 10).is_err());
    grant.revoke();
    grant.revoke();
    assert!(grant.verify(&token, &scope(), 10).is_err());
}

const LIMITS: ArchiveLimits = ArchiveLimits {
    max_members: 2,
    max_bytes: 3,
};

#[test]
fn containment_and_resource_caps_apply_in_both_orders() {
    let file = |path| ArchiveMember {
        path,
        kind: MemberKind::File,
        bytes: 1,
    };
    for bad in [
        "/f",
        "a/b/../../f",
        "C:/f",
        "a\\b",
        "d//f",
        "d/./f",
        "./d/f",
        "d/f/",
    ] {
        assert!(verify_archive([file("d/f"), file(bad)], LIMITS).is_err());
    }
    for kind in [
        MemberKind::Symlink,
        MemberKind::Hardlink,
        MemberKind::Special,
        MemberKind::Directory,
    ] {
        assert!(verify_archive([ArchiveMember { kind, ..file("f") }], LIMITS).is_err());
    }
    for members in [
        [file("d/f"), file("d")],
        [file("d"), file("d/f")],
        [file("d"), file("d")],
    ] {
        assert!(matches!(
            verify_archive(members, LIMITS),
            Err(ManifestError::Conflict)
        ));
    }
    let dir = ArchiveMember {
        path: "d",
        kind: MemberKind::Directory,
        bytes: 0,
    };
    assert_eq!(verify_archive([file("d/f"), dir], LIMITS).unwrap(), 1);
    assert!(verify_archive([file("a"), file("b"), file("c")], LIMITS).is_err());
    let huge = ArchiveMember {
        bytes: u64::MAX,
        ..file("a")
    };
    assert!(
        verify_archive(
            [huge, file("b")],
            ArchiveLimits {
                max_bytes: u64::MAX,
                ..LIMITS
            }
        )
        .is_err()
    );
}

#[test]
fn manifest_cross_language_vector_and_lineage() {
    let input = r#"{"format":"simworld.v1","world_id":"W","parent_world_sha256":null,
      "files":[{"path":"d/f","sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","bytes":3}]}"#;
    let world: Manifest = serde_json::from_str(input).unwrap();
    let pin = world.digest(LIMITS).unwrap();
    assert_eq!(
        pin.to_string(),
        "0f391edf4be121e7dfc0221b45a5a322506fc0a1c2f4bb9c5deab01c425fcaac"
    );
    let spec = Manifest::Spec {
        world_sha256: pin,
        seed: u64::MAX,
        files: vec![],
    };
    let trace = Manifest::Trace {
        run_id: RunId::new("r").unwrap(),
        world_sha256: pin,
        spec_sha256: spec.digest(LIMITS).unwrap(),
        files: vec![],
    };
    for manifest in [world, spec, trace] {
        let bytes = manifest.canonical_bytes(LIMITS).unwrap();
        assert_eq!(
            serde_json::from_slice::<Manifest>(&bytes).unwrap(),
            manifest
        );
    }
    for bad in [
        input.replace("d/f", "d/../f"),
        input.replace("v1", "v2"),
        input.replace("\"bytes\":3", "\"bytes\":3,\"bytes\":4"),
        input.replace("\"world_id\"", "\"extra\":true,\"world_id\""),
    ] {
        assert!(serde_json::from_str::<Manifest>(&bad).is_err());
    }
}

#[test]
fn a_mock_cannot_be_promoted_even_with_a_matching_pin() {
    use EvidenceTier::*;
    let mut receipt = VerificationReceipt {
        parent_world_sha256: Sha256Digest::from_bytes([0; 32]),
        spec_sha256: Sha256Digest::from_bytes([0x11; 32]),
        candidate_sha256: Sha256Digest::from_bytes([0x22; 32]),
        seed_summary: Sha256Digest::from_bytes([0x33; 32]),
        evidence_tier: DeterministicSim,
    };
    let pin = receipt.pin().unwrap();
    assert_eq!(
        pin.to_string(),
        "0e038753b271e46527ccf2059cb4bdb771b29c38f530b75009fbe0f47e49a98b"
    );
    receipt.verify(pin, DeterministicSim).unwrap();
    receipt.evidence_tier = SyntheticMock;
    assert!(receipt.verify(pin, SyntheticMock).is_err());
    for tier in [LiveHardware, DeterministicSim, FormalProof] {
        assert!(matches!(
            receipt.verify(receipt.pin().unwrap(), tier),
            Err(ReceiptError::WrongTier)
        ));
    }
}

fn observation<J: Journal>(table: &LeaseFencingTable<J>, observation: Observation) -> Evidence {
    let snapshot = table.snapshot().unwrap();
    Evidence {
        slot: snapshot.slot.clone(),
        revision: snapshot.revision,
        observation,
    }
}

#[test]
fn file_replay_preserves_evidence_and_refuses_torn_tail() {
    let path = test_path("test-lease");
    let create = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let slot = segment("uuid");
    let open = || {
        FileJournal::lock(
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap(),
            65536,
        )
    };
    // Model a concurrent spawn retaining the same open file description until exec.
    let inherited = create.try_clone().unwrap();
    let mut table =
        LeaseFencingTable::open(slot.clone(), FileJournal::lock(create, 65536).unwrap()).unwrap();
    assert!(open().is_err());
    let owner = RunId::new("r").unwrap();
    let stale = observation(&table, Observation::RunningAndUnfrozen);
    let old = table.acquire(owner.clone(), &stale).unwrap();
    drop(table);

    let mut table = LeaseFencingTable::open(slot.clone(), open().unwrap()).unwrap();
    drop(inherited);
    let before = table.snapshot().unwrap().clone();
    assert_eq!(before.state, SlotState::Recovering(owner.clone()));
    assert!(
        table
            .reconcile(&observation(&table, Observation::Unknown))
            .is_err()
    );
    drop(table);
    let mut table = LeaseFencingTable::open(slot.clone(), open().unwrap()).unwrap();
    assert_eq!(table.snapshot().unwrap(), &before);
    table
        .reconcile(&observation(&table, Observation::AllEffectsCleared))
        .unwrap();
    assert!(table.acquire(owner.clone(), &stale).is_err());
    let current = table
        .acquire(owner, &observation(&table, Observation::RunningAndUnfrozen))
        .unwrap();
    assert!(current.generation() > old.generation());
    assert!(table.release(old).is_err());
    table.check(&current).unwrap();
    let released = table.release(current).unwrap();
    let cooling = table.begin_cool(released).unwrap();
    table
        .finish_cool(
            cooling,
            &observation(&table, Observation::AllEffectsCleared),
        )
        .unwrap();
    drop(table);
    let bytes = fs::read(&path).unwrap();
    assert!(LeaseFencingTable::open(slot.clone(), open().unwrap()).is_ok());
    OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"partial")
        .unwrap();
    assert!(matches!(open(), Err(LeaseError::InvalidLog)));
    assert!(fs::read(&path).unwrap().starts_with(&bytes));
    fs::remove_file(path).unwrap();
}

#[test]
fn precommit_failures_preserve_grants_and_capacity() {
    let mut table = LeaseFencingTable::open(segment("slot"), MemoryJournal::default()).unwrap();
    let owner = RunId::new("owner").unwrap();
    let active = table
        .acquire(owner, &observation(&table, Observation::RunningAndUnfrozen))
        .unwrap();
    let released = table.release(active).unwrap();
    let cooling = table.begin_cool(released).unwrap();
    let unknown = observation(&table, Observation::Unknown);
    let cooling = table
        .finish_cool(cooling, &unknown)
        .expect_err("unknown evidence must retain the grant")
        .into_grant()
        .expect("known precommit failure");
    table
        .finish_cool(
            cooling,
            &observation(&table, Observation::AllEffectsCleared),
        )
        .unwrap();

    let path = test_path("test-lease-capacity");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let mut exhausted =
        LeaseFencingTable::open(segment("slot"), FileJournal::lock(file, 1).unwrap()).unwrap();
    let proof = observation(&exhausted, Observation::RunningAndUnfrozen);
    assert!(matches!(
        exhausted.acquire(RunId::new("owner").unwrap(), &proof),
        Err(LeaseError::Exhausted)
    ));
    assert_eq!(exhausted.snapshot().unwrap().state, SlotState::Idle);
    fs::remove_file(path).unwrap();
}

#[test]
fn journal_serializes_reads_and_rejects_repeated_revisions() {
    let path = test_path("test-lease-concurrent");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let table =
        LeaseFencingTable::open(segment("slot"), FileJournal::lock(file, 65536).unwrap()).unwrap();
    let mut journal = table.into_journal();
    let mut entries = journal.load().unwrap();
    assert!(entries.is_empty());
    let mut table = LeaseFencingTable::open(segment("slot"), journal).unwrap();
    let _grant = table
        .acquire(
            RunId::new("owner").unwrap(),
            &observation(&table, Observation::RunningAndUnfrozen),
        )
        .unwrap();
    journal = table.into_journal();
    entries = journal.load().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(journal.append(&entries[0]), Err(LeaseError::InvalidLog));
    let journal = Arc::new(journal);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let journal = Arc::clone(&journal);
                scope.spawn(move || journal.load().unwrap().len())
            })
            .collect();
        for handle in handles {
            assert_eq!(handle.join().unwrap(), 1);
        }
    });
    drop(journal);
    fs::remove_file(path).unwrap();
}

#[derive(Default)]
struct MemoryJournal {
    entries: Vec<Transition>,
}

impl Journal for MemoryJournal {
    fn load(&self) -> Result<Vec<Transition>, LeaseError> {
        Ok(self.entries.clone())
    }

    fn append(&mut self, entry: &Transition) -> Result<(), LeaseError> {
        self.entries.push(entry.clone());
        Ok(())
    }
}

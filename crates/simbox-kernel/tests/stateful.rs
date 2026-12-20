//! Stateful differential tests. Each property runs 5,120 sequences by default.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use simbox_kernel::{grant::*, lease::*, manifest::*, provenance::*, receipt::*, *};

fn segment(value: &str) -> SafeSegment {
    SafeSegment::new(value).unwrap()
}

fn owner(id: bool) -> RunId {
    RunId::new(if id { "a" } else { "b" }).unwrap()
}

#[derive(Default)]
struct Log {
    rows: Vec<Transition>,
    fail: Option<bool>,
}

impl Journal for Log {
    fn load(&self) -> Result<Vec<Transition>, LeaseError> {
        Ok(self.rows.clone())
    }

    fn append(&mut self, entry: &Transition) -> Result<(), LeaseError> {
        if self.fail != Some(false) {
            self.rows.push(entry.clone());
        }
        if self.fail.take().is_some() {
            Err(LeaseError::Uncertain)
        } else {
            Ok(())
        }
    }
}

type Table = LeaseFencingTable<Log>;

fn evidence(table: &Table, observation: Observation) -> Evidence {
    let s = table.snapshot().unwrap();
    Evidence {
        slot: s.slot.clone(),
        revision: s.revision,
        observation,
    }
}

#[test]
fn stopped_restore_uses_the_same_revision_and_recovery_fence()
-> Result<(), Box<dyn std::error::Error>> {
    let mut table = Table::open(segment("d"), Log::default())?;
    let cleared = evidence(&table, Observation::AllEffectsCleared);
    assert!(matches!(
        table.acquire(owner(true), &cleared),
        Err(LeaseError::Unconfirmed)
    ));
    for observed in [Observation::Unknown, Observation::RunningAndUnfrozen] {
        assert!(matches!(
            table.acquire_stopped_restore(owner(true), &evidence(&table, observed)),
            Err(LeaseError::Unconfirmed)
        ));
    }
    let grant = table.acquire_stopped_restore(owner(true), &cleared)?;
    table.check(&grant)?;
    let mut table = Table::open(segment("d"), table.into_journal())?;
    let fresh = evidence(&table, Observation::AllEffectsCleared);
    assert!(matches!(
        table.acquire_stopped_restore(owner(false), &fresh),
        Err(LeaseError::Fenced)
    ));
    table.reconcile(&fresh)?;
    assert!(matches!(
        table.acquire_stopped_restore(owner(false), &fresh),
        Err(LeaseError::Unconfirmed)
    ));
    let next = table.acquire_stopped_restore(
        owner(false),
        &evidence(&table, Observation::AllEffectsCleared),
    )?;
    assert!(next.generation() > grant.generation());
    assert_eq!(table.check(&grant), Err(LeaseError::Fenced));
    table.release(next).map_err(|_| "release")?;
    Ok(())
}

#[test]
fn ambiguous_ack_requires_replay_of_the_durable_prefix() {
    for committed in [false, true] {
        let journal = Log {
            fail: Some(committed),
            ..Log::default()
        };
        let mut table = Table::open(segment("d"), journal).unwrap();
        let proof = evidence(&table, Observation::RunningAndUnfrozen);
        assert!(matches!(
            table.acquire(owner(true), &proof),
            Err(LeaseError::Uncertain)
        ));
        assert_eq!(table.snapshot(), Err(LeaseError::Uncertain));
        assert!(table.acquire(owner(false), &proof).is_err());
        let recovered = Table::open(segment("d"), table.into_journal()).unwrap();
        let snapshot = recovered.snapshot().unwrap();
        assert_eq!(snapshot.generation.get(), u64::from(committed));
        assert_eq!(
            snapshot.state,
            if committed {
                SlotState::Recovering(owner(true))
            } else {
                SlotState::Idle
            }
        );
    }
}

#[test]
fn forged_owner_slot_and_reordered_log_fail_closed() {
    fn leased(slot: &str, id: bool) -> (Table, LeaseGrant) {
        let mut t = Table::open(segment(slot), Log::default()).unwrap();
        let g = t
            .acquire(owner(id), &evidence(&t, Observation::RunningAndUnfrozen))
            .unwrap();
        (t, g)
    }
    let (mut table, valid) = leased("d", true);
    for other in [leased("d", false).1, leased("other", true).1] {
        assert_eq!(table.check(&other), Err(LeaseError::Fenced));
        assert!(matches!(
            table.release(other),
            Err(error) if error.error() == &LeaseError::Fenced
        ));
    }
    let released = table.release(valid).unwrap();
    let (mut foreign, other) = leased("d", false);
    assert!(table.begin_cool(foreign.release(other).unwrap()).is_err());
    table.begin_cool(released).unwrap();
    let mut log = table.into_journal();
    log.rows.swap(0, 1);
    assert!(matches!(
        Table::open(segment("d"), log),
        Err(LeaseError::InvalidLog)
    ));
}

#[test]
fn uncertain_table_rejects_foreign_slot_before_uncertainty_fence() {
    let mut uncertain = Table::open(
        segment("uncertain"),
        Log {
            fail: Some(false),
            ..Log::default()
        },
    )
    .unwrap();
    let proof = evidence(&uncertain, Observation::RunningAndUnfrozen);
    assert!(matches!(
        uncertain.acquire(owner(true), &proof),
        Err(LeaseError::Uncertain)
    ));

    let mut foreign = Table::open(segment("foreign"), Log::default()).unwrap();
    let proof = evidence(&foreign, Observation::RunningAndUnfrozen);
    let grant = foreign.acquire(owner(true), &proof).unwrap();
    drop(foreign);

    let error = uncertain
        .release(grant)
        .expect_err("a foreign-slot grant must be retained");
    assert_eq!(error.error(), &LeaseError::Fenced);
    assert!(error.into_grant().is_some());
}

fn scope(project: bool, target: bool, role: GrantRole) -> Scope {
    Scope {
        project: segment(if project { "p" } else { "q" }),
        target: segment(if target { "device" } else { "fork" }),
        role,
    }
}

fn tier(number: u8) -> EvidenceTier {
    use EvidenceTier::*;
    [FormalProof, LiveHardware, DeterministicSim, SyntheticMock][usize::from(number % 4)]
}

const STEPS: [StepKind; 13] = {
    use StepKind::*;
    [
        Sign, Archive, Release, KmpLink, XcodeAsset, Test, Boot, Build, Verify, Preflight, DevRun,
        XcTest, Sweep,
    ]
};

const BINDINGS: [(BackendKind, HardwareProvenance); 7] = {
    use BackendKind::*;
    use HardwareProvenance::*;
    [
        (MacNative, AppleHardware),
        (MacTartVm, AppleHardware),
        (PhysicalIos, PhysicalDevice),
        (LinuxKvmVm, LinuxKvm),
        (LinuxX86Sim, LinuxEmulated),
        (Android, AndroidHost),
        (ExternalInterop, ExternalProvider),
    ]
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(5120))]

    #[test]
    fn provenance_changes(ops in prop::collection::vec((
        0usize..STEPS.len(), any::<bool>(), any::<bool>(),
        prop::collection::vec((
            prop::sample::select(&BINDINGS),
            // Use the correct provenance or a claim from any backend.
            prop::option::of(prop::sample::select(&BINDINGS).prop_map(|(_, source)| source)),
            any::<bool>(), any::<bool>(),
        ), 0..5),
    ), 1..32)) {
        use HardwareProvenance::*;
        use StepKind::*;
        let mut policy = PolicyConfig::default();
        let mut extra = [false; STEPS.len()];
        let mut denied = [false; STEPS.len()];
        for (i, toggle_extra, toggle_deny, candidates) in ops {
            let step = STEPS[i];
            if toggle_extra {
                extra[i] = !extra[i];
                policy.require_apple_hardware_for.retain(|kind| *kind != step);
                if extra[i] { policy.require_apple_hardware_for.push(step); }
            }
            if toggle_deny {
                denied[i] = !denied[i];
                policy.deny.retain(|kind| *kind != step);
                if denied[i] { policy.deny.push(step); }
            }
            let restricted = extra[i] || matches!(step, Sign | Archive | Release | KmpLink | XcodeAsset);
            let mut nodes = Vec::new();
            let mut preferred = None;
            for (index, ((backend, source), claim, ready, supports)) in candidates.into_iter().enumerate() {
                let provenance = claim.unwrap_or(source);
                let id = segment(&format!("n{index}"));
                let apple = matches!(source, AppleHardware | PhysicalDevice);
                if ready && supports && provenance == source && (apple || !restricted) {
                    preferred.get_or_insert(index);
                }
                nodes.push(NodeCapabilities {
                    id, backend, provenance, ready,
                    supported_steps: if supports { vec![step] } else { vec![] },
                });
            }
            let expected = if denied[i] {
                Err(RouteError::Denied)
            } else {
                preferred.map(|index| &nodes[index].id).ok_or(RouteError::Unavailable)
            };
            prop_assert_eq!(route_step(step, &policy, &nodes).map(|n| &n.id), expected);
        }
    }

    #[test]
    fn lease_history(ops in prop::collection::vec((0u8..10, any::<bool>()), 4..52)) {
        use Observation::*;
        use SlotState::*;
        let mut table = Table::open(segment("d"), Log::default()).unwrap();
        let mut model = Idle;
        let mut generation = 0;
        let mut rev = 0;
        let mut active = Vec::new();
        let mut released = Vec::new();
        let mut cooling = None;
        for (op, flag) in ops {
            let before = model.clone();
            let ready = evidence(&table, RunningAndUnfrozen);
            let clear = evidence(&table, AllEffectsCleared);
            let unknown = evidence(&table, Unknown);
            match op {
                0..=2 => {
                    let claim = table.acquire(owner(flag), &ready);
                    if matches!(model, Idle | Released(_)) {
                        generation += 1;
                        active.push(claim.unwrap());
                        model = Leased(owner(flag));
                    } else {
                        prop_assert!(claim.is_err());
                    }
                }
                3 | 4 if !active.is_empty() => {
                    let index = if flag { 0 } else { active.len() - 1 };
                    let grant = active.remove(index);
                    let valid = model == Leased(grant.owner().clone()) && grant.generation().get() == generation;
                    prop_assert_eq!(table.check(&grant).is_ok(), valid);
                    let id = grant.owner().clone();
                    match (valid, table.release(grant)) {
                        (true, Ok(next)) => {
                            released.push(next);
                            model = Released(id);
                        }
                        (false, Err(error)) => {
                            prop_assert_eq!(error.error(), &LeaseError::Fenced);
                            active.push(error.into_grant().expect("known pre-commit fence"));
                        }
                        (expected, result) => {
                            prop_assert_eq!(result.is_ok(), expected);
                        }
                    }
                }
                5 if !released.is_empty() => {
                    let index = if flag { 0 } else { released.len() - 1 };
                    let grant = released.remove(index);
                    let id = grant.owner().clone();
                    let valid = model == Released(id.clone()) && grant.generation().get() == generation;
                    match (valid, table.begin_cool(grant)) {
                        (true, Ok(next)) => {
                            cooling = Some(next);
                            model = Cooling(id);
                        }
                        (false, Err(error)) => {
                            prop_assert_eq!(error.error(), &LeaseError::Fenced);
                            released.push(error.into_grant().expect("known pre-commit fence"));
                        }
                        (expected, result) => {
                            prop_assert_eq!(result.is_ok(), expected);
                        }
                    }
                }
                6 if cooling.is_some() => {
                    let grant = cooling.take().unwrap();
                    match table.finish_cool(grant, &clear) {
                        Ok(()) => model = Idle,
                        Err(error) => {
                            cooling = Some(error.into_grant().expect("affirmative evidence"));
                            prop_assert!(false, "clear evidence should finish cooling");
                        }
                    }
                }
                7 => {
                    table = Table::open(segment("d"), table.into_journal()).unwrap();
                    if let Leased(id) | Cooling(id) = model {
                        model = Recovering(id);
                    }
                    cooling = None;
                }
                8 => {
                    let result = table.reconcile(if flag { &clear } else { &unknown });
                    prop_assert_eq!(result.is_ok(), flag && matches!(model, Recovering(_)));
                    if result.is_ok() { model = Idle; }
                }
                _ => prop_assert!(table.acquire(owner(flag), &unknown).is_err()),
            }
            if before != model { rev += 1; }
            let actual = table.snapshot().unwrap();
            prop_assert_eq!(actual.generation.get(), generation);
            prop_assert_eq!(actual.revision.get(), rev);
            prop_assert_eq!(&actual.state, &model);
        }
    }

    #[test]
    fn grant_lifecycle(token in any::<[u8; 32]>(), ops in prop::collection::vec((0u8..9, 0u64..15), 2..24)) {
        let mut live = true;
        let mut grant = Grant::issue(&token, scope(true, true, GrantRole::Fork), 2, 10).unwrap();
        for (op, now) in ops {
            if op == 0 { grant.revoke(); live = false; }
            let mut presented = token;
            if op == 1 { presented[31] ^= 1; }
            let role = match op { 2 => GrantRole::View, 3 => GrantRole::Control, _ => GrantRole::Fork };
            let result = grant.verify(&presented, &scope(op != 4, op != 5, role), now);
            prop_assert_eq!(result.is_ok(), live && op >= 6 && (2..10).contains(&now));
        }
    }

    #[test]
    fn archive_prefixes(ops in prop::collection::vec((0u8..11, 0u64..5), 1..20)) {
        let mut members = vec![];
        let mut total = 0;
        let mut seen = [false; 5];
        let mut valid = true;
        let limits = ArchiveLimits { max_members: 4, max_bytes: 8 };
        for (action, bytes) in ops {
            let i = usize::from(action);
            let path = ["a", "b", "d/f", "d", "e", "a//b", "/d", "d/../e", "d\\e", "d/f/", "link"][i];
            let kind = if i == 10 { MemberKind::Symlink } else { MemberKind::File };
            members.push(ArchiveMember { path, bytes, kind });
            total += bytes;
            valid &= i < 5 && !seen[i] && total <= 8 && members.len() <= 4;
            if i < 5 { seen[i] = true; }
            valid &= !(seen[2] && seen[3]);
            let result = verify_archive(members.iter().copied(), limits);
            prop_assert_eq!(result.ok(), valid.then_some(total));
            if valid {
                let files = members.iter().map(|m| FileEntry {
                    path: SafeRelPath::new(m.path).unwrap(), bytes: m.bytes, sha256: Sha256Digest::of(m.path.as_bytes()),
                }).collect();
                let spec = Manifest::Spec { world_sha256: Sha256Digest::of(b"w"), seed: total, files };
                let encoded = spec.canonical_bytes(limits).unwrap();
                let decoded = serde_json::from_slice::<Manifest>(&encoded).unwrap();
                prop_assert_eq!(decoded.digest(limits).unwrap(), Sha256Digest::of(&encoded));
            }
        }
    }

    #[test]
    fn receipt_mutations(base in any::<u8>(), ops in prop::collection::vec((0u8..7, any::<u8>()), 1..14)) {
        let digest = |n| Sha256Digest::from_bytes([n; 32]);
        let original = VerificationReceipt {
            parent_world_sha256: digest(0), spec_sha256: digest(1), candidate_sha256: digest(2),
            seed_summary: digest(3), evidence_tier: tier(base),
        };
        let mut receipt = original.clone();
        let pin = original.pin().unwrap();
        for (op, byte) in ops {
            match op {
                0 => receipt.parent_world_sha256 = digest(byte),
                1 => receipt.spec_sha256 = digest(byte),
                2 => receipt.candidate_sha256 = digest(byte),
                3 => receipt.seed_summary = digest(byte),
                4 => receipt.evidence_tier = tier(byte),
                5 => receipt = original.clone(),
                _ => {}
            }
            prop_assert_eq!(receipt.verify(pin, tier(byte)).is_ok(), receipt == original && tier(byte) == tier(base));
        }
    }
}

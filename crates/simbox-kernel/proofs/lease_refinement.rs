//! Single-step comparison with lease_fencing.qnt::transition. Only persistence
//! is stubbed. Synthetic grants let us exercise wrong-owner and stale retries.
use super::*;
use crate::types::ValidationError;

struct SuccessfulAppend;

impl Journal for SuccessfulAppend {
    fn load(&self) -> Result<Vec<Transition>, LeaseError> {
        Ok(Vec::new())
    }

    fn append(&mut self, _: &Transition) -> Result<(), LeaseError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum Phase {
    Idle,
    Leased,
    Released,
    Cooling,
    Recovering,
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
struct Credentials {
    other: bool,
    generation: u64,
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
struct Scan {
    revision: u64,
    affirmative: bool,
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum Request {
    Acquire { other: bool, restore: bool },
    Release(Credentials),
    BeginCool(Credentials),
    FinishCool(Credentials),
    // Recovery is internal. Neither request accepts a caller-supplied identity.
    Crash,
    Resolve,
}

fn grant<P>(slot: &SafeSegment, c: Credentials) -> Result<LeaseGrant<P>, ValidationError> {
    Ok(LeaseGrant {
        slot: slot.clone(),
        owner: RunId::new(if c.other { "b" } else { "a" })?,
        generation: MonotonicGen::new(c.generation),
        phase: PhantomData,
    })
}

fn check_lease(
    phase: Phase,
    generation: u64,
    revision: u64,
    scan: Scan,
    request: Request,
) -> Result<(), ValidationError> {
    use Phase::*;
    use Request::*;

    let slot = SafeSegment::new("x")?;
    let owner = RunId::new("a")?;
    let before = Snapshot {
        slot: slot.clone(),
        generation: MonotonicGen::new(generation),
        revision: MonotonicGen::new(revision),
        state: match phase {
            Idle => SlotState::Idle,
            Leased => SlotState::Leased(owner.clone()),
            Released => SlotState::Released(owner.clone()),
            Cooling => SlotState::Cooling(owner.clone()),
            Recovering => SlotState::Recovering(owner.clone()),
        },
    };

    // Allowed edges of the Quint phase graph. Missing edges stutter.
    // Quint's fresh bit requires both the right observation and its pinned revision.
    let fresh = scan.affirmative && scan.revision == revision;
    let matches = |c: Credentials| !c.other && c.generation == generation;
    let target = match (phase, request) {
        (Idle | Released, Acquire { other, .. }) if fresh => {
            Some(SlotState::Leased(RunId::new(if other {
                "b"
            } else {
                "a"
            })?))
        }
        (Leased, Release(c)) if matches(c) => Some(SlotState::Released(owner.clone())),
        (Released, BeginCool(c)) if matches(c) => Some(SlotState::Cooling(owner.clone())),
        (Cooling, FinishCool(c)) if fresh && matches(c) => Some(SlotState::Idle),
        (Leased | Cooling, Crash) => Some(SlotState::Recovering(owner.clone())),
        (Recovering, Resolve) if fresh => Some(SlotState::Idle),
        _ => None,
    };
    let mut table = LeaseFencingTable {
        snapshot: before.clone(),
        journal: SuccessfulAppend,
        uncertain: false,
    };
    let evidence = |required| Evidence {
        slot: slot.clone(),
        revision: MonotonicGen::new(scan.revision),
        observation: if scan.affirmative {
            required
        } else {
            Observation::Unknown
        },
    };
    let accepted = match request {
        Acquire { other, restore } => {
            let actor = RunId::new(if other { "b" } else { "a" })?;
            if restore {
                table.acquire_stopped_restore(actor, &evidence(Observation::AllEffectsCleared))
            } else {
                table.acquire(actor, &evidence(Observation::RunningAndUnfrozen))
            }
            .is_ok()
        }
        Release(c) => table.release(grant(&slot, c)?).is_ok(),
        BeginCool(c) => table.begin_cool(grant(&slot, c)?).is_ok(),
        FinishCool(c) => table
            .finish_cool(grant(&slot, c)?, &evidence(Observation::AllEffectsCleared))
            .is_ok(),
        // The same canonical journal entry used on reopen. Idle has no owner
        // and rejects the placeholder just like any other crash identity.
        Crash => table.commit(Event::Crash, owner, before.generation).is_ok(),
        Resolve => table
            .reconcile(&evidence(Observation::AllEffectsCleared))
            .is_ok(),
    };
    assert_eq!(accepted, target.is_some(), "{phase:?} {request:?} {scan:?}");
    let expected = match target {
        None => before,
        Some(state) => Snapshot {
            slot,
            state,
            revision: MonotonicGen::new(revision + 1),
            generation: MonotonicGen::new(
                generation + u64::from(matches!(request, Acquire { .. })),
            ),
        },
    };
    assert_eq!(
        table.snapshot(),
        Ok(&expected),
        "{phase:?} {request:?} {scan:?}"
    );
    Ok(())
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn kani_lease_refinement() {
    let generation = kani::any();
    let revision = kani::any();
    kani::assume(generation < u64::MAX && revision < u64::MAX);
    assert!(check_lease(kani::any(), generation, revision, kani::any(), kani::any()).is_ok());
}

#[test]
fn lease_edges_match_quint() -> Result<(), ValidationError> {
    use Phase::*;
    use Request::*;
    for (phase, revision) in [
        (Idle, 4),
        (Leased, 1),
        (Released, 2),
        (Cooling, 3),
        (Recovering, 4),
    ] {
        let check = |request| {
            check_lease(
                phase,
                1,
                revision,
                Scan {
                    revision,
                    affirmative: true,
                },
                request,
            )
        };
        check(Crash)?;
        for other in [false, true] {
            for generation in 0..=2 {
                let grant = Credentials { other, generation };
                check(Release(grant))?;
                check(BeginCool(grant))?;
            }
        }
        // Pair every affirmative current scan with an otherwise identical stale one.
        for (observed, affirmative) in [(revision, false), (revision, true), (revision - 1, true)] {
            let scan = Scan {
                revision: observed,
                affirmative,
            };
            let check_scan = |request| check_lease(phase, 1, revision, scan, request);
            check_scan(Resolve)?;
            for other in [false, true] {
                for restore in [false, true] {
                    check_scan(Acquire { other, restore })?;
                }
                for generation in 0..=2 {
                    check_scan(FinishCool(Credentials { other, generation }))?;
                }
            }
        }
    }
    Ok(())
}

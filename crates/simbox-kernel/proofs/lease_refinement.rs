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
enum Request {
    Acquire { other: bool, fresh: bool },
    Release(Credentials),
    BeginCool(Credentials),
    FinishCool { grant: Credentials, fresh: bool },
    // Recovery is internal. Neither request accepts a caller-supplied identity.
    Crash,
    Resolve { fresh: bool },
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
    let matches = |c: Credentials| !c.other && c.generation == generation;
    let target = match (phase, request) {
        (Idle | Released, Acquire { other, fresh: true }) => {
            Some(SlotState::Leased(RunId::new(if other {
                "b"
            } else {
                "a"
            })?))
        }
        (Leased, Release(c)) if matches(c) => Some(SlotState::Released(owner.clone())),
        (Released, BeginCool(c)) if matches(c) => Some(SlotState::Cooling(owner.clone())),
        (
            Cooling,
            FinishCool {
                grant: c,
                fresh: true,
            },
        ) if matches(c) => Some(SlotState::Idle),
        (Leased | Cooling, Crash) => Some(SlotState::Recovering(owner.clone())),
        (Recovering, Resolve { fresh: true }) => Some(SlotState::Idle),
        _ => None,
    };
    let mut table = LeaseFencingTable {
        snapshot: before.clone(),
        journal: SuccessfulAppend,
        uncertain: false,
    };
    let evidence = |fresh, required| Evidence {
        slot: slot.clone(),
        revision: before.revision,
        observation: if fresh {
            required
        } else {
            Observation::Unknown
        },
    };
    let accepted = match request {
        Acquire { other, fresh } => table
            .acquire(
                RunId::new(if other { "b" } else { "a" })?,
                &evidence(fresh, Observation::RunningAndUnfrozen),
            )
            .is_ok(),
        Release(c) => table.release(grant(&slot, c)?).is_ok(),
        BeginCool(c) => table.begin_cool(grant(&slot, c)?).is_ok(),
        FinishCool { grant: c, fresh } => table
            .finish_cool(
                grant(&slot, c)?,
                &evidence(fresh, Observation::AllEffectsCleared),
            )
            .is_ok(),
        // The same canonical journal entry used on reopen. Idle has no owner
        // and rejects the placeholder just like any other crash identity.
        Crash => table.commit(Event::Crash, owner, before.generation).is_ok(),
        Resolve { fresh } => table
            .reconcile(&evidence(fresh, Observation::AllEffectsCleared))
            .is_ok(),
    };
    assert_eq!(accepted, target.is_some(), "{phase:?} {request:?}");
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
    assert_eq!(table.snapshot(), Ok(&expected), "{phase:?} {request:?}");
    Ok(())
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn kani_lease_refinement() {
    let generation = kani::any();
    let revision = kani::any();
    kani::assume(generation < u64::MAX && revision < u64::MAX);
    assert!(check_lease(kani::any(), generation, revision, kani::any()).is_ok());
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
        let check = |request| check_lease(phase, 1, revision, request);
        check(Crash)?;
        for fresh in [false, true] {
            check(Resolve { fresh })?;
            for other in [false, true] {
                check(Acquire { other, fresh })?;
            }
        }
        for other in [false, true] {
            for generation in 0..=2 {
                let grant = Credentials { other, generation };
                check(Release(grant))?;
                check(BeginCool(grant))?;
                for fresh in [false, true] {
                    check(FinishCool { grant, fresh })?;
                }
            }
        }
    }
    Ok(())
}

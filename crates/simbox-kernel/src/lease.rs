//! One fencing table per stable device identity, with one serialized writer.
//! Only journaled transitions can issue a capability. Losing a capability
//! cannot silently release its slot. Reopen and reconcile the evidence.
use std::marker::PhantomData;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{MonotonicGen, RunId, SafeSegment};

mod journal;
pub use journal::FileJournal;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotState {
    Idle,
    Leased(RunId),
    Released(RunId),
    Cooling(RunId),
    Recovering(RunId),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub slot: SafeSegment,
    pub revision: MonotonicGen,
    pub generation: MonotonicGen,
    pub state: SlotState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(rename_all = "snake_case")]
enum Event {
    Acquire,
    Release,
    BeginCool,
    FinishCool,
    Crash,
    Resolve,
}

/// Write-ahead record. Revision is the *new* log index, generation identifies
/// the affected lease (the new generation for Acquire).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub slot: SafeSegment,
    pub revision: MonotonicGen,
    pub generation: MonotonicGen,
    pub owner: RunId,
    event: Event,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LeaseError {
    #[error("slot, owner, generation, or phase mismatch")]
    Fenced,
    #[error("missing fresh, affirmative inventory evidence")]
    Unconfirmed,
    #[error("generation or journal revision exhausted")]
    Exhausted,
    #[error("inconsistent transition log")]
    InvalidLog,
    #[error("uncertain journal state, reload before retry")]
    Uncertain,
}

/// A transition can fail before any journal write. In that case ownership of
/// the move-only grant is returned so the caller can correct its evidence or
/// target and retry. An uncertain append deliberately contains no grant,
/// because the journal may already contain the transition.
#[derive(Debug)]
pub enum LeaseOpError<P> {
    Retained { grant: P, error: LeaseError },
    Uncertain(LeaseError),
}

impl<P> LeaseOpError<P> {
    pub fn error(&self) -> &LeaseError {
        match self {
            Self::Retained { error, .. } | Self::Uncertain(error) => error,
        }
    }

    pub fn into_grant(self) -> Option<P> {
        match self {
            Self::Retained { grant, .. } => Some(grant),
            Self::Uncertain(_) => None,
        }
    }
}

/// A trusted adapter must hold the exclusive writer lock, read a complete
/// authenticated prefix, and atomically append only the next revision.
/// Return success only after durable commit. Never truncate on an error.
pub trait Journal {
    fn load(&self) -> Result<Vec<Transition>, LeaseError>;
    fn append(&mut self, entry: &Transition) -> Result<(), LeaseError>;
}

#[derive(Debug)]
pub enum Active {}
#[derive(Debug)]
pub enum Released {}
#[derive(Debug)]
pub enum Cooling {}

/// A move-only, slot-specific capability. Neither Clone nor Deserialize.
///
/// ```compile_fail
/// use simbox_kernel::lease::{Journal, LeaseFencingTable, LeaseGrant};
/// fn twice<J: Journal>(table: &mut LeaseFencingTable<J>, grant: LeaseGrant) {
///     let _ = table.release(grant);
///     let _ = table.release(grant);
/// }
/// ```
#[derive(Debug)]
pub struct LeaseGrant<Phase = Active> {
    slot: SafeSegment,
    owner: RunId,
    generation: MonotonicGen,
    phase: PhantomData<Phase>,
}

impl<P> LeaseGrant<P> {
    pub fn generation(&self) -> MonotonicGen {
        self.generation
    }

    pub fn owner(&self) -> &RunId {
        &self.owner
    }

    pub fn slot(&self) -> &SafeSegment {
        &self.slot
    }
}

/// Inventory is obtained outside the lock against a specific revision. A
/// readiness wait, partial scan or surviving freeze record alone is Unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Observation {
    RunningAndUnfrozen,
    AllEffectsCleared,
    Unknown,
}

#[derive(Debug)]
pub struct Evidence {
    pub slot: SafeSegment,
    pub revision: MonotonicGen,
    pub observation: Observation,
}

impl Snapshot {
    fn advance(&self, entry: &Transition) -> Result<Self, LeaseError> {
        use SlotState::*;
        if entry.slot != self.slot || Some(entry.revision) != self.revision.next() {
            return Err(LeaseError::Fenced);
        }
        let generation = if entry.event == Event::Acquire {
            self.generation.next().ok_or(LeaseError::Exhausted)?
        } else {
            self.generation
        };
        if generation != entry.generation {
            return Err(LeaseError::Fenced);
        }
        let owner = &entry.owner;
        let state = match (&self.state, entry.event) {
            (Idle | Released(_), Event::Acquire) => Leased(owner.clone()),
            (Leased(id), Event::Release) if id == owner => Released(id.clone()),
            (Released(id), Event::BeginCool) if id == owner => Cooling(id.clone()),
            (Cooling(id), Event::FinishCool) if id == owner => Idle,
            (Leased(id) | Cooling(id), Event::Crash) if id == owner => Recovering(id.clone()),
            (Recovering(id), Event::Resolve) if id == owner => Idle,
            _ => return Err(LeaseError::Fenced),
        };
        Ok(Self {
            slot: self.slot.clone(),
            revision: entry.revision,
            generation,
            state,
        })
    }
}

pub struct LeaseFencingTable<J> {
    snapshot: Snapshot,
    journal: J,
    uncertain: bool,
}

impl<J: Journal> LeaseFencingTable<J> {
    /// Replay every committed transition, including after a lost acknowledgement.
    /// Outstanding effects become unresolved evidence before any new grant.
    pub fn open(slot: SafeSegment, journal: J) -> Result<Self, LeaseError> {
        let mut snapshot = Snapshot {
            slot,
            revision: MonotonicGen::ZERO,
            generation: MonotonicGen::ZERO,
            state: SlotState::Idle,
        };
        for entry in journal.load()? {
            snapshot = snapshot
                .advance(&entry)
                .map_err(|_| LeaseError::InvalidLog)?;
        }
        let mut table = Self {
            snapshot,
            journal,
            uncertain: false,
        };
        if let SlotState::Leased(owner) | SlotState::Cooling(owner) = &table.snapshot.state {
            table.commit(Event::Crash, owner.clone(), table.snapshot.generation)?;
        }
        Ok(table)
    }

    pub fn into_journal(self) -> J {
        self.journal
    }

    pub fn snapshot(&self) -> Result<&Snapshot, LeaseError> {
        if self.uncertain {
            return Err(LeaseError::Uncertain);
        }
        Ok(&self.snapshot)
    }

    fn commit(
        &mut self,
        event: Event,
        owner: RunId,
        generation: MonotonicGen,
    ) -> Result<(), LeaseError> {
        let current = self.snapshot()?;
        let entry = Transition {
            slot: current.slot.clone(),
            revision: current.revision.next().ok_or(LeaseError::Exhausted)?,
            generation,
            owner,
            event,
        };
        let next = current.advance(&entry)?;
        // Fail closed even if an adapter unwinds after a successful append.
        self.uncertain = true;
        match self.journal.append(&entry) {
            Ok(()) => {}
            Err(LeaseError::Exhausted) => {
                // The journal rejected this before writing. Keep the
                // in-memory state usable and expose the capacity error.
                self.uncertain = false;
                return Err(LeaseError::Exhausted);
            }
            Err(_) => return Err(LeaseError::Uncertain),
        }
        self.snapshot = next;
        self.uncertain = false;
        Ok(())
    }

    fn confirm(&self, evidence: &Evidence, required: Observation) -> Result<(), LeaseError> {
        let current = self.snapshot()?;
        if evidence.slot != current.slot
            || evidence.revision != current.revision
            || evidence.observation != required
        {
            return Err(LeaseError::Unconfirmed);
        }
        Ok(())
    }

    pub fn acquire(&mut self, owner: RunId, evidence: &Evidence) -> Result<LeaseGrant, LeaseError> {
        self.confirm(evidence, Observation::RunningAndUnfrozen)?;
        self.issue(owner)
    }

    /// Reserve a previously identified, stopped target for offline restore.
    /// This uses the same slot, generation and crash recovery as a running lease.
    pub fn acquire_stopped_restore(
        &mut self,
        owner: RunId,
        evidence: &Evidence,
    ) -> Result<LeaseGrant, LeaseError> {
        self.confirm(evidence, Observation::AllEffectsCleared)?;
        self.issue(owner)
    }

    fn issue(&mut self, owner: RunId) -> Result<LeaseGrant, LeaseError> {
        let generation = self
            .snapshot
            .generation
            .next()
            .ok_or(LeaseError::Exhausted)?;
        self.commit(Event::Acquire, owner.clone(), generation)?;
        Ok(LeaseGrant {
            slot: self.snapshot.slot.clone(),
            owner,
            generation,
            phase: PhantomData,
        })
    }

    /// Check immediately before a leased effect, under the writer lock.
    pub fn check(&self, grant: &LeaseGrant) -> Result<(), LeaseError> {
        let current = self.snapshot()?;
        if current.slot == grant.slot
            && current.generation == grant.generation
            && matches!(&current.state, SlotState::Leased(id) if id == &grant.owner)
        {
            Ok(())
        } else {
            Err(LeaseError::Fenced)
        }
    }

    fn transition<P, Q>(
        &mut self,
        grant: LeaseGrant<P>,
        event: Event,
    ) -> Result<LeaseGrant<Q>, LeaseOpError<LeaseGrant<P>>> {
        // Check identity before consulting the uncertainty fence. A grant
        // sent to a different table remains usable by its owning table.
        if grant.slot != self.snapshot.slot {
            return Err(LeaseOpError::Retained {
                grant,
                error: LeaseError::Fenced,
            });
        }
        if self.uncertain {
            return Err(LeaseOpError::Uncertain(LeaseError::Uncertain));
        }
        if let Err(error) = self.commit(event, grant.owner.clone(), grant.generation) {
            return match error {
                LeaseError::Uncertain => Err(LeaseOpError::Uncertain(error)),
                error => Err(LeaseOpError::Retained { grant, error }),
            };
        }
        Ok(LeaseGrant {
            slot: grant.slot,
            owner: grant.owner,
            generation: grant.generation,
            phase: PhantomData,
        })
    }

    pub fn release(
        &mut self,
        grant: LeaseGrant,
    ) -> Result<LeaseGrant<Released>, LeaseOpError<LeaseGrant>> {
        self.transition(grant, Event::Release)
    }

    /// Reserve exclusively *before* dispatching the cooling effect.
    pub fn begin_cool(
        &mut self,
        grant: LeaseGrant<Released>,
    ) -> Result<LeaseGrant<Cooling>, LeaseOpError<LeaseGrant<Released>>> {
        self.transition(grant, Event::BeginCool)
    }

    pub fn finish_cool(
        &mut self,
        grant: LeaseGrant<Cooling>,
        evidence: &Evidence,
    ) -> Result<(), LeaseOpError<LeaseGrant<Cooling>>> {
        if let Err(error) = self.confirm(evidence, Observation::AllEffectsCleared) {
            return Err(LeaseOpError::Retained { grant, error });
        }
        self.transition::<_, ()>(grant, Event::FinishCool)?;
        Ok(())
    }

    /// Only an affirmative scan covering all retained identities can resolve
    /// an interrupted effect. A failed scan leaves the journal untouched.
    pub fn reconcile(&mut self, evidence: &Evidence) -> Result<(), LeaseError> {
        self.confirm(evidence, Observation::AllEffectsCleared)?;
        let SlotState::Recovering(owner) = &self.snapshot.state else {
            return Err(LeaseError::Fenced);
        };
        self.commit(Event::Resolve, owner.clone(), self.snapshot.generation)
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn fenced_transition() {
        let owner = RunId::new("a").unwrap();
        let phase: u8 = kani::any();
        let state = match phase {
            0 => SlotState::Idle,
            1 => SlotState::Leased(owner.clone()),
            2 => SlotState::Released(owner.clone()),
            3 => SlotState::Cooling(owner.clone()),
            _ => SlotState::Recovering(owner.clone()),
        };
        let current = Snapshot {
            slot: SafeSegment::new("x").unwrap(),
            revision: MonotonicGen::new(kani::any()),
            generation: MonotonicGen::new(kani::any()),
            state,
        };
        let same_owner = kani::any();
        let entry = Transition {
            slot: SafeSegment::new(if kani::any() { "x" } else { "y" }).unwrap(),
            revision: MonotonicGen::new(kani::any()),
            generation: MonotonicGen::new(kani::any()),
            owner: if same_owner {
                owner.clone()
            } else {
                RunId::new("b").unwrap()
            },
            event: kani::any(),
        };
        let advanced = current.advance(&entry);
        let legal = match entry.event {
            Event::Acquire => phase == 0 || phase == 2,
            Event::Release => phase == 1 && same_owner,
            Event::BeginCool => phase == 2 && same_owner,
            Event::FinishCool => phase == 3 && same_owner,
            Event::Crash => (phase == 1 || phase == 3) && same_owner,
            Event::Resolve => phase > 3 && same_owner,
        };
        let increment = u128::from(entry.event == Event::Acquire);
        assert_eq!(
            advanced.is_ok(),
            legal
                && entry.slot == current.slot
                && u128::from(entry.revision.get()) == u128::from(current.revision.get()) + 1
                && u128::from(entry.generation.get())
                    == u128::from(current.generation.get()) + increment
        );
        if let Ok(next) = advanced {
            assert!(entry.slot == current.slot && next.revision > current.revision);
            assert_eq!(next.generation, entry.generation);
            if entry.event == Event::Acquire {
                assert!(phase == 0 || phase == 2);
                assert!(next.generation > current.generation);
                assert_eq!(next.state, SlotState::Leased(entry.owner));
            } else {
                assert!(same_owner && next.generation == current.generation);
                match entry.event {
                    Event::Release => assert_eq!(next.state, SlotState::Released(owner)),
                    Event::BeginCool => assert_eq!(next.state, SlotState::Cooling(owner)),
                    Event::FinishCool | Event::Resolve => assert_eq!(next.state, SlotState::Idle),
                    Event::Crash => assert_eq!(next.state, SlotState::Recovering(owner)),
                    Event::Acquire => unreachable!(),
                }
            }
        }
    }
}

// Keep synthetic grants and snapshots inside the lease privacy boundary.
#[cfg(any(test, kani))]
#[path = "../proofs/lease_refinement.rs"]
mod refinement;

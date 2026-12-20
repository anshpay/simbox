//! Verus obligations corresponding to `specs/lease_fencing.qnt`.
//! Run with a pinned Verus distribution and its matching vstd checkout.
use vstd::prelude::*;

verus! {
    #[derive(PartialEq, Eq)]
    pub enum Phase {
        Idle,
        Leased,
        Released,
        Cooling,
        Recovering,
    }

    pub struct Lease {
        pub phase: Phase,
        pub owner: nat,
        pub generation: nat,
        pub revision: nat,
    }

    pub open spec fn identity_matches(state: Lease, owner: nat, generation: nat) -> bool {
        state.owner == owner && state.generation == generation
    }

    pub open spec fn acquire(state: Lease, owner: nat) -> Lease {
        Lease {
            phase: Phase::Leased,
            owner,
            generation: state.generation + 1,
            revision: state.revision + 1,
        }
    }

    pub open spec fn release(state: Lease) -> Lease {
        Lease {
            phase: Phase::Released,
            owner: state.owner,
            generation: state.generation,
            revision: state.revision + 1,
        }
    }

    pub open spec fn crash(state: Lease) -> Lease {
        Lease {
            phase: Phase::Recovering,
            owner: state.owner,
            generation: state.generation,
            revision: state.revision + 1,
        }
    }

    pub proof fn acquire_preserves_refinement(state: Lease, owner: nat)
        requires
            state.phase == Phase::Idle || state.phase == Phase::Released,
        ensures
            acquire(state, owner).phase == Phase::Leased,
            acquire(state, owner).owner == owner,
            acquire(state, owner).generation == state.generation + 1,
            acquire(state, owner).revision == state.revision + 1,
    {
        assert(acquire(state, owner).generation > state.generation);
    }

    pub proof fn release_requires_identity(state: Lease, owner: nat, generation: nat)
        requires
            state.phase == Phase::Leased,
            identity_matches(state, owner, generation),
        ensures
            release(state).phase == Phase::Released,
            release(state).owner == owner,
            release(state).generation == generation,
            release(state).revision == state.revision + 1,
    {
        assert(state.owner == owner);
        assert(state.generation == generation);
    }

    pub proof fn recovery_keeps_generation(state: Lease)
        requires
            state.phase == Phase::Leased || state.phase == Phase::Cooling,
        ensures
            crash(state).phase == Phase::Recovering,
            crash(state).owner == state.owner,
            crash(state).generation == state.generation,
            crash(state).revision == state.revision + 1,
    {
    }
}

fn main() {}

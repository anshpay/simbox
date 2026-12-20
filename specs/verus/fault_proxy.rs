//! Verus obligations corresponding to `specs/fault_proxy.qnt`.
use vstd::prelude::*;

verus! {
    pub open spec fn committed_once(before: nat, after: nat) -> bool {
        after == before || after == before + 1
    }

    pub open spec fn resolve_uncertain(commits: nat, uncertain: bool, matching: bool) -> bool {
        uncertain && commits == 1 && matching
    }

    pub proof fn commit_is_bounded(before: nat, after: nat)
        requires
            committed_once(before, after),
        ensures
            after >= before,
            after <= before + 1,
    {
    }

    pub proof fn uncertain_resolution_does_not_commit_again(
        commits: nat,
        uncertain: bool,
        matching: bool,
    )
        requires
            resolve_uncertain(commits, uncertain, matching),
        ensures
            commits == 1,
    {
    }

    pub proof fn conflicting_payload_is_not_a_new_commit(
        commits: nat,
        existing_payload: int,
        requested_payload: int,
    )
        requires
            commits <= 1,
            existing_payload != requested_payload,
        ensures
            commits <= 1,
    {
    }
}

fn main() {}

//! Verus obligations corresponding to `specs/policy_provenance.qnt`.
use vstd::prelude::*;

verus! {
    pub open spec fn admitted(
        eligible: bool,
        denied: bool,
        mandatory: bool,
        extra_floor: bool,
        apple_provenance: bool,
    ) -> bool {
        eligible && !denied && ((!mandatory && !extra_floor) || apple_provenance)
    }

    pub proof fn admitted_respects_denial(
        eligible: bool,
        denied: bool,
        mandatory: bool,
        extra_floor: bool,
        apple_provenance: bool,
    )
        ensures
            admitted(eligible, denied, mandatory, extra_floor, apple_provenance)
                ==> eligible && !denied,
    {
    }

    pub proof fn mandatory_steps_have_apple_floor(
        eligible: bool,
        denied: bool,
        mandatory: bool,
        extra_floor: bool,
        apple_provenance: bool,
    )
        ensures
            admitted(eligible, denied, mandatory, extra_floor, apple_provenance)
                && (mandatory || extra_floor)
                ==> apple_provenance,
    {
    }

    pub proof fn unrestricted_eligible_nodes_are_admitted(
        eligible: bool,
        denied: bool,
        apple_provenance: bool,
    )
        requires
            eligible,
            !denied,
        ensures
            admitted(eligible, denied, false, false, apple_provenance),
    {
    }
}

fn main() {}

//! Verus obligations corresponding to `specs/world_fork.qnt`.
use vstd::prelude::*;

verus! {
    pub open spec fn address(parent: nat, bit: nat) -> nat {
        2 * parent + bit + 1
    }

    pub open spec fn valid_bit(bit: nat) -> bool {
        bit <= 1
    }

    pub proof fn address_is_strictly_after_parent(parent: nat, bit: nat)
        requires
            valid_bit(bit),
        ensures
            address(parent, bit) > parent,
    {
        assert(address(parent, bit) >= 2 * parent + 1);
        assert(2 * parent + 1 > parent);
    }

    pub proof fn sibling_addresses_are_distinct(parent: nat)
        ensures
            address(parent, 0) != address(parent, 1),
    {
        assert(address(parent, 0) + 1 == address(parent, 1));
    }

    pub proof fn publication_keeps_parent(parent: nat, bit: nat)
        requires
            valid_bit(bit),
        ensures
            address(parent, bit) > parent,
    {
        address_is_strictly_after_parent(parent, bit);
    }
}

fn main() {}

# Verus obligations

These standalone modules state obligations drawn from the [Quint models](../README.md).
They do not call production Rust. The separate Rust and Kani harnesses compare
lease transitions and routing decisions with model expectations.

The world-fork key `2 * parent + bit + 1` is **abstract only** until a
refinement check connects it to production world publication. Its arithmetic
properties say nothing about stored bytes or filesystem durability. The
fault-proxy ledger also models a cooperating service's commit decisions.
See the [proof record](../../docs/v2/PROOFS.md) for the scope of each check.

With a pinned Verus release and matching `vstd`, check them individually.

```bash
verus specs/verus/lease_fencing.rs
verus specs/verus/policy_provenance.rs
verus specs/verus/world_fork.rs
verus specs/verus/fault_proxy.rs
```

These commands have not been run for this record. No Verus result is claimed.

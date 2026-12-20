# Verus obligations

These files are standalone Verus modules. Each module names the Quint source it
refines and contains the arithmetic and state-transition obligations that are
stable across the Rust implementation and the protocol models.

With a pinned Verus release and matching `vstd`, check them individually.

```bash
verus specs/verus/lease_fencing.rs
verus specs/verus/policy_provenance.rs
verus specs/verus/world_fork.rs
verus specs/verus/fault_proxy.rs
```

The repository snapshot used for the v0.4.0 work did not include Verus or a
Rust toolchain configured with `vstd`, so these commands were recorded as
unavailable in `docs/v2/PROOFS.md`. The modules remain source-checkable
artifacts and do not claim a proof result until the pinned toolchain runs them.

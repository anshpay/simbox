# v0.4.0 kernel proof record

This record describes the deductive proof artifacts added for the v0.4.0
kernel track. It separates executable refinement checks from source modules
that require an external deductive verifier. A passing bounded harness is
finite evidence for its named state space. It is not a general proof of the
kernel or of host effects.

## Scope

The four existing Quint protocols are the reference state machines

- `specs/lease_fencing.qnt`
- `specs/policy_provenance.qnt`
- `specs/world_fork.qnt`
- `specs/fault_proxy.qnt`

The new artifacts provide a small refinement boundary for each model

- `crates/simbox-kernel/proofs/refinement_harness.rs` maps the executable
  transition projections to model projections. It includes four Kani entry
  points under `cfg(kani)` and a dependency-free Rust test path.
- `specs/verus/lease_fencing.rs` states generation, revision and identity
  obligations for lease transitions.
- `specs/verus/policy_provenance.rs` states the admission floor and denial
  obligations.
- `specs/verus/world_fork.rs` states the injective parent and child address
  obligations used by the model.
- `specs/verus/fault_proxy.rs` states bounded commit and lost-reply
  reconciliation obligations.

The Rust harness uses canonical requests. A canonical crash request carries
its current owner and generation, which is the executable kernel boundary for
an interrupted lease. Invalid or stale requests are refusals and are covered
by the no-op branch in the harness. The world model uses the same bounded
`address(parent, bit)` function as the Quint model. The harness does not claim
that this arithmetic function authenticates filesystem bytes.

## Reproduction

The source checkout for this record starts at `origin/main` commit
`6ab66f43197540b630839f7331d383822a1bcaa7`.

Run the dependency-free refinement harness from the repository root

```bash
set -euo pipefail
mkdir -p /tmp/simbox-proof-bin
rustc --edition=2024 --test \
  crates/simbox-kernel/proofs/refinement_harness.rs \
  -o /tmp/simbox-proof-bin/refinement_harness
/tmp/simbox-proof-bin/refinement_harness --nocapture
rustc --edition=2024 \
  crates/simbox-kernel/proofs/refinement_harness.rs \
  -o /tmp/simbox-proof-bin/refinement_harness-bin
/tmp/simbox-proof-bin/refinement_harness-bin
```

The recorded local result was one Rust test passed and the executable receipt
`simbox kernel refinement harness: PASS`. The harness enumerates 160 lease
request combinations, all 32 policy boolean combinations, 64 world address
pairs and 144 fault-proxy cases. The Kani entry points use the same transition
functions and can be checked when Kani is installed

```bash
CARGO_BUILD_JOBS=2 cargo kani -p simbox-kernel --lib
```

The command above was not runnable on the proof host because `cargo kani` and
`kani` were unavailable. Existing Kani modules in the kernel remain part of
the normal v2 CI gate.

The Verus source modules can be checked individually with a pinned Verus
release and matching `vstd`

```bash
for file in specs/verus/*.rs; do
  verus "$file"
done
```

Verus and Anneal were unavailable on the proof host after the direct tool
check. No Verus or Anneal result is claimed here. Quint 0.35.0 was installed
through `npx` and its four local model checks passed. Apalache 0.62.4 was
downloaded by Quint, but execution requires Java 21 and the host only has
Java 17. The repository CI pins Quint 0.35.0, Kani 0.68.0 and Apalache 0.62.4
in its existing verification workflows. Those hosted checks remain the
replay path for the four `.qnt` models.

## Tool and source record

| Component | Recorded value | Role |
| --- | --- | --- |
| Rust compiler | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` | Dependency-free harness |
| Cargo | `cargo 1.99.1 (5f94df478 2026-10-13)` | Workspace gates |
| Verus | unavailable | Deductive source modules are present but unexecuted |
| Anneal | unavailable | No Anneal result is claimed |
| Kani | unavailable, including `cargo kani` | Kani entry points are source artifacts |
| Quint | 0.35.0 via `npx` | Typechecks, directed tests and seeded runs passed for all four models |
| Apalache | 0.62.4 downloaded, execution blocked by Java 17 | The distribution requires Java 21 |

All Rust and Kani commands in the proof work use `CARGO_BUILD_JOBS=2` when
those commands are available. The dependency-free `rustc` harness does not
consume the workspace build graph. Node 24.22.0 and npm 11.19.1 installed
Quint 0.35.0 cleanly through `npx`. The four model typechecks, directed tests
and seeded invariant runs passed with seed `20261220`, 1,000 samples and 30
steps. `quint verify` downloaded Apalache 0.62.4, then stopped because the
host has Java 17.0.21 while that distribution requires Java 21, so no
Apalache result is claimed.

The artifact hashes at the time of this record are

```text
3fb943427070575b24bc05b126cae4a03861bd81f74b33d6f701aa3a0e962334  crates/simbox-kernel/proofs/refinement_harness.rs
7a15d0d35d7fdeb080bc35455be4e28043063fe2c2ce9f8b9303e6a0cb845319  specs/verus/fault_proxy.rs
6a631ed5d3e97766b6338972060b3892727ab9649286086dff626082be9549cd  specs/verus/lease_fencing.rs
9ec30e824c35f1bfa39a592f030e90f6e7c9c6504589b85265f8748659e11aaa  specs/verus/policy_provenance.rs
1f80e0cbe49edb23c24200ddd75c8dab96c97541218e27cb22e79159f582e715  specs/verus/world_fork.rs
1815ef3b894a8cc4ab0f9c41078f9970c2b23955c773f740ed610d2e3da716d5  specs/verus/README.md
```

## Refinement relation

The mapping is intentionally explicit

1. Lease phases map one-for-one. Idle has no owner in the model projection.
   Acquire increments generation and revision. Release, cooling, crash and
   recovery preserve generation and increment revision only for an accepted
   identity-matched request.
2. Policy admission is the conjunction of readiness and non-denial, with the
   Apple provenance floor applied to mandatory or operator-tightened steps.
3. World publication uses the injective child key `2 * parent + bit + 1` for
   `bit` in `{0, 1}`. The Verus obligations prove strict ancestry and sibling
   distinction for this model key.
4. Fault reconciliation allows one durable commit. A matching uncertain row is
   confirmed without increasing its commit count. Offline and conflicting
   requests preserve the row.

The mappings cover the pure decision boundary. They do not cover journal I/O,
filesystem durability, process scheduling, network encryption, hardware
attestation or external Apple effects.

## Trusted computing base and assumptions

The bounded Rust result trusts the Rust compiler, the harness implementation,
the hand-written mapping and the finite enumeration bounds. A Kani result
would additionally trust Kani's compiler model and the selected unwinding
bounds. A Verus result would additionally trust the pinned Verus binary and
`vstd` version. Quint and Apalache results would trust their respective
translators and bounded state exploration.

The protocols model atomic publication and journal boundaries. The Rust
kernel separately handles torn journal tails, counter exhaustion and explicit
uncertainty. This record does not promote a bounded model check into an
unbounded theorem. It also does not claim liveness, crash consistency of an
arbitrary filesystem, or correctness of uncontrolled devices.

## Replayable divergence

A divergence between the executable kernel and a model is replayed by reducing
the request to a `Lease`, `PolicyQuery`, `WorldBlob` or `Proxy` case in the
harness, then running the single test binary. A divergence in a `.qnt` model is
replayed with the pinned Quint command from `specs/README.md` and the seed
listed by CI. The exact source checkout and artifact hashes should be recorded
with any future failure. No unsupported verifier result is substituted for a
missing tool.

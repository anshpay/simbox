# v0.4.0 kernel proof record

This record describes the deductive proof artifacts added for the v0.4.0
kernel track. It separates executable production refinement checks from
abstract-only model checks and from unexecuted deductive source modules that
require an external verifier. A passing bounded harness is finite evidence for
its named state space. It is not a general proof of the kernel or of host
effects.

## Scope

Four Quint models define the kernel reference state machines.

- `specs/lease_fencing.qnt`
- `specs/policy_provenance.qnt`
- `specs/world_fork.qnt`
- `specs/fault_proxy.qnt`

The fifth model, [`specs/coordinated_cut.qnt`](../../specs/coordinated_cut.qnt),
covers two writers competing for one generation with two participants in
`simbox-world`. Its five directed tests cover refusal, participant death,
competing writers, an interrupted seal and a lost reply. It assumes atomic
health checks and recovery verification, and effective pauses that fence all
writers until release. A rename commits the complete generation. No Kani or
Verus refinement connects this model to filesystem publication.

The kernel artifacts include two executable refinement modules wired into
`simbox-kernel`, two abstract-only model checks where no matching
`simbox-kernel` production implementation exists yet, and four unexecuted
Verus source modules:

- **Production kernel refinement — lease (`crates/simbox-kernel/proofs/lease_refinement.rs`)**:
  wired into `crates/simbox-kernel/src/lease.rs` under `#[cfg(any(test, kani))]`
  so it can inspect private journal and grant constructors. It exercises
  production `LeaseFencingTable` transitions (`acquire`, `acquire_stopped_restore`,
  `release`, `begin_cool`, `finish_cool`, canonical `Crash` commit, `reconcile`
  and `snapshot`) against an independent encoding of
  `specs/lease_fencing.qnt::transition`. Persistence is stubbed with an
  always-succeeding in-memory `Journal`.
- **Production kernel refinement — policy routing (`crates/simbox-kernel/proofs/refinement_harness.rs`)**:
  wired into `crates/simbox-kernel/src/lib.rs` under `#[cfg(any(test, kani))]`.
  It calls production `route_step` against an independent encoding of
  the single-candidate projection of `specs/policy_provenance.qnt`
  (`decide`, `accepts` and backend-to-provenance bindings). The expectation
  uses neither `StepKind::requires_apple()` nor `BackendKind::provenance()`.
  The test `mutation_control_detects_ignored_denial` exercises a failing path.
- **Abstract-only obligations (`crates/simbox-kernel/proofs/refinement_harness.rs`)**:
  `check_address` (`world_fork` injective child key `2 * parent + bit + 1`) and
  `check_delivery` (`fault_proxy` two-row durable delivery ledger) are
  abstract-only model checks. Neither calls a production `simbox-kernel`
  function because filesystem storage and transport proxy code live in
  `simbox-world`, while the durable operation ledger belongs to cooperating
  services.
- **Unexecuted Verus source obligations (`specs/verus/*.rs`)**:
  - `specs/verus/lease_fencing.rs` states generation, revision and identity
    obligations for lease transitions.
  - `specs/verus/policy_provenance.rs` states admission-floor and denial
    obligations.
  - `specs/verus/world_fork.rs` states strict ancestry and sibling-distinction
    obligations for the `2 * parent + bit + 1` model key.
  - `specs/verus/fault_proxy.rs` states single-row online `deliver` obligations
    with `valid(row)` (`commits == 0` with `payload == -1` and `!uncertain`, or
    `commits == 1` with `payload >= 0`), an at-most-once commit bound
    (`<= 1`, forbidding `1 -> 2`), uncertain resolution without re-commit, and
    conflicting-payload row preservation.

In `lease_refinement.rs`, `Request::Crash` and `Request::Resolve` carry no
caller-supplied actor or generation in either enumerated tests or symbolic Kani
inputs, mirroring `LeaseFencingTable::open` / `reconcile` and aligning with
`specs/lease_fencing.qnt` (where `leased` and `cooling` enter `recovering` on
crash regardless of actor). In `refinement_harness.rs`, `check_address` widens
`(parent: u16, bit: bool)` to `u32` before computing `2 * parent + bit + 1`,
preventing `u16` saturation collisions (such as at `parent = 32767`) across the
full `0..=u16::MAX` domain. The harness does not claim that this arithmetic key
authenticates filesystem bytes.

## Reproduction

The 2026-12-21 run on x86-64 Linux verified commit
[`3d0e2811647df719f3c71ab044ceb27d79780b85`](https://github.com/anshpay/simbox/commit/3d0e2811647df719f3c71ab044ceb27d79780b85)
before release alignment. All 16 kernel unit tests, nine stateful tests and
one doctest passed. The digests below identify the proof sources at that commit.

Run the Rust refinement tests and full workspace checks from the repository root:

```bash
CARGO_BUILD_JOBS=2 cargo fmt --all -- --check
CARGO_BUILD_JOBS=2 cargo check --workspace --locked
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets --locked -- -D warnings
CARGO_BUILD_JOBS=2 cargo test -p simbox-kernel --locked
CARGO_BUILD_JOBS=2 cargo test --workspace --locked
```

Exact case counts enumerated by the wired Rust tests:

- `lease::refinement::lease_edges_match_quint` checks **395** transitions.
  Each of five phases gets one crash, six releases and six cooldown starts.
  For each of six scans it also gets one resolve, four acquisitions (two
  owners × running or stopped restore) and six cooldown finishes. Each scan
  pairs one of the three observation kinds with either the current revision
  or the previous one. This gives 5 × (13 + 6 × 11) cases.
- `refinement_harness::route_step_matches_quint`: **8,736** single-candidate
  policy cases (13 step kinds × 7 backends × 6 hardware provenances ×
  16 readiness/support/denial/extra-floor boolean combinations), plus
  `refinement_harness::mutation_control_detects_ignored_denial`.
- `refinement_harness::abstract_addresses_round_trip` (abstract only):
  **131,072** `(parent, bit)` pairs (`0..=u16::MAX` × 2 bits).
- `refinement_harness::abstract_delivery_preserves_ledger` (abstract only):
  **800** fault-proxy cases (2 online states × 5 row-0 states × 5 row-1 states ×
  4 fault modes × 2 operation IDs × 2 payloads).

### Kani evidence

The local run used the installed `kani-verifier` 0.68.0 Cargo plugin,
CBMC 6.11.0 and `nightly-2026-08-21-x86_64-unknown-linux-gnu`
(`rustc 1.100.0-nightly (8925ea358 2026-08-20)`). With that plugin on
`PATH`, run these commands from the repository root.

```bash
CARGO_BUILD_JOBS=2 cargo kani --version
CARGO_BUILD_JOBS=2 cargo kani -p simbox-kernel --lib
CARGO_BUILD_JOBS=2 cargo kani -p simbox-kernel --lib --harness lease::refinement::kani_lease_refinement
```

The full run verified **9/9 harnesses with zero failures**. All rows below
come from that run, including the lease harness with stopped restores,
independent scan revisions and independent observation kinds. The last
command above is optional for isolating that harness. Kani warned about
unstable features, `caller_location` and a foreign function. The unsupported
constructs were unreachable on the checked paths.

| Harness | Category | Bounds / domain | Local checks |
| --- | --- | --- | --- |
| `lease::refinement::kani_lease_refinement` | Production lease refinement | `#[kani::unwind(5)]`, `generation < u64::MAX`, `revision < u64::MAX`, all phases and requests, independent `u64` scan revision and all three observation kinds | 0 of 868 failed (4 unreachable) |
| `refinement_harness::kani_policy_refinement` | Production routing refinement | `#[kani::unwind(5)]`, all `StepKind`, `BackendKind`, `HardwareProvenance` and 4 booleans | 0 of 550 failed (4 unreachable) |
| `refinement_harness::kani_world_refinement` | Abstract-only obligation | All `(parent: u16, bit: bool)` widened to `u32` | 0 of 12 failed |
| `refinement_harness::kani_fault_proxy_refinement` | Abstract-only obligation | All `(online, [Status; 2], id, payload, Mode)` | 0 of 500 failed (10 unreachable) |
| `grant::proofs::exact_capability_only` | Existing kernel proof | `#[kani::unwind(34)]`, arbitrary 32-byte digests, roles, times, revocation and scope matches | 0 of 508 failed (4 unreachable) |
| `lease::proofs::fenced_transition` | Existing kernel proof | `#[kani::unwind(4)]`, all phases, events, slot/owner match bits and `u64` counters | 0 of 517 failed (4 unreachable) |
| `manifest::proofs::accepted_paths_stay_relative` | Existing kernel proof | `#[kani::unwind(10)]`, 0–8 byte inputs, member kinds and `u64` sizes | 0 of 584 failed (4 unreachable) |
| `manifest::proofs::byte_budget_never_wraps` | Existing kernel proof | All `u64` totals, sizes and limits | 0 of 243 failed (4 unreachable) |
| `provenance::proofs::overrides_preserve_provenance` | Existing kernel proof | `#[kani::unwind(5)]`, two ordered nodes, all steps, backends, provenance claims and policy flags | 0 of 567 failed (4 unreachable) |

### Other verifiers

Verus and Anneal were unavailable and **neither ran**. The four
[Verus files](../../specs/verus/README.md) under `specs/verus/*.rs` contain
12 proof functions. They state model obligations without calling production
Rust. All 12 remain unexecuted. There is no Anneal result. With a pinned
Verus release and matching `vstd`, check each module individually.

```bash
for file in specs/verus/*.rs; do
  verus "$file"
done
```

Quint 0.35.0 typechecked all five models. All 16 directed tests passed
(11 kernel and five coordinated cut). Each seeded simulation searched up
to 1,000 samples of up to 30 steps and found no invariant violation.

```bash
set -e
for model in specs/*.qnt; do
  quint typecheck "$model"
  quint test "$model" --backend=typescript
  quint run "$model" --invariant=inv --backend=typescript --seed=20261220 \
    --max-samples=1000 --max-steps=30 --verbosity=1
done
```

Repository CI (`.github/workflows/v2-ci.yml`) pins Quint 0.35.0 (typecheck,
directed tests, and seeded simulations) and Kani 0.68.0 (`cargo kani -p
simbox-kernel --lib`). The [protocol guide](../../specs/README.md) documents optional
local bounded symbolic checking with Java 21 and Apalache 0.62.4. CI skips it,
and this host had Java 17.

## Tool and source record

| Component | Recorded value | Role |
| --- | --- | --- |
| Rust compiler | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` | Kernel tests |
| Cargo | `cargo 1.99.1 (5f94df478 2026-08-27)` | Kernel tests (`CARGO_BUILD_JOBS=2`) |
| Kani | `0.68.0` (CBMC `6.11.0`) | Full run 9/9 at `3d0e2811647d`, including lease refinement |
| Quint | `0.35.0` (Node `v24.22.0`, npm `11.19.1`) | Typechecks, directed tests and seeded runs passed for all five models |
| Apalache | Not run (host has Java `17.0.21.1`; requires Java 21) | Optional local check only; not pinned or run in CI |
| Verus | Unavailable | Source obligations under `specs/verus/` are present and unexecuted |
| Anneal | Unavailable | No Anneal result is claimed |

The artifact SHA-256 digests at the time of this record are

```text
65db44052d90c0946d6fe34dbfbcae6c585f933a6b61ced84ce15e9e63c6be1a  crates/simbox-kernel/proofs/lease_refinement.rs
bd14ff7b3468e9525db146559a565e860b6f6f8f73021ee15ddc3945d293c416  crates/simbox-kernel/proofs/refinement_harness.rs
7f8e4a76062aa92c9a27ee2cc5761c853dd99e6920f9826e226f905d58c9ebcd  specs/verus/fault_proxy.rs
6a631ed5d3e97766b6338972060b3892727ab9649286086dff626082be9549cd  specs/verus/lease_fencing.rs
9ec30e824c35f1bfa39a592f030e90f6e7c9c6504589b85265f8748659e11aaa  specs/verus/policy_provenance.rs
1f80e0cbe49edb23c24200ddd75c8dab96c97541218e27cb22e79159f582e715  specs/verus/world_fork.rs
df5da00bfd404818e6c0978d7ee7ad8403d2016d1edcf47559ea1292cde9e6b2  specs/verus/README.md
```

## Refinement relation and obligation boundaries

1. **Lease (production refinement):** Lease phases map one-for-one. `Idle` has
   no owner in the model projection. Running and stopped-restore acquisitions
   both increment generation and revision. `Release`, `BeginCool`, `FinishCool`,
   canonical `Crash` and `Resolve` preserve generation and increment revision
   only for an accepted transition.
2. **Policy routing (production refinement):** Single-candidate `route_step`
   admission is the conjunction of readiness, step support, backend/provenance
   attestation agreement, non-denial, and the Apple provenance floor on
   mandatory or operator-tightened steps. This projection checks only admission.
   The existing `overrides_preserve_provenance` harness separately checks
   two ordered candidates and the exact choice or refusal.
3. **World publication (abstract-only obligation):** The Quint child key
   `2 * parent + bit + 1` for `bit` in `{0, 1}` is checked for strict ancestry
   and bijective `(parent, bit)` decoding in widened `u32` arithmetic. The
   unexecuted Verus obligations in `specs/verus/world_fork.rs` state strict
   ancestry and sibling distinction for this model key.
4. **Fault reconciliation (abstract-only obligation):** The two-row model
   allows at most one durable commit per operation ID (`<= 1`). A matching
   uncertain row is confirmed without increasing its commit count. Offline,
   already-confirmed, and conflicting-payload requests preserve the row. The
   unexecuted Verus obligations in `specs/verus/fault_proxy.rs` state these
   single-row online delivery invariants.

### Evidence freshness

The lease harness sets Quint's `fresh` only when the scan revision matches
the snapshot and the observation matches the operation. Kani selects
`Unknown`, `RunningAndUnfrozen` or `AllEffectsCleared` independently of the
request and of the scan revision, which ranges over all `u64` values.

| Operation | Required observation | Rejected even at the current revision |
| --- | --- | --- |
| `acquire` | `RunningAndUnfrozen` | `AllEffectsCleared`, `Unknown` |
| `acquire_stopped_restore`, `finish_cool`, `reconcile` | `AllEffectsCleared` | `RunningAndUnfrozen`, `Unknown` |

The Rust test pairs each refusal with the required observation under the
same phase, owner and generation. Older and future revisions must also fail
even with the correct observation. Every refusal must preserve the snapshot.

The harness fixes the evidence slot to the target. It checks acceptance and
the resulting snapshot without distinguishing rejection codes. It assumes
`uncertain == false` and successful appends. It excludes wrong-slot scans,
inventory collection, journal I/O, filesystem durability, scheduling,
network encryption, hardware attestation and external Apple effects.

## Trusted computing base and assumptions

The Rust unit tests trust the Rust compiler, the harness implementation, the
hand-written model encodings, and the finite enumeration bounds. The Kani
results additionally trust Kani 0.68.0, CBMC 6.11.0, Kani's pinned nightly
toolchain, and the declared unwinding and counter-exhaustion bounds. Any future
Verus result would additionally trust the pinned Verus binary and `vstd`
version. Seeded Quint results trust Quint 0.35.0 and sample a finite number of
bounded traces.

The protocols model atomic publication and journal boundaries. The Rust kernel
separately handles torn journal tails, counter exhaustion, and explicit
uncertainty. This record does not promote bounded verification into an
unbounded theorem, and it makes no claims about liveness, arbitrary filesystem
crash consistency, or uncontrolled external devices.

## Replayable divergence

For the saved QEMU register mismatch and the live test that injects a
divergence, see [QEMU record and replay](../PARITY.md#qemu-record-and-replay).
The kernel mutation controls below come from the earlier refinement work.

In four separate local mutations, one operation at a time accepted either
affirmative observation at the current revision. The test below caught all
four. It rejected `AllEffectsCleared` for running acquisition on an idle slot
and `RunningAndUnfrozen` for stopped restore, cooldown completion and recovery
on idle, cooling and recovering slots respectively.

A local mutation check in a disposable copy removed only
`|| evidence.revision != current.revision` from `LeaseFencingTable::confirm`.
The following test then failed on an idle slot at generation 1, revision 4,
when owner `a` requested a running lease with affirmative evidence from
revision 3. The mutated implementation accepted the request. The model
rejected it. The same test passed with the guard intact.

```bash
CARGO_BUILD_JOBS=2 cargo test --locked -p simbox-kernel --lib lease::refinement::lease_edges_match_quint -- --exact
```

A divergence between production `LeaseFencingTable` or `route_step` and its
Quint model (or in an abstract-only obligation) is replayed by reducing the
failing input to a `check_lease`, `Query`, `check_address`, or `check_delivery`
case and running `CARGO_BUILD_JOBS=2 cargo test -p simbox-kernel --locked` (or
`CARGO_BUILD_JOBS=2 cargo kani -p simbox-kernel --lib --harness <name>`). A
divergence in a `.qnt` model is replayed with the pinned Quint command from
`specs/README.md` and the seed listed by CI. Record the exact source commit and
artifact digests with any future failure. No unsupported verifier result is
substituted for a missing tool.

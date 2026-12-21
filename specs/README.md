# Simbox kernel protocols

Each Quint module exports `init`, `step` and the safety predicate `inv`.
Directed tests exercise both admission and refusal. Random simulation searches
longer histories. Apalache checks every modeled behavior up to a chosen depth.
Kani checks selected Rust functions directly. None of these checks establishes
end-to-end equivalence between Quint, Rust and an external driver.

## Reproduce the checks

Run from the repository root with Node 24 and Quint 0.35.0. One way to supply
the pinned CLI without changing the repository is this shell function.

```bash
quint() { npx --yes @informalsystems/quint@0.35.0 "$@"; }
```

The TypeScript backend needs no separate simulator binary. Always set the
sample count with a seed, since supplying just a seed runs a single trace.

```bash
set -e
for f in specs/*.qnt; do
  quint typecheck "$f"
  quint test "$f" --backend=typescript
  quint run "$f" --backend=typescript --invariant=inv --seed=20261220 \
    --max-samples=1000 --max-steps=30 --verbosity=1
done
```

For bounded symbolic checking, use Java 21 and Apalache 0.62.4. Quint can
obtain the distribution on first use. These bounds include the competing
publication and lost-reply histories. A routing decision is memoryless.

```bash
quint verify specs/policy_provenance.qnt --invariant=inv --max-steps=1
quint verify specs/lease_fencing.qnt --invariant=inv --max-steps=5
quint verify specs/world_fork.qnt --invariant=inv --max-steps=6
quint verify specs/fault_proxy.qnt --invariant=inv --max-steps=7
```

## What each model assumes

| Model | State and checks | Runtime responsibility |
| --- | --- | --- |
| [Policy](policy_provenance.qnt) | Two ordered nodes, each with seven possible backends, six independent provenance claims, readiness and step support. Across 13 step kinds and both policy membership bits, check the first eligible node or the exact refusal. | Verify hardware independently and supply current readiness, actual step support and preference order. |
| [Lease](lease_fencing.qnt) | One stable device, two owners and a separate ledger of outstanding grants. Revisions fence observations. Generations fence stale grants, including same-owner retries. Crash preserves the owner and generation of unresolved effects. | Serialize one writer per identity. A fresh observation must rule out replacement, conflicting inventory, pending freeze records and partial scans. Keep all unresolved records until affirmative cleanup. |
| [World](world_fork.qnt) | Two writable overlays, immutable root and a three-level binary checkpoint tree. An injective key represents a digest of parent and payload. Both writers can stage the same address. GC removes only unreferenced leaves, preserving the full ancestor chain. | Hash the actual bytes, pin the parent, stage privately, publish atomically without replacement and verify existing content on collision. Sync the file and containing directory. |
| [Coordinated cut](coordinated_cut.qnt) | Two writers compete for one generation with two participants. A refusal, detected death or timeout before rename leaves the generation unpublished. Recovery and lost replies cannot change the committed membership. | Fence every writer across all copies, including after a participant dies. Verify the complete generation before restoring its seal. After a lost reply, inspect the generation and compare the operation ID before retrying. |
| [Fault proxy](fault_proxy.qnt) | Two operation IDs, two payloads and six seed phases. A dropped reply follows the durable commit. Reconnect restores transport. A matching journal lookup resolves uncertainty without another mutation. | Persist operation identity, payload binding and outcome across restart. Keep an unknown result uncertain when no authoritative lookup succeeds. |

The policy model treats each decision as a fresh inventory. An extra restriction
can only tighten the mandatory floor. A denial takes priority even when both
nodes are unavailable. The two-node bound exercises preference and fallback.
Longer inventories are sampled by the Rust property test.

The lease model uses mathematical integers. The Rust implementation checks
both counters for exhaustion. A crash before an append retains the old prefix.
A crash after a durable append replays the new prefix, even if the reply was
lost. The model treats publication and journal commit as atomic boundaries.
Torn journal bytes are tested in Rust. The models make no liveness or
filesystem durability claims.

The coordinated model treats driver health checks and recovery verification
as atomic. It assumes the pauses exclude all mutations until release. The
Rust tests interrupt a coordinator and kill a participant with a SQLite WAL
present. Run `cargo test --locked -p simbox-world --test multi_participant`
to replay those cases. External services and messages in transit remain
outside the cut unless drivers drain them before pausing.

## Apple software boundary

The policy floor covers `sign`, `archive`, `release`, `kmp-link` and
`xcode-asset`. Only `apple-hardware` and `physical-device` can qualify.
Admission checks placement. It cannot grant software rights. Follow
[NOTICE.md](../NOTICE.md) for the applicable agreements, including the
Apple-branded macOS host requirement for Xcode and SDKs, the macOS license's
conditional two-additional-VM limit, hosting and service-provider restrictions,
account authorization, prerelease confidentiality and redistribution rules.
A physical device label does not authorize running Xcode on its controller.
The operator must check the exact license, permissions and inventory before
advertising a capability. These checks use no Apple software or credentials.

See the [kernel verification guide](../crates/simbox-kernel/README.md) for
the implementation boundary and proof domains.

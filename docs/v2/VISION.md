# Simbox v2 · Branch a running app

An expense app sends a receipt. The server commits it. The connection drops before the phone receives the reply. On retry, the customer sees two charges. A source checkout alone cannot reproduce that moment. You need the pending request, committed row, client retry state and order of events.

Simbox aims to let a person or an agent save that moment, fork it, change one condition and compare outcomes. The same workflow should work for a mobile client, a backend service or both. Think Git for application state with deterministic fault injection inspired by Antithesis.

**Status.** The [0.2.0 CLI](../../crates/simbox-cli/README.md) works with quiescent directories, cooperating clients and a loopback HTTP proxy. Use the [Python CLI](../commands.md) for existing device workflows. The [capability matrix](../PARITY.md) lists platform coverage and the [roadmap](../../ROADMAP.md) tracks the remaining driver and coordination work.

## Seven verbs, one experiment

A **world** names the participants, controlled state, clock, network routes and event history of one experiment. A snapshot records an immutable boundary. A fork owns its subsequent writes. Each operation reports what the driver could actually capture.

| Verb | What the operator does | Evidence returned |
| --- | --- | --- |
| `snap` | Save the client and server before the expense sync | Snapshot ID, participant state digests and consistency boundary |
| `fork` | Start a control and a candidate from that snapshot | Child IDs, parent ID and copy strategy |
| `chaos` | Lose the first reply after the server commits | Rule, seed and the event where the rule fired |
| `diff` | Inspect the two ledgers | Changed rows, values and HTTP effects with sensitive fields redacted |
| `equiv` | Compare the old implementation with a rewrite | Agreement under a named observation policy or a concrete mismatch |
| `verify` | Check that each purchase ID has one charge | Pass, violation or inconclusive result with replay inputs |
| `bisect` | Reduce the failing history | A smaller schedule that reproduces the same violation |

A useful report says which purchase was duplicated and how to replay it. Byte equality of SQLite files is too strict. Equal balances alone can hide a duplicate charge and a compensating refund. A versioned `.simspec` should identify the business keys, observable effects, allowed normalization and invariants. A successful run covers only its inputs, schedules and observation policy.

## Agents can intervene

The native `mcp` server exposes the same operations over standard input and output. Read-only inspection lists capabilities and state. An agent with mutation authority can fork a disposable world, schedule a clock advance, drop a particular response or crash a participant, then replay and shrink the failure. A human can repeat that sequence from the CLI.

Bind every mutation to a world and generation. Bound requests by time, bytes and event count. Reject stale handles and out-of-scope paths or destinations. Record the seed, operation identity, actual effects and cleanup outcome. A timed-out write with unknown effects requires reconciliation before retry. Neither interface grants arbitrary shell access or permission to change the operator's machine.

## Where it runs

**Tier 0** is one native Rust binary on Linux and macOS, including unprivileged CI. It controls explicitly enrolled processes, files and loopback traffic. It requires no root, Docker, KVM, FUSE device, network namespace or Apple download. Use APFS `clonefile` or Linux `FICLONE` on supporting btrfs/XFS volumes. Otherwise stage a checked copy and publish it atomically. A file snapshot cannot capture arbitrary process memory or undo an external payment.

**Tier 1** adds opt-in drivers and detected accelerators. Examples include delegated Linux cgroups, QEMU, `x86sim`, Android tooling and macOS `simctl`. Record provenance and readiness per driver. Missing capabilities leave Tier 0 usable. Keep [Apple licensing and hardware restrictions](../../NOTICE.md) visible at selection time.

## How we earn trust

Target under 5 ms for native startup and millisecond forks when copy-on-write is available. Publish release-build median and p95 timings with host, filesystem, cache state, file count and bytes. Measure fallback copies separately. A fast help screen says nothing about first boot or time to quiesce a database.

Use Rust types to constrain transitions, deterministic simulation to explore failures, Quint to model protocols and Kani to check bounded properties of actual Rust. Publish bounds and counterexamples. Later deductive proofs must identify which functions and assumptions they cover. The [architecture](ARCHITECTURE.md) separates verified decisions from host effects.

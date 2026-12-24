# Native architecture and verification boundaries

Read the [vision](VISION.md) for the user model and the [roadmap](../../ROADMAP.md) for implementation status. Slice 0 establishes the dependency graph and build contracts. The world operations and proofs below are obligations for the integrating crates.

## Crate graph

Arrows point from a library to its consumer.

```
simbox-kernel → simbox-world → simbox-verify → simbox-cli
```

| Crate | Owns | Boundary |
| --- | --- | --- |
| `simbox-kernel` | World identity, lifecycle, generations, ownership and legal transitions | Pure decisions. No filesystem, process, wall clock, random source or transport. |
| `simbox-world` | Snapshot storage, fork isolation, clocks, network faults and driver effects | Execute authorized transitions. Return observations and explicit uncertainty on interrupted effects. |
| `simbox-verify` | Versioned assertions, semantic observations, replay and reduction | Consume recorded outcomes. Preserve the predicate and failure identity when shrinking. |
| `simbox-cli` | Argument parsing, structured errors, CLI and MCP transport | Validate requests and invoke shared operations. Keep protocol output separate from diagnostics. |

Do not import an upper layer from a lower one. Pass driver capabilities and clocks explicitly. An ordinary native build has no Python dependency. Simulation libraries belong in dev dependencies.

## State and effects

1. Resolve a world ID under the private `SIMBOX_HOME`. Validate the requested generation and acquire single-writer ownership. Reject stale or ambiguous requests before side effects.
2. Establish a consistent cut for each participant. Use a database-aware backup or quiescence protocol for SQLite including its WAL. If a driver cannot coordinate the requested cut, report that limitation. Never claim that a live directory copy is transactionally consistent.
3. Preflight available space, reject escaping paths and special files, create a private sibling stage, clone or copy, verify content and durably publish a complete manifest. A fork must never share writable hard links with its parent. A failed copy preserves the previous snapshot.
4. Apply faults only to enrolled traffic, time sources and storage. Track acknowledgements separately from committed effects. Keep enough evidence to resolve a lost acknowledgement without repeating the write.
5. Compare typed observations under an explicit policy. Preserve missing data, ordering and numeric distinctions unless the policy authorizes a normalization. A missing observation makes the result inconclusive. A replay must state which external effects were outside control.

Tier 0 virtual time applies to cooperating code. Networking through an explicit proxy cannot control arbitrary encrypted sessions or third-party systems. Tier 1 drivers may provide stronger isolation. Keep their probes lazy, retain the existing provenance checks and expose the effective capability set in receipts.

## Verification pyramid

| When | Method | Evidence and limits |
| --- | --- | --- |
| Every PR | Rust typestate, Clippy, unit tests and seeded Turmoil simulations | Make illegal transitions difficult to express. Save failing seeds and schedules. Slice 0 exercises packet loss and repair in the harness only. |
| Protocol changes | Quint typecheck, model tests and seeded runs | State the invariant and explore interleavings. Keep counterexample traces and turn them into Rust regressions. Simulations sample a finite set of histories. |
| Kernel changes and Nightly | Kani harnesses over Rust functions | Bound inputs and loop unwinding explicitly. Report assumptions, checks and counterexamples. A proof applies to the named harness and bounds. |
| Later proof work | Verus/Anneal evaluation and refinement | Relate executable transitions to the protocol model. Publish the trusted code and remaining assumptions before making stronger claims. |

The models should agree on stable identity, generation fencing, parent immutability, one owner per mutation and safe recovery after partial failure. Give every refusal a passing control. Exercise filesystem and network adapters on real hosts as well as in simulations.

## Python migration

The [Python DAG](../../ARCHITECTURE.md) stays intact. The repository root still builds the stdlib-only setuptools distribution. Keep its lazy CLI, package data, exit codes and JSON contracts. The containers expose native commands as `simbox-v2` and continue to start the Python console.

The [mixed wheel configuration](../../.github/packaging/pyproject.toml) runs in a temporary build tree. Maturin packages the Rust executable, Python modules, type marker, guest scripts and legal files. Only that wheel enables `python-compat`. It routes legacy invocations to the same environment's Python module without recursive PATH lookup. The existing `verify --spec simbox.toml` syntax selects Python. Use `verify --world` with a pinned spec for native verification. The standalone binary never needs an adjacent interpreter.

Run the [release checks](RELEASE_PROCESS.md) before promoting a mixed wheel. Remove a Python path only after the replacement passes the existing contract and live tests and the rollback path is known.

# simbox-kernel

This MIT-licensed crate contains the policy, lease, capability and artifact
checks shared by Simbox adapters. It builds in the workspace on stable Rust 1.99.1.
The [Quint protocols](../../specs/README.md) describe the safety properties
and their assumptions.

## Check the implementation

```bash
cd crates/simbox-kernel
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
cargo kani -p simbox-kernel --lib
```

The five proptest properties each generate 5,120 sequences by default.
The routing property changes policy lists across requests for all 13 step
kinds. It compares the selected node ID or refusal reason against a reference
decision for inventories of zero to four nodes, including conflicting claims.
Directed tests cover real file locking and replay, pre-commit failures and
lost acknowledgements, cross-language JSON pins and compile-time grant reuse.

| Kani harness | Domain |
| --- | --- |
| `overrides_preserve_provenance` | Two ordered nodes with distinct IDs. Each has an arbitrary backend, provenance, readiness and one advertised step. For every requested step and both policy membership bits, check the exact first eligible node or the specific refusal (`Denied` or `Unavailable`). Loop unwind bound 5. |
| `fenced_transition` | Every phase and event, matching or different slot and owner, and all `u64` revisions and generations. Checks the accepted transition relation and the resulting state. Loop unwind bound 4. |
| `exact_capability_only` | Arbitrary 32-byte digests, roles, times, revocation, project match and target match. Assumes the SHA-256 primitive. |
| `accepted_paths_stay_relative` | All zero-to-eight-byte inputs, member kinds and `u64` sizes. Checks the production member predicate, including rejection of all links. |
| `byte_budget_never_wraps` | All `u64` totals, sizes and limits checked against a widened sum. |

Kani checks panics and arithmetic overflow along reachable paths in these
harnesses. Its pinned nightly is separate from the stable build. The proofs
exclude system calls, clock quality, token entropy, timing behavior, SHA-256
internals, whole archive parsing and the correctness of external adapters.

## Integrating the kernel

- Supply trusted node inventory and current hardware evidence. Route in
  preference order. A policy can add Apple-only steps or deny steps.
- Bind one lease journal to an immutable device identity. Provision a private
  regular file below `SIMBOX_HOME` through a trusted directory, with mode
  `0600` and a durable directory entry. Pass its exclusive read/write handle
  to `FileJournal::lock` with a bounded log size. Never replace the inode,
  reset a generation or share a cloned descriptor. Record checksums detect
  damage. Reads are serialized, and a repeated revision is rejected before
  writing. Access controls must prevent rollback or forgery.
- Take the slot revision before an inventory probe, then pass that revision
  and the same identity with the result. Unknown, frozen or conflicting
  observations cannot establish readiness. Ordinary acquisitions require
  `RunningAndUnfrozen`. Offline restore requires an identified stopped device
  and `AllEffectsCleared` at the pinned revision. Both use the same generation
  and recovery fence. Hold the grant through the effect,
  check it before dispatch, and consume it on release. Reserve cooldown with
  the released handle before touching the device. On interruption, reopen the
  journal. Resolve only after clearing every retained effect. A capacity
  rejection occurs before writing and preserves the table for retry. Any
  ambiguous append makes the table unusable until replay. A damaged journal
  fails closed and retains the original bytes for recovery. Release, cooldown
  and finish failures that happen before a commit return the move-only grant
  inside `LeaseOpError`, so callers can correct the evidence and retry.
- Issue fresh random 32-byte tokens and keep the authoritative grant under
  the revocation lock. Present the exact role, project and target on every
  use. The validity interval is `[issued_at, expires_at)`. The caller supplies
  trusted time. Only the digest is retained. Fixed-size digest equality uses
  the pure-Rust `subtle` implementation.
- Archive names use alphanumeric-first ASCII components of at most 128
  bytes with `.`, `_` and `-` allowed after the first byte. Reject `..`
  anywhere and noncanonical spellings. Only regular files and empty directory
  entries are admitted. Preflight all members before extraction, enforce
  actual streamed sizes and hashes, and use no-follow operations in a fresh
  private root. Apply an input-size bound before JSON deserialization.
- Hash compact UTF-8 JSON with recursively sorted keys and integer lengths.
  Arrays preserve order. The versioned tags are `simworld.v1`, `simtrace.v1`
  and `simspec.v1`. A root world serializes a null parent. Receipts bind four
  digests and an exact evidence tier. The receipt pin covers the ASCII prefix
  `simbox.verification-receipt.v1`, one zero byte and the canonical JSON.
  Obtain the expected pin from an independent trusted source. A self-reported
  digest provides no issuer authentication.

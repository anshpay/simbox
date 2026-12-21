# Review boundaries

Use the [Python architecture](ARCHITECTURE.md) and [native architecture](docs/v2/ARCHITECTURE.md)
to identify the owner of each guarantee. Review what happens when an effect succeeds but the
caller loses its result.

## Ownership and recovery

- Record each effect at the point of mutation. Cancellation and ordinary errors must consult
  the same record. A running device or matching display name alone cannot authorize cleanup.
- Bind retries to the original operation, payload, device identity and lease generation.
  Recover committed results from durable records. Report uncertainty when evidence is incomplete.
  Never replay a mutation after an ambiguous transport failure.
- Hold the lifecycle lock across validation and mutation. After unlocked probes, recheck
  identity and generation before publishing results. Fence recovery against live writers.
- Establish a consistent snapshot across participants, including database journals and disk
  backing chains. Account for bind mounts and writable aliases. A fork must isolate parent writes.
- Distinguish missing observations from equal results. Preserve numeric precision, ordering and
  failure identity through comparison, shrinking and replay. State which effects escaped control.

## Files and trust boundaries

- Validate every redirect and archive link hop. An intermediate escape can reenter the root.
  Budget expanded bytes, object counts and nesting as well as transfer size.
- Anchor publication and recovery to the same opened directory. Check file identity after
  opening. Consider dangling links, hard links, special files and concurrent replacements.
- Stage beside the destination. Preserve permissions and the last good backup until the whole
  transaction commits. Per-file renames allow readers to see a mixed set.
- Record intent before a rename so an interruption after the syscall can be reconciled.
  If restoration fails, keep the backup and report its path even if cleanup also fails.
- Publish content-addressed blobs without replacement. Verify a competing writer's result
  before treating a collision as success.

## Processes and remote sessions

- Validate operands against the receiving tool's grammar. Options, SSH configuration tokens
  and remote shell arguments have different quoting and expansion rules.
- Share one monotonic deadline across retries, RPCs and stream drains. A grandchild can hold
  pipes open after its parent exits. Arrange for cancellation to reap the owned process tree.
- Keep machine-readable output separate from diagnostics. Translate expected host failures
  at the owning boundary without obscuring the original cause during cleanup.
- Pin SSH multiplexing to the host, credentials and trust store. Allow space for OpenSSH's
  temporary socket suffix. Recheck socket identity under lock before removing a stale endpoint.
- Retry only read-only probes on confirmed pre-session failures. Streamed input may already
  have been consumed. Report leftover guest files independently of local cleanup.

## Platform differences

- Route from executable inventory and verified provenance. Probe runtime permissions as well
  as build support. A configured accelerator or installed SDK alone does not establish readiness.
- QEMU accepts one QMP client at a time. Keep sessions short and verify the resulting state.
  A stale PID or a marker from an earlier boot can otherwise look like successful startup.
- Preserve guest PCI topology when changing virtual devices. On vmapple, removing the network
  adapter can move graphics to a different slot and stall boot.
- Exercise guest scripts on macOS Bash 3.2 and BSD tools. Compatibility mode misses runtime
  differences. Probe the interpreter by executing it because Apple ships selection stubs.
- Protect script stdin when streaming over SSH. Simulator inventory can report Booted before
  services are ready. Wait for boot completion before interaction and identify displays explicitly.
- Isolate tests from real home directories, tool caches, credentials and privileged commands.
  Synchronize on observable readiness and exercise interruption at the effect boundary.

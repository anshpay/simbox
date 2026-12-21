# simbox-world

Use this Rust library to branch an application directory, exercise a real loopback service, and reopen individual simulated crash states. Linux and macOS need ordinary file and socket access. No daemon, namespace, VM, FUSE mount, or network administration capability is required.

## Capture and branch

```rust,no_run
use simbox_world::{VirtualClock, WorldStore};

fn main() -> std::io::Result<()> {
    let store = WorldStore::open("worlds")?;
    let clock = VirtualClock::new(1_800_000_000_000);
    let snapshot = store.snap_dir("app-data", clock.now())?;
    let work = store.fork_world(&snapshot.digest, "retry-1")?;
    std::fs::write(work.path().join("result"), b"changed")?;
    let child = store.snap_fork(&work, clock.now())?;
    assert_eq!(child.manifest.parent_world_sha256.map(|id| id.to_string()), Some(snapshot.digest));
    work.cleanup()
}
```

Pause the app and its writers during capture. Close handles in the capturing process and prevent new opens until capture finishes. In particular, closing a second file descriptor for an SQLite database can release that process's SQLite locks. Capture returns `ResourceBusy` for a source open in the calling thread’s descriptor table. Capture requires a descriptor listing from procfs at `/proc/thread-self/fd` on Linux or `/dev/fd` on macOS. An unavailable listing stops capture before it opens the source files. A paused application in a separate process can keep its database open. The store copies the entire database, WAL, shared memory, rollback journals and temporary files together. It verifies staged bytes and rechecks the source before publishing. These checks cannot turn concurrent writes into an atomic filesystem snapshot.

Use a dedicated, privately controlled store outside the input. Each immutable `snapshots/<sha256>.simworld` directory contains the kernel’s canonical `simworld.v1` manifest, a sealed data tree and `metadata.json`. The snapshot ID is the SHA-256 of the manifest. Its file list binds the data and the metadata that records empty directories, modes, epoch and user fields. Path-based captures create roots. Use `snap_fork` with the original handle to bind a new snapshot to its parent.

Snapshot paths and fork labels follow the kernel’s portable naming rules. Each component starts with an ASCII letter or digit and contains up to 128 ASCII letters, digits, dots, underscores or hyphens. Consecutive dots, symlinks and special nodes are rejected. Limits are 100,000 entries, 256 levels, 64 GiB of logical data, 32 MiB per manifest or reconstruction file and 1 MiB of user metadata.

Forks restore owner read and write access, plus search access for directories. Special bits are stripped. Dropping a handle leaves the fork in place. Call `cleanup` after closing the app to remove the original directory and its contents. Keep the store itself outside the app’s control.

Native cloning uses Linux FICLONE or macOS fclonefileat. Unsupported clones fall back to copying into a private staging directory. Publishing a directory requires atomic exclusive rename. A filesystem without that primitive returns `Unsupported`. Individual files can also publish through an exclusive hard link to the independent staged copy.

Call `WorldStore::open(path)?.with_full_copy()` to force buffered reads and writes on that handle, including forks and crash prefixes. This bypasses native cloning and kernel copy offload. Identical snapshots still reuse the verified store entry. Space checks use the logical file size, so expanding sparse files can require more space than the source occupies.

Some macOS versions require write permission on a directory during rename. If macOS rejects a sealed directory for this reason, Simbox retries the exclusive rename with its outer directory set to `0200` (owner write only, no traversal). It restores the requested mode through the open directory handle and syncs it before reporting success. The contents stay sealed. An interruption before the mode is restored can leave an inaccessible directory. Readers refuse it.

A directory sync failure after installing a file or sealing an immutable snapshot leaves the complete destination in place. The returned I/O error wraps `cow::DurabilityUnconfirmed`. Inspect the destination before retrying a file clone. A repeated capture verifies the existing snapshot and syncs its containing directory without staging another copy. Writable forks and tree clones attempt rollback on sync failure. If rollback also fails, the I/O error wraps `cow::RollbackUnconfirmed` with the destination name and both errors. Inspect standalone clone destinations before retrying.

For a coordinated `MultiWorld::fork`, a failed publication sync triggers an exclusive rename back to the original staging name under the world writer lock. Deletion starts only after that rename is durable. If the deadline interrupts cleanup, retry `fork` with the same label, the current generation and a fresh deadline. The next fork writer verifies the staging inode and reclaims the remaining tree before publishing. If the rename itself failed, the label may still be occupied. Recovery skips published labels, so treat `AlreadyExists` as a conflict and never delete a fork by name.

## Recover an interrupted capture or fork

After a writer exits unexpectedly, reopen its private store and call `store.recover_staging()?`. It returns the number of removed stages. Calling it again is safe. A live staging writer or another recovery causes `WouldBlock` before cleanup begins. Each publisher holds a shared lock on its destination directory. Recovery takes both directory locks exclusively and never waits for them. Use a local filesystem with advisory file locks and exclusive rename.

Only Simbox should write the store namespaces. The names `.simbox-new-v1-<nonce>` and `.simbox-stage-v1-<inode>-<nonce>` are reserved inside `snapshots` and `forks`. The first form must be empty. The second must identify the original directory on the same device. Recovery refuses symlinks and replaced stages, leaves published digests and fork labels alone, and ignores older unmarked stages. It does not repair a published but unsealed Darwin destination or sweep arbitrary clone destinations. Check those separately before retrying.

## Reproduce the storage checks

Run `cargo test --locked -p simbox-world` for the process interruption, concurrent publication, partial write, SQLite and proxy controls. Linux routes the write after a short staged write to `/dev/full`. Other hosts inject `ENOSPC` at the same point. The crash test kills a separate process after it syncs 17 bytes. These tests exercise process exit and I/O failure. They do not simulate loss of power.

Point `TMPDIR` at an existing writable directory on the filesystem to measure. Run the same command on APFS, a reflink-capable Linux filesystem and a copy-only filesystem.

```sh
cargo test --locked -p simbox-world --lib measure_snapshot_and_fork -- --nocapture
```

The `simbox-world-measure` JSON lines record the actual transfer method and elapsed microseconds for each snapshot and first fork. Three rounds alternate automatic and forced copy on fresh stores with the same 4 MiB input (ChaCha8 seed 91). Each run checks distinct inodes, mutates the fork and compares the source and sealed parent with the original bytes. Use matching build profiles when comparing results. Times include verification and sync and depend on host load and caching. Only a reported `Reflink` qualifies as native clone evidence.

## Interfere with a running session

```rust,no_run
use simbox_world::{Fault, FaultProxy, VirtualClock};
use std::{net::SocketAddr, time::Duration};

async fn sync(upstream: SocketAddr) -> std::io::Result<()> {
    let clock = VirtualClock::new(0);
    let proxy = FaultProxy::http(upstream, 42, clock.clone()).await?;
    let control = proxy.control();
    control.start_recording()?;
    control.arm(Fault::DropAfterCommit {
        method: "POST".into(), path_prefix: "/sync".into(), count: 1,
    })?;
    clock.advance(Duration::from_secs(30 * 86_400));
    // Route the app to proxy.local_addr() and finish its requests here.
    let events = control.events_after(0);
    let tape = control.cassette()?;
    proxy.shutdown().await;
    let replay = FaultProxy::replay(tape, 42, clock).await?;
    // Send the same requests to replay.local_addr().
    replay.shutdown().await;
    Ok(())
}
```

Keep the Tokio runtime and proxy alive. An agent can use a cloned control handle to arm faults, call `clear`, or resume reading after the last event cursor. The clock stays independent of elapsed wall time. A tick adds one millisecond unless frozen. Explicit advances and sets work while frozen. HTTP forwarding overwrites `X-Simbox-Virtual-Time-Ms`. Only instrumented applications observe this time.

HTTP/1.1 accepts origin-form and absolute-form requests and pins both to the configured loopback upstream. CONNECT, upgrades and TLS interception are unsupported. The proxy closes requests with `Expect` before reading the body or contacting the backend. Disable `100-continue` in the client so no interim reply can precede a commit-drop. Use `FaultProxy::tcp` for opaque connections. Offline cancels active sessions. Reconnect allows new sessions. Network delay and drop probability apply per HTTP request or TCP connection. An override answers locally. A matching commit-drop consumes one count only after receiving an entire upstream response, records its status and length, then closes the client connection without relaying that response. Verify actual commit semantics against the backend as a complete HTTP response alone cannot establish database durability.

Cassette replay matches the method, sanitized target and sanitized body in request order. Uploads read concurrently. A failed upload gives up its place without consuming a record. A mismatch or exhausted recording closes the connection without contacting an upstream.

Recording supports JSON, URL-encoded forms, plain text and untyped text. It masks common credential fields and omits credential headers and JSON keys containing embedded credentials. Unsupported media, encoded bodies, malformed JSON and binary data are opaque. The cassette stores an opaque request body as `null` and masks an opaque response. Replay refuses opaque requests without advancing, even when two payloads look identical after redaction. Replay preserves safe relative redirects and validated HEAD representation lengths. It excludes external and credential-bearing destinations. Application-specific secrets can still appear in ordinary values. Use synthetic data and review exports before sharing. The timeline retains 4,096 events. A gap in cursors means older events expired. The same seed, logical time, request order, control operations and completion order reproduce decisions. Live network scheduling can reorder requests.

The proxy accepts 32 active connections, 100 headers within a 16 KiB buffer, 1 MiB per body and 32 path rules. Recordings allow 1,024 exchanges within a 16 MiB accounting budget. Connect timeout is 3 seconds, header, body and upstream exchange deadlines are 10 seconds, TCP relay duration is 10 seconds, and the outer session deadline including client writes is 60 seconds. Seeded delay is capped at 30 seconds.

## Recover crash fixtures

Use `CrashPlan::capture` with a closure or `CrashPlan::between` with two snapshot digests. For each index in `prefixes()`, call `materialize(index, label)`, run the real app's recovery and business invariants against the fork, then clean it up. A plan has at most 8,192 cases. It covers the baseline and result, pending renames, interrupted top-level replacements, and complete or torn appended WAL frames. WAL truncation requires an unchanged main database and a compatible previous WAL prefix. SQLite rebuilds the corresponding shared-memory index. A checkpoint that changes the base or WAL generation suppresses unsafe truncations.

These are candidate persistence states inferred from two observations. A real power failure can produce other states. The tests check SQLite integrity and transaction contents for each generated case. Applications must supply their own durability assertions.

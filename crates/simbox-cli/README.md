# Simbox verification

Run the CLI on Linux or macOS. The default build provides `simbox-v2` and `simbox` with identical native commands. SQLite is bundled. No simulator, Python interpreter or daemon is needed to compare local snapshots.

```sh
cargo install --path crates/simbox-cli --bin simbox-v2
simbox-v2 init-spec
simbox-v2 verify --spec example.simspec --world example.simspec.world --json
```

The starter writes a spec, a digest sidecar and a sample world. It refuses to replace existing paths. Edit `settings.json` in the sample world and rerun verification to see a failing JSON Pointer.

Use `--json` for compact stdout. Human summaries go to stderr. Exit 0 means success, 1 means a semantic failure, uncertain bisect boundary or unresolved device lease, and 2 means invalid input or an execution error. The MCP server reserves stdout for JSON-RPC.

In the mixed wheel, `simbox --help` and `simbox --version` use the installed Python CLI and accept its global flags. Use `simbox help` to list the native commands or `simbox diff --help` for an individual command. A closed pipe on help or version output exits 141 silently. Other failures writing that output exit 1 with a diagnostic. A failed stderr write leaves the verification exit code intact.

## Snapshot and inject a fault

Pause writers and close same-process SQLite handles before capture. Keep the store under a private `SIMBOX_HOME` outside the input tree. The input must stay quiescent through capture. A snapshot includes the database and its sidecars, file modes, hashes and logical epoch. A fork persists as a writable directory. Its label must be new.

Use the digest or its sealed `<digest>.simworld` path for `fork`, `diff`, `verify --world`, `verify --before` and `equiv --from`. Simbox checks the snapshot against the active store before using its data. Comparison commands get writable copies. After an interrupted capture or fork, run `simbox-v2 recover-staging --json` to remove abandoned stages. The command reports the number removed and refuses to run while a publisher holds the store lock.

```sh
simbox-v2 snap before --epoch-ms 17 --json
simbox-v2 fork "$DIGEST" --label retry --json
simbox-v2 chaos --upstream 127.0.0.1:9000 --path-prefix /refunds \
  --fault drop_after_commit --seed 91 --epoch-ms 42 --cmd python3 retry.py --json
```

Use the `digest` returned by `snap` for `$DIGEST` and the returned fork `path` as the input directory for `equiv`. A snapshot digest covers more than the verification byte digest. Keep their roles separate.

The chaos client runs in the current directory. Have it send HTTP/1.1 requests to the loopback `host:port` in `SIMBOX_PROXY`. The proxy sets `X-Simbox-Virtual-Time-Ms`, consumes a complete upstream response, records its status and closes the connection before forwarding it. By default, the proxy drops the first 2xx response to a matching POST. Other statuses pass through without consuming the drop count. Change `--method` and `--count` to select other mutations. Success requires a zero client exit and the requested number of observed drops. Confirm actual database commits separately with a backend query. HTTPS interception and automatic rerouting are unsupported.

Disable `Expect: 100-continue` on the client. The proxy closes requests with `Expect` before contacting the backend. For offline replay, use JSON, URL-encoded forms or plain text. The proxy forwards opaque bodies live but refuses to match them during replay, leaving the next recorded exchange available.

You can put fault options before or after the client command. For example, `--cmd client --count 2` asks the proxy to drop two responses. To send those arguments to the client instead, write `--cmd client --cmd=--count --cmd=2`.

## Compare a rewrite

```sh
simbox-v2 diff before after --json
simbox-v2 equiv --from before --seed 91 --spec expense.simspec \
  --old python3 "$PWD/legacy.py" --new python3 "$PWD/rewrite.py" --json
simbox-v2 verify --before before --world after --spec expense.simspec --json
```

Each program gets an independent copy of the same starting directory as its working directory and `SIMBOX_WORLD`. Both get the same decimal `SIMBOX_SEED`. Put deterministic inputs in the starting world and have the programs honor the seed. Use absolute script paths for files outside the world. The CLI passes literal arguments without shell expansion. Repeat a flag with `=` for child options that coincide with Simbox options, e.g. `--old=program --old=--json`. A nonzero baseline exit invalidates the comparison. A nonzero candidate exit produces a difference. A comparison with a spec also checks the candidate against the original input.

**Run only trusted commands and connect only trusted local MCP clients.** Scratch copies isolate files in the working directory. Commands retain the caller's host, network and environment access. No OS sandbox or virtual clock is implied. Use quiescent worlds outside the scratch directory at `$SIMBOX_HOME/verify` (default `~/.local/share/simbox/verify`). Results can include actual row and field values. Keep private data out of shared logs.

The differ walks paths in lexical order. It compares SQLite tables, column order and definitions (including collation), key order, index metadata, foreign keys (including deferrability and initial timing) and rows by declared primary key or rowid. A NULL primary key fails closed. It reads committed WAL state in a private copy.

For triggers, views and `CHECK` expressions, the differ fingerprints SQL tokens. It ignores comments, spacing between tokens, keyword case and ordinary identifier quoting. String literals retain their case and spacing. Other SQL rewrites can compare unequal even when they produce the same result. The differ compares registration order among triggers on the same table with the same event and timing. It also compares ordered view column names, so spacing in an expression can matter when SQLite uses that expression as a column name. It ignores SQLite’s randomized suffixes on duplicate column names while retaining explicit aliases in the SQL fingerprint. For unresolved or circular views it compares the exact stored SQL.

The differ accepts up to 16,384 triggers and views with 16 MiB of combined definitions. Resolved view column names have a separate budget of 16,384 names and 16 MiB per database. Each table definition is limited to 16 MiB. During comparison, SQLite limits expression depth to 100 starting with the first schema read.

JSON, TOML, XML preferences and XML or binary plists compare by typed fields. Ordered arrays retain their order. Other files compare by SHA-256. Symlinks and special files are rejected.

JSON and TOML comparisons use exact decimal values, so `42`, `42.00` and `4.2e1` compare equal. The same rule applies to numeric values in HTTP bodies. JSON inputs reject duplicate keys, including equivalent Unicode escapes. Each document is limited to 250,000 opening brackets, opening braces and commas outside strings in total.

For HTTP, use `http.json`, `wire.jsonl`, `transcript.ndjson` or a prefixed name like `api.http.jsonl`. JSON holds an array. JSONL and NDJSON hold one record per line.

```json
{"method":"POST","path":"/refunds","status":201,"body":{"op_id":"r42","amount":10},"idempotency_key":"r42","committed":true}
```

Read-only verbs are ignored. Mutations retain order. The optional `acknowledged` boolean participates in transcript comparisons independently of `committed`. Set `committed` explicitly to distinguish an acknowledged retry from a second commit or a lost response. Otherwise 2xx counts as committed. Operation identity uses method, path and the idempotency key, falling back to `body.op_id` or the semantic body.

## Pin assertions

Keep the expected lowercase SHA-256 of the exact spec bytes in protected CI configuration and pass `--spec-sha256 "$TRUSTED_SHA256"`. The local fallback reads the digest from `FILE.simspec.sha256`. Protect that file separately when relying on it. Anyone able to change both spec and trusted digest can replace the policy.

```toml
version = 1

[[invariants]]
kind = "sqlite_rows_preserved"
path = "expenses.sqlite"
table = "expenses"
ids_only = false

[[invariants]]
kind = "sqlite_row_count"
path = "expenses.sqlite"
table = "expenses"
op = ">="
expected = 1

[[invariants]]
kind = "sqlite_query_assert"
path = "expenses.sqlite"
query = "SELECT count(*) FROM refunds WHERE op_id = 'refund-42'"
op = "<="
expected = 1

[[invariants]]
kind = "json_field_equals"
path = "settings.json"
pointer = "/sync/enabled"
expected = true

[[invariants]]
kind = "prefs_preserved"
path = "prefs.plist"

[[invariants]]
kind = "http_at_most_once"
path = "wire.jsonl"
method = "POST"
endpoint = "/refunds"

[[invariants]]
kind = "world_converged"
backend = "backend.json"
participants = ["phone.json", "tablet.json"]
```

Preservation uses `--before` or the initial `--from` world. New rows, columns and preference keys are allowed. Set `ids_only = true` to allow edits to non-key fields. Queries must be single, read-only scalar statements. Numeric comparisons accept `==`, `!=`, `<`, `>`, `<=` and `>=`. Equality is the default. SQLite scalar assertions compare integers and reals by numeric value, so `42.0` equals `42`. Text and NULL stay distinct from numbers. Snapshot row comparisons retain storage classes. Verification stops at the first failed invariant.

Snapshot receipts use the observed world digest for `candidate_sha256` and have no executed seeds. Command receipts bind argv, the executable and regular-file arguments, and list the actual seed. A world digest covers the ordered directory and file paths and raw file hashes. Semantically equivalent outputs can have different byte digests. Receipts identify inputs and outcomes without claiming a signature, full dependency closure or hardware attestation.

## Shrink and bisect

```sh
simbox-v2 shrink --trace trace.json --retries 2 --cmd python3 "$PWD/replay.py" --json
simbox-v2 bisect --history history.json --spec expense.simspec --json
```

Interleave actions and faults in a single JSON array. Each replay gets a fresh scratch directory, the reduced array on stdin and its path in `SIMBOX_TRACE`. Exit 0 for pass, 1 with a JSON object containing a nonempty string `failure_id` for failure, or another code for infrastructure errors. Native failures include a SHA-256 over the semantic witness. Invariant failure IDs also bind the spec digest and the failed rule's index. Every trial of an accepted reduction must reproduce the same ID. The result is 1-minimal under that predicate. Removing any single remaining step failed to reproduce it consistently.

A history is a JSON object with `checkpoint` (directory), `checkpoint_sha256`, `spec_sha256` and an ordered `revisions` array. Each entry has `revision`, `artifact_sha256` and optional `world` (output directory). Use `world_sha256` from verification as the artifact digest. Relative paths resolve beside the history. Bisect assumes a monotone good-to-bad transition and rechecks both boundary probes. An unavailable intermediate world, represented by an omitted field, can yield `Range`. Inconsistent endpoints yield `Inconclusive`. Only adjacent, reproduced boundaries yield `Exact`. Digest mismatches are errors.

## Mobile drivers

Use `simbox-v2 driver probe --json` or MCP `simbox_discover` to check prerequisites.
`driver route` checks a step without executing it. `driver devices` returns the complete
identity needed for capture, restore or an explicit stop. See the
[command reference](../../docs/commands.md#simbox-driver) for JSON arguments and
[parity matrix](../../docs/PARITY.md) for the outstanding live checks.

`simbox-v2 play RECORDING STEP` plays recorded movement into a running Android
emulator or iPhone simulator. See the [command reference](../../docs/commands.md#simbox-play).

The CLI and MCP share the world store and lease journals under `SIMBOX_HOME`.
Keep the same home across calls. A missing acknowledgement can leave an effect
unresolved. Preserve the journal, check the exact device and reconcile after
the driver can confirm that all effects have cleared.

## Agents and limits

For Claude Code with the platform wheel, run `claude mcp add simbox -- simbox mcp`.
If the client lacks `~/.local/bin` on `PATH` (exit 127), use the absolute path
printed by `command -v simbox` after `--`, for example
`claude mcp add simbox -- "$HOME/.local/bin/simbox" mcp`.

Launch `simbox-v2 mcp` over stdio. Send newline-delimited JSON-RPC 2.0 messages. Use `initialize`, `notifications/initialized`, `tools/list` and `tools/call`. The server exposes `simbox_discover`, `simbox_diff`, `simbox_verify`, `simbox_equiv`, `simbox_shrink` and `simbox_bisect`. Use `world_snap` and `world_fork` for snapshot storage. Arguments use snake_case names and command arrays.

Each MCP connection can hold one recording proxy. Call `fault_arm` with `upstream` and any combination of `seed`, `epoch_ms`, `method`, `count` and `path_prefix`. Route the client to the returned `proxy`. Use `clock_advance` with the current `expected_ms` and positive `millis`. A stale request leaves the clock unchanged. Inspect `fault_events` after an optional `cursor`. Match response and fault events by request ID. After requests finish, `fault_replay` switches to a new offline endpoint backed by the recorded exchanges. Call `fault_stop` to release the proxy. Disconnecting also stops it.

Inspect `structuredContent` for semantic outcomes and `isError` for execution errors.

Limits include 1 MiB per MCP request, 16 MiB per structured file or SQLite value, 1 GiB per file, 4 GiB and 250,000 entries per world, 30 seconds per command, 64 KiB replay stdout and 1,024 trace events. An empty trace can be shrunk again if it still reproduces a stable failure. The shrinker allows 1–10 trials per probe, with a 10,000-probe budget and a five-minute cutoff for starting new trials.

Run `tests/release-e2e.sh /absolute/path/to/simbox` from this crate to exercise migration, snapshot isolation, a real proxy-driven HTTP retry after a lost acknowledgement, offline replay, shrink, verification, bisect and MCP against an installed binary. This test needs Python 3 with the standard SQLite module. Mixed wheels use `--no-default-features --features python-compat` to preserve legacy commands through the wheel's virtual environment.

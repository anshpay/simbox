# Scoped synthetic handoff v1

The Python broker owns approval, submission, status and cancellation. An opt-in
worker copies a synthetic counter archive over the existing authenticated
outbound mesh poll connection. This backend has loopback evidence only. It
does not restore a device or run a command. The optional console panel uses
the existing operator session.

Both peers require the exact original counter archive. Its manifest records
`0.1.5` as part of the v1 fixture, regardless of the installed Simbox version.
The worker checks both the approved SHA-256 and byte equality with its own
counter. A different archive needs a new protocol version. Ordinary state
archives continue to record the installed version.

## Operator and client boundary

Use separate private broker and worker homes. Establish a mesh session first.
Only the local operator may call `MeshBroker.approve_handoff`. Select the
enrolled node, project, target and full lowercase Git SHA from trusted policy.
The SHA records the approved revision. No checkout or build verification occurs.
Use nonsecret identifiers. The broker samples enrollment and lease generation
from its own registry and assigns a fresh operation ID. Each approval allows
one fork and one cleanup. Give each reviewer who needs another copy a separate
approval.

```python
from simbox.fabric.handoff import synthetic_seed

grant = broker.approve_handoff(
    node_id, project_id, target_id, source_rev, synthetic_seed(broker.home), ttl=600
)
request = grant.request
```

Treat the approval result as private. Deliver individual credentials through
a protected channel. Never serialize the whole grant into a response, log
it, put credentials in a reference or URL, or allow a client to call
`approve_handoff` or `inspect_handoff`. A link may identify an operation by
`op_id` only. Resolve it against the signed-in principal's authorized request
and supply the corresponding credential separately. Retain the exact request
across retries. Do not infer a target from browser selection.

| Credential | Broker action | Effect |
| --- | --- | --- |
| view | events | Snapshot and ordered events after a cursor |
| fork | dry_run | Validate without queueing or writing |
| fork | fork | Queue once or return the current snapshot |
| control | cancel | Cancel before dispatch or mark a dispatched fork uncertain |
| control | cleanup | Queue removal once after a terminal fork |
| control | revoke | Fence this approval, including worker access |
| worker | handoff poll | Fetch or acknowledge this operation with the matching mesh key and active session |

The immutable request has exactly `version` (integer 1), `project_id`,
`target_id`, `node_id`, `enrollment_id`, `lease_generation`, `source_rev`,
`artifact_id` (archive SHA-256), `expires_at` (Unix seconds), `op_id` and
`request_digest`. The digest is SHA-256 over sorted compact JSON excluding
itself. The broker compares the whole request with its private durable copy.
TTL accepts integers from 1 to 3600 seconds. Use `MeshOperationError.code`
for refusals such as `project_mismatch`, `target_mismatch`, `digest_mismatch`,
`request_mismatch`, `unavailable_seed`, `permission_denied`, `grant_revoked`
and `invalid_cursor`. Surface refusal without echoing submitted data.

## Local Linux CLI

Keep the existing broker alive. In the operator process, after the approval
above, serve only that request. Choose a short path in a trusted location.
The socket and its immediate directory must be private and owned by the
effective user. Both peers check the Linux peer UID. Processes running under
the same UID share this trust boundary. Use only the operator-supplied path.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from simbox.deploy.private_handoff import serve_private_handoff

with TemporaryDirectory(dir="/tmp") as private:
    endpoint = Path(private) / "handoff.sock"
    with serve_private_handoff(endpoint, broker, request):
        print(endpoint, request["op_id"], flush=True)
        input("Press Enter after the worker acknowledges cleanup. ")
```

In a second terminal under the same account, set `socket` and `op` from
the two printed values. The examples assume the operator has separately
provided each authorized role as a private file containing one line under
`$roles`. A secret manager can also pipe the line directly. Never put the
credential in shell arguments. Each invocation starts a fresh client.

```bash
simbox mesh handoff discover
handoff() {
    local action=$1
    shift
    simbox mesh handoff "$action" --socket "$socket" --op-id "$op" "$@"
}
handoff dry-run < "$roles/fork"
handoff fork < "$roles/fork"
handoff events --after 0 < "$roles/view"
# Run the first worker poll below. Resume from the queued cursor.
handoff events --after 1 < "$roles/view"
handoff cleanup < "$roles/control"
# Run the second worker poll below, then check the final snapshot.
handoff events --after 3 < "$roles/view"
```

To cancel a queued fork instead, run `handoff cancel < "$roles/control"`
before the first poll. Discovery needs no endpoint or credential. It describes
the synthetic counter and the required roles. It does not check whether
a broker or worker is running. A successful fork request can still be queued.
Wait for the worker to report completion before using the copy. Actions
return JSON with `ok` and `result` on success (exit 0), or `ok=false`,
`type`, `error` and a safe `code` on refusal or transport failure (exit 1).
The client allows five seconds for stdin and five seconds for socket I/O.
Frames are limited to 16 KiB. After a timeout, read events for this same
operation before retrying. The client rejects malformed snapshots and
nonconsecutive events with `invalid_response`. Closing the socket preserves
broker state.

## Optional operator console on Linux

The console grants administrative access. Use this only with trusted
operators. Never give a reviewer the console token or session. Each action
also needs its own broker role credential. The panel and POST route are
disabled by default. Before starting the server, call
`server.enable_browser_handoff(endpoint, request)` once with an approved
request. The server owns the private CLI socket until close. Use a fresh
server for another binding. Keep the socket directory private throughout.

For a disposable loopback exercise, save the following as `demo.py` and run
`python demo.py` with this version of Simbox installed. The manifest and
revision are synthetic. The temporary directory holds private files for
one local operator and is removed on normal exit. No separate server,
simulator or Apple account is required.

```python
import argparse
import json
import os
import platform
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from simbox.core.fs import atomic_write_bytes
from simbox.deploy import DeployConfig, create_deploy_server
from simbox.deploy.mesh_worker import run_handoff_once
from simbox.fabric.handoff import digest, synthetic_seed
from simbox.fabric.mesh_protocol import MESH_PROTOCOL_VERSION
from simbox.fabric.models import BackendKind, HardwareProvenance, NodeCapabilityManifest, NodeStatus
from simbox.paths import SimboxPaths

parser = argparse.ArgumentParser()
parser.add_argument("--external-worker", action="store_true")
args = parser.parse_args()
os.umask(0o077)
with TemporaryDirectory(dir="/tmp") as private:
    root = Path(private)
    worker = root / "worker"
    worker.mkdir()
    server, _, _ = create_deploy_server(
        SimboxPaths(home=root / "broker"),
        DeployConfig(host="127.0.0.1", port=0, auto_token=True, auto_install_engine=False),
    )
    with server:
        broker = server.mesh
        assert broker is not None
        node = "counter-demo"
        manifest = NodeCapabilityManifest(
            node,
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            NodeStatus.READY,
            "linux",
            platform.machine(),
            1,
            1.0,
        )
        version = MESH_PROTOCOL_VERSION
        pair = broker.pair(
            broker.issue_join_code(node_id=node)["code"],
            dict(protocol_version=version, manifest=manifest.to_dict()),
        )
        assert pair
        session = dict(protocol_version=version, session_id="session-counter")
        established = broker.poll(pair["key"], dict(session, action="establish"))
        assert established
        session["lease_generation"] = established["lease_generation"]
        grant = broker.approve_handoff(
            node, "demo", "counter", "a" * 40, synthetic_seed(broker.home), ttl=600
        )
        server.enable_browser_handoff(root / "s", grant.request)
        for role in ("view", "fork", "control"):
            (root / role).write_text(getattr(grant, role) + "\n")
        origin = f"http://127.0.0.1:{server.server_port}"
        print(origin, root, grant.request["op_id"], flush=True)
        if args.external_worker:
            data = json.dumps(
                dict(
                    origin=origin,
                    key=pair["key"],
                    session=session,
                    request=grant.request,
                    worker=grant.worker,
                )
            ).encode("utf-8")
            atomic_write_bytes(worker / "worker.json", data, mode=0o600)
            print(
                worker,
                origin,
                grant.request["op_id"],
                grant.request["request_digest"],
                digest(data),
                flush=True,
            )
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            for phase in ("fork", "cleanup"):
                if args.external_worker:
                    input(f"Press Enter after the external worker confirms {phase}. ")
                    continue
                input(f"Press Enter once {phase} is queued. ")
                result = run_handoff_once(
                    worker, origin, pair["key"], session, grant.request, grant.worker
                )
                print(phase, result["result"])
            input("Resume events to confirm cleanup, then press Enter to exit. ")
        finally:
            server.shutdown()
            thread.join()
```

1. Open the printed loopback origin. Sign in privately using the contents
   of `broker/deploy-token` under the printed directory. Disable password
   saving. Enter the printed operation ID in the synthetic counter panel.
2. Supply the contents of `fork` for Dry run. Re-enter it for Queue fork,
   or use the CLI helper above with `roles` set to the printed directory,
   `socket="$roles/s"` and `op` set to the printed ID. To test cancellation,
   use `control` before dispatch and restart the disposable demo afterward.
3. Press Enter in the demo after queueing the fork. Resume events with
   `view`. Queue cleanup with `control` and press Enter again. Resume with
   `view` and confirm cleanup completed before exiting. After a reload,
   re-enter the ID and last cursor, or start at zero for a fresh snapshot.
   A lost response leaves the outcome unconfirmed. Read events before retrying.

## Local reviewer without console access

For a browser-only reviewer, the operator can start a separate, disposable
listener from the installed wheel. Start the demo above with `python demo.py`
and leave it at the first prompt. Skip the console sign-in steps. In a second
terminal under the operator account, paste the demo's first printed line at
the read prompt.

```bash
read -r console_origin root op
python -I -m simbox.examples.handoff_reviewer --socket "$root/s" --op-id "$op"
```

Give the reviewer only the **new** printed loopback URL and separately
deliver the individual credentials they need. Keep the demo directory,
console URL, admin token and worker credentials private. Use a fresh private
browser profile on this machine with password saving disabled. Cookies can
span ports, so keep the operator console in a separate profile. No login or
operation selection is needed. The page clears the password field on each
action and sends the credential in the POST body.

1. Use the fork credential for Dry run and confirm the fork remains approved.
   Re-enter it for Queue fork. The operator presses Enter in the demo.
2. Use the view credential for Resume events. Confirm the fork completed.
   The cursor advances automatically. After a reload enter the last cursor
   or start at zero. A history gap replaces missed events with a snapshot.
3. Use control for Queue cleanup. The operator presses Enter again. Resume
   with view and confirm cleanup completed. Close the tab, stop the reviewer
   with Ctrl-C and exit the demo. To exercise Cancel fork instead, use
   control before the first poll and restart the disposable demo afterward.

Only the operator chooses the absolute socket path and operation ID. The
listener checks the private endpoint on each action. A printed URL alone
does not confirm broker availability. If an outcome is unconfirmed, read
events before retrying. Expiry or revocation requires operator follow-up.

This example assumes a trusted local host. Anyone on loopback can load the
empty page. The broker authorizes each action independently. A reviewer
with shell access as the operator could read the demo files directly.
The listener handles one connection at a time and provides no protection
against local denial of service. Never forward or publish it. This exercise
does not demonstrate remote access or isolation between OS accounts.

## Worker and recovery

To run each poll in a fresh installed Python process, start the same demo
with `python demo.py --external-worker`. Keep it running. Use the operator
console, CLI or local reviewer to queue the fork. In this mode pressing
Enter only advances the prompt. After queueing each phase, the operator
runs the worker below in a separate terminal. Confirm completion in events
before pressing Enter in the demo.

The demo creates a dedicated 0700 worker directory, establishes a session
and writes `worker.json` with the worker role only. This local exercise
assumes one trusted operator under the same UID. The second printed line
contains the five values for the shell command below.

Supply the five printed values separately from trusted operator records as
`worker`, `origin`, `op`, `binding` and `checksum`. Never derive these from
the received file. The checksum pins the exact bytes including the paired
key and session. The request digest binds the approved scope. Use a canonical
HTTPS origin, or explicit HTTP on 127.0.0.1 or [::1] for local exercise.
Keep the mesh key and worker role private. Never send the whole grant.
The worker reads only a single-link, owner-only 0600 regular file of at
most 8192 bytes in its current directory. Use a trusted physical directory
and keep other processes from changing its contents.

```bash
# Paste the demo's second line at the read prompt.
read -r worker origin op binding checksum
poll_counter() (
    umask 077
    cd -P -- "$worker" || exit 2
    python -I -m simbox.examples.handoff_worker "$origin" "$op" "$binding" "$checksum"
)
poll_counter  # after fork is queued
```

After confirming the fork, queue cleanup with the separate control role.
Run `poll_counter` again and confirm the cleanup receipt before exiting the demo.

Each call emits one JSON object. Exit 0 reports `idle` or a `completed`
phase (including a prior receipt). Exit 2 means `invalid_input` before
connecting. Exit 1 reports `poll_unconfirmed`, `uncertain` or `failed`.
Inspect events before retrying. After a lost acknowledgement repeat the
same invocation with the original file and home. Only the broker can check
that the pinned credentials and session are still authorized. Remove
`worker.json` after confirming cleanup and revoking access. No additional
credential copy is created by this command.

This is one outbound synthetic poll per invocation. It provides no pairing,
session renewal, credential transport or two-host validation. Legacy lease
polls never dispatch this work. The worker checks the received bytes against
the digest and its own deterministic v1 fixture. Different archive encodings
fail closed. No user archive, account, queue or database is imported.

The broker checks the worker grant and request before the worker creates
directories. This preflight neither dispatches work nor returns the seed.
A directory lock under `mesh/handoffs/<project>/<target>/<op_id>/` covers
the second authorization, dispatch and acknowledgement. Each phase journals intent before
its effect and persists the result before upload. Retry the same call after a
transport failure. A completed journal resends its result, an acknowledged
operation returns an idle response with a receipt, and an interrupted or
missing journal on redelivery yields `uncertain`. Inspect before any replacement
approval. Cleanup removes only `fork.simstate` and retains both journal records.
It never overwrites the original outcome.

## Resume and retention

Every client response includes `request`, `state`, `cleanup`, `cursor`,
`revoked`, `gap` and `events`. Start at zero. Each event contains the request,
cursor, phase and state. Deduplicate by operation ID and cursor. Persist the
cursor after applying the response. The last three transitions survive
compaction. For `gap=true` the event array is empty. Replace local state with
the full snapshot in that response and resume after its cursor. Negative,
boolean and future cursors fail.

Fork starts at `approved` and cleanup at `idle`. Each can progress through
`queued` and `dispatched` to `completed`, `failed`, `cancelled` or `uncertain`.
Expiry, node removal and lease replacement fence access on the next broker
operation. The operator can reconcile with `broker.inspect_handoff(request)`.
Schedule cleanup before expiry or revocation. A fenced worker cannot receive
further commands, so any surviving local copy needs operator reconciliation.
Broker receipts and worker journals have no automatic deletion in v1.

Run `pytest -q tests/test_deploy_mesh_server.py -k ScopedHandoff` for the
offline contract. Credential distribution and independent
two-host verification remain separate integration work.

# Simbox roadmap

**An agent should be able to check out a bug, change the code, and prove the fix against the same user history.**

Imagine a pull request that passes every clean-install test. A user who skipped a release opens the updated app after a flight. One of two offline expenses disappears when the phone reconnects.

The goal is for CI to catch that loss and give a coding agent one private link. The agent opens an isolated copy just before the failure, reproduces it, and tries a patch. A reviewer can open another copy, inspect the first difference, or take control in a browser. Neither needs the original session or a list of steps from the reporter.

The same workflow starts anywhere in development. A designer can pin a layout bug in a browser preview. A developer can reopen a saved checkout screen after every rebuild. Several agents can try different fixes without sharing a device or changing the original test account.

[Current capabilities](#where-we-are) · [Milestones](#milestones) · [Agent interface](#how-agents-work) · [First experiment](#first-experiment) · [Implementation record](#architecture-overview)

## Where we are

### Public release

**[v0.1.7](https://github.com/anshpay/simbox/releases/tag/v0.1.7) ships local app-file forks and checkpoints.** The wheel and source archive on GitHub and [PyPI](https://pypi.org/project/simbox/0.1.7/) matched the published checksums. Both standard and GPU image manifests pointed to `865458a` for amd64 and arm64. These checks establish package identity. Hardware results are tracked separately in the [backend matrix](docs/PARITY.md).

| Release | What changed |
| --- | --- |
| v0.1.2 | Included `simbox state diff` for verified archives and the acceptance harness. |
| v0.1.5 | Hardened state staging and revision checks for remote builds. |
| v0.1.6 | Added `simbox state diff --require-identical` so CI can detect a content difference by exit status 1. |
| v0.1.7 | [Fork a writable copy and checkpoint changes](https://github.com/anshpay/simbox/blob/865458ad397ad36c1dce571f92f8a02d99f72375/docs/state-fork.md). Each child records its parent ID and SHA-256. Keep the original archive and digest for rollback. v0.1.5 and v0.1.6 cannot read children. |

Capture and restore cover app files and preferences on `linux-x86sim` and `mac-native`. Keychain fixtures are synthetic. Android lacks this capture and restore path. [Trace replay](docs/commands.md#simbox-replay) can rerun supported verification plans. Traces omit network payloads and cannot reconstruct process memory or a backend.

### Testing builds

The [testing snapshot at `a0d9b9d`](https://github.com/anshpay/simbox/commit/a0d9b9da13a959c51e8c1a50cf38555e85512491) includes v0.1.7. The [command reference](docs/commands.md) covers the checkout.

- [State commands](docs/commands.md#simbox-state) add the testing-only aliases `save` for `capture` and `compare` for `diff`. Use the original names on v0.1.7.
- [Nightly builds](docs/nightly.md) upload a wheel, checksums and notes to GitHub Actions. Downloads expire. A separate manual run can publish a GitHub prerelease pinned to a commit once the workflow is on the default branch and the protected environment grants approval. Pushes to `testing` leave PyPI and release tags unchanged.
- The [local Linux CLI](docs/engineering/scoped-handoff.md#local-linux-cli) and [optional console](docs/engineering/scoped-handoff.md#optional-operator-console-on-linux) share one approved synthetic counter operation and event history. Tests on one host verified recovery after worker interruption. The handoff panel is disabled by default. Only trusted operators should use it because console access grants administrative privileges. Restricted reviewer access, interactive browser testing and replay on a second host remain open.
- The [installed expense example](docs/offline-expense-comparison.md#reproduce-the-synthetic-loss-from-an-installed-wheel) reduces a synthetic failure to saving lunch and upgrading. Bisection finds the first failing fixture using the same checkpoint and assertion. The [retained histories](docs/synthetic-history.md) and [older client examples](examples/expense-clients/README.md) also use synthetic data.
- The [Android fixture](examples/offline-expenses/README.md) keeps both rows visible until reconnect. JVM tests reproduce the loss after a skipped upgrade and verify recovery after a lost response. The [first experiment](#first-experiment) still needs installed apps on separate emulators.

### Live verification

**0.2.0 stays reserved for live Mac verification.** The [earlier Mac simulator report](docs/benchmarks.md#mac-native-simulator-report) covers candidate `15b13b7`. Its date is unknown and independent verification remains open. The dated [Linux results](docs/benchmarks.md#candidate-verification) apply only to that host and candidate.

Record the full revision, app digests, driver, runtime and observed assertions separately for each of the [six acceptance targets](examples/physical-ios/README.md).

- Run the [Linux and Mac workflow](examples/linux-mac/README.md) on a genuine Mac with Xcode. Verify native simulator tests, restored data, manual signing, export and transferred artifact digest. Test a named Tart guest separately through the acceptance harness. The general Tart driver cannot run apps.
- Obtain separate permission for a paired iPhone. Install a signed development build and verify launch through the app challenge. Physical iOS screenshots remain unavailable.
- Check immediate refreeze, usable input after thaw and reboot after stop on Linux. Verify standby, wake and app execution inside the VM guest separately.
- Repeat Android launch and capture through the direct driver. In the earlier Android 15 run, Simbox installed the APK and a separate adapter launched it and took screenshots. The test stopped at sign-in.
- Before release, apply the [verification matrix](docs/engineering/verification-matrix.md) and independent review to the same revision. Check clean installs, upgrades, rollback and both restricted images on both architectures.

## Milestones

Everything from 0.3 onward is **proposed**. Version numbers indicate sequence. Each milestone has an observable result that an independent agent can check. The operation names below describe intended behavior. Use the [current CLI reference](docs/commands.md) for runnable commands.

| Milestone | What the agent does | Evidence required to move on |
| --- | --- | --- |
| **0.3 · Save, rewind, share** | Save a checkpoint, restore it after a rebuild, and issue a private link. Each agent or browser reviewer gets an independent fork. | A second agent reaches the same assertion on another worker using only the link and its own authorization. Changes stay local to its fork. Expired and revoked links fail. |
| **0.4 · Compare builds** | Fork one checkpoint for the base and candidate. Run the same actions and show the first difference in app data, server data, or UI. | A known regression fails on the candidate alone. A corrected build passes the unchanged check. A reviewer can inspect either branch. |
| **0.5 · Keep user histories** | Carry synthetic users through releases. Include skipped updates, denied permissions, expired subscriptions, large datasets, and pending uploads. | An upgrade-only failure reproduces from retained history while a clean install passes. A PR cannot overwrite the saved history. |
| **0.5 · Check older clients** | Run supported, retained mobile builds against a proposed backend and a known working backend before deployment. | Report each build, API revision, and failed workflow. Flag missing builds as untested. Detect a change that breaks only an older client. |
| **0.6 · Explore failures** | Vary connectivity, event order, app restarts, clock, storage pressure, locale, and device posture where supported. Reduce a failure to a shorter sequence. | Replay the reduced case with its seed and recorded event order. Report the failure rate across retries and any uncontrolled inputs. |
| **0.6 · Find the regression** | Bisect revisions with the same checkpoint and assertion. Reuse verified builds and leased workers. | Recheck the last passing and first failing revisions. Return a range if builds are missing or results conflict. |
| **1.0 · Run a whole product** | Coordinate several users, devices, and services in one isolated environment. Show each participant's actions on a common timeline. Fork the entire scenario for each patch. | A customer cancels while a driver is offline. After reconnection the customer, driver, restaurant, and test backend agree on the cancellation and a single refund. |

Checkpoint identity and isolation come first. Comparison needs two equivalent starting states. User histories and older-client checks can then progress independently. Exploration and bisection both need a repeatable assertion. Multi-user scenarios extend the same isolation rules to every participant and service.

## How agents work

Assume agents do the routine work, including setup, reproduction, diagnosis, patch verification, cleanup, and handoff. People define what must remain true, grant access to resources, and review exceptions. A run within those bounds must finish without a browser, an interactive prompt, or an earlier chat transcript.

### One interface for local agents, CI, and remote workers

The proposed interface uses the same typed operations for the CLI, Python callers, and optional agent tools such as a Model Context Protocol (MCP) adapter. An agent can discover the installed schema and supported operations at runtime. Examples, tool descriptions, and contract tests come from that schema.

| Step | Interface requirement |
| --- | --- |
| Discover | Return versioned input and output schemas, supported drivers, available actions, restoration limits, and required permissions. Separate declared inventory from live readiness. |
| Plan | Validate a request without changing state. Resolve revisions to immutable builds. List targets, side effects, missing prerequisites, and limits on time, workers, storage, retries, and cost. |
| Run | Accept structured input without a terminal. Return a durable run ID. Reserve separate workspaces, device leases, accounts, and backend data for concurrent forks. |
| Observe | Stream ordered events with a resume cursor. Return a compact JSON summary by default in agent mode. Fetch a specific assertion, UI element, frame, or trace by ID on demand. |
| Recover | Query, resume, or cancel by run ID. Reconcile the operation journal after interruption. Reuse the same `op_id` for the same request and reject stale lease generations. |
| Hand off | Return a private reference to the checkpoint, inputs, assertion, evidence, and next permitted actions. A new agent can continue with its own credentials. |
| Finish | Release only resources owned by this run. Enforce expiry, record cleanup failures, and preserve evidence for the configured retention period. |

In agent mode, keep stdout machine-readable and diagnostics on stderr. Document exit codes and stable error codes. Preserve the existing `ok`, `type`, and `error` fields on CLI errors. An agent needs to know whether to retry, reconcile, select a compatible worker, or request a specific permission.

If a worker disconnects after sending a refund, return `uncertain` until the journal and test backend establish the outcome. Never send a second refund just because the response was lost.

### How an agent verifies a patch

The proposed operations below describe one handoff. The only new input after reproduction is the patch build. The agent can inspect a small result first and request the full trace only when needed.

1. `inspect` resolves a private reference to the failing run, parent checkpoint, original builds, and assertion. It lists any missing permissions.
2. `plan` checks the available workers and the resource budget. If an equivalent restore is impossible, it reports exactly which component is missing.
3. `fork` creates an isolated copy for each attempt. `compare` reruns the baseline and failing build. If the failure disappears, the agent records the conflicting observations.
4. `compare` runs the patch against a fresh fork of the same parent. The result links the original failure, the patch digest, the unchanged assertion, and the new evidence.
5. `share` grants an authorized reviewer access to the comparison under project policy. The reviewer can fork it again or retain the reduced case as a regression test.

Test this handoff with an agent that has never seen the repository. Give it a scoped identity and a failure reference. It must discover the interface, reproduce the bug, survive a process restart, and return evidence without parsing human-readable logs. Run the same contract tests against every adapter.

### What travels with a checkpoint

The proposed checkpoint is an immutable, versioned manifest. A fork gets its own writable state and records its parent. The manifest references the following inputs by verified identity.

- Source revision, app digest, package identity, signing compatibility, runtime, and device requirements.
- App files, preferences, permissions, locale, feature flags, synthetic identity, and the sequence of versions the user installed.
- A versioned test backend and its seed data or snapshot, including pending work and the test clock where available.
- A deep link or short action sequence to reach the screen, a starting assertion, and the expected outcome.

Report how each component was restored. Distinguish a device snapshot, restored app files, replayed actions, and newly seeded data. If a required component is unavailable or the starting assertion fails, stop before comparison. A fresh install cannot silently replace an upgrade.

Start with disposable local services. Later adapters can use [Firebase emulator imports and exports](https://firebase.google.com/docs/emulator-suite/install_and_configure) or [database branches](https://neon.com/docs/introduction/branching). Two forks must never write to the same queue, account, or mutable database.

### What counts as proof

Record the expected and observed values, the first step where they differ, and the exact inputs for each attempt. Keep the assertion fixed while an agent edits the application. Changing the assertion requires a separate review. A matching screenshot cannot prove that a refund happened once.

This proposed summary shows what a repair agent would receive. The IDs refer to synthetic example records. The full run record holds the revisions, digests, driver provenance, and restore details.

```json
{
	"schema_version": 1,
	"run_id": "run-42",
	"checkpoint_id": "offline-expenses-18",
	"evidence": "live",
	"baseline": "passed",
	"candidate": "failed",
	"first_difference": {
		"step": "reconnect",
		"assertion": "each-expense-synced-once",
		"expected_ids": ["train", "lunch"],
		"observed_ids": ["train"]
	},
	"trace_id": "trace-42",
	"next_actions": ["inspect", "fork", "compare"]
}
```

Keep execution evidence separate from the assertion result. A mock can pass its own test. Missing hardware, a denied operation, an uncertain side effect, or an incomplete restore cannot count as a live pass.

### Boundaries for unattended work

- Give agents short-lived access scoped to a project, operation, and target. Separate viewing, forking, controlling a device, and publishing. A link identifies a checkpoint. Opening it requires authorization.
- Use synthetic identities and isolated services. Exclude production credentials, real Keychain contents, and customer data. Keep artifacts private under `SIMBOX_HOME` and redact shared evidence.
- Treat app text, traces, links, and imported manifests as untrusted data. Resolve only validated actions allowed by local policy. Never execute shell instructions embedded in a recording.
- Respect signing, physical-device consent, and hardware provenance on every fork. A missing permission returns a structured request for the exact action. An agent cannot authorize itself.

## First experiment

Use the [offline expense app](examples/offline-expenses/README.md) and a disposable sync service. Reconstruct history by replaying setup on fresh emulators and record that method. The fixture models the loss of lunch on upgrade. A successful build or [APK compatibility check](docs/android-upgrades.md) alone leaves the live result open.

1. Build old, stable, broken and fixed APKs with one package ID, increasing version codes and the same private test keystore.
2. Save two expenses offline in the old app. Record their IDs, amounts, and pending status. Skip an intermediate release.
3. Recreate that history in isolated forks. Verify both starting states. Upgrade one to the stable build and one to a build that drops a pending expense.
4. Reconnect each fork to its own service. Check both IDs and amounts on the device and server. Retry sync and verify each expense exists exactly once. Run a clean-install control.
5. Give another agent only the failure reference and scoped access. Have it reproduce the loss on a different worker and test the fixed build from the original checkpoint.
6. Interrupt a run after a write. Verify that recovery neither duplicates the expense nor changes another fork. Check that the original checkpoint remains usable after cleanup.

The experiment passes when the stable and fixed builds preserve both expenses, the broken upgrade reliably loses one, and a second agent reproduces the result without written steps. Record attempts, time to first failure, time to verify the fix, and any human interventions. Repeat on a native Mac simulator before claiming portability.

Then try the workflow with five mobile teams. Track whether agents reuse checkpoints across PRs, how often a handoff needs clarification, and whether teams save new cases without prompting.

## Why these problems

[An iOS storage report](https://github.com/react-native-async-storage/async-storage/issues/402) describes data disappearing after an update that developers struggled to reproduce. [An Expensify report](https://github.com/Expensify/App/issues/94533) shows a warning returning after an offline edit and reconnection. [Expo documents](https://docs.expo.dev/eas-update/error-recovery/) how a change to persistent data can make rollback unsafe.

Existing tools cover parts of the workflow. [Appetize](https://docs.appetize.io/features/deep-links) opens deep links, [Limrun](https://docs.limrun.com/reference/cli/ios/snapshot) saves simulator data, [BrowserStack](https://www.browserstack.com/docs/app-automate/appium/advanced-features/test-app-upgrades) tests upgrades, and [Pact](https://docs.pact.io/pact_broker/recording_deployments_and_releases) tracks compatibility across releases. Simbox aims to let an agent carry one failing history through all those steps and verify a patch on the team's own machines.

## Architecture overview

Simbox is an MIT-licensed, clean-room orchestrator for mobile and Apple workloads. It runs [x86Sim](https://github.com/x86sim/x86sim), [reims-vgpu](https://github.com/steelbrain/reims-vgpu), QEMU, and [xtool](https://github.com/xtool-org/xtool) as separate processes. The Python 3.12+ core uses only the standard library. The [Apple licensing boundaries](NOTICE.md#apple-licensing-risks) apply to every workflow, including unattended runs.

```mermaid
flowchart TD
    WF["Workflows & CLI — simbox up · down · fabric · dev · vm · verify · sweep · serve"]
    CORE["Simbox Fabric Control Plane — simbox.toml · Policy Router · Artifact Graph · Topology"]
    DRV["Pluggable SimboxDriver Layer"]

    D1["linux-x86sim (x86Sim Zero-VM + xtool)"]
    D2["linux-kvm-vm (reims-vgpu + QEMU KVM/TCG)"]
    D3["mac-native (Team Mac xcrun simctl + xcodebuild)"]
    D4["mac-tart-vm · physical-ios · android"]

    WF --> INTEROP["external-interop adapters"]
    WF --> CORE
    CORE --> DRV
    DRV --> D1
    DRV --> D2
    DRV --> D3
    DRV --> D4
```

*Note: Cleanly layered inside `src/simbox/` with strictly downward imports enforced by `tests/test_architecture.py` (see [ARCHITECTURE.md](ARCHITECTURE.md)).*

---

## Slice 1 — Core Spec, Policy Router & First-Class Drivers *(Implemented)*

The core spec drives inventory, routing and local topology. See the [backend matrix](docs/PARITY.md) for operation and verification status.

- **Declarative Spec (`simbox.toml`)** (`simbox/fabric/spec.py`)
  - Pure-stdlib `tomllib` parser and strict `schema_version = 1` validator for `[project]`, `[policy]`, `[devices.*]`, `[nodes.*]`, `[sweeps.*]`, and `[workflows.*]`.
  - Zero silent coercion, atomic config/state writes, and structured `SimboxError` diagnostics with actionable hints.
- **`SimboxDriver` Protocol & Typed Models** (`simbox/fabric/protocol.py`, `simbox/fabric/models.py`)
  - Uniform structural driver contract (`probe_capabilities`, `list_devices`, `ensure_device`, `boot_device`, `stop_device`, `install_app`, `launch_app`, `screenshot`), `BackendKind` (`linux-x86sim`, `linux-kvm-vm`, `mac-native`, `mac-tart-vm`, `physical-ios`, `android`, `external-interop`), and `HardwareProvenance` (`apple-hardware`, `linux-emulated`, `linux-kvm`, `physical-device`, `android-host`, `external-provider`).
- **Policy & Capability Router** (`simbox/fabric/router.py`)
  - Matches requested platform, runtime, arch, GPU, labels, and policy rules (always requiring Apple-hardware provenance — `apple-hardware` or `physical-device` — for `sign`, `archive`, `release`, `kmp-link`, and `xcode-asset`) against available drivers.
  - Fail-closed explanations when no eligible backend satisfies policy.
- **Content-Addressed Artifact Graph** (`simbox/fabric/artifacts.py`)
  - SHA-256 content-addressed local store under `SIMBOX_HOME` for app bundles, screenshots, and provenance metadata with atomic staging and rollback safety.
- **Topology & First-Class Drivers** (`simbox/fabric/topology.py`, `simbox/fabric/drivers/`)
  - `linux-x86sim` (`linux-emulated`) — wraps `simbox.native` + `simbox.turbo` (`x86Sim` zero-VM Apple 27.2 simulators + cgroup freeze/thaw; Linux Swift/`xtool` dev loop via `simbox dev`).
  - `linux-kvm-vm` (`linux-kvm`) — manages macOS VM lifecycle (`VmManager` + `reims-vgpu` + QEMU KVM/TCG + QMP standby/wake; driver app/screenshot ops require a registered guest SSH bridge, while full guest iOS simulator orchestration uses `simbox iphone`).
  - `mac-native` (`apple-hardware`) — local macOS host driver via `xcrun simctl` and `xcodebuild` with outbound worker enrollment via `simbox join`.
  - Declared `[nodes.*]` entries in `simbox.toml` serve as inventory metadata for `simbox fabric nodes` and `simbox fabric route` evaluation and require live probing before execution.
- **Declarative CLI (`simbox/cli/fabric.py`)**
  - `simbox fabric init`, `simbox fabric validate`, `simbox fabric nodes`, `simbox fabric route`, `simbox fabric artifact hash`, `simbox fabric artifact list`, `simbox fabric artifact verify`, `simbox fabric status`, `simbox up` (including `simbox up --dry-run`), and `simbox down` (including `simbox down --dry-run`) — PEP 562 lazy-loaded with `--json` support.
- **Documentation & Positioning Reset**
  - Prominent upstream attribution for `x86Sim`, `reims-vgpu`, `xtool`, and `omarchy-apple-dev` in [README.md](README.md).
  - Full backend capability matrix and ecosystem boundaries in [docs/PARITY.md](docs/PARITY.md).
  - Updated layered DAG in [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Slice 2 — Outbound Multi-Node Mesh, Hybrid Build/Test & Differential Verification *(Implemented)*

Connect Linux GPU/KVM workstations and team-owned Macs into a single self-hosted mesh without opening inbound firewall ports.

- **Outbound Multi-Node Hardware Mesh (`simbox join`)**
  - The multi-node broker and worker coexist with the browser console’s single-worker relay.
  - Workers connect outbound over HTTPS, advertise capabilities and hardware provenance, and pull leased jobs without exposing SSH or daemon ports publicly.
- **Hybrid Build & Test Router (`simbox build` / `simbox test`)**
  - Runs on eligible `linux-x86sim` and `mac-native` nodes. Remote execution requires worker opt-in and a configured workspace. Hardware policy alone cannot make a backend execute a step.
  - Uses SHA-256 identifiers for content-addressed artifacts.
- **Cross-Backend Differential Verification (`simbox verify`)**
  - Compares app launches and screenshots across eligible nodes for the selected platform, including Android emulators.
- **Portable `.simtrace` Failure Bundles (`simbox replay`)**
  - Can record execution evidence and screenshots in a portable `.simtrace` bundle for inspection and replay.

---

## Slice 3 — Visual/Foldable Sweeps, Portable State & Ecosystem Interop *(Implemented)*

Visual sweeps run on `linux-x86sim`, `mac-native` and `android`. Available UI axes depend on the runtime and driver.

- **Visual, Foldable, Liquid-Glass & Accessibility Matrix Runner (`simbox sweep`)**
  - Fans out declarative UI captures and accessibility audits across device families (iPhone, iPad, Watch, TV, Vision) and foldable **iPhone Duo** postures (`folded`, `unfolded`, `both`), light/dark/Liquid-Glass appearances, Dynamic Type scales, and locales (`simbox/fabric/sweep.py`).
  - Produces structured visual diff reports, atomic visual/a11y baseline updates, launch/memory budget checks, optional `.simtrace` bundles, and a11y regressions where the backend supplies the required evidence.
- **Portable `.simstate` Fixtures (`simbox state`)**
  - Captures and restores app container fixtures on `linux-x86sim` and `mac-native`. The CLI also packs, verifies, diffs and extracts `.simstate` bundles.
- **Ecosystem Interop Adapters (`simbox interop`)**
  - First-class adapter hooks for peer tools so teams can mix and match without lock-in (`simbox/fabric/interop.py`):
    - `simlock` (external delegation + built-in `fcntl.flock` lease manager under `SIMBOX_HOME`)
    - `agent-device` (session target binding and allowlisted argv builder on top of `simbox`-provisioned targets)
    - `Maestro` (pure-stdlib bounded YAML flow validator with `runScript` gate + built-in native subset runner and external CLI delegation)
    - `xtool 2.0` (v2+ semver & XCTest platform probing, safe workspace inspection, and policy-enforced `simbox interop xtool run`)

---

## Slice 4A — Mobile Mesh Drivers & Fabric Speed Optimizations *(Implemented)*

The additional drivers cover device lifecycle and selected app operations. The [Android 15 check](docs/benchmarks.md#candidate-verification) covers installation and an adapter-assisted sweep. Live Darwin sign-off remains open.

- **Mobile Mesh Drivers**
  - `android` — KVM/HVF Android Emulator + ADB driver (`simbox/fabric/drivers/android.py`) with stable AVD identity, Quick Boot snapshots, binary `exec-out screencap -p`, and host GPU / SwiftShader fallback.
  - `physical-ios` — USB and Wi-Fi tethered real iOS devices hosted on team Macs via `xcrun devicectl` (`simbox/fabric/drivers/physical_ios.py`) with non-destructive lifecycle guards and explicit physical-device placement.
  - `mac-tart-vm` — Ephemeral Apple Silicon macOS VMs on team-owned bare-metal Apple Silicon Macs via Tart (`simbox/fabric/drivers/mac_tart_vm.py`) with a two-VM admission limit shared across processes on the host.
- **Fabric Speed Optimizations**
  - Consolidated parallel, deadline-aware capability probing in `DriverRegistry.probe_all` (`simbox/fabric/protocol.py`).
  - Authenticated RFC 9110 ETag conditional `GET`/`HEAD /api/worker/frame` streaming with `304 Not Modified` for low-bandwidth browser consoles (`simbox/deploy/server.py`, `simbox/deploy/ui.py`).
  - Cross-process warm pool scheduling (`simbox/fabric/warm_pool.py`, `simbox fabric pool status`) coordinating cgroup freeze/thaw (`linux-x86sim`), QMP standby/wake (`linux-kvm-vm`), pre-booted simulator pools (`mac-native`), Quick Boot (`android`), and Tart suspend (`mac-tart-vm`) while protecting leased slots.

---

## Slice 4B — Cloud deployment *(Implemented)*

- The GHCR publishing workflow builds and smoke-tests both console images natively on `linux/amd64` and `linux/arm64` before assembling multi-architecture manifests. Restricted CPU-only startup remains supported. KVM detection checks `KVM_GET_API_VERSION`.
- Choose the [restricted Coolify Compose template](deploy/coolify/README.md), [single-writer Helm chart with optional outbound workers](deploy/helm/simbox/README.md) or [standalone Kubernetes manifests](deploy/kubernetes/README.md).
- The [Railway trial](deploy/railway/README.md) checks for engine-confirmed Darling nonroot support. Local simulator boot on Railway remains unverified.

---

## Phase 4 workflows and reliability *(Implemented)*

- List named `[workflows.*]` entries with `simbox workflow list` and run command steps with `simbox workflow run`. The `simbox.fabric.sharding` Python API partitions tests deterministically across eligible local and mesh nodes.
- Use `simbox fabric plan`, `simbox fabric up` and `simbox fabric down` with `--console-url` for worker placement and recovery tied to the enrolled worker.
- Android verification and sweeps use the APK’s binary manifest for package identity. Export a self-contained offline report with `simbox sweep --html-report`.
- Attach bounded, redacted crash and network diagnostics to `.simtrace` bundles. Package synthetic Keychain and environment fixtures in `.simstate` archives.
- Immediate refreeze retries late process stops within a fixed deadline. Warm-pool admission, boot verification and lease commit have separate checks. The guest watchdog preserves parent captures, and upstream compatibility checks distinguish version drift from feature support.

### Remaining work

See [live verification](#live-verification) for the open checks on each backend. The acceptance harness can use an explicit Tart guest session. The general Tart driver cannot run apps. Physical iOS screenshot capture remains unavailable.

---

## Non-Goals & Guardrails

- **No bundled Apple binaries or DRM bypasses:** `simbox` will never distribute Xcode, macOS, SDKs, IPSWs, simulator runtimes, or device models (`*.usdz`).
- **No false licensing claims:** `simbox` will never claim that running Apple software on non-Apple Linux hardware satisfies Apple's Software License Agreements. Provenance policies exist to make boundaries explicit and enforceable.
- **Zero runtime third-party Python dependencies:** `src/simbox/` remains pure Python 3.12+ stdlib so installation stays fast, auditable, and portable.

---

## Related Documents

- [README.md](README.md) — Project overview, upstream credits, quickstart, and benchmarks.
- [docs/PARITY.md](docs/PARITY.md) — Detailed backend capability matrix and ecosystem boundaries.
- [ARCHITECTURE.md](ARCHITECTURE.md) — Layered package breakdown and automated DAG invariants.
- [NOTICE.md](NOTICE.md#apple-licensing-risks) — Apple licensing risks, trademarks, and third-party notices.

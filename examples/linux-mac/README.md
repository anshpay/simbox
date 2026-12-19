# Build once on a Mac and compare on Linux

[The project spec](simbox.toml) selects an Apple-only build, an iPhone 18 Pro and iOS 27.2.
[The runner](run.py) requests an arm64 Simulator app from a paired Mac at a specific Git commit.
It checks the returned SHA-256 artifact in the Linux content store, installs it on both simulators,
launches the app and compares screenshots against the Mac. It then repeats verification from
the trace without rebuilding. A difference on either pass fails the run.

## Try the transport and comparison locally

From the Simbox checkout with Python 3.12+ and uv, run

```bash
uv run --extra dev pytest -q tests/test_linux_mac_example.py
```

This uses a real loopback console, worker, Git checkout, subprocess and separate content stores.
A fixture replaces Xcode and two test drivers supply screenshots. The test checks rejection of a
wrong revision, one build, all four install digests, matching pixels and a deliberate visual
regression. It requires no Apple downloads. Live Mac validation is pending.

## Run on your machines

Review [Apple licensing risks](../../NOTICE.md#apple-licensing-risks) first. Only use runtimes
and hosts you are authorized to use. The standard Apple terms restrict use on non-Apple hardware.

1. Install the same Simbox revision on both machines. Run the commands below from the Simbox
   checkout using uv. Set up a [self-hosted console](../../deploy/README.md) reachable over
   HTTPS. Set `SIMBOX_CONSOLE_URL` on both hosts. Supply `SIMBOX_AUTH_TOKEN` privately on Linux.
2. Prepare a dedicated clean Git checkout on an Apple Silicon Mac with Xcode and the matching
   simulator runtime. The included [Demo project](Demo.xcodeproj) has a shared `Demo` scheme
   that produces `Demo.app` with a stable launch screen. Ignore `.simbox/` in Git.
   For a different app, set `-project` to its checkout-relative Xcode project path and
   `-scheme` to its shared scheme in [simbox.toml](simbox.toml). Update `PRODUCT` in
   [run.py](run.py) to the matching simulator `.app` path. Use a fresh checkout to avoid
   stale build products.
3. Prepare a ready x86sim runtime on x86_64 Linux. Reserve the simulator name `compare` on both
   hosts. The workflow can create devices, install the app and stop devices it started. Use
   dedicated test devices, as app data and screenshots may persist.

On Linux, issue a short-lived code and transfer it privately to the Mac as `SIMBOX_JOIN_CODE`.

```bash
uv run simbox mesh code --node-id team-mac
```

On the Mac, set `DEMO_REPO` to the absolute Simbox checkout root containing `.git`. Keep this worker running.
Only opt in on a trusted console and checkout. Build scripts run with the worker user's privileges.

```bash
git -C "$DEMO_REPO" rev-parse HEAD
uv run simbox join "$SIMBOX_CONSOLE_URL" --backend mac-native --node-id team-mac --allow-remote-exec --exec-root "$DEMO_REPO"
```

On Linux, set `DEMO_REV` to the full commit printed on the Mac. Choose a new results directory.
Keep the JSON, content store and traces private.

```bash
uv run python examples/linux-mac/run.py "$DEMO_REV" results > report.json
uv run simbox replay results/compare.simtrace
```

The report includes the source revision, artifact ID, both comparisons and per-node errors.
Inspect the trace offline even after a mismatch. A failed re-run can produce a second trace.
To repeat later, retain the original Linux content store, pair the same nodes and run

```bash
uv run simbox replay results/compare.simtrace --re-run --spec examples/linux-mac/simbox.toml --console "$SIMBOX_CONSOLE_URL"
```

Replay repeats the launch and pixel comparison. It does not restore app data, clocks or network
responses. Pin those inputs in the app when comparing dynamic screens. The optional light/dark
sweep in the spec is separate and needs a driver that supports appearance changes.

To keep Apple tooling and test products on the Mac, follow the
[controller-only setup](../../docs/building-apps.md#run-private-ios-qa-from-a-linux-controller)
with [mac-only.toml](mac-only.toml). The comparison runner above requires a Linux simulator.

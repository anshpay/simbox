# Verify an offline expense upgrade on one disposable iPhone simulator

**Native verification is pending.** Vibhuti contributed one prior native run.
It did not establish expense restoration or retry behavior. This example needs
a rehearsal on team hardware before a handoff. Duration and peak disk use have
not been measured.

## Check readiness

Use a dedicated clean Simbox checkout on an authorized bare-metal Apple Silicon
Mac with Python 3.12+, Simbox installed from that checkout, Xcode with
`xcresulttool get test-results summary`, and an available iOS 27.2 runtime
supporting iPhone 18 Pro. Use the default CoreSimulator device directory.
The runner requires at least 15 GiB free as a starting guard. Allow extra
space for Xcode caches. Use a private directory outside the checkout.

```sh
export SIMBOX_HOME="$HOME/.local/share/simbox"
python3 examples/apple-expenses/runner.py --offline --runtime 27.2
```

This queries the host, Git, developer tools and installed inventory. It creates
no simulator or receipt. A zero exit means ready for an attempt. A mismatched
runtime, including 27.3, blocks execution. No software is downloaded.
When the requested runtime is unavailable, the bounded diagnostic lists only
available iOS version and build values. It never prints simulator identifiers,
profiles or raw tool output.

## Approve one run

Compare the checkout against the independently reviewed full Git SHA. Set
`APPROVED_SHA` to that value. Run the following only with the Mac owner's
consent to build locally, create and boot one simulator, install and launch
test apps, capture its screen, change appearance, reboot, run XCTest, read
and replace synthetic app files, open temporary loopback services, remove
the simulator and retain a private receipt.

```sh
python3 examples/apple-expenses/runner.py --runtime 27.2 --revision "$APPROVED_SHA" --consent
```

Press Ctrl-C once to stop and allow cleanup. If cleanup is unconfirmed, inspect
the newly created `Expenses-<random suffix>` simulator in Xcode before removing
anything. Never delete an uncertain target or repeat an uncertain operation.
Xcode can retain caches. Temporary builds, screenshots and test bundles use a
private working directory removed on normal exit. Forced termination may leave
that directory and the simulator behind.

## Interpret the result

The separate [SimboxProbe](../physical-ios/README.md) encodes the checkout
revision. Both light and dark frames must decode to that revision. The runner
reboots and checks the [Expenses scheme](Expenses.xcodeproj) XCTest result.
The same checkout produces four builds with one bundle ID. Swift compilation
conditions select SEED (build 1), STABLE (3), BROKEN (4) and FIXED (5).
There are no separate Git revisions for the variants.

The seed saves coffee (4.50) and lunch (12.00) as pending. The runner captures
`Documents/expenses.json`, verifies a change to an empty list and uninstalls.
After each new build it reinstalls the seed, restores those exact bytes,
checks them through a fresh launch, then installs the upgrade in place.
This restores one app file. It does not restore a device snapshot, Keychain,
preferences or a backend.

Stable and fixed must retain both pending records. Broken must lose only lunch.
Each branch sends its surviving expenses to a fresh in-memory service on
127.0.0.1, clears pending flags after acknowledgement and resends the same
payload. The runner checks the persisted records, fresh launch response,
request counts and unique server records after each sync.

Exit 0 with `live_claim=true` means the native experiment matched all those
expectations, including reproduction of the broken retention result. Exit 1
means unavailable or failed. Exit 2 indicates invalid arguments. After
readiness and approval, private mode-0600 JSON receipts under
`$SIMBOX_HOME/apple-expenses-receipts` record the checkout, build and frame
hashes, synthetic observations, test counts, stage, failure stage and cleanup.
Stdout is a concise allowlisted summary and excludes device IDs, profiles and
raw observations. Keep the receipt private. Share only the reviewed stdout summary.
If an assertion fails, look for the stage and the mismatched field, such as
`amount` or `pending`. A failed receipt write invalidates the run. An unavailable
host might return these fields among its diagnostics.

```json
{"ok":false,"live_claim":false,"stage":"preflight","error":"missing tools"}
```

No verdict covers Linux–Mac comparison, signing, transfer, Tart, physical
devices, other device families or the six-backend acceptance matrix.

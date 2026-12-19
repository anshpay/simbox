# Offline expenses Android fixture

This fixture is a small, fully offline APK used for Android artifact and retry tests. It keeps the package name `org.simbox.offlineexpenses` across the `old`, `stable`, `broken`, and `fixed` variants. Clean installs seed two expenses. Only the direct upgrade from `old` to `broken` intentionally drops pending lunch on reconnect. Launching or restarting before reconnect preserves both rows. Successful sync retains local history. The variants are intentionally simple so tests can compare package identity and signing compatibility without Apple downloads or a device.

Build one or all variants with the local Android SDK.

```sh
ANDROID_HOME="$ANDROID_HOME" ./build.sh fixed
for v in old stable broken fixed; do ./build.sh "$v"; done
```

APKs and the private test keystore are stored below `SIMBOX_HOME/offline-expenses` and are never written to the repository. The keystore is generated once and reused, which makes signatures compatible across variants while keeping credentials out of git.

## Build the test-only Android handoff profile

Use a private build home, JDK 17, Android SDK 35 and Build Tools 35.0.0.
From this directory, build all four variants together.

```bash
(
  set -euo pipefail
  umask 077
  unset SIMBOX_EXPENSES_SUFFIX
  tools="${ANDROID_HOME:?}/build-tools/35.0.0"
  for v in old stable broken fixed; do
    apk=$(./build.sh "$v" --handoff-debug)
    "$tools/aapt2" dump badging "$apk"
    "$tools/apksigner" verify --print-certs "$apk"
    sha256sum "$apk"
  done
)
```

The profile uses its own APKs and signing key under
`$SIMBOX_HOME/offline-expenses-handoff-debug` (default home
`~/.local/share/simbox`). Keep that directory private. Rebuilding a variant
replaces its profile APK. Verify one common signer digest, the fixed package
`org.simbox.offlineexpenses.cw1219`, and exactly INTERNET then CAMERA for
the `simbox.examples.expenses.handoff` codec. Pin each APK digest separately.

Use only on a separately authorized disposable emulator with synthetic data.
Debugging enables app-private access via `run-as`. The existing retained
installer uses `install -r`, so these APKs omit Android’s `testOnly` flag.
Never distribute them or install over an unrelated app. The fixture never
requests camera access at runtime. Do not auto-grant permissions. Check the
installed package and user independently and require an observed CAMERA
denial before capture and again after restore and launch. Stop on a grant,
missing declaration or inconclusive observation. The checkpoint records
that observation and cannot set permissions. Building performs no install,
state transfer or device verification.

## Build an isolated upgrade set across workspaces

Each fresh home generates a different signer, even for two builds of `fixed`. On one Linux host, run the following Bash block from the repository root with Android SDK 35, Build Tools 35.0.0 and JDK 17. It copies the fixture into four independent source directories and shares one private build home. You can substitute four trusted checkouts that support the suffix option. Give each run its own home because output filenames depend only on the variant.

```bash
(
  set -euo pipefail
  umask 077
  root=$(mktemp -d)
  trap 'rm -rf -- "$root"' EXIT
  export SIMBOX_HOME="$root/home"
  suffix=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
  export SIMBOX_EXPENSES_SUFFIX="p$suffix"
  tools="${ANDROID_HOME:?}/build-tools/35.0.0"
  signer=
  for v in old stable broken fixed; do
    cp -R examples/offline-expenses "$root/$v"
    apk=$("$root/$v/build.sh" "$v")
    cert=$("$tools/apksigner" verify --print-certs "$apk" | grep 'certificate SHA-256 digest:')
    signer=${signer:-$cert}
    [[ "$cert" == "$signer" ]]
    badging=$("$tools/aapt2" dump badging "$apk")
    grep -F "package: name='org.simbox.offlineexpenses.$SIMBOX_EXPENSES_SUFFIX'" <<<"$badging"
    grep -F "launchable-activity: name='org.simbox.offlineexpenses.Expenses'" <<<"$badging"
    unzip -p "$apk" assets/fixture.txt | grep -Fx "variant=$v"
  done
  printf '%s\n' "$signer"
)
```

The block verifies APKs without installing them and deletes the temporary keys and outputs on exit. To retain APKs, copy only the four APK files before the block exits. Keep the signing directory private. Leave `SIMBOX_EXPENSES_SUFFIX` unset for the original package. A nonempty suffix must start with a lowercase ASCII letter and contain at most 32 lowercase letters, digits or underscores.

## Check reconnect behavior on the JVM

From the repository root with JDK 17 on PATH, run
`python -m pytest -v tests/test_android_expense_state.py`. The in-memory test injects failed
sends and writes. The integration test starts a fresh JVM for each action,
saves the Activity's four state fields in a test file and sends requests
through the APK's v2 client to a disposable loopback service. It checks the
local rows and service history before and after restarting the service.
Only old → broken loses lunch on reconnect. Old → stable, old → fixed and
a clean broken install keep both rows.

One old → fixed run drops the HTTP 201 response after the service saves
coffee. After restart, coffee gets HTTP 200 on retry and lunch gets HTTP 201.
The next reconnect sends no POST. These tests do not install APKs or exercise
Android SharedPreferences, Activity lifecycle, UI or network policy.

The screen lists ID, description, amount, currency and sync state. Expect
`e-coffee` (4.50 EUR) and `e-lunch` (12.00 EUR) to start pending. Each
acknowledgement changes one row to `acked`. A retry skips acknowledged rows.
After a storage failure the screen shows the last committed rows. A server
may already have accepted the pending ID, so retry with the same service.

## Sync service

Run one disposable sync service in a separate shell. It binds to loopback, prints its selected port, and accepts JSON `POST /expenses`. Retrying an identical payload succeeds without adding a duplicate (HTTP 200). Reusing an ID with a different payload returns HTTP 409. `GET /expenses` returns the canonical list. Use a unique instance for each run when multiple runs share a host.

```sh
python3 service.py --port 0
```

The service prints the selected port. The APK connects to 127.0.0.1 on port 8765. Use ADB to map that device port to the selected host port.

```sh
adb reverse tcp:8765 tcp:<actual-port>
# Keep the service running on its printed port.
```

Use a unique `--instance` for each run. When `--data-dir` is omitted, state is rooted under `$SIMBOX_HOME/offline-expenses` and each default invocation receives a private run directory. Stop the one service after the run and remove its instance directory during teardown.

Only a missing `expenses.json` starts a new history. If the file is unreadable or invalid, the service refuses to start. If it changes unexpectedly during a run, updates are rejected. Stop the service, restore a valid copy or correct its permissions, then restart with the same instance. Never share one instance between writers.

## Replay retained sync clients on Linux

From the repository root, use Python 3.12+ and JDK 17. No Android SDK is
needed for replay. These are source builds of the sync method. They do not
exercise an installed app, Android storage, UI or networking policy.

```sh
python examples/offline-expenses/replay.py --candidate broken  # exits 1
python examples/offline-expenses/replay.py --candidate fixed   # exits 0
```

Version v1 extracts the POST method from Expenses.java at 8d0c714, making
it static and passing the loopback port as an argument. Version v2 adds
HTTP 204 support and is compiled into every APK variant by build.sh.
These versions are independent of the APK seed variants. The runner checks
each source against its pinned SHA-256 and compiles those bytes once in a
private temporary directory under SIMBOX_HOME.

Each build creates coffee and retries the same ID against fresh instances
of the fixture service. The stable and fixed handlers return 201 then 200.
The broken proposal returns 201 then 204. Only v1 rejects that retry.
Replay checks the actual response codes and one persisted coffee after
each POST. Each JSON row identifies the source build, API and workflow.

Pass `--builds DIR` with only `DIR/v2/ExpenseClient.java` to see all four
v1 rows marked untested. A failed or missing build yields exit 1. A digest
mismatch or infrastructure error yields exit 2.

The APK variants carry explicit release metadata while retaining the same
package, launcher activity, and signing identity. Old, stable, broken, and
fixed use version codes 100, 200, 300, and 400, with version names 1.0.0,
1.1.0, 1.2.0, and 1.3.0. The gaps make a skipped upgrade observable, such as
installing old and upgrading directly to broken.

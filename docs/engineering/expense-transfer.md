# Transfer one reconstructed coffee checkpoint

Install the same reviewed candidate wheel containing this module on both
Linux hosts. The public stable release lacks this example. Use compatible
Python and compression runtimes. The installed example uses the current physical
directory as its dedicated home. Work under trusted parents, with one trusted
UID, no concurrent writers and no symlink components. Use 0700 directories
and single-link 0600 regular input files. Keep originals and their hashes
private. See [the exact input contract](expense-checkpoint.md) for the
normalization and observation limits.

This Bash rehearsal runs two processes in separate homes on one machine.
For two machines, prepare each home locally and replace the copy step with
your approved private file transport. Send only the archive. Stage the whole
file privately before use. Provide B with the approved digest separately from
trusted operator records. Never calculate approval from the received file.
Both operators must provision their own reviewed inventory and exact version
including the nightly suffix. Write that independently approved version
and one LF to each home's `version` file before use.

Only this disposable exercise takes the version from installed metadata
and invents inventory and observations. Set `SIMBOX_HOME` to an existing
absolute, physical 0700 directory you own. The subshell removes its unique
temporary directory on exit. Expect two refusals, first for the deliberately
wrong version and then for a repeated fork.

```bash
(
set -eu
umask 077
[[ ${SIMBOX_HOME:?Set SIMBOX_HOME} == /* ]] || exit 2
[[ $(stat -c '%u:%a' -- "$SIMBOX_HOME") == "$EUID:700" ]] || exit 2
root=$(mktemp -d -- "$SIMBOX_HOME/expense-transfer.XXXXXXXX") || exit 2
readonly root
trap 'rm -rf -- "${root:?}"' EXIT
mkdir "$root/a" "$root/b"
EXPENSE_ROOT="$root" python -I - <<'PY'
import json
import os
from importlib.metadata import version
from pathlib import Path

root = Path(os.environ["EXPENSE_ROOT"])
a = root / "a"
inventory = dict(
    package="org.simbox.offlineexpenses.cw1219",
    declared_permissions=["android.permission.INTERNET", "android.permission.CAMERA"],
    apk_sha256="a" * 64,
    signer_sha256="b" * 64,
    source_revision="c" * 40,
    sdk=35,
    abi="x86_64",
    image_sha256="d" * 64,
    service_revision="e" * 40,
)
for home in (a, root / "b"):
    (home / "version").write_text(version("simbox") + "\n")
    (home / "inventory.json").write_text(json.dumps(inventory))
(a / "observed.json").write_text(json.dumps(inventory))
(a / "expenses.xml").write_text("""<map>
<boolean name="initialized" value="true" />
<string name="last_variant">old</string>
<boolean name="drop_on_reconnect" value="false" />
<string name="rows">e-coffee|coffee|4.50|EUR|pending
e-lunch|lunch|12.00|EUR|pending</string>
<string name="write_id">01234567-89ab-4cde-8123-456789abcdef</string>
</map>""")
(a / "expenses.json").write_text(
    '[{"amount":4.5,"currency":"EUR","description":"coffee","id":"e-coffee"}]'
)
(a / "permission.json").write_text('{"android.permission.CAMERA": false}')
PY

# A. Review the producer result before authorizing B.
transfer() (cd -P -- "$1" && python -I -m simbox.examples.expenses.transfer "$2")
approved=$(transfer "$root/a" produce)

# Local stand-in for private transport and separate operator approval.
# The two files are created exclusively in an otherwise idle directory.
(set -C
 cat "$root/a/coffee.simstate" > "$root/b/.incoming"
 ln -T -- "$root/b/.incoming" "$root/b/coffee.simstate"
 unlink "$root/b/.incoming"
 printf '%s\n' "$approved" > "$root/b/approved.sha256")

# B. An incorrect independent pin must fail before reservation.
mv "$root/b/version" "$root/b/approved.version"
printf 'unapproved\n' > "$root/b/version"
if transfer "$root/b" fork; then exit 1; else [[ $? == 1 ]]; fi
[[ ! -e "$root/b/consumed" ]]
mv "$root/b/approved.version" "$root/b/version"

# B. Success prints the same SHA-256 after independent reconstruction.
transfer "$root/b" fork
child="$root/b/consumed/state-forks/coffee"
printf 'local edit\n' > "$child/files/Documents/expenses.xml"
cmp "$root/a/coffee.simstate" "$root/b/coffee.simstate"
if transfer "$root/b" fork; then exit 1; else [[ $? == 1 ]]; fi
grep -qx 'local edit' "$child/files/Documents/expenses.xml"
)
```

Exit 2 means incorrect usage. On exit 1 or a lost response, stop writers
and inspect A's coffee.simstate and B's consumed directory. Check the
inventory, version, digest, modes, disk space and filesystem support for
atomic no-replace rename. Correct rejected inputs only before reservation.
An existing consumed directory records a spent attempt even if the child is
missing. Reconcile partial results and any leftover .expenses-* staging
privately. Never clear the reservation to retry. Use a newly approved
empty home for a replacement.

For retained homes, wait for all readers to finish. Remove the child and
transport copies after review, leaving consumed in place. The temporary
verified parent disappears on normal context exit.

One-use protection applies within the retained destination home. Copying
the inputs to another home permits another fork. The operator supplies
transport, authorization and provenance. This example provides no remote
authentication, mesh protocol extension, revocation or device restore.

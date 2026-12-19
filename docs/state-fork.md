# Fork and checkpoint app files

Use Simbox 0.1.7 on Linux to try a change in one writable copy and keep a
second copy for comparison. This example works offline without a device.

**Before you checkpoint, keep the original archive and its trusted SHA-256.**
Simbox 0.1.5 and 0.1.6 cannot read child archives because they reject the
`parent_state_id` and `parent_sha256` fields. Upgrade every reader that needs
the child to 0.1.7 first. For rollback, retain an original that your previous
version can verify.

Run this in Bash. The subshell uses a fresh private directory and prints its
location so you can inspect the results afterwards.

```bash
(
  set -eu
  work=$(mktemp -d)
  cd "$work"
  echo "Working directory: $PWD"
  export SIMBOX_HOME="$PWD/home"
  mkdir -p seed/Documents
  echo original > seed/Documents/value
  simbox state pack parent.simstate --name seed --bundle-id com.example.demo --files-dir seed
  sha256sum parent.simstate > parent.sha256
  digest=$(cut -d' ' -f1 parent.sha256)
  for name in a b; do
    simbox state fork parent.simstate --name "$name" --parent-sha256 "$digest"
  done
  forks="$SIMBOX_HOME/state-forks"
  echo changed > "$forks/a/files/Documents/value"
  simbox state checkpoint a changed.simstate --parent parent.simstate --parent-sha256 "$digest"
  simbox state verify changed.simstate
  simbox state diff parent.simstate changed.simstate
  simbox state extract changed.simstate restored
  cmp restored/files/Documents/value "$forks/a/files/Documents/value"
  cmp seed/Documents/value "$forks/b/files/Documents/value"
  sha256sum -c parent.sha256
)
```

The diff reports one modified file. Both comparisons should succeed silently
and the checksum should report `parent.simstate: OK`. Use
[diff with --require-identical](state-diff.md) to fail CI on content changes.
Lineage alone does not count as a content change.

## Working with existing archives

Obtain the expected digest from a trusted source. Each fork records its
workspace, extraction method and immediate parent ID and digest in `fork.json`.
Pause edits before checkpointing. Edit only supported app files under `files/`.
Simbox rejects changes to metadata, unsupported files and edits to preferences
that restore would overwrite with parent defaults. The child inherits defaults,
permissions, synthetic fixtures and the parent's redaction setting. Keep
unredacted archives and workspaces private.

Choose a new destination in an existing directory outside `state-forks`.
Simbox publishes the child read-only and never replaces an existing path.
If interrupted, verify any published archive before using it. If none exists,
retry from the preserved workspace. To start over, fork the original under
a fresh name. Neither command changes a live device.

## Roll back

Keep children separately for use with 0.1.7. Reinstall your previous Simbox
version, return to the printed directory, and run `sha256sum -c parent.sha256`
and `simbox state verify parent.simstate` before extracting the original into
a fresh directory with `simbox state extract parent.simstate rollback`.

## Check recovery after a rebuild

Use a disposable target with the same app installed on a ready, supported
backend. Restore writes app data. Set `device` to the target name and use
the bundle ID and platform from the checkpoint.

First run `simbox state inspect changed.simstate --json` and check
`fixture.permissions`. Neither Linux x86sim nor macOS capture reads the
device’s TCC permissions. Repeat each declared `--permission SERVICE=ACTION`
when recapturing, or strict comparison will report the missing declarations
even if every file matches. Omit the flag if the checkpoint declares none.

For example, for an iOS checkpoint with only `photos=grant`, recapture to a
fresh path and compare the result.

```bash
simbox state restore changed.simstate "$device"
simbox state capture "$device" com.example.demo restored.simstate --permission photos=grant
simbox state diff changed.simstate restored.simstate --require-identical
```

A match verifies the recorded permission declarations. It cannot confirm
that the device granted access. The offline example checks archive recovery only.

On `linux-x86sim`, Simbox cannot apply TCC permissions. Use
`--strict-permissions` to reject a checkpoint that declares them before
restore changes any app files.

On `mac-native`, restore writes app files before applying permissions. If a
permission update fails, the restored files remain in place even with
`--strict-permissions`. Check the restore result before continuing.

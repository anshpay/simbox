# Getting started

## Run an offline workflow

From the root of your Simbox checkout, install the CLI with [uv](https://docs.astral.sh/uv/getting-started/installation/).
Use Python 3.12 or newer.

```bash
uv tool install .
mkdir simbox-demo
cd simbox-demo
simbox fabric init
simbox fabric validate
simbox workflow list
simbox workflow run verify-pr --json
```

Look for `"ok": true` and the planned case count in `sweep_cases`. The generated project has
48 cases, or 8 if you initialize with `--no-duo`. This preflight checks references and expands
the matrix locally. It never boots devices, executes project commands or downloads Apple tools.

For a real comparison, follow [Build once on a Mac and compare on Linux](../examples/linux-mac/README.md).
You can also run that example with fixture devices on a single development machine. For Android,
check [driver capabilities](PARITY.md) before selecting APK verification or a visual sweep.

## Fork a local app fixture

Run this in an empty directory. Each fork extracts its own writable files.
No simulator or VM needs to be running.

```bash
export SIMBOX_HOME="$PWD/home"
mkdir -p seed/Documents
echo original > seed/Documents/value
simbox state pack parent.simstate --name seed --bundle-id com.example.demo --files-dir seed
sha256sum parent.simstate > parent.sha256
digest=$(cut -d' ' -f1 parent.sha256)
for name in a b; do
  simbox state fork parent.simstate --name "$name" --parent-sha256 "$digest" --json
done
echo changed > "$SIMBOX_HOME/state-forks/a/files/Documents/value"
cmp seed/Documents/value "$SIMBOX_HOME/state-forks/b/files/Documents/value"
sha256sum -c parent.sha256
```

A silent `cmp` and `parent.simstate: OK` confirm that B and the parent
are unchanged. For an archive from someone else, obtain the expected SHA-256
from a trusted source. Simbox checks the archive digest and verifies the
fixture contents before publishing. If two writers choose the same name,
only one succeeds. Existing workspaces are preserved.

The JSON result and each workspace’s `fork.json` record the parent state ID,
archive digest, workspace path and restore method. The metadata describes
the initial extraction. Editing files does not update it or affect a live device.

### Checkpoint a fork

Pause edits while taking a checkpoint. Use the original parent and its trusted
digest from the fork step. Choose a new path in an existing directory outside
`state-forks`.

```bash
simbox state checkpoint a changed.simstate --parent parent.simstate --parent-sha256 "$digest"
simbox state verify changed.simstate
simbox state diff parent.simstate changed.simstate
```

Simbox checks the fork record and manifest against the verified parent. Only
app files under the usual pack directories come from the workspace. Defaults,
permissions, synthetic fixtures and the redaction setting come from the parent.
An unredacted parent produces an unredacted checkpoint. The new archive has
its own ID and records the immediate parent's ID and SHA-256. It is published
read-only and never replaces an existing path. Keep the original archive for rollback.
**Simbox v0.1.5 and v0.1.6 reject child archives** because neither recognizes
`parent_sha256` and `parent_state_id`. The nightly reader accepts archives from both releases.

Edit only supported app files under `files/`. Checkpoint rejects changes to
metadata, files the packer would omit, and changes to an app preferences plist
when restore would regenerate it from parent defaults.

On a ready state-capable node, `state save` is an alias for `state capture`.
Use a fresh output path for each capture. After rebuilding the target, restore
the checkpoint and capture again to check the result.

```bash
simbox state restore changed.simstate "$device"
simbox state save "$device" com.example.demo restored.simstate
simbox state compare changed.simstate restored.simstate --require-identical
```

`compare` is an alias for `diff`. With `--require-identical --json`, a mismatch
returns exit 1 and `StateMismatch`. Check the error type since invalid archives
also return exit 1. Linux x86sim cannot observe or apply TCC permissions.
Use `--strict-permissions` on restore to reject unsupported declarations before
writing files on Linux. Declaring a permission on capture records intent only.

## Optional Linux simulator setup

The steps below set up an iPhone on a Linux desktop. Budget time for two large downloads,
Xcode and the iOS runtime.

> **Read this first.** Apple's terms limit Xcode, its SDKs, and its simulators to Apple computers
> running macOS, even for local testing. Breaking them can put your app and your team's developer
> membership at risk. See [Apple licensing risks](../NOTICE.md#apple-licensing-risks).

### 1. Check what you need

- A 64-bit Intel or AMD computer running Linux. ARM64 Linux can't run the simulators, but it can
  run [macOS VMs](macos-vms.md).
- About 40 GB of free disk space for iOS. Apple Watch and Apple TV need about 13 GB each.
- At least 3 GB of free memory for each running simulator.
- A GPU with Vulkan drivers is strongly recommended. Without one, the CPU does the drawing.

If your shell then says `simbox: command not found`, run `uv tool update-shell` (or
`pipx ensurepath`) and open a new terminal.

### 2. Download Xcode

Apple's simulators need a few files that only come inside Xcode. simbox doesn't include them, so
you supply your own copy.

1. Open <https://developer.apple.com/download/all/> and sign in. A free Apple ID works.
2. Download **Xcode 27** as a `.xip` file. You don't need to open or unpack it.

simbox looks for `Xcode*.xip` in your `Downloads` folder and in the current folder. If yours is
somewhere else, pass its location with `--xcode`.

### 3. Set up

See what is missing first, if you like. This changes nothing:

```bash
simbox setup --dry-run
```

Then run it for real:

```bash
simbox setup
```

It shows the plan and asks before starting. It then:

1. checks that your machine can run simulators,
2. installs the simulator engine, [x86sim](https://github.com/x86sim/x86sim), and verifies its checksum,
3. extracts the Apple files from your Xcode download,
4. downloads Apple's iOS runtime,
5. creates a simulator named `iphone`.

If something stops it halfway, fix the problem and run `simbox setup` again. Finished steps are
skipped.

### 4. Start it

```bash
simbox start
simbox open
```

`simbox start` waits until the home screen is ready. The first start of a new runtime can take a few
minutes; later ones are much faster.

When you are finished:

```bash
simbox stop
```

## Where to go next

- Add an iPad, Apple Watch, or Apple TV: [Simulators](simulators.md)
- Build and run your own app: [Building apps](building-apps.md)
- Something went wrong: [Troubleshooting](troubleshooting.md)

Turn on tab completion for your shell:

```bash
mkdir -p ~/.local/share/bash-completion/completions
simbox completion bash > ~/.local/share/bash-completion/completions/simbox
```

For zsh or fish, replace `bash` with `zsh` or `fish` and save the output in that shell's completion
folder.

To edit one copy while preserving the original, [fork and checkpoint app files](state-fork.md).

To fail a CI job when saved app data changes, [compare state fixtures](state-diff.md).

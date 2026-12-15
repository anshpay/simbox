# Getting started

This guide takes you from nothing to an iPhone running on your Linux desktop. Most of the time is
spent on two large downloads: Xcode, and Apple's iOS runtime (about 8 GB).

> **Read this first.** Apple's terms limit Xcode, its SDKs, and its simulators to Apple computers
> running macOS, even for local testing. Breaking them can put your app and your team's developer
> membership at risk. See [Apple licensing risks](../NOTICE.md#apple-licensing-risks).

## 1. Check what you need

- A 64-bit Intel or AMD computer running Linux. ARM64 Linux can't run the simulators, but it can
  run [macOS VMs](macos-vms.md).
- About 40 GB of free disk space for iOS. Apple Watch and Apple TV need about 13 GB each.
- At least 3 GB of free memory for each running simulator.
- A GPU with Vulkan drivers is strongly recommended. Without one, the CPU does the drawing.

simbox doesn't need a Mac, root access, or a paid Apple developer account.

## 2. Install simbox

```bash
uv tool install simbox
```

If you use pipx, run `pipx install simbox` instead. To update later, run `uv tool upgrade simbox`
or `pipx upgrade simbox`.

If your shell then says `simbox: command not found`, run `uv tool update-shell` (or
`pipx ensurepath`) and open a new terminal.

## 3. Download Xcode

Apple's simulators need a few files that only come inside Xcode. simbox doesn't include them, so
you supply your own copy.

1. Open <https://developer.apple.com/download/all/> and sign in. A free Apple ID works.
2. Download **Xcode 27** as a `.xip` file. You don't need to open or unpack it.

simbox looks for `Xcode*.xip` in your `Downloads` folder and in the current folder. If yours is
somewhere else, pass its location with `--xcode`.

## 4. Set up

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

## 5. Start it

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
simbox completion bash > ~/.local/share/bash-completion/completions/simbox
```

For zsh or fish, replace `bash` with `zsh` or `fish` and save the output in that shell's completion
folder.

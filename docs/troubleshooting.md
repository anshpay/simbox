# Troubleshooting

Start here. It shows what is missing and the command to run next:

```bash
simbox status
```

For more detail, use `simbox native status` for simulators or `simbox doctor` for macOS VMs. Add
`--verbose` before any command to see what it is doing: `simbox --verbose start`.

## Installing

### `simbox: command not found`

Run `uv tool update-shell` (or `pipx ensurepath`), then open a new terminal.

### `No matching distribution found` or a Python version error

simbox needs Python 3.12 or newer. `uv tool install simbox` downloads one for you.

### `pip install simbox` says the environment is externally managed

Your Linux distribution protects its own Python. Use `uv tool install simbox` or
`pipx install simbox`.

## Setting up simulators

### Setup is waiting for "Apple simulator parts"

simbox needs your copy of Xcode. Download `Xcode.xip` as described in
[Getting started](getting-started.md#3-download-xcode), then:

```bash
simbox setup --xcode /path/to/Xcode.xip
```

### Not enough disk space

A runtime needs several times its download size while it unpacks. Remove one you don't use:

```bash
simbox native runtime list all
simbox native runtime delete 24S118 --all --yes
```

Runtimes live in `~/.local/share/x86sim`. To keep them on another disk, set `XDG_DATA_HOME` to a
folder on that disk. This variable also affects other programs.

### Setup stopped halfway

Run `simbox setup` again. It continues from the first unfinished step.

## Running simulators

### `Several simulators match`

Name the one you want, such as `simbox start ipad`, or set a [default](configuration.md).

### The simulator is slow

Check which GPU it uses:

```bash
simbox native gpus
```

If only a CPU renderer such as `llvmpipe` or `lavapipe` is listed, install your GPU's Vulkan driver. If the wrong GPU
is used, pick another:

```bash
simbox native gpus --device iphone --set nvidia
```

If `simbox native status` warns that the AOT image is out of date, rebuild it. This takes a while
but makes apps start faster:

```bash
simbox native aot update
```

### It won't start because memory is low

Stop other simulators with `simbox stop --all`, or close some programs.

## macOS VMs

### `simbox doctor` says FAILED, but I only want simulators

`doctor` also checks what macOS VMs need, such as Linux 7.2. If the last line says only macOS VMs
are affected, your simulators are fine. Use `simbox status` instead.

### `/dev/kvm` is missing or not accessible

Turn on virtualization (VT-x or SVM) in your BIOS settings. Then give your user access and log out and
back in:

```bash
sudo usermod -aG kvm "$USER"
```

### SSH to the VM fails

Check each step of [Turn on SSH](macos-vms.md#turn-on-ssh). simbox uses SSH keys only, so a
VM that asks for a password won't work.

## Report a bug

Open an [issue](https://github.com/anshpay/simbox/issues) with the command you ran, its output, and
the output of `simbox status` and `simbox doctor`. Remove personal paths first. Report security
problems privately; see [SECURITY.md](../SECURITY.md).

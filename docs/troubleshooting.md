# Troubleshooting

Start with one command — it checks what is missing and tells you the exact next step:

```bash
simbox status
```

Need more detail? Run `simbox native status` for simulators, `simbox doctor` for macOS VMs, or put `--verbose` before any Python command (for example, `simbox --verbose start`; native Rust commands do not accept `--verbose`).

## Installing & MCP

### `simbox: command not found`

Run `uv tool update-shell` (or `pipx ensurepath`) and open a new terminal.

### `simbox mcp` or `simbox snap` says unknown command

The native Rust commands are shipped in the `0.4.1` platform wheel for **Linux x86-64 with glibc 2.39+ (`manylinux_2_39_x86_64`, e.g., Ubuntu 24.04+) and macOS (Apple Silicon / Intel)**.

- If you are on a supported host but previously installed from a local checkout (`uv tool install .`) or the universal wheel, reinstall from PyPI:

  ```bash
  uv tool install --reinstall simbox==0.4.1
  ```

- If you are on **Linux ARM64, musl, or an older glibc distro** (such as Ubuntu 22.04 or Debian 12 — check `ldd --version`), PyPI supplies the Python-only universal wheel and reinstalling will not add the native commands. Clone the repo and build the separate `simbox-v2` executable from source with Cargo (`git clone https://github.com/anshpay/simbox.git && cd simbox && cargo install --path crates/simbox-cli --locked --bin simbox-v2`), then run `simbox-v2 help` and register `simbox-v2 mcp` (because `simbox` still runs the Python CLI) — or use the offline Python workflow commands (`simbox fabric init` / `simbox workflow run verify-pr`).

On platform wheels, run `simbox help` to confirm native commands are active (on source builds, run `simbox-v2 help`).

### `No matching distribution found` or a Python version error

Simbox needs Python 3.12 or newer:

```bash
uv tool install --python 3.12 simbox==0.4.1
```

(Or `uv tool install --python 3.12 .` from a local checkout.)

### `pip install simbox` says the environment is externally managed

Your Linux distro protects its system Python. Use `uv tool install simbox==0.4.1` or `pipx install simbox==0.4.1` instead.

### MCP `clock_advance` returns `stale clock value`

`clock_advance` requires `expected_ms` to match the proxy's current logical clock and returns only `stale clock value` (without the current epoch) when it does not match. Because `fault_events` logs HTTP and fault events rather than clock advances, it cannot reliably recover the current clock either.

Keep clock updates serialized on one caller that tracks the latest `epoch_ms` returned by `fault_arm` or a successful `clock_advance`. If the clock state is lost and discarding the active recording is acceptable, call `fault_stop` and start a fresh proxy session with `fault_arm`.

### `simbox snap` fails or captures inconsistent SQLite state

Pause background writers and close same-process SQLite handles before running `simbox snap`, and keep `SIMBOX_HOME` outside the directory you are snapshotting.

## Setting up simulators

### Setup is waiting for "Apple simulator parts"

Download `Xcode.xip` as shown in [Getting started](getting-started.md#2-download-xcode-if-needed), then point setup at it:

```bash
simbox setup --xcode /path/to/Xcode.xip
```

### Not enough disk space

Runtimes need several times their download size while unpacking. List installed runtimes and remove unused ones (always check `--dry-run` first, replacing `RUNTIME_ID` with an ID from the list):

```bash
simbox native runtime list all
simbox native runtime delete RUNTIME_ID --all --dry-run
simbox native runtime delete RUNTIME_ID --all --yes
```

Runtimes live in `~/.local/share/x86sim`. To move them to another drive, set `XDG_DATA_HOME` to a folder on that drive (note that other XDG apps also read it).

### Setup stopped halfway

Just run `simbox setup` again — it automatically picks up from the first unfinished step.

## Running simulators

### `Several simulators match`

Name the simulator you want (for example `simbox start ipad`), or set a default in [Configuration](configuration.md).

### The simulator is slow

Check which GPU it is using:

```bash
simbox native gpus
```

If only a CPU renderer (`llvmpipe` or `lavapipe`) appears, install your GPU's Vulkan driver. If the wrong GPU is active, switch it:

```bash
simbox native gpus --device iphone --set nvidia
```

If `simbox native status` warns that the AOT cache is out of date, rebuild it so apps launch faster:

```bash
simbox native aot update
```

### Won't start because memory is low

Stop running simulators with `simbox stop --all` or close memory-heavy apps.

## macOS VMs

### `simbox doctor` shows `FAIL`, but I only want simulators

`simbox doctor` also checks macOS VM prerequisites (such as Linux kernel 7.2 and KVM). For simulators alone, run `simbox status` instead.

### `/dev/kvm` is missing or permission denied

Enable virtualization (`VT-x` or `SVM`) in your BIOS, add your user to the `kvm` group, and log out and back in:

```bash
sudo usermod -aG kvm "$USER"
```

### SSH to the VM fails

Double-check each step in [Turn on SSH](macos-vms.md#turn-on-ssh). Simbox uses SSH keys only — password login is not supported.

## Report a bug

Open an [issue](https://github.com/anshpay/simbox/issues) with the command you ran, its output, and the output of `simbox status` and `simbox doctor` (remove personal paths or tokens first). Report security vulnerabilities privately via [SECURITY.md](../SECURITY.md).

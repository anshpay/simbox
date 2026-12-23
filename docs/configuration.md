# Configuration

Simbox works out of the box with zero configuration. Use this page when you want to set defaults, move storage to another disk, or understand exit codes.

## Config file

Create `~/.config/simbox/config.toml` (all keys are optional):

```toml
[defaults]
device = "iphone"       # default simulator when you don't name one
gpu = "auto"            # auto, cpu, nvidia, amd, or intel
timeout = 600           # default timeout in seconds
vm_name = "mymac"       # default macOS VM name
profile = "macos26-x64" # default VM profile for doctor and vm create
ssh_user = "yourname"   # fallback SSH username for macOS VMs

[upstream]
x86sim_tag = "v0.18.0"  # only to pin: replaces any other engine, even a newer one (see below)
reims_tag = "2026-12-07.abc5591"  # VM engine version to install
```

When the same setting is given in more than one place, higher priority wins:

1. Command-line flags
2. Environment variables
3. `config.toml`
4. Built-in defaults

## Environment variables

| Variable | What it controls |
| --- | --- |
| `SIMBOX_DEVICE` | Default simulator (`device`) |
| `SIMBOX_GPU` | GPU selector (`gpu`) |
| `SIMBOX_TIMEOUT` | Command timeout in seconds (`timeout`) |
| `SIMBOX_VM_NAME` | Default macOS VM (`vm_name`) |
| `SIMBOX_PROFILE` | Default VM profile (`profile`) |
| `SIMBOX_SSH_USER` | Default VM SSH username (`ssh_user`) |
| `SIMBOX_X86SIM_TAG` | Pinned simulator engine tag (`x86sim_tag`) |
| `SIMBOX_REIMS_TAG` | Pinned VM engine tag (`reims_tag`) |
| `SIMBOX_CONFIG` | Path to a custom `config.toml` |
| `SIMBOX_HOME` | Store Simbox's data, snapshots, and engines in another folder |
| `SIMBOX_X86SIM_BIN` | Path to your own `x86sim` binary |
| `SIMBOX_STRUCTURED_EXIT_CODES` | Set to `1` for detailed Python CLI exit codes |
| `NO_COLOR` | Disable colored output |

Both the Python CLI and the native Rust verification engine (`simbox mcp`, `snap`, `fork`, `verify --world`) honor `SIMBOX_HOME` and `NO_COLOR`.

## Simulator engine version

Each Simbox release is built for one version of the [x86Sim](https://github.com/x86sim/x86sim) simulator engine and installs that one, even when a newer one is out. This release uses **v0.18.0**. We compared its commands and output formats with what Simbox expects, and have set up and started one iPhone 18 Pro on iOS 27.2 with it on one Linux laptop.

`simbox setup` and `simbox run` check the version you have:

- **Older:** they list the new engine under downloads and replace the old one once you agree. Stop running simulators first.
- **Newer than Simbox needs, or chosen with `SIMBOX_X86SIM_BIN`:** they stop and show how to switch. Nothing is replaced.

To use another version, set `x86sim_tag` or `SIMBOX_X86SIM_TAG`. Setup then installs exactly that one, even over a newer engine. Other commands, such as `simbox start` and `simbox stop`, don't check the version.

## Exit codes

**Python CLI commands** (`setup`, `start`, `fabric`, `vm`, `dev`, etc.):

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Error (or verification mismatch) |
| `2` | Invalid command or flag |
| `3` | Host not ready (only when `SIMBOX_STRUCTURED_EXIT_CODES=1`) |
| `4` | Missing or broken engine (only when `SIMBOX_STRUCTURED_EXIT_CODES=1`) |
| `5` | Simulator or VM error (only when `SIMBOX_STRUCTURED_EXIT_CODES=1`) |
| `130` | Interrupted (`Ctrl+C`) |

**Native verification commands** (`snap`, `fork`, `chaos`, `diff`, `equiv`, `verify --world`, `shrink`, `bisect`):

| Code | Meaning |
| --- | --- |
| `0` | Success / worlds match / invariants passed |
| `1` | Semantic difference, failed invariant, failed `chaos` client or unmet drop count, or uncertain `bisect` boundary |
| `2` | Invalid input or execution error |

## Where files live

| Folder | What's inside |
| --- | --- |
| `~/.local/share/simbox` | Simbox engines, VM records, artifact store, persistent native snapshots/forks (`worlds/`), and temporary verification scratch directories (`verify/`). Move with `SIMBOX_HOME`. |
| `~/.local/share/x86sim` | Simulators and Apple runtimes (largest folder if you use simulators). |
| `~/.cache/x86sim` | AOT translated code cache (safe to delete; rebuilt automatically). |
| `~/.local/share/reims-ctl` | macOS VM disk images (largest folder if you use VMs). |
| `~/.config/simbox` | Your `config.toml` file. |

Python commands honor `XDG_DATA_HOME`, `XDG_CACHE_HOME`, and `XDG_CONFIG_HOME`. The native Rust verification commands (`snap`, `fork`, `diff`, `equiv`, `verify --world`, `shrink`, `bisect`, `mcp`) read `SIMBOX_HOME` (default `~/.local/share/simbox`) and ignore `XDG_DATA_HOME` — set `SIMBOX_HOME` explicitly when relocating data shared by both.

## Uninstall

```bash
uv tool uninstall simbox
```

This removes the CLI while keeping your data folders intact. Delete the folders above too if you want to reclaim disk space (this permanently deletes your simulators, snapshots, and VMs).

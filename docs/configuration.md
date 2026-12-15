# Configuration

simbox works without any configuration. Use this page to set defaults or move files.

## Config file

Create `~/.config/simbox/config.toml`. Every setting is optional:

```toml
[defaults]
device = "iphone"       # simulator to use when you don't name one
gpu = "auto"            # auto, cpu, nvidia, amd, or intel
timeout = 600           # seconds, for commands that have a --timeout option
vm_name = "mymac"       # VM to use when you don't name one
profile = "macos26-x64" # VM profile for doctor and vm create
ssh_user = "yourname"   # user name inside VMs that simbox has no record of

[upstream]
x86sim_tag = "v0.12.9"  # simulator engine version to install
reims_tag = "2026-12-07.abc5591"  # VM engine version to install
```

When a setting appears in several places, the first of these wins:

1. a command-line option
2. an environment variable
3. `config.toml`
4. the built-in default

## Environment variables

| Variable | Purpose |
| --- | --- |
| `SIMBOX_DEVICE` | Same as `device` |
| `SIMBOX_GPU` | Same as `gpu` |
| `SIMBOX_TIMEOUT` | Same as `timeout` |
| `SIMBOX_VM_NAME` | Same as `vm_name` |
| `SIMBOX_PROFILE` | Same as `profile` |
| `SIMBOX_SSH_USER` | Same as `ssh_user` |
| `SIMBOX_X86SIM_TAG` | Same as `x86sim_tag` |
| `SIMBOX_REIMS_TAG` | Same as `reims_tag` |
| `SIMBOX_CONFIG` | Use a different config file |
| `SIMBOX_HOME` | Keep simbox's own files somewhere else |
| `SIMBOX_X86SIM_BIN` | Use your own copy of the simulator engine |
| `SIMBOX_STRUCTURED_EXIT_CODES` | Set to `1` for detailed exit codes |
| `NO_COLOR` | Turn off colored log output |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Error |
| `2` | Wrong command or option |
| `3` | This machine isn't ready. Only with `SIMBOX_STRUCTURED_EXIT_CODES=1` |
| `4` | An engine is missing or broken. Only with `SIMBOX_STRUCTURED_EXIT_CODES=1` |
| `5` | A simulator or VM reported an error. Only with `SIMBOX_STRUCTURED_EXIT_CODES=1` |
| `130` | You pressed Ctrl+C |

## Where files live

| Folder | Contents |
| --- | --- |
| `~/.local/share/simbox` | Engines and VM records. Move it with `SIMBOX_HOME`. |
| `~/.local/share/x86sim` | Simulators and Apple runtimes. The largest folder if you use simulators. |
| `~/.cache/x86sim` | Translated code that makes simulators start faster. Safe to delete; it is rebuilt. |
| `~/.local/share/reims-ctl` | VM disks. The largest folder if you use VMs. |
| `~/.config/simbox` | Your config file. |

These follow the `XDG_DATA_HOME`, `XDG_CACHE_HOME`, and `XDG_CONFIG_HOME` variables if you set them.

## Uninstall

```bash
uv tool uninstall simbox
```

This leaves the folders above in place. Delete them too if you want the disk space back. Doing so
permanently deletes your simulators and VMs.

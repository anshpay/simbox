# macOS virtual machines

Use a macOS VM when you or your AI agent need real Xcode or a full Mac desktop on Linux. If you only need local verification/MCP or an iPhone/iPad simulator, you don't need a VM — see [Getting started](getting-started.md).

> **Read this first.** Apple's license does not allow macOS on non-Apple hardware. You are responsible for complying with it. See [Apple licensing risks](../NOTICE.md#apple-licensing-risks).

## Why macOS VMs work smoothly with agents

- **0% CPU standby & sub-second wake:** Pause a VM with `simbox vm standby` and wake it directly into live SSH (`simbox vm wake mymac --wait-ssh`) in ~316 ms median.
- **Safe rollbacks:** Take clean disk snapshots before risky upgrades or agent experiments (`simbox snapshot take` / `restore`).
- **Scriptable `simctl` over SSH:** Boot, screenshot, and tunnel ports to iOS simulators inside the VM (`simbox iphone`) with `--json` output.

## What you need

- Linux kernel 7.2 or newer
- KVM (`/dev/kvm`) with access for your user
- 80–140 GB of free disk space (depending on profile)
- 16 GB RAM recommended

Check your machine first and fix any `[FAIL]` items:

```bash
simbox doctor --profile macos26-x64
```

## Pick a profile

| Profile | macOS | Best for |
| --- | --- | --- |
| `macos26-x64` | 26 (Tahoe) | Daily driver on Intel & AMD (fast KVM, 60fps Metal; cannot run iOS 27.2 simulator). |
| `macos27-arm64` | 27 (Golden Gate) | Native iOS 27.2 inside macOS (fast on ARM64 Linux; emulated and slower on x86_64). |
| `macos27-x64-hybrid` | 27 (Golden Gate) | Experimental. |

## Create and start a VM

```bash
simbox engine install
simbox vm create mymac --profile macos26-x64 --resolution macbook-pro-14
simbox vm start mymac
```

A window opens so you can install macOS like on a Mac. Run `simbox profiles presets` to see all 13 `--resolution` display presets.

For `macos27-arm64`, use `wait-eacs` once for the first boot instead of `start`:

```bash
simbox vm create mymac --profile macos27-arm64
simbox vm wait-eacs mymac
simbox vm start mymac
```

## Turn on SSH

SSH keys power `simbox iphone`, `--wait-ssh`, and guest tuning (password login is not supported):

1. Inside macOS, open **System Settings → General → Sharing** and enable **Remote Login**.
2. From Linux, copy your SSH key (port `2223` for `macos26-x64`, `2222` for `macos27-arm64`):

   ```bash
   ssh-copy-id -p 2223 yourname@127.0.0.1
   ```

3. Register your macOS username with Simbox:

   ```bash
   simbox vm register mymac --ssh-user yourname
   ```

4. Confirm it connects:

   ```bash
   simbox iphone status mymac
   ```

## Daily commands & snapshots

Standby freezes the VM in memory at 0% CPU and wakes in under a second:

```bash
simbox vm standby mymac
simbox vm wake mymac --wait-ssh
simbox vm stop mymac
simbox vm list
```

Take a snapshot before big changes (shut the VM down first):

```bash
simbox snapshot take mymac clean
simbox snapshot restore mymac clean
```

## Speed it up

```bash
simbox vm optimize mymac            # tune host storage/CPU (stop the VM first for full effect)
simbox vm optimize mymac --guest    # also optimize macOS settings over SSH
```

## Run the iOS Simulator inside the VM

After installing Xcode inside macOS:

```bash
simbox vm bootstrap mymac --boot
simbox iphone list mymac
simbox iphone boot mymac simbox-iphone
simbox iphone screenshot mymac simbox-iphone --out phone.png
```

Forward a Linux dev server (like Metro on port 8081) into the VM:

```bash
simbox iphone tunnel mymac --port-forward 8081
```

## Reuse the VM's Xcode for Linux simulators

Already have Xcode inside your VM? Reuse it for Linux simulators without downloading `Xcode.xip` again:

```bash
simbox engine install --backend x86sim
simbox native setup-xcode --from-vm mymac
simbox setup
```

## Delete a VM

Deletes the VM and its disk (add `--keep-files` to keep the disk image):

```bash
simbox vm delete mymac
```

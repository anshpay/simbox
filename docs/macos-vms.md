# macOS virtual machines

Use a macOS VM when you need real Xcode or a full Mac desktop. If you only want an iPhone or iPad
simulator, you don't need a VM; see [Getting started](getting-started.md).

> **Read this first.** Apple's license does not allow macOS on computers that aren't made by Apple.
> You are responsible for following it. See [Apple licensing risks](../NOTICE.md#apple-licensing-risks).

## Requirements

VMs need more than simulators do:

- Linux 7.2 or newer
- KVM (`/dev/kvm`), and permission to use it
- 80 to 140 GB of free disk space, depending on the profile
- 16 GB of memory recommended

Check your machine and fix anything marked `[FAIL]`:

```bash
simbox doctor --profile macos26-x64
```

## Choose a profile

| Profile | macOS | Best for |
| --- | --- | --- |
| `macos26-x64` | 26 (Tahoe) | Everyday use on Intel and AMD. Fast, but can't run the iOS 27.2 simulator. |
| `macos27-arm64` | 27 (Golden Gate) | iOS 27.2 inside macOS. Slow on Intel and AMD because the CPU is emulated; fast on ARM64 Linux. |
| `macos27-x64-hybrid` | 27 (Golden Gate) | Experimental. |

## Create and start a VM

```bash
simbox engine install
simbox vm create mymac --profile macos26-x64 --resolution macbook-pro-14
simbox vm start mymac
```

A window opens. Install macOS as you would on a Mac. `simbox profiles presets` lists the screen
sizes you can pass to `--resolution`.

For `macos27-arm64`, the first start needs extra steps that simbox runs for you. Use `wait-eacs`
once instead of `start`:

```bash
simbox vm create mymac --profile macos27-arm64
simbox vm wait-eacs mymac
simbox vm start mymac
```

## Turn on SSH

simbox controls the VM over SSH, so `simbox iphone`, `--wait-ssh`, and guest tuning need this:

1. In macOS, open **System Settings → General → Sharing** and turn on **Remote Login**.
2. From Linux, copy your SSH key to the VM. The port is `2223` for `macos26-x64` and
   `2222` for `macos27-arm64`:

   ```bash
   ssh-copy-id -p 2223 yourname@127.0.0.1
   ```

3. Tell simbox your macOS user name:

   ```bash
   simbox vm register mymac --ssh-user yourname
   ```

4. Check that it works:

   ```bash
   simbox iphone status mymac
   ```

Password login is not supported; simbox only uses keys.

## Daily use

Standby pauses the VM: no CPU use, and it wakes in well under a second. It stays in memory.

```bash
simbox vm standby mymac
simbox vm wake mymac --wait-ssh
simbox vm stop mymac
simbox vm list
```

Take a snapshot before risky changes. The VM must be shut down:

```bash
simbox snapshot take mymac clean
simbox snapshot restore mymac clean
```

## Make it faster

```bash
simbox vm optimize mymac            # host side; stop the VM first for the full effect
simbox vm optimize mymac --guest    # also tune macOS itself, over SSH
```

## Use the iOS Simulator inside the VM

Install Xcode in the VM first, then:

```bash
simbox vm bootstrap mymac --boot
simbox iphone list mymac
simbox iphone boot mymac "iPhone 17 Pro"
simbox iphone screenshot mymac "iPhone 17 Pro" --out phone.png
```

To let the VM reach a development server on your Linux machine, such as Metro on port 8081:

```bash
simbox iphone tunnel mymac --port-forward 8081
```

## Reuse the VM's Xcode for simulators

If the VM already has Xcode, you can skip the `Xcode.xip` download for Linux simulators:

```bash
simbox native setup-xcode --from-vm mymac
simbox setup
```

## Delete a VM

This deletes the VM's disk. Add `--keep-files` to keep it.

```bash
simbox vm delete mymac
```

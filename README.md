<div align="center">

# simbox

**Build once, compare mobile apps across Linux and a team Mac, and replay failures.**

[![CI](https://github.com/anshpay/simbox/actions/workflows/ci.yml/badge.svg)](https://github.com/anshpay/simbox/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/simbox?style=flat&color=2952ff)](https://pypi.org/project/simbox/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-18181b?style=flat)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-2952ff?style=flat)](https://github.com/anshpay/simbox/blob/main/LICENSE)

[Install](#install) · [Quickstart](#quickstart) · [Commands](#everyday-commands) · [Documentation](#documentation) · [Projects](#declarative-execution-fabric-simboxtoml--simbox-fabric--simbox-up) · [Demos](#live-demos) · [Cloud](#one-click-cloud-deploy)

</div>

Describe your devices, build commands and routing rules in `simbox.toml`. Simbox runs each step on an eligible machine, verifies the app by SHA-256 and saves screenshots and differences in a portable trace. You can also run Android APK checks, export an offline HTML report or use a single Linux simulator.

The [Linux and Mac example](https://github.com/anshpay/simbox/blob/main/examples/linux-mac/README.md) builds an iOS Simulator app on a paired Mac, compares the same artifact on Linux and replays the comparison without rebuilding. Its loopback test uses fixture devices and a stand-in for Xcode. Live Mac validation is pending.

Simbox handles scheduling, device lifecycle and evidence. [x86sim](https://github.com/x86sim/x86sim) runs Apple simulators on x86_64 Linux. [reims-vgpu](https://github.com/steelbrain/reims-vgpu) and [QEMU](https://www.qemu.org/) power the macOS VM path. The Linux build tools use [xtool](https://github.com/xtool-org/xtool) and draw on [omarchy-apple-dev](https://github.com/joshuaswarren/omarchy-apple-dev).

> **Before you download simbox**
>
> Apple restricts Xcode and SDK use to Apple hardware running macOS and prohibits running macOS on non-Apple hosts. These limits apply even to local testing. Violations can put your app and your team's Apple Developer Program membership at risk, including app rejection or removal, certificate revocation and membership termination. [Read the risks and Apple terms](https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks).

## Install

For this 0.2.0 candidate, run the following from the root of your Simbox checkout with [uv](https://docs.astral.sh/uv/getting-started/installation/) and Python 3.12 or newer. The published 0.1.1 package lacks the workflow commands below.

```bash
uv tool install .
```

## Quickstart

Run your first workflow in an empty directory. It needs no console, device, credentials or Apple downloads.

```bash
mkdir simbox-demo
cd simbox-demo
simbox fabric init
simbox fabric validate
simbox workflow list
simbox workflow run verify-pr
```

The generated `verify-pr` checks project references and expands the sweep into **48 planned cases**. It runs offline. Use `simbox verify` with an app and eligible devices for a live comparison. Existing projects with a `kind = "verify"` step still use that dedicated command.

| Next step | What you need |
| --- | --- |
| [Run iOS regression tests from a Linux controller](https://github.com/anshpay/simbox/blob/main/docs/building-apps.md#run-private-ios-qa-from-a-linux-controller) | A trusted console and a Mac worker with prebuilt XCTest products. |
| [Build once and replay on Linux and Mac](https://github.com/anshpay/simbox/blob/main/examples/linux-mac/README.md) | A self-hosted console, an opted-in Mac worker and a Linux runtime, or run the fixture test on one machine. |
| [Run a named test or visual sweep](#declarative-execution-fabric-simboxtoml--simbox-fabric--simbox-up) | A compatible test workspace or simulator app. Android verification and sweeps take APKs. |
| [Choose a driver](https://github.com/anshpay/simbox/blob/main/docs/PARITY.md) | Check the operations and hardware each driver supports. Signing, archiving, releasing, Kotlin/Native linking and Xcode asset compilation require Apple hardware. |

Tart manages VM lifecycle. Paired iPhones support installation and launch but lack driver screenshots. The native Mac driver lacks accessibility tree capture, and Linux x86sim lacks appearance, locale and Dynamic Type controls. Review driver support before selecting sweep axes.

## Optional Linux simulator setup

| | For simulators |
| --- | --- |
| Computer | 64-bit Intel or AMD running Linux. On ARM64 Linux, use a [macOS VM](https://github.com/anshpay/simbox/blob/main/docs/macos-vms.md) instead. |
| Graphics | Any NVIDIA, AMD, or Intel GPU with Vulkan. Without one, rendering falls back to the CPU. |
| Free disk | About 40 GB while installing iOS, less for Apple Watch and Apple TV. |
| Xcode | The `Xcode.xip` file from [Apple's download page](https://developer.apple.com/download/all/) (free Apple ID). simbox extracts a few parts Apple doesn't ship separately. |

Use the guided setup on an authorized host.

```bash
simbox setup --xcode ~/Downloads/Xcode.xip   # install everything (asks before it downloads)
simbox start                                 # start an iPhone
simbox open                                  # show its window
```

`simbox setup` checks your machine first and only does what is missing, so you can run it again at any time. If you get stuck, `simbox status` tells you what to do next.

**Build an app:**

```bash
simbox setup --dev    # one time: Swift, xtool, and the iOS SDK
simbox new MyApp
simbox run MyApp
```

## Everyday commands

| Command | What it does |
| --- | --- |
| `simbox setup [device]` | Install what a simulator needs and create one. |
| `simbox status` | Show setup progress, your simulators, and the next step. |
| `simbox start [device]` | Start a simulator. |
| `simbox stop [device]` | Stop it. Add `--all` to stop every simulator. |
| `simbox open [device]` | Open the simulator window. |
| `simbox screenshot [device]` | Save a PNG. |
| `simbox new <name>` | Create a SwiftUI app. |
| `simbox run [folder]` | Build an app, install it, and launch it. |

`device` is a plain word: `iphone`, `ipad`, `watch`, `tv`, `vision`, or `duo`. Leave it out if you only have one simulator.

Everything else, from Face ID to network mocking to TestFlight uploads, is in the [command reference](https://github.com/anshpay/simbox/blob/main/docs/commands.md).

## Documentation

| Guide | Read it to |
| --- | --- |
| [Getting started](https://github.com/anshpay/simbox/blob/main/docs/getting-started.md) | Run an offline workflow, then choose a backend. |
| [Simulators](https://github.com/anshpay/simbox/blob/main/docs/simulators.md) | Use iPad, Watch, TV, and foldable devices; tap, type, and automate. |
| [Building apps](https://github.com/anshpay/simbox/blob/main/docs/building-apps.md) | Build, test, debug, and ship apps. |
| [macOS VMs](https://github.com/anshpay/simbox/blob/main/docs/macos-vms.md) | Run full macOS 26 or 27. |
| [Configuration](https://github.com/anshpay/simbox/blob/main/docs/configuration.md) | Set defaults and find where files live. |
| [Troubleshooting](https://github.com/anshpay/simbox/blob/main/docs/troubleshooting.md) | Fix common problems. |
| [Command reference](https://github.com/anshpay/simbox/blob/main/docs/commands.md) | Look up any command or option. |
| [Backend capabilities](https://github.com/anshpay/simbox/blob/main/docs/PARITY.md) | Compare what each kind of machine can do. |
| [Cloud and self-hosting](https://github.com/anshpay/simbox/blob/main/deploy/README.md) | Run the simbox web console on a server. |
| [Benchmarks](https://github.com/anshpay/simbox/blob/main/docs/benchmarks.md) | See boot times, memory use, and how they were measured. |

Want to change simbox itself? Start with [CONTRIBUTING.md](https://github.com/anshpay/simbox/blob/main/CONTRIBUTING.md) and [ARCHITECTURE.md](https://github.com/anshpay/simbox/blob/main/ARCHITECTURE.md). Plans are in the [roadmap](ROADMAP.md).

## Declarative Execution Fabric (`simbox.toml` · `simbox fabric` · `simbox up`)

Save the example as `simbox.toml` or generate a starter file with `simbox fabric init`. The example defines a Swift test workflow and a foldable visual sweep. Use the example file for the named commands below.

Topology commands use local drivers by default. Declaring a node adds routing metadata. To run work there, enroll the worker with `simbox join`.

```toml
# simbox.toml
schema_version = 1

[project]
name = "my-apple-app"

[policy]
# These five steps require Apple hardware even if the list is empty.
default_rule = "any"
require_apple_hardware_for = ["sign", "archive", "release", "kmp-link", "xcode-asset"]

[devices.iphone18]
platform = "ios"
preset = "iphone-18-pro-max"
runtime = "27.2"
backend = "linux-x86sim"

[devices.foldable-qa]
platform = "ios"
preset = "iphone-duo"
runtime = "27.2"
postures = ["folded", "unfolded"]

# Declared node metadata for inventory & routing evaluation.
# Enroll a worker separately with a one-time join code.
[nodes.local-mac]
backend = "mac-native"
labels = ["apple-silicon", "signing"]
enabled = true

[sweeps.pr-visual]
devices = ["foldable-qa"]
postures = ["folded", "unfolded"]
appearances = ["light", "dark"]

[workflows.unit]
kind = "test"
command = ["swift", "test"]
device = "iphone18"
preferred_backends = ["linux-x86sim", "mac-native"]
```

```bash
# Run from the project containing the spec above.
simbox fabric validate
simbox doctor
simbox fabric nodes

# Evaluate policy/provenance routing and preview topology placement before booting
simbox fabric route dev-run --platform ios
# Requires an eligible signing node to find a route.
simbox fabric route sign
simbox up --dry-run

# Boot declared devices, inspect active topology state, track SHA-256 artifacts, and tear down
simbox up
simbox fabric status
simbox fabric artifact hash ./MyApp.app --store
simbox fabric artifact list
# Set ARTIFACT_ID to the digest returned by the hash command.
simbox fabric artifact verify "$ARTIFACT_ID"
simbox down
```

From your Swift workspace, list and run the named test. For the foldable sweep, supply your simulator app and its bundle ID. Select only axes the driver supports. On x86sim, remove the appearances line before running the posture sweep. The HTML report opens offline.

```bash
simbox workflow list
simbox workflow run unit
simbox sweep --name pr-visual --app ./MyApp.app --bundle-id com.example.MyApp --html-report sweep.html
```

To include enrolled workers, set `SIMBOX_AUTH_TOKEN` for your console and use the same console URL throughout the topology lifecycle.

```bash
simbox fabric plan --console-url https://console.example.org
simbox fabric up --console-url https://console.example.org
simbox fabric down --console-url https://console.example.org
```

Use `simbox verify --bundle-id com.example.MyApp` to compare launches and screenshots. Android also supports verification and sweeps with APK identity checks. Fabric builds, tests and device state capture/restore require `linux-x86sim` or `mac-native`. See [backend capabilities](docs/PARITY.md) for prerequisites.

## Live Demos

Every clip below was captured live at 1080p60 on a single `x86_64` Linux laptop (AMD Ryzen 7 5800H · Radeon Vega `RADV` · `/dev/udmabuf`) — Apple 27.2 zero-VM simulators powered by [`x86Sim`](https://github.com/x86sim/x86sim), and macOS 26 KVM powered by [`reims-vgpu`](https://github.com/steelbrain/reims-vgpu) + QEMU, orchestrated through `simbox`:

<table>
  <tr>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/anshpay/simbox/main/docs/assets/demos/iphone-duo.gif" alt="Foldable iPhone Duo on Linux" width="100%" /><br />
      <b>Foldable iPhone Duo (iOS 27.2 · 3D Hinge, Zero VM)</b>
    </td>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/anshpay/simbox/main/docs/assets/demos/ios-iphone18max.gif" alt="iPhone 18 Pro Max iOS 27.2 on Linux" width="100%" /><br />
      <b>iPhone 18 Pro Max (iOS 27.2 · Face ID, 60fps Metal)</b>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/anshpay/simbox/main/docs/assets/demos/ipados-ipad-pro-m5.gif" alt="iPad Pro M5 iPadOS 27.2 on Linux" width="100%" /><br />
      <b>iPad Pro 13-inch M5 (iPadOS 27.2 · Landscape &amp; Trackpad)</b>
    </td>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/anshpay/simbox/main/docs/assets/demos/watchos-watch-ultra-4.gif" alt="Apple Watch Ultra 4 watchOS 27.2 on Linux" width="100%" /><br />
      <b>Apple Watch Ultra 4 (watchOS 27.2 · Crown, Double Tap, Action)</b>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/anshpay/simbox/main/docs/assets/demos/tvos-apple-tv-4k.gif" alt="Apple TV 4K tvOS 27.2 on Linux" width="100%" /><br />
      <b>Apple TV 4K (tvOS 27.2 · 4K 3840×2160 &amp; Siri Remote)</b>
    </td>
    <td align="center" width="50%">
      <img src="https://raw.githubusercontent.com/anshpay/simbox/main/docs/assets/demos/macos-26-kvm.gif" alt="macOS 26 Tahoe KVM on Linux" width="100%" /><br />
      <b>macOS 26.7.3 Tahoe KVM (Live Desktop · 0% CPU Standby &amp; Wake)</b>
    </td>
  </tr>
</table>

## One-Click Cloud Deploy

**Cloud deployment is in early testing. [Feedback welcome](https://github.com/anshpay/simbox/issues/new?template=deployment.yml)** — tell us what worked, where you got stuck, and which provider you tried. Please leave out tokens and logs.

**Before deploying**, verify [Apple’s hosting and hardware restrictions](https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks). A private cloud account does not grant permission to upload Xcode or run Apple software on Linux.

The authenticated GHCR console image runs on Linux amd64 and arm64. Local x86Sim requires x86_64. It checks your host before you choose any downloads. The image includes no Apple software. A working console does not guarantee that a simulator can boot.

### Deploy with an AI agent

Copy this prompt into your coding agent. It can use the [setup guide](deploy/AGENT_SETUP.md) even without a local checkout.

```text
Set up Simbox for me. Follow the one-click deployment guide at
https://raw.githubusercontent.com/anshpay/simbox/main/deploy/AGENT_SETUP.md
Use my existing host if suitable. Ask before spending money or making the
console public. Keep secrets out of chat. Verify sign-in, tell me what
works on this host, and show me how to stop any charges.
```

### Run simulators from a restricted console

If the console reports `dev-only`, keep its isolation settings. [Pair your own Linux worker](deploy/README.md#remote-worker) to boot and control a simulator from the browser. The worker needs a working native Simbox setup and outbound HTTPS. The console host handles sign-in and relays commands and live snapshots.

### Choose a provider

**Check pricing before confirming.** The hosted shortcuts open a provider setup page and can create billable resources.

| Launch | What to expect |
| --- | --- |
| [Deploy on Railway](https://railway.com/new/template/p0lBDz) | Console and persistent storage verified. The [nonroot trial](deploy/railway/README.md) requires engine confirmation. Simulator boot remains unverified. Open **Simbox → Variables** for `SIMBOX_AUTH_TOKEN`. [Setup and limits](deploy/README.md#railway). |
| [Deploy to Render](https://render.com/deploy?repo=https://github.com/anshpay/simbox) | Paid service and 40 GB disk. Get the generated `SIMBOX_AUTH_TOKEN` from the service environment. |
| [Deploy to DigitalOcean](https://cloud.digitalocean.com/apps/new?repo=https://github.com/anshpay/simbox/tree/main) | Temporary console only. Set `SIMBOX_AUTH_TOKEN` before launch. Local data disappears on redeploy. |
| [Coolify](deploy/coolify/README.md) | Deploy the restricted Compose template with persistent storage. |
| [Helm](deploy/helm/simbox/README.md) or [standalone Kubernetes](deploy/kubernetes/README.md) | Run a single console writer. The chart also supports outbound workers. |
| [Docker, Dokploy or Linux VM](deploy/README.md#self-hosted) | Use Compose or Ubuntu cloud-init for a host you control. |
| [Fly.io or RunPod](deploy/README.md#other-providers) | Manual setup. Check storage, instance availability and permissions first. |

```bash
# Probe what your current Linux host/container supports:
simbox serve check

# Start the clean-room web console & BYO onboarding gateway locally:
export SIMBOX_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf 'Console token: %s\n' "$SIMBOX_AUTH_TOKEN"
simbox serve start --port 8080
```

See [`deploy/README.md`](deploy/README.md) for platform launch commands, environment variables, and the security model.

## Credits & Built On

`simbox` stands on the shoulders of extraordinary low-level open-source systems engineering. Huge shoutout to the upstream projects that make running and building for Apple’s stack across Linux and macOS possible:

- **[`x86Sim`](https://github.com/x86sim/x86sim)** — the ARM64 binary translator, Metal-over-Vulkan runtime, Hub UI, and zero-VM Apple 27.2 Simulator engine (including iPhone Duo and Linux simulator boot/memory benchmarks) powering `linux-x86sim`, `simbox native`, `simbox turbo`, and `simbox dev`.
- **[`reims-vgpu`](https://github.com/steelbrain/reims-vgpu)** (by `@steelbrain`) — the paravirtualized Vulkan Metal GPU, `reims-ctl`, and Ambrosia `vmapple` / QEMU integration powering `linux-kvm-vm` and `simbox vm` for macOS 26 & 27.
- **[`xtool`](https://github.com/xtool-org/xtool)** & **[`omarchy-apple-dev`](https://github.com/joshuaswarren/omarchy-apple-dev)** — cross-platform Swift/Darwin SDK tooling and Linux Apple development workflows for building and packaging iOS apps on Linux.
- **[`Darling`](https://www.darlinghq.org/)** & **[`QEMU`](https://www.qemu.org/)** — rootless Darwin userland execution and KVM/TCG virtualization foundations.

`simbox` focuses on the declarative execution fabric (`simbox.toml`), policy/provenance routing, preflight diagnostics (`simbox doctor`), host tuning, QMP zero-CPU standby/wake, multi-GPU portability, and cross-backend control plane tying Linux engines and team-owned Macs together. See [docs/PARITY.md#ecosystem-boundaries--when-to-use-upstream-or-peer-tools-directly](docs/PARITY.md#ecosystem-boundaries--when-to-use-upstream-or-peer-tools-directly) for when to use each upstream or peer tool directly.

---

## License

The source code in this repository is licensed under the [MIT License](https://github.com/anshpay/simbox/blob/main/LICENSE).

## Trademarks and forks

The MIT license applies **only to the source code**. It does not grant any rights to `simbox`'s trademarks, branding, or visual assets, including the **simbox** name, logos, and icons.

If you fork, redistribute, or build on `simbox`'s source code:

- **Use your own branding.** Replace the `simbox` name, logos, icons, and branding in any public fork, redistributed build, website, or package.
- **Be explicitly clear that your project is unofficial.** Do not use the `simbox` name, logo, or branding in your own projects without making it unmistakably clear that your project is unofficial and not affiliated with or endorsed by the `simbox` author.

Using our name, logo, or branding in a way that suggests official status or affiliation is trademark infringement and unlawful. **Any project indicating or implying that it is an official version of `simbox` when it is not will be pursued to the full extent of the law.**

See [TRADEMARK.md](https://github.com/anshpay/simbox/blob/main/TRADEMARK.md) for the full trademark and branding policy.

## Security, Disclaimers & Third-Party Notices

- **Disclaimer (Use at Your Own Risk):** This software is provided **"as is"** without warranty of any kind. The author and contributors are **not responsible or liable for anything you do with it** — including how you use, modify, deploy, or distribute it, any resulting issues or damages, or your compliance with applicable laws and third-party agreements.
- **Attribution (Recommended, Not Required):** Beyond retaining the standard MIT copyright and license notice in copies of the software, truthful plain-text attribution linking back to [`simbox`](https://github.com/anshpay/simbox) if you use or build on it is appreciated and recommended — though it is a friendly recommendation, not a strict requirement.
- **Independent Project & Apple Trademark Notice:** `simbox` is an independent project and is **not affiliated with, endorsed by, or sponsored by Apple Inc.** Apple, macOS, iOS, iPadOS, watchOS, tvOS, visionOS, iPhone, iPad, Apple Watch, Apple TV, Apple Vision Pro, Xcode, Swift, SwiftUI, and Metal are trademarks or registered trademarks of Apple Inc. See [NOTICE.md](https://github.com/anshpay/simbox/blob/main/NOTICE.md).
- **No Proprietary Apple Software Distributed:** This repository contains only original Python CLI/orchestration code. It does **not** bundle, mirror, or distribute macOS, Xcode, Apple SDKs, IPSWs, simulator runtimes, `SimulatorHID`, `CoreSimulatorBridge`, `*.usdz` models, credentials, or DRM-circumvention tools. Users are solely responsible for obtaining any Apple software through official channels and complying with Apple’s Software License Agreements.
- **Provenance & Safety:** External engines (`x86sim`, `reims-ctl`) are invoked strictly out-of-process. Managed installs verify SHA-256 checksums (pin exact releases with `--tag`). See [SECURITY.md](https://github.com/anshpay/simbox/blob/main/SECURITY.md) and [CONTRIBUTING.md](https://github.com/anshpay/simbox/blob/main/CONTRIBUTING.md).

<div align="center">

# simbox

**Give your AI coding agent a safe, repeatable way to test apps, break them on purpose, and prove every fix — plus run iOS, Android, and macOS from one CLI.**

[![CI](https://github.com/anshpay/simbox/actions/workflows/ci.yml/badge.svg)](https://github.com/anshpay/simbox/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/simbox?style=flat&color=2952ff)](https://pypi.org/project/simbox/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-18181b?style=flat)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-2952ff?style=flat)](https://github.com/anshpay/simbox/blob/main/LICENSE)

[Agent Prompt](#give-your-agent-this-prompt-to-set-up-simbox) · [Install](#install) · [Why AI Agents Love It](#why-ai-agents-love-simbox) · [Quickstart](#try-it-in-30-seconds) · [Commands](#everyday-commands) · [Docs](#documentation) · [Demos](#live-demos) · [Cloud](#one-click-cloud-deploy)

</div>

## Give your agent this prompt to set up Simbox

Using **Claude Code, Codex, Cursor, Windsurf, Gemini**, or any MCP-capable coding agent? Paste this prompt and let your agent set up Simbox for you:

```text
Set up Simbox v0.2.2 on my machine so you can use it to test and verify my code:

1. Check my OS, CPU architecture, and whether `uv` and Python 3.12+ are installed.
2. Install Simbox with `uv tool install simbox==0.2.2` (on Linux x86-64 or macOS
   Intel/Apple Silicon, this includes both the Python CLI and the native Rust
   verification engine + built-in MCP server; on Linux ARM64, it installs the
   Python CLI only). Run `uv tool update-shell` if needed.
3. If `simbox help` lists the native commands, connect Simbox's built-in stdio
   MCP server (`simbox mcp`) in my agent's MCP configuration so you have all 13
   tools (`simbox_discover`, `world_snap`, `world_fork`, `fault_arm`,
   `clock_advance`, `fault_events`, `fault_replay`, `fault_stop`, `simbox_diff`,
   `simbox_verify`, `simbox_equiv`, `simbox_shrink`, and `simbox_bisect`).
4. Verify the install offline with `simbox --version` and a quick smoke test in
   a temporary folder (`simbox init-spec` +
   `simbox verify --spec example.simspec --world example.simspec.world --json`
   when native commands are available, or `simbox fabric init` +
   `simbox workflow run verify-pr --json` for Python-only installs).
5. Report what is ready and ask what I want to set up next:
   - Agent verification & MCP loop for my current repo
   - Linux Apple simulators (`simbox setup --dry-run`)
   - A macOS VM (`simbox doctor --profile macos26-x64`)
   - A paired team Mac or Android workflow (`simbox.toml`)
   - Cloud console deploy (follow deploy/AGENT_SETUP.md)

Guardrails: Do not spend money, expose public ports, print secrets in chat, or
download Xcode, Apple runtimes, or VM images without asking me first.
```

Want to wire up the MCP server manually? Add this to your MCP client config (Claude Code, Cursor, Codex, Windsurf, Gemini, etc.):

```json
{
  "mcpServers": {
    "simbox": {
      "command": "simbox",
      "args": ["mcp"]
    }
  }
}
```

## What Simbox does (in 30 seconds)

Simbox combines two things in one tool:

1. **An AI-agent verification engine (works right away on Linux & macOS — no VMs, no cloud account, no Apple downloads):**
   - **Built-in MCP server (`simbox mcp`):** Exposes 13 native tools over stdio so coding agents can snapshot app state, inject HTTP faults, replay failures, diff databases, and prove fixes on their own.
   - **Test → Break → Replay → Prove:** Freeze a directory + SQLite database (`snap`), branch a fast copy-on-write copy (`fork`), drop an HTTP reply after the server commits (`chaos` / `fault_arm`), compare old vs. new code (`diff` & `equiv`), check SHA-256-pinned rules (`verify`), shrink failing traces (`shrink`), and find the exact commit that broke it (`bisect`).
2. **A single CLI for mobile simulators, macOS VMs, Android, and team Macs:**
   - Run zero-VM Apple 27.2 simulators (iPhone, iPad, Watch, TV, foldable iPhone Duo) on `x86_64` Linux powered by [x86Sim](https://github.com/x86sim/x86sim).
   - Build SwiftUI, React Native, and Flutter apps on Linux with [xtool](https://github.com/xtool-org/xtool) (drawing on [omarchy-apple-dev](https://github.com/joshuaswarren/omarchy-apple-dev)), or run macOS 26/27 VMs with [reims-vgpu](https://github.com/steelbrain/reims-vgpu) and [QEMU](https://www.qemu.org/).
   - Define devices, build rules, and Apple-hardware guardrails once in `simbox.toml`, then compare builds across Linux, a paired team Mac, and Android with SHA-256 artifact checks and portable `.simtrace` reports.

**Security note:** Local verification commands and `simbox mcp` run commands with your normal user permissions (they isolate files in scratch copies, not an OS sandbox). Only connect trusted local agents and run trusted code.

> **Before you download simbox**
>
> Apple restricts Xcode and SDK use to Apple hardware running macOS and prohibits running macOS on non-Apple hosts. These limits apply even to local testing. Violations can put your app and your team's Apple Developer Program membership at risk, including app rejection or removal, certificate revocation and membership termination. [Read the risks and Apple terms](https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks).

## Install

Install Simbox `0.2.2` with [uv](https://docs.astral.sh/uv/getting-started/installation/) (Python 3.12 or newer):

```bash
uv tool install simbox==0.2.2
```

- **Linux x86-64 and macOS (Apple Silicon or Intel):** You get the `0.2.2` platform wheel containing both the native Rust verification engine (`simbox mcp`, `snap`, `fork`, `chaos`, `diff`, `equiv`, `shrink`, `bisect`) and all Python mobile orchestration commands.
- **Standalone native binary (no Python needed):** Download a release binary from [GitHub Releases](https://github.com/anshpay/simbox/releases) or see [crates/simbox-cli/README.md](https://github.com/anshpay/simbox/blob/main/crates/simbox-cli/README.md).
- **From a local Git checkout (Python commands only):**

```bash
uv tool install .
```

If you installed `0.2.2` from a local checkout earlier, run `uv tool install --reinstall simbox==0.2.2` to switch to the platform wheel with native commands included.

## Why AI agents love Simbox

Most coding agents guess whether a fix worked by skimming logs or writing weak mocks. Simbox gives your agent real tools to **reproduce bugs, verify fixes against locked rules, and drive real mobile apps end to end**.

### 1. Autonomous snapshot, chaos, diff, and proof loop (`simbox mcp`)

Whether your agent calls the 13 MCP tools over `simbox mcp` or runs the CLI directly with `--json`, it gets a tight feedback loop:

| Step | CLI / MCP tool | What your agent gets |
| --- | --- | --- |
| **Snapshot & Fork** | `snap`, `fork` (`world_snap`, `world_fork`) | Freeze an app folder (SQLite + WAL, JSON, TOML, plists) and branch isolated writable copies in milliseconds. |
| **Inject Chaos** | `chaos` (`fault_arm`, `clock_advance`, `fault_events`, `fault_replay`, `fault_stop`) | Drop an HTTP response right after the server commits, control virtual time, then switch to deterministic offline replay. |
| **Compare Behavior** | `diff`, `equiv` (`simbox_diff`, `simbox_equiv`) | Run old code vs. new code on identical starting copies with the same seed and see the exact SQLite row, JSON pointer, plist key, or HTTP mutation that changed. |
| **Prove Rules** | `verify` (`simbox_verify`) | Check assertions in a `.simspec` pinned by SHA-256 so an agent cannot silently weaken the spec. |
| **Shrink & Bisect** | `shrink`, `bisect` (`simbox_shrink`, `simbox_bisect`) | Cut a noisy failing trace down to the smallest reproducer and binary-search snapshots to find the exact failing revision. |

See it catch a real double-charge bug during an offline SQLite migration and prove the idempotent fix in [`examples/offline-expense/README.md`](https://github.com/anshpay/simbox/blob/main/examples/offline-expense/README.md).

### 2. End-to-end mobile agent loop (no Mac required on Linux, or paired with a Mac)

Your agent can build, launch, inspect, and debug mobile apps without you clicking around:

- **See the screen as structured text:** `simbox native snapshot iphone --text` labels every button and field (`@e3`, `@e7`), so agents tap and type reliably instead of guessing pixel coordinates.
- **Simulate real failures:** Mock any API endpoint (`simbox turbo net mock-add iphone https://api.example.com/v1 --status 500`), toggle dark mode (`simbox turbo env iphone --appearance dark`), fold an iPhone Duo (`simbox native fold duo --posture half`), or run real `XCTest` suites (`simbox dev test . --device iphone --xctest`).
- **Keep simulators warm at 0% CPU:** `simbox turbo freeze iphone` pauses a simulator in memory and `simbox turbo thaw iphone` wakes it in under a second. macOS VMs do the same via `simbox vm standby mymac` and `simbox vm wake mymac --wait-ssh`.
- **Machine-readable everywhere:** Add `--json` to almost any command for clean structured output, and use `simbox interop` to connect with `agent-device`, `simlock`, `Maestro`, and `xtool`.

## Try it in 30 seconds

Neither check below needs a cloud account, real phone, VM, or Apple download.

### Option A: Native verification check (5 seconds)

```bash
mkdir simbox-verify-demo
cd simbox-verify-demo
simbox init-spec
simbox verify --spec example.simspec --world example.simspec.world --json
```

Edit `example.simspec.world/settings.json` and re-run that `verify` command to see the exact failing JSON Pointer. Run `simbox help` to list all native verification commands.

### Option B: Multi-device project workflow check (offline)

```bash
mkdir simbox-demo
cd simbox-demo
simbox fabric init
simbox fabric validate
simbox workflow list
simbox workflow run verify-pr
```

`verify-pr` checks your `simbox.toml` references and expands the starter visual sweep into **48 planned cases** offline. For live cross-device comparisons, use `simbox verify` with an app and eligible devices.

### Pick your next step

| Goal | Guide |
| --- | --- |
| **Catch a real SQLite + HTTP retry bug with MCP & CLI** | [Offline expense demo](https://github.com/anshpay/simbox/blob/main/examples/offline-expense/README.md) (works offline on Linux & macOS) |
| **Set up a Linux iPhone/iPad/Watch/TV simulator** | [Getting started](https://github.com/anshpay/simbox/blob/main/docs/getting-started.md) |
| **Build once on a Mac, compare on Linux, and replay** | [Linux + Mac example](https://github.com/anshpay/simbox/blob/main/examples/linux-mac/README.md) (includes a 1-machine fixture test) |
| **Keep all Apple tools & XCTest on a private company Mac** | [Private iOS QA from Linux](https://github.com/anshpay/simbox/blob/main/docs/building-apps.md#run-private-ios-qa-from-a-linux-controller) |
| **Check one app revision across all 6 backends** | [Cross-backend acceptance](https://github.com/anshpay/simbox/blob/main/examples/physical-ios/README.md) |
| **See what each OS, simulator, VM, or device supports** | [Backend capabilities](https://github.com/anshpay/simbox/blob/main/docs/PARITY.md) |

**Good to know up front:** Signing, archiving, releasing, Kotlin/Native iOS linking, and Xcode asset compilation always require Apple hardware. Live Mac, Tart, Android, and physical iPhone sign-off are still in progress — check [Backend capabilities](https://github.com/anshpay/simbox/blob/main/docs/PARITY.md) for current driver limits (for example, `mac-native` lacks accessibility tree capture, `linux-x86sim` lacks appearance/locale/Dynamic Type controls, Tart requires a separate pinned guest session for acceptance, and the Linux USB iPhone controller cannot capture screenshots).

## Optional Linux simulator setup

On a 64-bit Intel or AMD Linux machine (about 40 GB free disk for iOS, Vulkan GPU recommended with automatic CPU fallback, plus your own `Xcode.xip` from [Apple's downloads](https://developer.apple.com/download/all/)):

```bash
simbox setup --xcode ~/Downloads/Xcode.xip   # installs only what is missing; asks first
simbox start                                 # starts your iPhone simulator
simbox open                                  # opens the simulator window
```

`simbox setup` is resumable — run it again anytime if it stops halfway. Run `simbox status` whenever you want to see what is installed and what to do next. On ARM64 Linux, use a [macOS VM](https://github.com/anshpay/simbox/blob/main/docs/macos-vms.md) instead.

**Create and run a SwiftUI app on Linux:**

```bash
simbox setup --dev    # one time: installs Swift, xtool, and the iOS SDK
simbox new MyApp
simbox run MyApp
```

## Everyday commands

| Command | What it does |
| --- | --- |
| `simbox setup [device]` | Install what a simulator needs and create one. |
| `simbox status` | Show setup progress, your simulators, and the next step. |
| `simbox start [device]` | Start a simulator and wait for its home screen. |
| `simbox stop [device]` | Stop a simulator (add `--all` to stop every simulator). |
| `simbox open [device]` | Open the simulator window. |
| `simbox screenshot [device]` | Save a PNG screenshot. |
| `simbox new <name>` | Create a starter SwiftUI app. |
| `simbox run [folder]` | Build, install, and launch your app. |

Use plain device words: `iphone`, `ipad`, `watch`, `tv`, `vision`, or `duo`. Leave the device name out if you only have one simulator.

For native verification (`snap`, `fork`, `chaos`, `diff`, `equiv`, `shrink`, `bisect`, `mcp`), Face ID, network mocking, macOS VMs, and TestFlight, see the [Command reference](https://github.com/anshpay/simbox/blob/main/docs/commands.md).

## Declarative workflows (`simbox.toml`)

Keep your devices, test commands, visual sweeps, and Apple-hardware rules in one version-controlled `simbox.toml`. Generate a starter file with `simbox fabric init` or start from this example:

```toml
# simbox.toml
schema_version = 1

[project]
name = "my-apple-app"

[policy]
# These five steps always require Apple hardware, even if this list is empty.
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

# Node metadata for routing checks. Pair live remote workers with `simbox join`.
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

Validate your spec, check routing, boot devices, track SHA-256 artifacts, and tear down cleanly:

```bash
simbox fabric validate
simbox doctor
simbox fabric nodes

# Preview where steps will run before booting anything
simbox fabric route dev-run --platform ios
simbox fabric route sign
simbox up --dry-run

# Boot declared devices, fingerprint an app artifact, and shut down
simbox up
simbox fabric status
simbox fabric artifact hash ./MyApp.app --store
simbox fabric artifact list
simbox fabric artifact verify "$ARTIFACT_ID"
simbox down
```

Run named tests or export an offline HTML visual sweep report (on `linux-x86sim`, remove `appearances` from the sweep before running):

```bash
simbox workflow list
simbox workflow run unit
simbox sweep --name pr-visual --app ./MyApp.app --bundle-id com.example.MyApp --html-report sweep.html
```

Have enrolled remote workers (for example, a paired Mac enrolled via `simbox join https://console.example.org --backend mac-native`)? Set `SIMBOX_AUTH_TOKEN` and pass `--console-url` to include them:

```bash
simbox fabric plan --console-url https://console.example.org
simbox fabric up --console-url https://console.example.org
simbox fabric down --console-url https://console.example.org
```

You can also compare live app launches across devices with `simbox verify --bundle-id com.example.MyApp` (works with Android APKs too). See [Backend capabilities](https://github.com/anshpay/simbox/blob/main/docs/PARITY.md) for which backends support each workflow.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Getting started](https://github.com/anshpay/simbox/blob/main/docs/getting-started.md) | Copy-paste agent prompt, MCP setup, offline check, and Linux simulator setup. |
| [Native verification & MCP](https://github.com/anshpay/simbox/blob/main/crates/simbox-cli/README.md) | `snap`, `fork`, `chaos`, `diff`, `equiv`, `verify`, `shrink`, `bisect`, and the 13 MCP tools. |
| [Simulators](https://github.com/anshpay/simbox/blob/main/docs/simulators.md) | iPhone, iPad, Watch, TV, foldable iPhone Duo, tapping, typing, freezing, and browser view. |
| [Building apps](https://github.com/anshpay/simbox/blob/main/docs/building-apps.md) | SwiftUI, React Native, Flutter, XCTest, network mocks, private Mac QA, and real iPhones. |
| [macOS VMs](https://github.com/anshpay/simbox/blob/main/docs/macos-vms.md) | Full macOS 26 & 27 VMs with 0% CPU standby, snapshots, and SSH `simctl`. |
| [Configuration](https://github.com/anshpay/simbox/blob/main/docs/configuration.md) | Defaults, environment variables, exit codes, and where files live. |
| [Troubleshooting](https://github.com/anshpay/simbox/blob/main/docs/troubleshooting.md) | Quick fixes for install, disk space, GPU, VM, and MCP issues. |
| [Command reference](https://github.com/anshpay/simbox/blob/main/docs/commands.md) | Every native and Python `simbox` command and flag. |
| [Backend capabilities](https://github.com/anshpay/simbox/blob/main/docs/PARITY.md) | Honest side-by-side matrix of what each backend can and cannot do. |
| [Benchmarks](https://github.com/anshpay/simbox/blob/main/docs/benchmarks.md) | Measured boot times, wake latency, memory usage, and GPU support. |
| [Cloud & self-hosting](https://github.com/anshpay/simbox/blob/main/deploy/README.md) | Run the authenticated web console and pair outbound workers. |

Contributing to Simbox? Start with [CONTRIBUTING.md](https://github.com/anshpay/simbox/blob/main/CONTRIBUTING.md), [ARCHITECTURE.md](https://github.com/anshpay/simbox/blob/main/ARCHITECTURE.md), and [ROADMAP.md](https://github.com/anshpay/simbox/blob/main/ROADMAP.md).

## Live Demos

Every clip below was captured live at 1080p60 on one `x86_64` Linux laptop (AMD Ryzen 7 5800H · Radeon Vega `RADV` · `/dev/udmabuf`) — Apple 27.2 zero-VM simulators via [`x86Sim`](https://github.com/x86sim/x86sim) and macOS 26 KVM via [`reims-vgpu`](https://github.com/steelbrain/reims-vgpu) + QEMU, orchestrated with `simbox`:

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

**Cloud deployment is in early testing. [Feedback welcome](https://github.com/anshpay/simbox/issues/new?template=deployment.yml)** (leave out tokens and logs).

**Before deploying**, check [Apple's hosting and hardware restrictions](https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks). A private cloud account does not grant permission to upload Xcode or run Apple software on Linux. The console image includes no Apple software, runs on Linux amd64 and arm64, and checks your host before downloading anything.

### Deploy with an AI agent

Paste this prompt into your coding agent. It follows [`deploy/AGENT_SETUP.md`](deploy/AGENT_SETUP.md) even without a local checkout:

```text
Set up Simbox for me. Follow the one-click deployment guide at
https://raw.githubusercontent.com/anshpay/simbox/main/deploy/AGENT_SETUP.md
Use my existing host if suitable. Ask before spending money or making the
console public. Keep secrets out of chat. Verify sign-in, tell me what
works on this host, and show me how to stop any charges.
```

### Run simulators from a restricted console

If a cloud host reports `dev-only`, keep its isolation settings and [pair your own Linux worker](deploy/README.md#remote-worker) over outbound HTTPS. The console handles login and relays commands and live frames without opening inbound ports on your worker.

### Choose a provider

Check provider pricing before confirming — hosted buttons can create billable resources.

| Provider | What to expect |
| --- | --- |
| [Deploy on Railway](https://railway.com/new/template/p0lBDz) | Console + persistent storage verified; simulator boot unverified (see [nonroot trial](deploy/railway/README.md)). Grab `SIMBOX_AUTH_TOKEN` from **Simbox → Variables**. [Details](deploy/README.md#railway). |
| [Deploy to Render](https://render.com/deploy?repo=https://github.com/anshpay/simbox) | Paid service + 40 GB disk. Copy `SIMBOX_AUTH_TOKEN` from service environment. |
| [Deploy to DigitalOcean](https://cloud.digitalocean.com/apps/new?repo=https://github.com/anshpay/simbox/tree/main) | Temporary console only (ephemeral disk). Set `SIMBOX_AUTH_TOKEN` before launch. |
| [Coolify](deploy/coolify/README.md) | Restricted Compose template with persistent storage. |
| [Helm](deploy/helm/simbox/README.md) / [Kubernetes](deploy/kubernetes/README.md) | Single-writer console chart with optional outbound workers. |
| [Docker, Dokploy, or Linux VM](deploy/README.md#self-hosted) | Compose or Ubuntu cloud-init on a host you control. |
| [Fly.io or RunPod](deploy/README.md#other-providers) | Manual setup — check storage and permissions first. |

Run the web console locally on your own machine:

```bash
simbox serve check

export SIMBOX_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf 'Console token: %s\n' "$SIMBOX_AUTH_TOKEN"
simbox serve start --port 8080
```

See [`deploy/README.md`](deploy/README.md) for all providers, environment variables, and the security model.

## Credits & Built On

Simbox builds on outstanding open-source systems work:

- **[`x86Sim`](https://github.com/x86sim/x86sim)** — ARM64 binary translation, Metal-over-Vulkan runtime, Hub UI, and zero-VM Apple 27.2 simulators powering `linux-x86sim`, `simbox native`, `simbox turbo`, and `simbox dev`.
- **[`reims-vgpu`](https://github.com/steelbrain/reims-vgpu)** (by `@steelbrain`) — paravirtualized Vulkan Metal GPU, `reims-ctl`, and Ambrosia `vmapple` / QEMU integration powering `linux-kvm-vm` and `simbox vm`.
- **[`xtool`](https://github.com/xtool-org/xtool)** & **[`omarchy-apple-dev`](https://github.com/joshuaswarren/omarchy-apple-dev)** — cross-platform Swift/Darwin SDK tooling and Linux Apple dev workflows.
- **[`Darling`](https://www.darlinghq.org/)** & **[`QEMU`](https://www.qemu.org/)** — rootless Darwin userland execution and KVM/TCG virtualization.

See [when to use upstream or peer tools directly](docs/PARITY.md#ecosystem-boundaries--when-to-use-upstream-or-peer-tools-directly).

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
- **No Proprietary Apple Software Distributed:** This repository contains only original CLI/orchestration code. It does **not** bundle, mirror, or distribute macOS, Xcode, Apple SDKs, IPSWs, simulator runtimes, `SimulatorHID`, `CoreSimulatorBridge`, `*.usdz` models, credentials, or DRM-circumvention tools. Users are solely responsible for obtaining any Apple software through official channels and complying with Apple’s Software License Agreements.
- **Provenance & Safety:** External engines (`x86sim`, `reims-ctl`) are invoked strictly out-of-process. Managed installs verify SHA-256 checksums (pin exact releases with `--tag`). See [SECURITY.md](https://github.com/anshpay/simbox/blob/main/SECURITY.md) and [CONTRIBUTING.md](https://github.com/anshpay/simbox/blob/main/CONTRIBUTING.md).

# Simbox documentation

New to Simbox? Start with [Getting started](getting-started.md) — you can paste one prompt into your AI coding agent and have Simbox installed and wired into MCP in under a minute.

**Project status** · [Currently working](../ROADMAP.md#currently-working) · [Experimental](../ROADMAP.md#experimental) · [Coming soon](../ROADMAP.md#coming-soon)

## Core guides

| Guide | What you'll learn |
| --- | --- |
| [Getting started](getting-started.md) | Copy-paste agent setup prompt, `simbox mcp`, 30-second offline checks, and optional Linux simulator setup. |
| [Native verification & MCP](../crates/simbox-cli/README.md) | Use `snap`, `fork`, `chaos`, `diff`, `equiv`, `verify`, `shrink`, `bisect`, and the 19 built-in MCP tools. |
| [Simulators](simulators.md) | Run iPhone, iPad, Watch, TV, and foldable iPhone Duo; drive UI with agents; freeze/thaw in <1s. |
| [CarPlay sessions](carplay.md) | Isolate CarPlay sessions, load display and app profiles, and call the backend contract from CLI or HTTP. |
| [Building apps](building-apps.md) | Build, test, mock APIs, debug, run private Mac QA, and ship apps. |
| [macOS VMs](macos-vms.md) | Run macOS 26 or 27 VMs with 0% CPU standby, snapshots, and SSH `simctl` automation. |

## Workflows & examples

| Guide | What you'll learn |
| --- | --- |
| [Offline expense demo](../examples/offline-expense/README.md) | Catch a real SQLite migration + HTTP retry bug with `chaos`, `diff`, `shrink`, `bisect`, and MCP. |
| [Build on Mac, compare on Linux](../examples/linux-mac/README.md) | Build once on a paired Mac, compare pixels on Linux, and replay without rebuilding. |
| [Compare a real phone with a simulator](../examples/parity-probe/README.md) | Check Android and iOS saves together offline or compare two recordings from the same platform. Tilt and walk comparisons remain untested. |
| [Check a build on a Mac](../examples/physical-ios/README.md) | Build SimboxProbe with an embedded revision and see [what the Offstage build verified](PARITY.md#offstage-mac-build). |
| [Fork and checkpoint app files](state-fork.md) | Branch writable `.simstate` app-data copies while keeping the original intact. |
| [Compare saved app data in CI](state-diff.md) | Fail CI automatically when saved app files change. |
| [Cloud and self-hosting](../deploy/README.md) | Run the authenticated web console and pair outbound workers. |

## Reference & operations

| Guide | What you'll learn |
| --- | --- |
| [Command reference](commands.md) | Every native `v0.5.0` and Python `simbox` command and flag. |
| [Configuration](configuration.md) | Defaults, environment variables, exit codes, and file locations. |
| [Troubleshooting](troubleshooting.md) | Quick fixes for install, MCP, simulator, GPU, disk, and VM issues. |
| [Backend capabilities](PARITY.md) | Honest side-by-side matrix of what every backend supports today. |
| [Benchmarks](benchmarks.md) | Measured boot times, wake speeds, memory use, and GPU support. |

## Contributing & engineering specs

- [CONTRIBUTING.md](../CONTRIBUTING.md) — set up a dev environment and run all checks.
- [ARCHITECTURE.md](../ARCHITECTURE.md) — Python CLI and fabric architecture.
- [COMMON_ISSUES.md](../COMMON_ISSUES.md) — past review guardrails (read before editing code).
- [v2 specs](v2/ARCHITECTURE.md) — [vision](v2/VISION.md), [roadmap and release gates](../ROADMAP.md), and [release process](v2/RELEASE_PROCESS.md).
- [ARM64 research notes](RESEARCH_ARM64_NATIVE_SPEED_MOONSHOT.md) — historical engineering notes.

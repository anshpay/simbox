# Getting started

You can start using Simbox in under a minute — no Mac, no VM, no cloud account, and no Apple downloads needed for offline verification and workflows.

## Give your agent this prompt to set up Simbox

The install commands below target v0.4.1 once its wheels are available on [PyPI](https://pypi.org/project/simbox/).

If you use **Claude Code, Codex, Cursor, Windsurf, Gemini**, or any MCP-capable coding agent, paste this prompt:

```text
Set up Simbox v0.4.1 on my machine so you can use it to test and verify my code:

1. Check my OS, CPU architecture, glibc version (on Linux), and whether `uv` and
   Python 3.12+ are installed.
2. Install Simbox with `uv tool install simbox==0.4.1` (run `uv tool update-shell`
   if needed). On Linux x86-64 with glibc 2.39+ (`manylinux_2_39_x86_64`) and
   macOS (Apple Silicon or Intel), this installs both the Python CLI and the
   native Rust verification engine + built-in MCP server. On Linux ARM64, musl,
   or older glibc distros (such as Ubuntu 22.04 / Debian 12), it installs the
   Python CLI only.
3. Check whether `simbox help` lists native commands:
   - If native commands are available, register Simbox's stdio MCP server
     (`simbox mcp`) in my agent's MCP config (for Codex, run
     `codex mcp add simbox -- simbox mcp`), then confirm `simbox_discover` /
     `tools/list` exposes all 19 tools (`simbox_discover`, `world_snap`,
     `world_fork`, `fault_arm`, `clock_advance`, `fault_events`, `fault_replay`,
     `fault_stop`, `simbox_diff`, `simbox_verify`, `simbox_equiv`,
     `simbox_shrink`, `simbox_bisect`, `driver_route`, `driver_devices`,
     `driver_capture`, `driver_restore`, `driver_teardown`, and `driver_reconcile`).
   - Run an offline smoke test in a temporary folder: `simbox init-spec` and
     `simbox verify --spec example.simspec --world example.simspec.world --json`.
   - If the wheel is Python-only but `simbox-v2` is installed, register
     `simbox-v2 mcp` (Codex: `codex mcp add simbox -- simbox-v2 mcp`). Check
     the same 19 tools and run both smoke commands above with `simbox-v2`.
   - If only the Python CLI is available, run the offline workflow check
     in a temporary folder instead: `simbox fabric init` and
     `simbox workflow run verify-pr --json` (and note if I can build `simbox-v2`
     from source with Cargo for native MCP support).
4. Verify `simbox --version`, report what is ready, and ask what I want next:
   - Agent verification & MCP loop for my current repo
   - Linux Apple simulators (`simbox setup --dry-run`)
   - A macOS VM (`simbox doctor --profile macos26-x64`)
   - A paired team Mac or Android workflow (`simbox.toml`)
   - Cloud console deploy (follow deploy/AGENT_SETUP.md)

Guardrails: Do not spend money, expose public ports, print secrets in chat, or
download Xcode, Apple runtimes, or VM images without asking me first.
```

Simbox 0.3.0 introduced six Tier 1 tools to the native MCP server.
Use `driver_route` to check eligibility and `driver_devices` to get an exact identity.
`driver_capture`, `driver_restore` and `driver_teardown` act on that device.
`driver_reconcile` checks recovery after an interruption.
Android passed live lifecycle and state checks on v0.3.0. Live sign-off is pending for
`linux-x86sim` and `mac-native`. See [driver limits](PARITY.md).

**Register MCP manually**

Use the following examples if the platform wheel provides `simbox mcp`. For a Python-only wheel with a separate native binary, use the `simbox-v2` examples below.

**For JSON-based MCP clients (Claude Code, Cursor, Windsurf, Gemini, etc.):**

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

**For Claude Code**

```bash
claude mcp add simbox -- simbox mcp
```

If your MCP client lacks `~/.local/bin` on `PATH` (exit 127), use the absolute path printed by `command -v simbox` as the JSON `command` or after `--`. For example, run `claude mcp add simbox -- "$HOME/.local/bin/simbox" mcp`.

**For Codex CLI (uses TOML config):**

```bash
codex mcp add simbox -- simbox mcp
```

**Python-only wheel with a source-built or standalone binary**

On Linux ARM64, musl, or older glibc, `simbox` still runs the Python CLI after you build `simbox-v2`. Use the native executable for MCP. If your agent can't find it on `PATH`, replace `simbox-v2` with its absolute path.

```json
{
  "mcpServers": {
    "simbox": {
      "command": "simbox-v2",
      "args": ["mcp"]
    }
  }
}
```

For Codex, run this command instead of the platform wheel command.

```bash
codex mcp add simbox -- simbox-v2 mcp
```

## Install manually

Use [uv](https://docs.astral.sh/uv/getting-started/installation/) with Python 3.12 or newer:

```bash
uv tool install simbox==0.4.1
```

- On **Linux x86-64 with glibc 2.39+ (`manylinux_2_39_x86_64`, e.g., Ubuntu 24.04+) and macOS (Apple Silicon or Intel)**, this installs the `0.4.1` platform wheel with both the native Rust verification engine (`simbox mcp`, `snap`, `fork`, `chaos`, `diff`, `equiv`, `shrink`, `bisect`) and all Python mobile orchestration commands.
- On **Linux ARM64, musl, or older glibc distros (such as Ubuntu 22.04 / Debian 12)**, `uv` installs the Python-only universal wheel. To add native verification, build `simbox-v2` with Cargo and use it in place of `simbox` in the native examples below.

  ```bash
  git clone https://github.com/anshpay/simbox.git
  cd simbox
  cargo install --path crates/simbox-cli --locked --bin simbox-v2
  ```

- From a **local Git checkout** (Python commands only), run `uv tool install .`.
- If your shell says `simbox: command not found`, run `uv tool update-shell` (or `pipx ensurepath`) and open a new terminal.

## Try the AI-agent verification loop (offline, 5 seconds)

Requires native commands (`simbox help` succeeds — included in the platform wheel on Linux x86-64 glibc 2.39+ and macOS). On Python-only installs, skip to [Run an offline multi-device workflow check](#run-an-offline-multi-device-workflow-check) below.

Generate a starter spec and sample world, then verify it:

```bash
mkdir simbox-verify-demo
cd simbox-verify-demo
simbox init-spec
simbox verify --spec example.simspec --world example.simspec.world --json
```

In `example.simspec.world/settings.json`, change `enabled` under `sync` from `true` to `false`. Run the same `verify` command again. Simbox reports the failing JSON Pointer `/sync/enabled`.

Want to see your agent catch a real SQLite migration + duplicate-charge HTTP retry bug, reduce the failing trace, bisect the regression, and check the fix? Run the [offline expense demo](../examples/offline-expense/README.md) or read the [native verification & MCP guide](../crates/simbox-cli/README.md).

## Run an offline multi-device workflow check

Works on every Python 3.12+ host with zero devices or Apple downloads:

```bash
mkdir simbox-demo
cd simbox-demo
simbox fabric init
simbox fabric validate
simbox workflow list
simbox workflow run verify-pr --json
```

Look for `"ok": true` and `"sweep_cases": {"pr-visual": 48}` (or `{"pr-visual": 8}` if you initialize with `simbox fabric init --no-duo`). This checks all references and expands your test matrix offline without booting devices or downloading Apple tools.

Ready for a real cross-machine comparison? Follow [Build once on a Mac and compare on Linux](../examples/linux-mac/README.md) (it also includes a single-machine fixture test), or check [Backend capabilities](PARITY.md) for Android APK checks.

## Optional Linux simulator setup

Follow these steps if you want a local iPhone simulator on a Linux desktop. Allow for a large iOS runtime download and, if needed, a separate Xcode download.

> **Read this first.** Apple's terms limit Xcode, its SDKs, and its simulators to Apple computers running macOS, even for local testing. Breaking them can put your app and your team's developer membership at risk. See [Apple licensing risks](../NOTICE.md#apple-licensing-risks).

### 1. Check what you need

- **CPU:** 64-bit Intel or AMD Linux machine (ARM64 Linux cannot run `x86sim`; use a [macOS VM](macos-vms.md) instead).
- **Disk:** Allow 45 GB free for iOS (~13 GB each for Apple Watch or Apple TV).
- **Memory:** At least 3 GB free RAM per running simulator.
- **GPU:** Any NVIDIA, AMD, or Intel GPU with Vulkan drivers is strongly recommended (otherwise rendering falls back to CPU).

### 2. Download Xcode if needed

Recent x86sim versions can boot without Xcode. Follow these steps if setup requests Apple simulator parts or you need the iOS SDK for `simbox setup --dev`.

1. Sign in at <https://developer.apple.com/download/all/> (a free Apple ID works).
2. Download **Xcode 27** as a `.xip` file. Leave it packed — Simbox extracts what it needs.

Simbox automatically looks for `Xcode*.xip` in `~/Downloads` and your current folder. If yours is elsewhere, pass `--xcode /path/to/Xcode.xip`.

### 3. Run guided setup

Preview what is missing without changing anything:

```bash
simbox setup --dry-run
```

Then run setup for real:

```bash
simbox setup
```

Simbox shows the plan and asks before downloading. It checks your host, installs the SHA-256-verified [x86sim](https://github.com/x86sim/x86sim) engine, extracts any required parts from your Xcode archive, fetches the iOS runtime, and creates a simulator named `iphone`.

If setup stops halfway, fix the issue and run `simbox setup` again — finished steps are skipped automatically.

### 4. Start and stop your simulator

```bash
simbox start
simbox open
```

`simbox start` waits until the home screen is ready. The very first boot of a new runtime takes a few minutes while caches build; later starts are much faster (and `simbox turbo freeze` / `thaw` wakes in under a second).

When you are done:

```bash
simbox stop
```

## Where to go next

- **Add iPad, Watch, TV, or iPhone Duo & drive UI with agents:** [Simulators](simulators.md)
- **Build, test, mock APIs, and debug apps:** [Building apps](building-apps.md)
- **Run full macOS 26/27 VMs:** [macOS VMs](macos-vms.md)
- **Fork and diff saved app data in CI:** [Fork and checkpoint app files](state-fork.md) · [Compare saved app data](state-diff.md)
- **Stuck on something?** [Troubleshooting](troubleshooting.md)

Enable shell tab completion for your shell:

```bash
# Bash
mkdir -p ~/.local/share/bash-completion/completions
simbox completion bash > ~/.local/share/bash-completion/completions/simbox

# Zsh (ensure ~/.zsh/completions is in your $fpath before compinit in ~/.zshrc)
mkdir -p ~/.zsh/completions
simbox completion zsh > ~/.zsh/completions/_simbox

# Fish
mkdir -p ~/.config/fish/completions
simbox completion fish > ~/.config/fish/completions/simbox.fish
```

# Changelog

All notable changes to `simbox` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **CarPlay session contract.** `simbox carplay` starts isolated sessions with leases, ports, and display/app profiles, including Charge a Smile and the 800×480 default size. Session reads and changes require the lease token. On a Mac, `mac-sim` can enable the external display and capture with `simctl`. Linux attach uses the iOS 27 TVOut path when the host can bind a scale-2 framebuffer and a private cache copy; otherwise enable names the missing condition and writes no frame. Linux `simbox carplay tap` creates the CarPlay touch service on first use and sends digitizer down/up to the device `simhid.sock`. Optional `SIMBOX_CARPLAY_SCREEN_FIX` loads `screenfix.c`, which fills a 0×0 PurpleTVOut size with 720×480 pixels and 150×100 mm. Each device has one live lease, and stop or expiry detaches the display that the session attached. On Linux that stops the device. See [CarPlay sessions](docs/carplay.md).

### Removed

- **The `mac-tart-vm` backend.** Simbox no longer runs macOS virtual machines on a Mac through Tart. It had only been tested with mocks. A `simbox.toml` or saved record that still names it gets an error that says so and what to do, and your Tart virtual machines are not touched. macOS virtual machines on Linux (`linux-kvm-vm`), simulators on a Mac (`mac-native`) and real iPhones (`physical-ios`) stay.

### Fixed

- **Engine downloads no longer fail when one of GitHub's servers cannot be reached.** Simbox used its whole time limit trying to connect to the first address it was given. It now tries the next address after 5 seconds, and gives the last one the full limit.
- **A helper process ending no longer stops a freeze.** A freeze tied to one simulator was refused when one of that simulator's short-lived helper processes ended while Simbox was checking it. Once the system confirms such a helper has ended, Simbox now checks the simulator again, and still refuses if it cannot confirm that everything is paused.
- **The console starts again when a job was still waiting for a worker.** If the console stopped while a build or other job was waiting for a remote worker, the next `simbox serve start` crashed. It now starts and marks that job as failed.
- **Stopping an engine install part-way keeps the version you had.** If you press Ctrl-C or the install fails while `simbox engine install` is switching versions, Simbox puts the previous version back.

## [0.5.0] - 2026-12-24

### Added

- **Motion replay.** `simbox play RECORDING STEP` plays recorded accelerometer and gyroscope readings into a running Android emulator, or an iPhone or iPad simulator, then puts the earlier values back. A made-up Android tilt is included in `examples/motion`. On an iPhone simulator, a made-up tilt works but turning speed does not yet: with x86Sim 0.18, an app reads the gyroscope about 57 times too small, and `simbox play` says so in its result. A real iPhone recording has not been played there yet.
- **Compare a simulator with a real phone.** `examples/parity-probe` has a small Android app that records how a phone handles files, a database, the app lifecycle and motion, and a tool that compares two such recordings: what matched, what differed and what was not tested. The iPhone version of the app comes later.
- **`simbox run` shows what it needs first (#246).** It lists every missing setup step and download before it begins, continues an interrupted download when the server supports it, and prints a link for watching the simulator in your browser. `--dry-run` only shows the plan, and `--no-browser` skips the viewer.

### Changed

- **Simulator engine version.** Simbox now installs x86Sim v0.18.0, the version it is built for, instead of whichever release is newest. `simbox setup` and `simbox run` replace an older engine after you agree, and stop with instructions if yours is newer or set by `SIMBOX_X86SIM_BIN`. Set `SIMBOX_X86SIM_TAG` to use another version. v0.18.0 was checked against its public source and release notes, and has set up and started one iPhone 18 Pro on iOS 27.2 on one Linux laptop.
- **`simbox dev ship` now stops before a store or notarized build unless you have accepted the risk yourself.** x86Sim v0.18.0 asks you to accept that building with Apple's SDK on a PC that is not made by Apple is outside Apple's terms. Simbox shows that notice and does not accept it for you. To stay within the terms, ship from a Mac or a hosted Mac build service. Builds with `--simulator` are not affected.
- **Clearer warnings before you sign an app.** The notice and the app guide still tell you to use an authorized Mac. They now also say that the Mac and Linux signing routes are both experimental, and that signing on Linux is at your own risk.
- **A running Android emulator needs only `adb`.** `simbox driver` refused to use one when `ANDROID_HOME` was not set or the `emulator` program was missing, and did not say why. It now uses it. When none is running, the error gives the reason.
- **`adb` set to use another computer is refused.** Simbox reaches the emulator's console on this computer, so with `ADB_SERVER_SOCKET` or `ANDROID_ADB_SERVER_ADDRESS` pointing elsewhere it could mix up two emulators. It now says so and stops.

### Fixed

- **Native iPhone simulator driver.** It looked for x86Sim simulators in a place x86Sim does not use, so it recognised none. It now finds them where x86Sim keeps them, and refuses to save, restore, freeze or delete one it cannot fully identify. Finding a simulator, playing a made-up tilt, and refusing to save or stop one have been tried on a real x86Sim 0.18 iPhone. Saving and restoring app data is not supported yet.
- **A running iPhone or iPad simulator can be used when there is no room for another.** On a computer with 16 GB of memory, one running simulator leaves less free than x86Sim wants before it starts a second. Simbox took that to mean x86Sim could not be used at all, and `simbox play` and `simbox driver` stopped with `no ready node is available`. They now use the running one. Starting another is still refused, and the error gives x86Sim's reason.
- **`simbox play` and `simbox driver` find the x86Sim that `simbox setup` installed.** They looked only for a copy you had put on `PATH` or in Simbox's folder yourself, so after a normal install they said `x86sim binary not found`. Your own copy is still used first. On a computer without FUSE, the AppImage is unpacked for each command instead. If you keep x86Sim's files in another folder with `X86SIM_DATA`, they now use that folder too.
- **Simulator commands no longer fail when an unrelated program exits.** While looking for a simulator's processes, Simbox could stop with `driver I/O failed` if any program on the computer closed at that moment. A program that has exited is now treated as gone.
- **`simbox driver reconcile` no longer calls a running Android emulator gone** because the current `adb` server does not list it. It also checks that the emulator's console is closed.
- **`--json` works before the command too**, as in `simbox --json status`. An unknown command now gets an error that lists the native commands as well (#247).
- **Damaged QEMU replay logs are reported as damaged.** Damage in the middle of a log used to end in a crash or a timeout. It is now found before the replay starts, or reported as `InvalidImage` at the deadline (#248).

## [0.4.2] - 2026-12-22

### Added

- **Static Linux builds (#235).** Static Linux builds for x86-64 and ARM64. PyPI wheels with native commands now install on older glibc (Ubuntu 20.04 and 22.04, Debian 11 and 12), musl and ARM64 hosts. Hosts with glibc 2.39 or newer keep the existing x86-64 wheel.
- **Standalone installer and GitHub Action (#240).** `install.sh` downloads the native engine from GitHub Releases, checks its SHA-256 digest and installs it as `simbox-v2` with no Python needed. A GitHub Action (`uses: anshpay/simbox@<tag>`) installs `simbox-v2` and can check a world against a `.simspec`.
- **MCP registry metadata (#241).** Added `server.json` describing the stdio MCP server for registry clients.

### Fixed

- **Journal locking (#232).** `FileJournal` explicitly releases its `flock` on drop so parallel processes no longer keep the journal locked.
- **CLI (#239).** `setup` explains when Xcode is required, `run` shows how to view the app in a browser, and errors give examples of valid `equiv` arguments and invariant kinds.
- **Android Quick Boot (#242).** Checkpoint digests ignore the QCOW2 L1 `COPIED` bit. Restore still accepts digests saved by v0.4.1 through a legacy fallback.
- **SQLite (#243).** Schema comparisons now detect changes to partial index `WHERE` predicates, expression index formulas, `GENERATED ALWAYS AS` columns and `ON CONFLICT` clauses.

## [0.4.1] - 2026-12-21

### Fixed

- **World storage and replay (#225).** Linux stops QEMU when its parent dies. Replay recovers abandoned staging directories, rejects unknown metadata fields and reports child failures after a disconnect. `MultiWorld` rejects reused operation IDs and tolerates changes, unreadable directories and deep trees in independent writable forks. `WorldStore` rejects hard-linked files and identifies invalid paths in capture errors.
- **Android (#226).** Quick Boot can capture a new checkpoint after restore and validates its local parent chain. Failed saves clean up the reserved checkpoint. Diagnostics distinguish lease contention before mutation, an already clean slot and missing console credentials.
- **MCP (#227).** The server bounds stdin frames, skips blank lines, rejects parent path components and keeps source lines out of TOML errors. Cancellation stops active child commands. Driver schemas specify identity fields by driver, and `simbox_shrink` checks the command and retry count before file access.
- **SQLite (#228).** `diff` and `equiv` compare triggers, views, column order, collations, `CHECK` constraints and foreign-key deferral timing. Numeric assertions agree on equal integer and real values such as `42` and `42.0`.
- **HTTP and traces (#229).** Equivalent decimal spellings compare equally in JSON and TOML and produce the same fallback HTTP operation identity. Transcript diffs detect acknowledgement changes. Only `2xx` responses consume the `drop_after_commit` budget. `shrink` accepts its own empty trace output.
- **CLI (#230).** Mixed Python and Rust installs handle global logging flags, command help and missing `.simspec` or world arguments. Help documents exit codes, Bash, Zsh and Fish completions include native commands and the changelog links to the correct parity section. Driver routing preserves refusal reasons and probes no longer report success with zero ready drivers. `fork`, `diff`, `equiv --from` and `verify --world` accept store digests and sealed `.simworld` paths. Forks and comparison copies are writable. Unix file-size limits produce structured errors with `--json`, and `recover-staging` removes abandoned work.

## [0.4.0] - 2026-12-21

### Added

- `simbox-world` can snapshot 2–32 cooperating participants as one generation, recover interrupted publication and fork isolated copies (#203).
- QEMU `icount`/`rr` supports deterministic time travel between recorded instruction checkpoints. The controller returns a replay plan with the first observed divergence (#204).
- Added kernel deductive proof specifications, expanded lease refinement to 395 transitions and documented the [proof scope and assumptions](docs/v2/PROOFS.md) (#205).

### Verification and limits

- On x86-64 Linux at `3d0e2811647df719f3c71ab044ceb27d79780b85` before the version bump, 14 coordinated snapshot integration tests, eight unit tests and a rollback control passed. Each participant must fence all writers and new opens. Deadlines are cooperative between filesystem operations. Undrained messages and external services remain outside the snapshot.
- QEMU 11.1.90 (development build) passed live replay with reflink and forced copy. A fresh process reproduced an injected register mismatch from disk. Replay supports only a diskless x86 PC under TCG, with no network or passthrough. External effects remain uncontrolled. Comparison covers sampled registers and QMP events only. See [reproduction and limits](docs/PARITY.md#qemu-record-and-replay).
- Rust and Cargo 1.99.1 ran the kernel tests. Kani 0.68.0 with CBMC 6.11.0 verified 9/9 bounded harnesses. Quint 0.35.0 passed 16 directed tests and seeded simulations across five models. **Neither Verus nor Anneal ran.** Deductive verification and the remaining [release gates](ROADMAP.md) stay open.
- [Tier 0 and Android lifecycle and state evidence](docs/PARITY.md#tier-0-control) remains pinned to v0.3.0. Live sign-off is still pending for `linux-x86sim` and `mac-native`.

## [0.3.0] - 2026-12-21

### Added

- Shipped Rust mobile world drivers for `mac-native` (#211), `android` (#214) and `linux-x86sim` (#213). The [driver contract](docs/v2/DRIVERS_SPEC.md) defines staged state changes and lease fencing (#206, #209). Verification, `simbox driver` and six new MCP tools share provenance routing and device identity checks (#219).
- Added .NET MAUI setup, build, run and smoke tests (#216) and experimental Flutter Dart AOT builds for x86Sim with custom engines (#218). Updated the setup guides for users and coding agents (#217).

### Fixed

- Android Quick Boot verifies named QCOW2 snapshots (#220), preserves the lease across ADB transport rotation (#221) and uses the bound emulator console to pause disk writes while hashing overlays (#222).

### Verification

- **Tier 0** and **`android`** are live-verified on v0.3.0 at candidate `18f912d1ff0eb7f0ad336692501ddec9ae11803e`. The [Tier 0 control](docs/PARITY.md#tier-0-control) passed 8/8 and [Android lifecycle and state](docs/PARITY.md#android-lifecycle-and-state) passed 26/26 without external pauses. Neither run skipped a check.
- **`linux-x86sim`** and **`mac-native`** are implemented and mock-tested with live sign-off pending. See the [driver limits](docs/PARITY.md#tier-1-v030-mobile-world-drivers).

## [0.2.2] - 2026-12-20

### Added

- Added the runnable [offline-expense regression example](examples/offline-expense/README.md) (`examples/offline-expense/expense.py`, `demo.py`, `check.py`) exercising offline queue replay and SQLite v1-to-v2 schema migration, typed SQLite/JSON/plist/HTTP observation comparison, MCP session checks, malformed trace/evidence handling, and stale MCP clock updates (#202; see [0.2.2 verification](docs/PARITY.md#offline-expense-verification-in-022)).
- Added the minimized failing schedule (`specs/offline-expense/minimal.json`, reducing 8 events to 5 while preserving the `http_duplicate` `failure_id`), digest-pinned spec and sidecar (`specs/offline-expense/expense.simspec`, `specs/offline-expense/expense.simspec.sha256`), passing idempotent fix control, `bisect` boundary across `baseline` and `buggy`, and documented comparison and fresh-install policy in [`docs/v2/COMPARISON_POLICY.md`](docs/v2/COMPARISON_POLICY.md), wired into `crates/simbox-cli/tests/release-e2e.sh` (#202).

### Changed

- Hardened PyPI release publication to poll the PEP 691 Simple index (`application/vnd.pypi.simple.v1+json`) until all wheels and the sdist report matching SHA-256 digests before starting `verify-install`, raised the digest verification step timeout to 7 minutes, and added bounded retries (up to 6 attempts with `--refresh-package simbox`) in `.github/scripts/v2-install.sh` for transient PyPI resolution/network errors while failing fast on non-transient or digest failures (#210).

## [0.2.1] - 2026-12-20

### Added

- Added `WorldStore::with_full_copy()` for explicit bounded buffered copy fallback (bypassing native cloning and kernel copy offload) and `WorldStore::recover_staging()` with nonblocking exclusive namespace locks to clean up interrupted capture and fork stages without mutating parents or published worlds (#200).
- Added world-gate coverage for `SIGKILL` interruption after 17 synced bytes, partial write exhaustion (`/dev/full` on Linux, injected `ENOSPC` on macOS), concurrent SQLite capture convergence, and proxy rule/body/recording overflow limits, plus verified APFS, Linux Btrfs reflink, and copy-only storage measurements (#200; see [0.2.1 storage evidence](docs/PARITY.md#world-recovery-and-storage-evidence-in-021)).

### Changed

- Hardened ordered provenance routing and exact policy refusal verification across Kani bounded harnesses (two-node unwind bound 5), Quint/Apalache specs, and stateful property tests without changing runtime routing APIs (#197).
- Hardened PyPI release verification with `skip-existing` reruns, bounded metadata refetch (up to 6 attempts within 3 minutes), and mandatory SHA-256 digest matching for all wheels and sdists before running the hosted native install matrix (#207).

### Fixed

- Added an EOF probe before publishing buffered file clones so sources whose readable bytes exceed reported `st_size` (such as zero-length procfs files) fail before publication while genuine empty files still copy cleanly (#200).

## [0.2.0] - 2026-12-20

### Added

- Capture a paused application directory with `snap` and create independent writable copies with `fork`. Use `chaos` to drop a loopback HTTP reply after the server responds, then check the database to see what committed.
- Compare SQLite, structured files and HTTP mutations with `diff` and `equiv`. Check pinned assertions with `verify --world`, minimize a failing trace with `shrink` and locate a regression in a snapshot history with `bisect`.
- Run the [native commands and 13 local MCP tools](crates/simbox-cli/README.md) on x86-64 Linux and Intel or Apple Silicon macOS. Only give trusted clients access to command execution. Child processes retain the caller's privileges.

### Installation

The platform wheels combine the native CLI with the existing Python commands, including `verify --spec simbox.toml`. The standalone downloads run native commands without Python. The universal wheel and source install provide the Python commands only. See [platform coverage](docs/PARITY.md#tier-0-native-rust-world-engine).

## [0.1.7] - 2026-12-19

### Added

- [Fork and checkpoint app files](docs/state-fork.md) with `simbox state fork` and `simbox state checkpoint`. Each child records the verified parent ID and SHA-256. Keep the original for rollback because 0.1.5 and 0.1.6 cannot read children.

## [0.1.6] - 2026-12-19

### Added

- `simbox state diff --require-identical` returns exit status 1 when verified fixture contents differ while preserving the human-readable summary and the full JSON diff. Fixture names, state IDs and timestamps remain ignored.

## [0.1.5] - 2026-12-18

### Fixed

- CLI help and version commands exit with status 141 without a Python shutdown warning when a pipe closes early, including with unbuffered output.
- The xtool version command now invokes `xtool --version`.
- Remote builds pinned to a Git revision recheck HEAD before collecting the output artifact. A changed revision fails the build even when dirty files are allowed.
- State capture and restore reject a symlink at `SIMBOX_HOME/state-work` and use a private staging directory for each operation.

## [0.1.2] - 2026-12-18

Live Mac, Tart and signing verification remain open for 0.2.0.

### Added

- `simbox physical-ios` can inspect an existing trusted USB session and check a development IPA exported by an authorized Mac. The Mac bridge uses pinned SSH and manual signing. Device installation and launch still need live sign-off.
- `simbox acceptance` checks the SimboxProbe revision on a selected backend and summarizes private receipts offline. Mock coverage and missing hosts remain separate from live results.
- Linux VM routing now checks whether each QEMU binary can load before offering its runtimes.
- The generated `verify-pr` workflow now checks the project and expands planned sweep cases offline. A Linux and Mac example covers remote build, verified artifact transfer, visual comparison and replay with a loopback regression test.
- `simbox setup`: one guided, resumable command that installs the simulator engine, Apple parts, and runtime, and creates a simulator. `--dev` adds the app build tools and `--dry-run` only reports what is missing.
- Everyday commands `status`, `start`, `stop`, `open`, `screenshot`, `new`, and `run`. They accept plain device names such as `ipad`, and need no name at all when there is only one simulator.
- User guides in `docs/`, a generated command reference (`docs/commands.md`), and tests that keep documented commands, links, and the reference in step with the CLI.

#### Simbox Fabric (Slices 1–4A)

- Declare devices, nodes and policies in `simbox.toml`. Inspect inventory, explain placement and manage topology through the CLI. Track app bundles and evidence in a SHA-256 content-addressed store (#60).
- Enroll outbound workers with `simbox join`. The mesh broker leases jobs and journals operations for recovery. The hybrid runner routes builds and tests locally or to opted-in workers and transfers verified artifacts (#61, #62).
- Compare launches and screenshots with `simbox verify`, save evidence in portable `.simtrace` bundles and inspect or replay runs with `simbox replay` (#62).
- Run visual, accessibility and iPhone Duo posture sweeps with `simbox sweep`. Capture and restore portable app-container fixtures with `simbox state`. Interop adapters support simlock, agent-device, Maestro and xtool (#65).
- Added Darwin hardware checks, boot ownership evidence, parallel probes, conditional console frame requests and drivers for tethered iOS devices, Android emulators and Apple Silicon Tart VMs. The cross-process warm pool coordinates leases, standby and recovery (#75–#78).

#### Cloud and deployment (Slice 4B)

- Added the authenticated `simbox serve` console, host checks, deployment templates, guided setup, Railway template checks and an outbound Linux worker for restricted consoles (#33, #46, #47, #50).
- Added a single-service Railway trial for engine-confirmed Darling nonroot mode. A generation check prevents stale in-flight probes from repopulating `_native_cache` after setup. Simulator boot on Railway remains unverified (#57).
- Added a restricted Coolify Compose template, a single-writer Helm chart with optional outbound workers and standalone Kubernetes manifests (#86, #88).
- The Dockerfile supports amd64 and arm64. KVM probing checks `KVM_GET_API_VERSION`. GHCR publishing builds and smoke-tests both images on native `linux/amd64` and `linux/arm64` runners before publishing multi-architecture manifests (#90, #98).

#### Workflows and evidence (Phase 4)

- Resolve named `[workflows.*]` entries with `simbox workflow list` and `simbox workflow run`. The `simbox.fabric.sharding` API distributes tests deterministically across policy-eligible local and mesh nodes (#91, #94).
- Plan, apply and tear down distributed topology with `simbox fabric plan`, `simbox fabric up` and `simbox fabric down` using `--console-url`. Recovery checks the original worker enrollment (#100).
- Android now supports `verify` and `sweep`. A standard-library binary AXML parser reads the package identity from the APK manifest before installation. Device state capture and restore remain limited to Apple simulators (#101).
- Export self-contained offline HTML reports with `simbox sweep --html-report` using only the Python standard library (#96).
- Added bounded, redacted crash and network diagnostics to `.simtrace` and strictly synthetic Keychain and environment fixtures to `.simstate` (#92, #93).
- `simbox dev setup metal` installs the Metal shader compiler and linker through x86sim v0.13.3 or later. Thanks to @tualatrix (#58, #63).

### Changed
- `simbox --help` groups commands by purpose, and `simbox` without arguments shows it instead of failing with exit code 2.
- `simbox dev status` prints a readable checklist. Its `--json` output is unchanged.
- `simbox doctor` says when failed checks affect only macOS VMs.
- Advice from the simulator engine now names the equivalent `simbox` command where there is one.
- The quickstart starts with an offline workflow and links to the guided simulator setup and backend limitations.
- `assess_upstream_compatibility` reports upstream x86sim release drift separately from feature support (#95).
- Split warm-pool admission, boot verification and lease commit into separate steps, reducing `_warm_or_acquire_slot` from 1,510 to 136 lines (#97).
- Added cloud checks on pull requests, faster container smoke tests, a local test runner, duration-based test scheduling and a single-writer review handoff validator (#45, #71–#74).
- Clarified Apple licensing and submission risks, Kotlin iOS linking requirements, cellular limits and backend capabilities. Contract tests check README examples against the CLI (#44, #51, #87).

### Fixed

- Android streamed installation now passes an absolute APK path compatible with ADB. Guided start checks device health before reporting success.
- Hardened prebuilt engine cache validation and extraction failure handling. Guest JSON probes report oversized integers and excessive nesting as structured failures. Thanks to @MSedgeMC for the iPhone parser fix and @PARABOLAEngineering for guided setup and documentation.
- `simbox native boot` applies `--timeout` to startup and the Home Screen wait, each with a 360-second default. Missing-frame diagnostics point to device status and launcher logs. Thanks to @MSedgeMC for the startup fix (#67, #68, #80).
- Restored socket timeouts after bounded reads and enforced the remaining deadline (#81). Replaced regex matching of `QEMU_CONFIGURE` with a Bash-aware scanner (#82). Thanks to @MSedgeMC for both fixes.
- Aligned CLI backend choices and advertised capabilities with executable steps. Verification and sweeps now share artifact identity and preflight checks (#84, #85).
- Verified dedicated x86sim scope helpers and added a Linux pidfd syscall fallback (#79). Immediate refreeze now retries verified late `SIGSTOP` members within a bounded window (#MAIN-2, #89).
- Prevented a canceled `debloat-macos.sh` watchdog subshell from running the parent’s `EXIT` cleanup and deleting captured output (#99).
- Hardened Swift tool discovery, bounded command output and JSON parsing, and checked XCTest readiness (#43). Dev builds and CocoaPods now use UTF-8. Thanks to @omarmaarouf18 for diagnosing and testing the Flutter failure (#54, #63).
- Kept runtime disk checks finite on catalog overflow, surfaced invalid home and VM paths as structured errors, and resolved the original SSH port before snapshot restore (#30, #32).
- Made the jemalloc ABI probe test deterministic when running as root (#69).

### Security

- Enforced mandatory Apple-hardware policy at the `PolicyRouter` boundary for signing, archiving, release, Kotlin/Native linking and Xcode assets (#83).
- Rejected malformed and non-default HTTPS ports during URL validation (#28).

## [0.1.1] - 2026-12-11

### Changed
- Updated verified upstream compatibility baselines (`x86sim` `v0.12.9`, `reims-vgpu` `2026-12-07.abc5591`), wired `config.toml` resolution into `dev`, `turbo`, `host`, and `drivers` CLI commands (with native device-slug guards), and extended architecture tests to check relative import edges and private-import loopholes (#26).
- Narrowed `TRADEMARK.md` asset scope to official `simbox` logos, wordmarks, icons, and original benchmark charts (clarifying that `docs/assets/demos/` recordings depict Apple Inc. OS interfaces) and aligned `[0.1.0]` changelog entries (#24).

### Fixed
- Hardened `SIMBOX_HOME` override validation to surface unexpandable `~user` and invalid paths as structured `SimboxError` exceptions with actionable hints instead of raw `RuntimeError` tracebacks (#17).
- Ignored non-string `udid`, `name`, and `state` fields in `simctl` device JSON listings and failed closed on malformed `isAvailable` or legacy `availability` fields (#22).

### Security
- Validated HTTP `Content-Length` headers in `simbox.core.net.read_bounded_stream()` (RFC 9112 §6.3 `Transfer-Encoding` precedence, RFC 9110 §8.6 duplicate/conflicting header rejection, strict ASCII decimal parsing) to fail fast on oversized responses and reject truncated or over-length downloads while preserving partial-file cleanup (#27).
- Upgraded and pinned all GitHub Actions in `ci.yml` and `release.yml` to verified 40-character commit SHAs (#24).

## [0.1.0] - 2026-12-11

### Added
- Linux-native zero-VM Apple 27.2 Simulators (`iOS`, `iPadOS`, `watchOS`, `tvOS`, `visionOS`, foldable `iPhone Duo`) via `x86sim` and rootless Darling.
- Mac-free Apple dev loop (`simbox dev`) with Swift, `xtool`, `XCTest`, LLDB, React Native/Expo, and Flutter support.
- Zero-CPU cgroup freeze/thaw, Mach-O app bundle AOT fingerprinting, warm pools, accessibility snapshots, and host hardware tuning (`simbox turbo`, `simbox host tune`).
- Instant-on macOS 26 & 27 KVM/TCG VM orchestration (`simbox vm`, `simbox iphone`, `simbox engine`, `simbox drivers`, `simbox doctor`) powered by `reims-vgpu`, QEMU/QMP, and OpenSSH ControlMaster.
- Modular package architecture with a strict one-way dependency DAG:
  - `simbox.core` (`validate`, `fs`, `net`, `archive`, `subproc`, `host`) shared infrastructure
  - `simbox.ssh` (`config`, `mux`, `client`) OpenSSH ControlMaster & streaming client
  - `simbox.native` (`models`, `presets`, `installer`, `parsers`, `xcode`, `client`) zero-VM Apple 27.2 backend
  - `simbox.turbo` (`freeze`, `macho`, `host_tune`, `pool`, `dev`, `automation`, `runtime`, `client`) freeze/thaw, AOT cache, host tuning, and dev loop
  - `simbox.engine` (`models`, `status`, `libs`, `prebuilt`, `patches`, `source_build`) `reims-vgpu` installer and patcher
  - `simbox.optimize` (`lock`, `storage`, `pinning`, `toml_config`, `jemalloc`, `guest`, `orchestrator`) host/guest optimization pipeline
  - `simbox.cli` (`app`, `common`, `formatting`, `completion`, and per-namespace command modules)
- Packaged OpenCore hybrid driver overlay installer (`src/simbox/guest/install-driver-overlay.sh`) loaded via `importlib.resources`.
- Centralized CLI logging with global `-v`/`--verbose`, `--debug`, and `-q`/`--quiet` flags and `NO_COLOR` support.
- Configuration file support via `$XDG_CONFIG_HOME/simbox/config.toml` (`CLI flags > env vars > config.toml > defaults`).
- Zero-dependency shell completion generator (`simbox completion bash|zsh|fish`).
- Structured CLI exit codes (`ExitCode`) and upstream compatibility baseline warnings for `x86sim` and `reims-vgpu`.
- Repository hygiene and automation: `py.typed`, `ARCHITECTURE.md`, `.gitattributes`, `.editorconfig`, `.mailmap`, `.pre-commit-config.yaml`, `.github/dependabot.yml`, and `.github/workflows/release.yml`.
- CI static analysis (`mypy`), guest shell script validation (`shellcheck` + `bash -O compat32 -n`), Python 3.12–3.14 test matrix, wheel install smoke test, and architecture guardrail tests.
- Open-source MIT licensing with trademark policy (`LICENSE`, `NOTICE.md`, `TRADEMARK.md`).

### Changed
- Single-sourced `simbox.__version__` via `importlib.metadata` with a source fallback.
- Reorganized `COMMON_ISSUES.md` by engineering topic while retaining all security, concurrency, and Bash 3.2 invariants.
- Refactored monolithic test modules into focused per-package test suites preserving all regression coverage.

[0.5.0]: https://github.com/anshpay/simbox/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/anshpay/simbox/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/anshpay/simbox/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/anshpay/simbox/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/anshpay/simbox/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/anshpay/simbox/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/anshpay/simbox/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/anshpay/simbox/compare/v0.1.7...v0.2.0
[0.1.7]: https://github.com/anshpay/simbox/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/anshpay/simbox/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/anshpay/simbox/compare/v0.1.2...v0.1.5
[0.1.2]: https://github.com/anshpay/simbox/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/anshpay/simbox/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/anshpay/simbox/releases/tag/v0.1.0

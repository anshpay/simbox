# Changelog

All notable changes to `simbox` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `simbox dev setup metal` installs the Metal shader compiler and linker through x86sim v0.13.3 or later. Thanks to @tualatrix (#58).

### Fixed
- `simbox native boot` now applies `--timeout` to startup as well as the Home Screen wait. Each phase defaults to 360 seconds to allow for slow first boots and x86sim recovery (#67). Thanks to @MSedgeMC for the startup fix (#68).
- Dev builds and `simbox dev pod` now use a UTF-8 locale so CocoaPods can normalize project paths. Thanks to @omarmaarouf18 for diagnosing and testing the Flutter failure (#54).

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

[Unreleased]: https://github.com/anshpay/simbox/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/anshpay/simbox/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/anshpay/simbox/releases/tag/v0.1.0

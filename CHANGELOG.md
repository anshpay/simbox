# Changelog

All notable changes to `simbox` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/anshpay/simbox/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/anshpay/simbox/releases/tag/v0.1.0

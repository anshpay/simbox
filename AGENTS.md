# simbox — Agent & Engineering Guidelines

## Mission
Build a fast, reliable, end-to-end testable, open-source Linux orchestrator for Apple's ecosystem across `x86_64` and `aarch64` Linux hosts (NVIDIA, AMD RADV, Intel ANV, and CPU `lavapipe`) unifying:
- **Zero-VM Apple 27.2 Simulators & Mac-free Dev Loop** (`iOS`, `iPadOS`, `watchOS`, `tvOS`, `visionOS`, foldable `iPhone Duo`) powered by `x86sim`, rootless Darling, Swift/`xtool`, and cgroup freeze/thaw; and
- **Instant-On macOS 26 & 27 VMs** powered by `reims-vgpu`, QEMU/KVM/TCG, Ambrosia `vmapple`, QMP zero-CPU standby/wake, custom driver overlays, live snapshots, and SSH/`simctl` automation.

## One-click deployment requests

When a user asks for one-click deploy, cloud setup or help hosting the Simbox console, read and follow [deploy/AGENT_SETUP.md](deploy/AGENT_SETUP.md) before provisioning. A request for deployment instructions or a link alone does not authorize provisioning.

## Licensing & Legal Boundary
- **Keep the MIT license and trademark boundary intact:** `LICENSE`, `NOTICE.md`, `TRADEMARK.md`, `license = "MIT"`, and `license-files = ["LICENSE", "NOTICE.md", "TRADEMARK.md"]` in `pyproject.toml` are binding. Never commit Apple binaries, IPSWs, `Xcode.xip`, SDKs, `SimulatorHID`, `CoreSimulatorBridge`, `*.usdz`, credentials, or tokens.

## Stack & Code Quality
- Run `python3 scripts/check-invariants.py` for repository rules and `scripts/check-local.sh` for local Python and guest checks.
- **Mandatory pre-read:** Before writing or modifying any code, read [COMMON_ISSUES.md](COMMON_ISSUES.md) and [ARCHITECTURE.md](ARCHITECTURE.md), and ensure none of those past review/CodeRabbit findings or DAG boundaries are violated.
- **Python 3.12+** (`src/simbox/` package layout, `pyproject.toml`, stdlib-first with zero runtime third-party dependencies).
- **Strict typing:** Full type annotations, `from __future__ import annotations`, dataclasses/TypedDicts/Enums, `src/simbox/py.typed`, and clean `mypy src/simbox`.
- **Testing & Linting:** Every PR MUST pass `ruff check .`, `ruff format --check .`, `mypy src/simbox`, `shellcheck src/simbox/guest/*.sh`, `for f in src/simbox/guest/*.sh; do bash -O compat32 -n "$f" || exit 1; done`, and `pytest -v`.
- **Cloud compatibility:** Every PR must pass `cloud-compatibility`. Preserve restricted, CPU-only startup for both images. Exercise optional accelerators with and without their prerequisites, and keep the Python fallback working without special privileges, paid cloud accounts or Apple downloads.
- **Modular DAG discipline:** Keep shared low-level infrastructure in `src/simbox/core/`, avoid cross-module `_private` imports and circular imports, and preserve PEP 562 lazy loading in `simbox.cli`.
- **Safe subprocesses:** Never use `shell=True` with untrusted/interpolated input. Always pass argv lists, explicit timeouts, `LC_ALL=C` when parsing output, and structured error types.
- **No secrets or binaries in git:** Store all runtime artifacts under `SIMBOX_HOME` (default `~/.local/share/simbox`).
- **Verification discipline:** Verify every host interaction defensively (SHA-256 checksums on downloaded release archives, atomic file writes via temp+rename, `dir_fd` anchoring where applicable, and explicit disk-space guards before allocating/downloading large images).

## Engineering handoffs
For work that spans multiple agents or sessions, start with [the engineering record](docs/engineering/current-state.md). Confirm the active branch and owner. Use the [candidate handoff](docs/engineering/handoffs/README.md) before transferring verification or publishing responsibilities.

## v2 Rust workspace and release gates

Read the [v2 architecture](docs/v2/ARCHITECTURE.md), [release gates](ROADMAP.md#release-gates) and [release process](docs/v2/RELEASE_PROCESS.md) in addition to the Python pre-read above. Keep the MIT and Apple provenance rules across all distributions.

- Keep dependencies downward from CLI through verification and world effects to a pure kernel. Use Rust 2024 and inherit workspace lints. Deny production `unwrap`, `expect` and `panic`. Document and isolate any necessary unsafe host boundary. Use typed errors, bounded I/O, explicit deadlines and atomic, path-safe publication.
- Commit `Cargo.lock`. Run `cargo fmt --all --check`, `cargo check --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked` on Linux and macOS. Keep Turmoil deterministic, record failing seeds and retain passing controls. All Python, guest and cloud checks still apply.
- Change Quint specs alongside protocols. Run model typechecks, tests and seeded invariant checks as in [v2 CI](.github/workflows/v2-ci.yml). For kernel changes run `cargo kani -p simbox-kernel --lib` and document bounds. Nightly repeats proof checks. Do not describe simulation or bounded evidence as a general proof.
- Keep Tier 0 unprivileged and free of device, VM and container requirements. Test optional accelerators and fallbacks separately. Never silently route a native operation to a weaker backend.
- Send small PRs to `main`. A PR may add at most 500 lines of product code; tests, docs, lockfiles, snapshots and sample data do not count, and deletions never do. Code moved into another file counts, unless most of the file moved with it. If the PR cannot be split, say why under a `## Size exception` heading. Require an independent reviewer from another lane on the CI-green SHA before merge. Review resource limits, panic paths, symlinks, timeouts and end-to-end failures. Finish one small, verifiable milestone before starting the next.

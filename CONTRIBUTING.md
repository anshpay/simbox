# Contributing to simbox

Thank you for your interest in contributing to **simbox**!

## Development Setup

`simbox` uses pure Python 3.12+ standard library at runtime (zero third-party runtime dependencies) and `pytest`, `ruff`, and `mypy` for development:

```bash
git clone https://github.com/anshpay/simbox.git
cd simbox
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running Checks

Install `shellcheck` alongside the Python development dependencies (`pip install -e ".[dev]"` or `uv pip install -e ".[dev]"`). `./scripts/check-local.sh` runs Ruff lint, Ruff format, `mypy`, `shellcheck`, Bash 3.2 syntax checks, and pytest from your active virtual environment or `.venv`:

```bash
# Fast inner loop while editing: runs only tests impacted by branch/uncommitted changes
./scripts/check-local.sh changed

# Re-run only previously failed pytest tests after fixing an error
./scripts/check-local.sh failed

# Focus on specific test files (skips xdist startup for 1-2 small suites)
./scripts/check-local.sh tests/test_remote_worker.py tests/test_cli_ux.py

# Full test suite without coverage
./scripts/check-local.sh fast

# Complete verification with coverage (default when no argument is given)
./scripts/check-local.sh full
```

For stacked PRs targeting a non-`main` base branch, pass `SIMBOX_BASE_REF=<base-branch> ./scripts/check-local.sh changed`.

Before pushing a larger batch of edits, you can optionally run a local CodeRabbit pre-push check to catch issues before opening or updating a PR:

```bash
coderabbit review --agent --gate major --uncommitted --include-untracked
```

GitHub Actions still runs Python 3.12 through 3.14, packaging (`wheel-smoke`), shell checks, and `cloud-compatibility` on every PR.

The quick preset runs fabric interop and warm-pool tests. If automatic review skips a stacked base branch, request one incremental review after pushing the batch.

## Changing commands or docs

- User guides live in [docs/](docs/README.md). Tests check that every `simbox` command shown in them is valid and that links work.
- `docs/commands.md` is generated. After changing a command, option, or help text, run `python scripts/gen_command_docs.py`.
- Every command and option needs help text. A new top-level command also needs a place in `COMMAND_GROUPS` in `src/simbox/cli/app.py`.
- Keep the everyday commands (`src/simbox/cli/everyday.py`) few and simple. Put advanced options in `simbox native`, `simbox dev`, or `simbox turbo`.

## Cloud compatibility

Every PR to `main` must pass `cloud-compatibility`. It checks the deployment templates and runs both images without GPU access, KVM or extra Linux capabilities. Browser tests cover login, the restricted console, report export and persistent access after container replacement. No cloud account is needed.

When adding an accelerator, test both the accelerated path and the Python fallback. Include missing devices, unavailable optional binaries and unsupported engine versions. Keep the console usable when a workload is unavailable. Document hardware results separately in the [deployment guide](deploy/README.md).

## Contribution Guidelines

- **Hardware portability:** Never hardcode vendor-specific assumptions (NVIDIA, AMD, Intel, CPU `lavapipe`, or `aarch64` Linux should all degrade or optimize gracefully).
- **Zero runtime dependencies:** Keep `pyproject.toml` runtime `dependencies = []` (stdlib-only) unless explicitly discussed in an issue first.
- **Architecture boundaries:** Follow the one-way dependency DAG documented in [ARCHITECTURE.md](ARCHITECTURE.md) and review [COMMON_ISSUES.md](COMMON_ISSUES.md) before modifying security-sensitive or guest-script code.
- **Defensive host operations:** Validate external inputs, check disk headroom before large downloads/allocations, use atomic temp+rename writes, and verify SHA-256 checksums on managed downloads.
- **No proprietary Apple assets:** Never commit Apple binaries, IPSWs, `Xcode.xip`, SDKs, `SimulatorHID`, `CoreSimulatorBridge`, `V68.usdz`, credentials, or tokens.
- **Tests:** Every CLI flag, bug fix, or backend behavior change should include unit tests in `tests/` (mocking subprocess/host interactions cleanly so CI runs on standard Linux runners without GPUs or KVM).

## Pull Requests

1. Fork the repository and create a focused branch from `main`.
2. Keep commits clear and scoped.
3. Fill out the pull request template with what changed and how you verified it.

## Forks and branding

If you want changes outside our scope, you are welcome to fork the MIT-licensed source code. That license covers the source code only, not the **simbox** name, logos, or branding. Any fork or derivative project must use its own branding and make it unmistakably clear that it is unofficial and not affiliated with or endorsed by the `simbox` author. Using our name, logo, or branding without making it unmistakably clear that your project is unofficial, or indicating that an unofficial project is an official version of `simbox`, is unlawful and will be pursued to the full extent of the law. Truthful, plain-text attribution is fine; see [TRADEMARK.md](./TRADEMARK.md).

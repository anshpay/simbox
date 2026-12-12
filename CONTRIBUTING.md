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

Before opening a pull request, run linting, formatting, type checking, guest shell verification, and the full test suite:

```bash
ruff check .
ruff format --check .
mypy src/simbox
shellcheck src/simbox/guest/*.sh
for f in src/simbox/guest/*.sh; do bash -O compat32 -n "$f" || exit 1; done
pytest -n auto
```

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

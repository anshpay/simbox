## Problem

Who is affected and what goes wrong?

## Change

What changes for them?

## Surfaces

Describe the impact on each applicable surface.

- Rust CLI / workspace
- Python wrapper
- MCP
- Docs / Help
- Cloud-compat

## Proof

Show the same reproduction before and after. Include commands, host details and results.

- [ ] `python3 scripts/check-invariants.py`
- [ ] `ruff check .` and `ruff format --check .`
- [ ] `mypy src/simbox` and `pytest -v`
- [ ] `cargo fmt --all --check` and `cargo check --workspace --locked`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked`
- [ ] Cloud-compatibility passes for both images, including fallback checks for accelerator changes.
- [ ] Verified artifact provenance and excluded proprietary Apple files, secrets and personal paths.

## Tests kept

Which regression does each retained test catch? Write “none” if applicable.

## Not shown / Unverified

List skipped checks, platforms and hardware, or write “none”.

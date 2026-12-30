# From main to Production

[Release gates](../../ROADMAP.md#release-gates) define what must work. Every release has one publisher and a different reviewer. Follow the [candidate handoff](../engineering/handoffs/README.md) for the exact pushed commit. No production tag is created by Nightly.

## 1. Merge a small change

Open a PR to `main`. Require Python CI, `cloud-compatibility`, [v2 CI](../../.github/workflows/v2-ci.yml) and any applicable packaging checks. v2 CI leaves out the Mac Rust jobs when a PR stays inside the paths listed in the `scope` job of [its workflow](../../.github/workflows/v2-ci.yml). Other PRs run the Mac jobs on Intel only, because GitHub often has no Apple-chip Mac free. The push to `main` runs every Mac job, and [a retry workflow](../../.github/workflows/retry-missing-macs.yml) restarts a run up to three times when missing machines are the only reason it stopped. Restart it by hand if anything else failed too. Run adversarial review after CI passes. Check panic paths, input and resource limits, symlink containment, timeouts, failure recovery and real end-to-end evidence. Recheck the head, base, threads and checks before merging. A changed head needs new evidence.

## 2. Inspect Nightly

[The Nightly workflow](../../.github/workflows/v2-nightly.yml) runs on every main push and daily at 02:23 UTC. PRs touching native packaging also exercise the build, except the Apple-chip one, without publication rights.

- Run the Linux and macOS Rust gates. Check Quint models and Kani harnesses when present. An absent model during bootstrap supplies no proof.
- Build `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin` and `x86_64-apple-darwin` on matching hosts. Run each binary and install its mixed wheel in a disposable environment outside the checkout. Validate Python module invocation.
- With `python-compat`, [the smoke script](../../.github/scripts/v2-smoke.sh) checks the hash-pinned 0.1.7 wheel, upgrades it, checks legacy dispatch and the native verbs, runs the SQLite/HTTP scenario and rolls back. A Python version beyond 0.1.x requires this feature and matching Rust metadata.
- Collect five binaries and five wheels in `nightly-dist` with `SHA256SUMS.txt`. The [image workflow](../../.github/workflows/docker.yml) tests CPU and GPU targets on native amd64 and arm64 runners before publishing `:nightly` and `:nightly-gpu`. Verify the rolling GitHub prerelease points at the expected commit.

Treat the rolling URL as mutable. Keep the successful run ID and SHA. If a run fails during publication, disregard the rolling assets until a complete run succeeds. Download the run artifact for inspection and run `sha256sum -c SHA256SUMS.txt` on Linux or `shasum -a 256 -c SHA256SUMS.txt` on macOS in the extracted directory. Restore execute permission on raw binaries after checking hashes.

## 3. Promote the first qualified commit

1. For 0.2.x and later, confirm the [Nightly gate and the part of the Production gate that comes before the tag](../../ROADMAP.md#release-gates), including the passing control, the minimized failure and clean rollback. Steps 4 and 5 cover the checks after publishing. Align `Cargo.toml`, `pyproject.toml`, `server.json`, the Python fallback version and the changelog through a reviewed PR. Use the new main commit's own successful Nightly.
2. Verify the PyPI trusted publisher, `pypi` environment and `PUBLISH_PYPI=true` repository variable. Record the previous release, manifest and GHCR digests. Create an annotated `vX.Y.Z` tag on the tested main SHA and push just that tag. Never move a production tag.
3. [Release](../../.github/workflows/release.yml) validates the Python version, reruns Python checks, builds the sdist and pure wheel, and checks the non-editable installation including package data. The 0.1.x maintenance path needs no Rust artifacts. For 0.2.x and later, require matching Cargo metadata, proofs, specs and the end-to-end script. Retrieve the successful main Nightly artifact for that commit and compare all ten hashes before staging.
4. Publish the GitHub assets and verify the downloaded manifest and files. Trusted Publishing sends only wheels and the sdist to PyPI. Check PyPI file hashes. A skipped PyPI job is incomplete production delivery. For 0.2.x and later, also verify the image workflow's multi-architecture manifests, version tags and stable CPU/GPU aliases. After checking that the published PyPI description includes the MCP ownership marker and the version matches `server.json`, an authenticated maintainer can run `mcp-publisher publish` manually.
5. For 0.1.x maintenance tags, confirm that `build-and-verify` installed the pure wheel in a clean virtual environment and checked the CLI and package data. For 0.2.x and later, also require all five `verify-install` jobs to pass. The [installation check](../../.github/scripts/v2-install.sh) uses an empty tool directory on each host. Nightly installs from the native build directory. Production installs the tagged version from PyPI, compares the installed executable with the one in the promoted platform wheel, runs legacy commands and replays the expense scenario.

Record the release URLs, installation results and digests. Keep one milestone in progress until all applicable channels are verified.

## 4. Recover a failed rollout

Stop promotion on any discrepancy. Preserve the release run and offending hashes. Restore the previous known-good container by digest and reinstall the preceding Python package in an isolated environment. For the first release use `uv tool install --force simbox==0.1.7`. Check version, help, `acceptance --help`, completion, the console health endpoint and a disposable state fixture. Keep the original data untouched when testing an older reader.

A broken PyPI release can be yanked. Publish fixes under a fresh patch version after another green Nightly. Never overwrite published files to disguise a mismatch. For partial publication compare every existing file with the candidate before retrying a missing channel.

# Verification matrix

Run from a clean candidate checkout. Confirm the source path used by Python belongs to the candidate. Test ephemeral data under an isolated home. Record commit, platform, result and evidence separately.

| Change | Focused evidence | Acceptance |
| --- | --- | --- |
| Handoff rules | `python -m pytest -q tests/test_review_handoff.py` | Stale, malformed and partial records block the handoff. |
| Warm-pool leases | Run the lifecycle model where present, then the warm-pool suite | Competing owners, same-owner replacement and delayed release preserve identity and generation. |
| Freeze and recovery | Run the Linux driver, Turbo, topology and warm-pool suites | Check actual effects and the surviving files as well as the result. |
| Native readiness | Run the x86sim and bridge suites | On a reviewed live candidate, boot, stop and immediately reboot. Record time to home and inventory readiness separately. |
| Container startup | Build both Dockerfile targets and run the repository deploy smoke against each with capabilities dropped | Both start on CPU alone, serve the console and preserve data across restart. Check accelerator availability and fallback separately. |
| Release | Full repository checks, independent review and a live verdict on the same revision | Recheck base, head, checks and outstanding comments immediately before acceptance. |

Use `bash scripts/check-local.sh full` where available. For focused feedback on a fabric checkout, use `bash scripts/check-local.sh tests/test_fabric_warm_pool.py tests/test_fabric_drivers_linux.py tests/test_turbo.py`. Include the model and topology suites when relevant. The runner options vary by branch. Verify them with `bash scripts/check-local.sh --help`. Keep all checks in [AGENTS.md](../../AGENTS.md), including cloud compatibility.

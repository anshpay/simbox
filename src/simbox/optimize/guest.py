"""macOS guest optimization script resolution and structured output parsing."""

from __future__ import annotations

import contextlib
import importlib.resources
import re
from collections.abc import Iterator, Sequence
from pathlib import Path

from simbox.errors import SimboxError
from simbox.optimize.lock import VmManagerProtocol


def _find_counted_header(lines: Sequence[str], title: str) -> tuple[int, int] | None:
    """Return the index and count of the first ``title (N):`` line."""
    for idx, line in enumerate(lines):
        if match := re.match(rf"^{title}\s*\(([0-9]{{1,9}})\)\s*:$", line):
            return idx, int(match[1])
    return None


def _bullet_items(lines: Sequence[str], bullet: str) -> list[str]:
    """Collect the bulleted lines up to the first line that is neither bulleted nor blank."""
    items: list[str] = []
    for line in lines:
        if line.startswith(bullet):
            items.append(line[len(bullet) :].strip())
        elif line:
            break
    return items


def parse_guest_optimize_summary(guest_out: str) -> tuple[str, str]:
    """Parse debloat-macos.sh summary into `(step_status, concise_detail)`."""
    lines = [line.strip() for line in guest_out.splitlines()]
    title = "=== simbox macOS debloat summary ==="
    if title in lines:
        lines = lines[lines.index(title) + 1 :]

    applied = _find_counted_header(lines, "Applied")
    applied_count: int | None = None
    if applied is not None:
        applied_idx, applied_count = applied
    else:
        uncounted = [idx for idx, line in enumerate(lines) if line.startswith("Applied")]
        if not uncounted:
            return "applied", "Completed guest optimization"
        applied_idx = uncounted[0]
    header = lines[applied_idx]
    lines = lines[applied_idx + 1 :]
    items = _bullet_items(lines, "+ ")

    skipped_count = 0
    if skipped := _find_counted_header(lines, "Skipped/Warnings"):
        skipped_count = len(_bullet_items(lines[skipped[0] + 1 :], "- ")) or skipped[1]
    suffix = f" ({skipped_count} skipped/warning(s))" if skipped_count else ""

    if items:
        preview = ", ".join(items[:6])
        if len(items) > 6:
            preview += f" (+{len(items) - 6} more)"
        return "applied", f"Applied {len(items)} optimization(s): {preview}{suffix}"
    if applied_count == 0:
        return "skipped" if skipped_count else "applied", f"Applied 0 optimizations{suffix}"
    if applied_count is not None:
        return "applied", f"Applied {applied_count} optimization(s){suffix}"
    return "applied", f"{header.rstrip(':').strip()}{suffix}"


@contextlib.contextmanager
def resolve_debloat_script(vm_manager: VmManagerProtocol) -> Iterator[Path]:
    override = vm_manager.paths.home / "guest" / "debloat-macos.sh"
    if override.is_file():
        yield override
        return
    resource = importlib.resources.files("simbox.guest").joinpath("debloat-macos.sh")
    if not resource.is_file():
        raise SimboxError(
            "Packaged guest script 'debloat-macos.sh' not found",
            hint=f"Reinstall simbox or provide an override at {override}.",
        )
    with importlib.resources.as_file(resource) as resolved:
        yield resolved

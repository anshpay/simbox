"""CarPlay frame review. Reports checks; it does not invent a frame."""

from __future__ import annotations

from pathlib import Path

from simbox.carplay.linux import IOS27_HEIGHT, IOS27_WIDTH, TVOUT_DISPLAY_ID, accept_carplay_frame
from simbox.errors import CarPlayError


def review_frame(path: Path, *, phone_png: Path | None = None) -> dict[str, object]:
    """Return a review report for one captured file."""
    report: dict[str, object] = {
        "path": str(path),
        "display_id": TVOUT_DISPLAY_ID,
        "expected_size": [IOS27_WIDTH, IOS27_HEIGHT],
        "accepted": False,
        "black_frame": False,
        "reason": "",
    }
    if not path.is_file() or path.stat().st_size == 0:
        report["reason"] = "empty buffer"
        return report
    try:
        parsed = accept_carplay_frame(path, display_id=TVOUT_DISPLAY_ID, phone_png=phone_png)
    except CarPlayError as exc:
        report["reason"] = exc.message
        report["black_frame"] = "black frame" in exc.message
        return report
    report["accepted"] = True
    report["width"] = parsed.width
    report["height"] = parsed.height
    report["reason"] = "display 2 frame passed the CarPlay checks"
    return report

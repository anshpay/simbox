"""Read the offline-expenses fixture's pre-sync UI Automator hierarchy."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET

from simbox.errors import FabricError
from simbox.fabric.android_upgrade import UpgradeState

_TEXT = "android.widget.TextView"
_CLASSES = (_TEXT, _TEXT, "android.widget.Button", _TEXT)
_LEGACY_ROW = re.compile(r"[a-z]+[ ]+[0-9]{1,12}\.[0-9]{2} EUR")
_PENDING_ROW = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]{0,63})  [a-z]{1,120}  [0-9]{1,12}\.[0-9]{2}  [A-Z]{3}  pending"
)


def _history(listing: str, status: str) -> str:
    if status == "Pending locally":
        rows = listing.strip().splitlines()
        if not rows or any(not _LEGACY_ROW.fullmatch(row) for row in rows):
            raise FabricError("Missing or malformed expense listing")
        return "\n".join(sorted(" ".join(row.split()) for row in rows))

    rows = listing.split("\n")
    count = len(rows)
    if status != f"0 of {count} synced, {count} pending":
        raise FabricError("Expected all visible expenses to be pending")
    seen: set[str] = set()
    for row in rows:
        match = _PENDING_ROW.fullmatch(row)
        if not match or match[1] in seen:
            raise FabricError("Malformed pending expense or duplicate ID")
        seen.add(match[1])
    return "\n".join(sorted(rows))


def observe_expenses(
    snapshot: bytes, *, package: str, variant: str, apk_sha256: str
) -> UpgradeState:
    """Pair visible rows with an independently measured installed APK digest."""
    if not re.fullmatch(r"org\.simbox\.offlineexpenses(?:\.[a-z][a-z0-9_]{0,31})?", package):
        raise FabricError("Invalid offline expenses package")
    if variant not in ("old", "stable", "broken", "fixed") or not re.fullmatch(
        r"[0-9a-f]{64}", apk_sha256
    ):
        raise FabricError("Invalid expense build evidence")
    if len(snapshot) > 256 * 1024 or b"<!" in snapshot or b"\0" in snapshot:
        raise FabricError("Unsupported expense hierarchy")
    try:
        # Bounded UTF-8 above excludes DTDs and entity declarations.
        root = ET.fromstring(snapshot.decode("utf-8"))  # noqa: S314
    except (ValueError, ET.ParseError) as exc:
        raise FabricError("Malformed expense hierarchy") from exc

    if any(node.get("package") != package for node in root.iter("node")):
        raise FabricError("Unexpected expense window package")
    titles = [
        node for node in root.iter("node") if node.get("text", "").startswith("Offline Expenses (")
    ]
    if root.tag != "hierarchy" or len(titles) != 1:
        raise FabricError("Expected one expense screen")
    parents = {child: parent for parent in root.iter() for child in parent}
    layout = parents[titles[0]]
    ancestor = layout
    while ancestor is not root:
        if ancestor.tag != "node" or ancestor.get("visible-to-user", "true") != "true":
            raise FabricError("Unexpected expense window")
        ancestor = parents[ancestor]
    if len(root) != 1 or len(layout) != 4:
        raise FabricError("Incomplete expense screen")
    for node, kind in zip(
        (layout, *layout), ("android.widget.LinearLayout", *_CLASSES), strict=True
    ):
        if (
            node.tag != "node"
            or node.get("class") != kind
            or node.get("visible-to-user", "true") != "true"
            or (node is not layout and len(node))
        ):
            raise FabricError("Unexpected expense screen owner or structure")
    title, listing, button, status = (node.get("text", "") for node in layout)
    if title != f"Offline Expenses ({variant})" or button.casefold() != "reconnect and sync":
        raise FabricError("Expected the requested expense build before sync")
    canonical = _history(listing, status)
    return UpgradeState(apk_sha256, hashlib.sha256(canonical.encode()).hexdigest())

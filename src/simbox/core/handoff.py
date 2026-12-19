"""Public scoped handoff actions. Revocation stays operator-only."""

from __future__ import annotations

from types import MappingProxyType

HANDOFF_ROLES = MappingProxyType(
    {
        "dry_run": "fork",
        "fork": "fork",
        "events": "view",
        "cancel": "control",
        "cleanup": "control",
    }
)

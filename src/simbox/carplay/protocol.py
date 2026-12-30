"""Backend contract. New engines implement this protocol and register."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from simbox.carplay.models import (
    AppProfile,
    BackendCapabilities,
    CarPlayDisplay,
    DisplayProfile,
    SessionRecord,
)


class CarPlayBackend(Protocol):
    """Attach, capture, and drive one CarPlay display for a session."""

    name: str

    def probe(self) -> BackendCapabilities:
        """Report host readiness without attaching a display."""

    def target(self, udid: str) -> str:
        """Name the device a session would control. One live lease may hold each name.

        Return an empty string when no device is configured.
        """

    def list_displays(self, session: SessionRecord) -> list[CarPlayDisplay]:
        """Return displays currently visible to this backend."""

    def enable(
        self,
        session: SessionRecord,
        display: DisplayProfile,
        app: AppProfile,
    ) -> CarPlayDisplay:
        """Attach a CarPlay display or raise CarPlayError. Never invent a frame."""

    def detach(self, session: SessionRecord) -> None:
        """Undo what enable changed for this session. Do nothing when it changed nothing.

        Raise when the display may still be attached. The session is then kept for a retry.
        """

    def capture(self, session: SessionRecord, dest: Path) -> Path:
        """Write a real CarPlay PNG to dest, or raise CarPlayError."""

    def tap(self, session: SessionRecord, x: float, y: float) -> None:
        """Send a tap in CarPlay pixel coordinates, or raise CarPlayError."""

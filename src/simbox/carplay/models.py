"""Typed CarPlay display, app, backend, and session records."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class DisplayProfile:
    """A CarPlay framebuffer size. New sizes load from configuration."""

    id: str
    width: int
    height: int
    scale: int
    name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AppProfile:
    """A CarPlay app. New apps load from configuration."""

    id: str
    bundle_id: str
    name: str = ""
    scene_delegate: str = ""
    launch_args: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["launch_args"] = list(self.launch_args)
        return payload


@dataclass(frozen=True)
class BackendCapabilities:
    """What a backend can do on this host. Callers must not assume attach works."""

    name: str
    available: bool
    can_attach_display: bool
    can_capture: bool
    can_tap: bool
    reason: str
    display_sizes: tuple[tuple[int, int], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["display_sizes"] = [list(size) for size in self.display_sizes]
        return payload


@dataclass(frozen=True)
class CarPlayDisplay:
    """One display reported by a backend."""

    screen_id: str
    name: str
    screen_type: str
    width: int
    height: int
    scale: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SessionRecord:
    """One isolated CarPlay lease: identity, port, workdir, and expiry."""

    session_id: str
    lease_token: str
    backend: str
    app_id: str
    display_id: str
    port: int
    workdir: str
    created_at: float
    expires_at: float
    attached: bool = False
    udid: str = ""
    target: str = ""

    def to_dict(self, *, include_token: bool = False) -> dict[str, Any]:
        payload = asdict(self)
        if not include_token:
            payload.pop("lease_token")
        return payload

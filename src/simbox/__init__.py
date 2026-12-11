"""simbox — Open-source Linux-native orchestrator for Apple Simulators and macOS VMs."""

from __future__ import annotations

from typing import TYPE_CHECKING

_FALLBACK_VERSION = "0.1.1"
_cached_version: str | None = None

if TYPE_CHECKING:
    __version__: str


def get_version() -> str:
    """Return installed simbox version via ``importlib.metadata`` with source fallback."""
    global _cached_version
    if _cached_version is None:
        from importlib import metadata

        try:
            _cached_version = metadata.version("simbox")
        except metadata.PackageNotFoundError:
            _cached_version = _FALLBACK_VERSION
    return _cached_version


def __getattr__(name: str) -> str:
    if name == "__version__":
        return get_version()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | {"__version__"})


__all__ = ["__version__", "get_version"]

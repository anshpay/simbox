"""Public CarPlay names loaded on first use."""

from __future__ import annotations

from simbox.carplay.backends import get_backend, list_backends, register_backend, select_backend
from simbox.carplay.http import serve_carplay_http
from simbox.carplay.models import AppProfile, BackendCapabilities, DisplayProfile, SessionRecord
from simbox.carplay.profiles import (
    get_app_profile,
    get_display_profile,
    load_app_profiles,
    load_display_profiles,
)
from simbox.carplay.protocol import CarPlayBackend
from simbox.carplay.sessions import SessionManager

__all__ = [
    "AppProfile",
    "BackendCapabilities",
    "CarPlayBackend",
    "DisplayProfile",
    "SessionManager",
    "SessionRecord",
    "get_app_profile",
    "get_backend",
    "get_display_profile",
    "list_backends",
    "load_app_profiles",
    "load_display_profiles",
    "register_backend",
    "select_backend",
    "serve_carplay_http",
]

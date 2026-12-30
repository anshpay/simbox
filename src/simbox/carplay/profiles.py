"""Built-in and configured CarPlay display and app profiles."""

from __future__ import annotations

import tomllib
from pathlib import Path

from simbox.carplay.models import AppProfile, DisplayProfile
from simbox.core.fs import MAX_TOML_BYTES, read_bounded_regular_bytes
from simbox.core.validate import validate_safe_segment
from simbox.errors import CarPlayError
from simbox.paths import SimboxPaths

DEFAULT_DISPLAY_ID = "default"
DEFAULT_APP_ID = "charge-a-smile"

_BUILTIN_DISPLAYS: tuple[DisplayProfile, ...] = (
    DisplayProfile("default", 800, 480, 2, "CarPlay default"),
    DisplayProfile("ios27", 720, 480, 2, "iOS 27 TVOut"),
    DisplayProfile("compact", 748, 456, 2, "CarPlay minimum"),
    DisplayProfile("portrait", 768, 1024, 2, "CarPlay portrait"),
    DisplayProfile("wide", 1920, 720, 3, "CarPlay high resolution"),
)
_BUILTIN_APPS: tuple[AppProfile, ...] = (
    AppProfile(
        "charge-a-smile",
        "com.vibecoding.cas",
        "Charge a Smile",
        "cas.CarPlaySceneDelegate",
    ),
)


def _require_id(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise CarPlayError(f"{label} must be a string")
    return validate_safe_segment(value, label=label, error_cls=CarPlayError)


def _positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise CarPlayError(f"{label} must be a positive integer")
    return value


def _load_toml(path: Path) -> dict[str, object]:
    try:
        raw = read_bounded_regular_bytes(path, MAX_TOML_BYTES)
        data = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise CarPlayError(f"Failed to load profile {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise CarPlayError(f"Profile {path} must be a TOML table")
    return data


def display_from_mapping(data: dict[str, object], *, source: str) -> DisplayProfile:
    profile_id = _require_id(data.get("id"), f"{source} id")
    name = data.get("name", profile_id)
    if not isinstance(name, str):
        raise CarPlayError(f"{source} name must be a string")
    return DisplayProfile(
        profile_id,
        _positive_int(data.get("width"), f"{source} width"),
        _positive_int(data.get("height"), f"{source} height"),
        _positive_int(data.get("scale", 2), f"{source} scale"),
        name,
    )


def app_from_mapping(data: dict[str, object], *, source: str) -> AppProfile:
    profile_id = _require_id(data.get("id"), f"{source} id")
    bundle_id = data.get("bundle_id")
    if not isinstance(bundle_id, str) or not bundle_id or "/" in bundle_id:
        raise CarPlayError(f"{source} bundle_id is invalid")
    name = data.get("name", profile_id)
    scene = data.get("scene_delegate", "")
    args = data.get("launch_args", [])
    if not isinstance(name, str) or not isinstance(scene, str):
        raise CarPlayError(f"{source} name and scene_delegate must be strings")
    if not isinstance(args, list) or any(not isinstance(item, str) for item in args):
        raise CarPlayError(f"{source} launch_args must be a list of strings")
    return AppProfile(profile_id, bundle_id, name, scene, tuple(args))


def _load_dir(directory: Path, kind: str) -> list[dict[str, object]]:
    if not directory.is_dir():
        return []
    loaded: list[dict[str, object]] = []
    for path in sorted(directory.glob("*.toml")):
        loaded.append(_load_toml(path) | {"_source": f"{kind} {path.name}"})
    return loaded


def load_display_profiles(paths: SimboxPaths | None = None) -> dict[str, DisplayProfile]:
    profiles = {item.id: item for item in _BUILTIN_DISPLAYS}
    home = (paths or SimboxPaths()).home / "carplay" / "displays"
    for data in _load_dir(home, "display"):
        source = str(data.pop("_source"))
        profile = display_from_mapping(data, source=source)
        profiles[profile.id] = profile
    return profiles


def load_app_profiles(paths: SimboxPaths | None = None) -> dict[str, AppProfile]:
    profiles = {item.id: item for item in _BUILTIN_APPS}
    home = (paths or SimboxPaths()).home / "carplay" / "apps"
    for data in _load_dir(home, "app"):
        source = str(data.pop("_source"))
        profile = app_from_mapping(data, source=source)
        profiles[profile.id] = profile
    return profiles


def get_display_profile(profile_id: str, paths: SimboxPaths | None = None) -> DisplayProfile:
    profiles = load_display_profiles(paths)
    try:
        return profiles[_require_id(profile_id, "display profile")]
    except KeyError as exc:
        raise CarPlayError(f"Unknown CarPlay display profile {profile_id!r}") from exc


def get_app_profile(profile_id: str, paths: SimboxPaths | None = None) -> AppProfile:
    profiles = load_app_profiles(paths)
    try:
        return profiles[_require_id(profile_id, "app profile")]
    except KeyError as exc:
        raise CarPlayError(f"Unknown CarPlay app profile {profile_id!r}") from exc

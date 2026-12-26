"""Built-in CarPlay backends and the registry callers use to select one."""

from __future__ import annotations

import json
import platform
import re
import shutil
import time
from pathlib import Path

from simbox._png import parse_and_validate_png_file
from simbox.carplay.hid import tap_linux_carplay
from simbox.carplay.linux import (
    capture_linux_carplay,
    enable_linux_carplay,
    missing_condition,
)
from simbox.carplay.models import (
    AppProfile,
    BackendCapabilities,
    CarPlayDisplay,
    DisplayProfile,
    SessionRecord,
)
from simbox.carplay.protocol import CarPlayBackend
from simbox.core.subproc import run_argv
from simbox.errors import CarPlayError, SubprocessError

_UDID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)

_LINUX_REASON = (
    "Linux CarPlay uses the iOS 27 TVOut path: display 2 at 720x480 and scale 2, "
    "carkitd, CarPlayApp with the appearancePreference shim, a private cache copy, "
    "and display 2 powered on while the dashboard is up."
)
_MAC_MISSING = "Mac CarPlay needs Darwin, Xcode simctl, and a booted iOS Simulator."
_BACKENDS: dict[str, CarPlayBackend] = {}


def _unavailable(name: str, reason: str) -> BackendCapabilities:
    return BackendCapabilities(name, False, False, False, False, reason)


class LinuxX86SimBackend:
    """Linux x86Sim adapter for the proven TVOut CarPlay path."""

    name = "linux-x86sim"

    def probe(self) -> BackendCapabilities:
        missing = missing_condition()
        ready = missing is None
        reason = _LINUX_REASON if ready else f"{_LINUX_REASON} Cannot apply: {missing}."
        return BackendCapabilities(
            self.name,
            True,
            ready,
            ready,
            ready,
            reason,
            ((720, 480), (800, 480)),
        )

    def list_displays(self, session: SessionRecord) -> list[CarPlayDisplay]:
        del session
        if missing_condition() is not None:
            return []
        return [CarPlayDisplay("2", "TVOut", "tvOut", 720, 480, 2)]

    def enable(
        self,
        session: SessionRecord,
        display: DisplayProfile,
        app: AppProfile,
    ) -> CarPlayDisplay:
        del app
        return enable_linux_carplay(session, display)

    def capture(self, session: SessionRecord, dest: Path) -> Path:
        return capture_linux_carplay(session, dest)

    def tap(self, session: SessionRecord, x: float, y: float) -> None:
        del session
        tap_linux_carplay(x, y)


class MacSimBackend:
    """Mac iOS Simulator adapter using simctl. Optional serve-carplay can attach later."""

    name = "mac-sim"

    def probe(self) -> BackendCapabilities:
        if platform.system() != "Darwin" or shutil.which("xcrun") is None:
            return _unavailable(self.name, _MAC_MISSING)
        tap = shutil.which("serve-carplay") is not None
        return BackendCapabilities(
            self.name,
            True,
            True,
            True,
            tap,
            "Enables CarPlay with simctl screenConfig, then Simulator I/O if needed, "
            "and captures with simctl screenshot.",
            ((800, 480), (748, 456), (768, 1024), (1920, 720)),
        )

    def _udid(self, session: SessionRecord) -> str:
        if not session.udid or not _UDID_RE.match(session.udid):
            raise CarPlayError("mac-sim needs a simulator UDID", hint="Pass --udid.")
        return session.udid

    def _simctl(self, args: list[str]) -> str:
        try:
            proc = run_argv(["xcrun", "simctl", *args], timeout=30.0, c_locale=True)
        except SubprocessError as exc:
            raise CarPlayError(f"simctl failed: {exc.message}") from exc
        if proc.returncode != 0:
            raise CarPlayError(f"simctl failed: {proc.stderr.strip() or proc.stdout.strip()}")
        return proc.stdout

    def _parse_displays(self, output: str, *, connected_only: bool) -> list[CarPlayDisplay]:
        text = output
        if connected_only:
            marker = "Connected Screens:"
            start = text.find(marker)
            if start < 0:
                return []
            text = text[start + len(marker) :]
            for stopper in ("\nCreatable Screens:", "\nConnected Ports:"):
                stop = text.find(stopper)
                if stop >= 0:
                    text = text[:stop]
        displays: list[CarPlayDisplay] = []
        current: dict[str, str] = {}
        for line in text.splitlines():
            stripped = line.strip()
            header = re.match(r"^\((\d+)\)\s+(.+):$", stripped)
            if header:
                current = {"Screen ID": header[1], "name": header[2].strip()}
                continue
            if ":" not in stripped or not current:
                continue
            key, value = stripped.split(":", 1)
            current[key.strip()] = value.strip()
            if key.strip() != "Pixel Size":
                continue
            pixels = value.strip().strip("{}").split(",")
            width = int(pixels[0]) if pixels and pixels[0].strip().isdigit() else 0
            height = int(pixels[1]) if len(pixels) > 1 and pixels[1].strip().isdigit() else 0
            displays.append(
                CarPlayDisplay(
                    current.get("Screen ID", ""),
                    current.get("Name", current.get("name", "")),
                    current.get("Screen Type", "Unknown"),
                    width,
                    height,
                )
            )
            current = {}
        return displays

    def list_displays(self, session: SessionRecord) -> list[CarPlayDisplay]:
        output = self._simctl(["io", self._udid(session), "enumerate"])
        return self._parse_displays(output, connected_only=True)

    def _carplay_display(self, session: SessionRecord) -> CarPlayDisplay | None:
        for item in self.list_displays(session):
            kind = item.screen_type.lower()
            name = item.name.lower()
            if kind in {"carplay", "tvout"} or name in {"carplay", "tvout", "tv out"}:
                return item
        return None

    def _external_screen_id(self, session: SessionRecord) -> str:
        output = self._simctl(["io", self._udid(session), "enumerate"])
        for item in self._parse_displays(output, connected_only=False):
            kind = item.screen_type.lower()
            if kind in {"tvout", "carplay"} and item.screen_id:
                return item.screen_id
        return "2"

    def _power_on_external(self, session: SessionRecord) -> None:
        screen_id = self._external_screen_id(session)
        try:
            self._simctl(
                ["io", self._udid(session), "screenConfig", f"--display={screen_id}", "power", "on"]
            )
        except CarPlayError:
            return

    def _simulator_window_title(self, udid: str) -> str:
        payload = json.loads(self._simctl(["list", "devices", "-j"]))
        devices = payload.get("devices", {})
        if not isinstance(devices, dict):
            raise CarPlayError("simctl device list is invalid")
        for runtime, rows in devices.items():
            if not isinstance(rows, list):
                continue
            for row in rows:
                if isinstance(row, dict) and row.get("udid") == udid:
                    name = str(row.get("name") or "iPhone")
                    version = re.search(r"SimRuntime\.iOS-(\d+)-(\d+)", str(runtime))
                    if version is None:
                        return name
                    return f"{name} - iOS {version[1]}.{version[2]}"
        raise CarPlayError(f"Simulator device {udid} was not found")

    def _enable_via_simulator_menu(self, session: SessionRecord) -> None:
        if shutil.which("osascript") is None:
            raise CarPlayError(
                "mac-sim cannot enable CarPlay: osascript is missing",
                hint="Simulator I/O menu automation needs macOS osascript and Accessibility.",
            )
        title = self._simulator_window_title(self._udid(session)).replace("\\", "\\\\")
        title = title.replace('"', '\\"')
        script = (
            'tell application "Simulator" to activate\n'
            "delay 0.4\n"
            'tell application "System Events"\n'
            '  tell process "Simulator"\n'
            "    set frontmost to true\n"
            f'    set deviceWindow to first window whose name is "{title}"\n'
            '    perform action "AXRaise" of deviceWindow\n'
            "    delay 0.25\n"
            '    click menu item "CarPlay" of menu 1 of '
            'menu item "External Displays" of menu "I/O" of menu bar 1\n'
            "  end tell\n"
            "end tell\n"
        )
        try:
            proc = run_argv(["osascript", "-e", script], timeout=15.0, c_locale=True)
        except SubprocessError as exc:
            raise CarPlayError(f"Simulator CarPlay menu failed: {exc.message}") from exc
        if proc.returncode != 0:
            raise CarPlayError(
                "Simulator CarPlay menu failed",
                hint=proc.stderr.strip() or "Grant Accessibility to the calling process.",
            )

    def _wait_for_carplay(self, session: SessionRecord) -> CarPlayDisplay | None:
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            found = self._carplay_display(session)
            if found is not None:
                return found
            time.sleep(0.25)
        return self._carplay_display(session)

    def enable(
        self,
        session: SessionRecord,
        display: DisplayProfile,
        app: AppProfile,
    ) -> CarPlayDisplay:
        del app
        caps = self.probe()
        if not caps.available:
            raise CarPlayError("mac-sim cannot attach a CarPlay display", hint=caps.reason)
        found = self._carplay_display(session)
        if found is None:
            self._power_on_external(session)
            found = self._wait_for_carplay(session)
        if found is None:
            self._enable_via_simulator_menu(session)
            found = self._wait_for_carplay(session)
        if found is None:
            raise CarPlayError(
                "mac-sim found no connected CarPlay display",
                hint=(
                    "simctl has no public enable-CarPlay verb. Tried screenConfig power on "
                    "and Simulator I/O > External Displays > CarPlay. On Xcode 27, Device Hub "
                    "has no Simulator I/O menu; Apple documents CarPlay Simulator for a "
                    "physical iPhone."
                ),
            )
        if (found.width, found.height) != (display.width, display.height):
            raise CarPlayError(
                f"Connected CarPlay display is {found.width}x{found.height}, "
                f"profile wants {display.width}x{display.height}"
            )
        return found

    def capture(self, session: SessionRecord, dest: Path) -> Path:
        found = self._carplay_display(session)
        if found is None:
            raise CarPlayError("mac-sim cannot capture: no CarPlay display is attached")
        dest.parent.mkdir(parents=True, exist_ok=True)
        last_error = "mac-sim screenshot produced no CarPlay frame"
        for selector in (found.screen_id, "CarPlay", "external"):
            if not selector:
                continue
            dest.unlink(missing_ok=True)
            try:
                self._simctl(
                    [
                        "io",
                        self._udid(session),
                        "screenshot",
                        f"--display={selector}",
                        str(dest),
                    ]
                )
            except CarPlayError as exc:
                last_error = exc.message
                continue
            parsed, meta = parse_and_validate_png_file(dest)
            if parsed is not None:
                return dest
            last_error = str(meta.get("reason") or last_error)
        dest.unlink(missing_ok=True)
        raise CarPlayError(last_error)

    def tap(self, session: SessionRecord, x: float, y: float) -> None:
        del session
        binary = shutil.which("serve-carplay")
        if binary is None:
            raise CarPlayError(
                "mac-sim CarPlay tap needs serve-carplay on PATH",
                hint="simctl has no public CarPlay HID tap.",
            )
        try:
            proc = run_argv([binary, "tap", str(x), str(y)], timeout=15.0, c_locale=True)
        except SubprocessError as exc:
            raise CarPlayError(f"serve-carplay tap failed: {exc.message}") from exc
        if proc.returncode != 0:
            raise CarPlayError("serve-carplay tap failed")


def register_backend(backend: CarPlayBackend) -> None:
    """Add or replace a backend. Contributors call this from their adapter module."""
    _BACKENDS[backend.name] = backend


def _ensure_builtins() -> None:
    if "linux-x86sim" not in _BACKENDS:
        register_backend(LinuxX86SimBackend())
    if "mac-sim" not in _BACKENDS:
        register_backend(MacSimBackend())


def list_backends() -> list[BackendCapabilities]:
    _ensure_builtins()
    return [backend.probe() for backend in _BACKENDS.values()]


def get_backend(name: str) -> CarPlayBackend:
    _ensure_builtins()
    try:
        return _BACKENDS[name]
    except KeyError as exc:
        raise CarPlayError(f"Unknown CarPlay backend {name!r}") from exc


def select_backend(requested: str = "auto") -> CarPlayBackend:
    """Pick a backend. auto prefers an available Mac adapter, else linux-x86sim."""
    _ensure_builtins()
    if requested != "auto":
        backend = get_backend(requested)
        return backend
    mac = get_backend("mac-sim")
    if mac.probe().available:
        return mac
    return get_backend("linux-x86sim")

"""Linux x86Sim CarPlay start path and second-display frame checks.

Stock x86Sim still creates integrated displays only. The proven iOS 27.2 path
needs an operator-supplied TVOut framebuffer, the CarPlayApp shim, and a private
shared-cache copy. This module applies those inputs when they exist and names
the first condition this host cannot apply. It never patches an installed cache
and never treats a phone screenshot as a CarPlay frame.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import zlib
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from simbox._png import ParsedPng, parse_and_validate_png_file, unfilter_scanline
from simbox.carplay.attachment import clear_attachment, read_attachment, write_attachment
from simbox.carplay.models import CarPlayDisplay, DisplayProfile, SessionRecord
from simbox.core.subproc import run_argv
from simbox.core.validate import validate_safe_segment
from simbox.errors import CarPlayError, SubprocessError
from simbox.paths import find_x86sim_binary

IOS27_WIDTH = 720
IOS27_HEIGHT = 480
IOS27_SCALE = 2
TVOUT_DISPLAY_ID = "2"
_MIN_COLORS = 8
_BLACK_RATIO = 0.98

_SIMFB_ENV = "SIMBOX_CARPLAY_SIMFB"
_SHIM_ENV = "SIMBOX_CARPLAY_SHIM"
_CACHE_ENV = "SIMBOX_CARPLAY_CACHE"
_INSTALLED_CACHE_ENV = "SIMBOX_CARPLAY_INSTALLED_CACHE"
_DEVICE_ENV = "SIMBOX_CARPLAY_DEVICE"
_DATA_ENV = "SIMBOX_CARPLAY_DATA"
_RING_ENV = "SIMBOX_CARPLAY_RING"
_POWER_ENV = "SIMBOX_CARPLAY_POWER_DIR"
_SCALE_ENV = "SIMBOX_CARPLAY_TVOUT_SCALE"
_HOLDER_ENV = "SIMBOX_CARPLAY_HOLDER_PID"
_SIMFB_TARGET_ENV = "SIMBOX_CARPLAY_SIMFB_TARGET"
_MODE_LOG_ENV = "SIMBOX_CARPLAY_MODE_LOG"
_SOURCE_ENV = "SIMBOX_CARPLAY_SIMFB_SOURCE"
_RUNTIME_ENV = "SIMBOX_CARPLAY_RUNTIME"
_SCREEN_FIX_ENV = "SIMBOX_CARPLAY_SCREEN_FIX"
_SCALE2_SHA256 = "5c11f65764cd5b4cf88761963f70fe1a3d115237e812150f88a7026fe93b6406"
_POWER_HOST_DIR = Path("/tmp/xdg-runtime-box-7")  # noqa: S108  # host path of the mapped library trigger
_POWER_TRIGGER = b"simfb-power-tvout"
_TVOUT_NAME = b"PurpleTVOut"
_SCALE2_MODE = "360x240@2x"
_SCALE3_MODE = "240x160@3x"
_REQUIRED_LIBRARIES = ("libsimshim.dylib", "libsimaudio.dylib")
_MODE_LOG_TAIL = 4096
_MODE_LOG_MAX_READ = 4 * 1024 * 1024


@dataclass(frozen=True)
class LinuxCarPlayInputs:
    """Host inputs the proven Linux start path needs."""

    x86sim: Path | None
    simfb: Path | None
    shim: Path | None
    cache_copy: Path | None
    installed_cache: Path | None
    device: str
    data_dir: Path | None
    ring: Path | None
    power_dir: Path | None
    tvout_scale: int
    holder_pid: int | None
    simfb_target: Path | None
    mode_log: Path | None
    simfb_source: Path | None
    runtime: Path | None
    screen_fix: Path | None = None


def _env_path(name: str) -> Path | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    path = Path(raw)
    return path if path.is_file() or path.is_dir() else None


def load_inputs() -> LinuxCarPlayInputs:
    """Read operator-supplied CarPlay inputs. Missing paths stay unset."""
    scale_raw = os.environ.get(_SCALE_ENV, str(IOS27_SCALE)).strip() or str(IOS27_SCALE)
    try:
        scale = int(scale_raw)
    except ValueError:
        scale = 0
    return LinuxCarPlayInputs(
        x86sim=find_x86sim_binary(),
        simfb=_env_path(_SIMFB_ENV),
        shim=_env_path(_SHIM_ENV),
        cache_copy=_env_path(_CACHE_ENV),
        installed_cache=_env_path(_INSTALLED_CACHE_ENV),
        device=os.environ.get(_DEVICE_ENV, "").strip(),
        data_dir=_env_path(_DATA_ENV),
        ring=_env_path(_RING_ENV),
        power_dir=_env_path(_POWER_ENV),
        tvout_scale=scale,
        holder_pid=_holder_pid(),
        simfb_target=_env_path(_SIMFB_TARGET_ENV),
        mode_log=_configured_path(_MODE_LOG_ENV),
        simfb_source=_env_path(_SOURCE_ENV),
        runtime=_env_path(_RUNTIME_ENV),
        screen_fix=_env_path(_SCREEN_FIX_ENV),
    )


def linux_target() -> str:
    """Name the configured device, or the HID endpoint when no device name is set."""
    for name in (_DEVICE_ENV, _DATA_ENV, "SIMBOX_CARPLAY_HID_SOCKET", "SIMHID_SOCKET"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def _configured_path(name: str) -> Path | None:
    raw = os.environ.get(name, "").strip()
    if not raw or "\x00" in raw:
        return None
    return Path(raw)


def _holder_pid() -> int | None:
    raw = os.environ.get(_HOLDER_ENV, "").strip()
    if not raw.isdigit():
        return None
    pid = int(raw)
    return pid if pid > 1 else None


def binary_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def binary_is_scale2(path: Path) -> bool:
    """The scale-2 change is in the compiled library, identified by its recorded digest."""
    try:
        return binary_sha256(path) == _SCALE2_SHA256
    except OSError:
        return False


def library_supports_carplay(path: Path) -> str | None:
    """Return why a framebuffer library cannot run the proven TVOut path."""
    try:
        data = path.read_bytes()
    except OSError:
        return "condition 1: the TVOut framebuffer library could not be read"
    if _TVOUT_NAME not in data:
        return "condition 1: the supplied framebuffer does not create PurpleTVOut display 2"
    if _POWER_TRIGGER not in data:
        return (
            "condition 4: the supplied framebuffer has no simfb-power-tvout trigger, "
            "so display 2 cannot be turned on"
        )
    return None


def missing_condition(inputs: LinuxCarPlayInputs | None = None) -> str | None:
    """Return the first proven condition this host cannot apply, or None."""
    item = inputs or load_inputs()
    if item.x86sim is None:
        return "no x86sim binary is installed, so a booted device cannot be used"
    if item.simfb is None or not item.simfb.is_file():
        return (
            "condition 1: stock simfb keeps only integrated displays; "
            f"set {_SIMFB_ENV} to a TVOut framebuffer that creates display 2"
        )
    library_gap = library_supports_carplay(item.simfb)
    if library_gap is not None:
        return library_gap
    if item.simfb_target is None:
        return (
            "condition 1: the TVOut framebuffer must be bind-mounted over SimFramebuffer "
            f"inside the Darling holder mount namespace; set {_SIMFB_TARGET_ENV}"
        )
    if item.holder_pid is None:
        return (
            "condition 1: bind mounts must enter the Darling userns holder; "
            f"set {_HOLDER_ENV}. A bind in a new unshare namespace is not visible to the guest"
        )
    if item.shim is None or not item.shim.is_file():
        return (
            "condition 2: iOS 27 CarPlayApp needs the appearancePreference shim; "
            f"set {_SHIM_ENV} and load it through X86SIM_A64_DYLD_INSERT_LIBRARIES "
            "while keeping libsimshim and libsimaudio"
        )
    if item.cache_copy is None or not item.cache_copy.is_file():
        return (
            "condition 3: dashboard init needs a private shared-cache copy; "
            f"set {_CACHE_ENV}. The installed shared cache is not patched"
        )
    if (
        item.installed_cache is not None
        and item.cache_copy.resolve() == item.installed_cache.resolve()
    ):
        return "condition 3: refusing to use the installed shared cache in place"
    if not item.device or item.data_dir is None or not item.data_dir.is_dir():
        return (
            "condition 2: no booted CarPlay device data directory; "
            f"set {_DEVICE_ENV} and {_DATA_ENV}"
        )
    if item.tvout_scale != IOS27_SCALE:
        return (
            "condition 5: TVOut preferred UI scale must be 2 "
            f"(360x240 points at 720x480); got {item.tvout_scale}"
        )
    binary_ok = item.simfb is not None and binary_is_scale2(item.simfb)
    if not binary_ok and item.mode_log is None:
        return (
            "condition 5: scale 2 is not proved by an unrelated source file or by "
            "PurpleTVOut strings. The bound library must match sha256 "
            f"{_SCALE2_SHA256}, or {_MODE_LOG_ENV} must receive a mode line after this enable"
        )
    if item.runtime is None or not item.runtime.is_dir():
        return (
            "condition 2: CarPlay launch plists live in the runtime, not the device folder; "
            f"set {_RUNTIME_ENV}"
        )
    screen_fix_raw = os.environ.get(_SCREEN_FIX_ENV, "").strip()
    if screen_fix_raw and any(ch.isspace() for ch in screen_fix_raw):
        return f"{_SCREEN_FIX_ENV} path must not contain whitespace"
    if item.screen_fix is not None and any(ch.isspace() for ch in str(item.screen_fix)):
        return f"{_SCREEN_FIX_ENV} path must not contain whitespace"
    if screen_fix_raw and (item.screen_fix is None or not item.screen_fix.is_file()):
        return (
            f"{_SCREEN_FIX_ENV} is set but the screen-size library is missing; "
            "build src/simbox/carplay/shim/screenfix.c for the arm64 iOS Simulator"
        )
    if item.installed_cache is None:
        return (
            "condition 3: the private cache copy must be bound over the installed cache "
            f"inside the holder namespace; set {_INSTALLED_CACHE_ENV}"
        )
    if item.power_dir is None or not item.power_dir.is_dir():
        return (
            "condition 4: display 2 must be turned on while the dashboard is up; "
            f"set {_POWER_ENV} to {_POWER_HOST_DIR} unless the library was rebuilt"
        )
    rebuilt = os.environ.get("SIMBOX_CARPLAY_POWER_REBUILT", "").strip() == "1"
    if item.power_dir.resolve() != _POWER_HOST_DIR and not rebuilt:
        return (
            "condition 4: the mapped library watches "
            "/Volumes/SystemRoot/tmp/xdg-runtime-box-7/simfb-power-tvout, "
            f"which is host {_POWER_HOST_DIR}. Set {_POWER_ENV} to that directory "
            "unless the library is rebuilt and SIMBOX_CARPLAY_POWER_REBUILT=1"
        )
    if item.ring is None:
        return (
            "condition 1: display 2 has no frame ring; "
            f"set {_RING_ENV} to the phone ring path so <ring>-2.ring can be read"
        )
    return None


def linux_display_profile(display: DisplayProfile) -> DisplayProfile:
    """iOS 27 TVOut rejects 800x480. The proven size is 720x480 at scale 2."""
    if display.width == IOS27_WIDTH and display.height == IOS27_HEIGHT:
        return DisplayProfile(display.id, IOS27_WIDTH, IOS27_HEIGHT, IOS27_SCALE, display.name)
    return DisplayProfile(
        display.id,
        IOS27_WIDTH,
        IOS27_HEIGHT,
        IOS27_SCALE,
        "iOS 27 TVOut 720x480 at scale 2",
    )


def stark_config_path(data_dir: Path) -> Path:
    return data_dir / "Library" / "Application Support" / "Simulator" / "extended_display.plist"


def write_stark_config(data_dir: Path, display: DisplayProfile) -> Path:
    """Write StarkConfig for TVOut. Does not change the phone display scale."""
    chosen = linux_display_profile(display)
    dest = stark_config_path(data_dir)
    dest.parent.mkdir(parents=True, exist_ok=True)
    body = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>'
        "<key>stark</key><true/>"
        f"<key>width</key><integer>{chosen.width}</integer>"
        f"<key>height</key><integer>{chosen.height}</integer>"
        f"<key>scale</key><real>{chosen.scale}.0</real>"
        "<key>hasTouchScreen</key><true/>"
        "</dict></plist>\n"
    )
    tmp = dest.with_suffix(".plist.tmp")
    tmp.write_text(body, encoding="utf-8")
    tmp.replace(dest)
    return dest


def dyld_insert_libraries(existing: str, shim: Path, screen_fix: Path | None = None) -> str:
    """Append the CarPlay shim and optional screen fix after the libraries x86Sim needs.

    An unset or empty list gets the required libraries. A caller's own list stays as given.
    """
    parts = [part for part in existing.split(":") if part.strip()] or list(_REQUIRED_LIBRARIES)
    for library in (shim, screen_fix):
        if library is None:
            continue
        text = str(library)
        if text not in parts:
            parts.append(text)
    return ":".join(parts)


def display2_ring(ring: Path) -> Path:
    """Display N uses <ring>-N.ring. Display 2 is the TVOut ring."""
    text = str(ring)
    if text.endswith(".ring"):
        return Path(text[: -len(".ring")] + f"-{TVOUT_DISPLAY_ID}.ring")
    return Path(f"{text}-{TVOUT_DISPLAY_ID}")


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def bgra_to_png(width: int, height: int, stride: int, pixels: bytes) -> bytes:
    """Encode a BGRA framebuffer as an RGB PNG."""
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        row = pixels[y * stride : y * stride + width * 4]
        for x in range(width):
            blue, green, red = row[x * 4], row[x * 4 + 1], row[x * 4 + 2]
            rows.extend((red, green, blue))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(rows), 9))
        + _png_chunk(b"IEND", b"")
    )


def read_ring_png(ring_path: Path) -> bytes:
    """Read the latest BGRA frame from an x86Sim display ring and return PNG bytes."""
    data = ring_path.read_bytes()
    if len(data) < 64:
        raise CarPlayError("CarPlay display ring is empty")
    magic, version, nslots, slot_bytes, width, height, stride, _pad = struct.unpack_from(
        "<8I", data, 0
    )
    del magic, version
    latest = struct.unpack_from("<I", data, 40)[0]
    if nslots < 1 or width < 1 or height < 1 or latest >= nslots:
        raise CarPlayError("CarPlay display ring has no published frame")
    slot_off = 4096 + latest * slot_bytes
    if slot_off + slot_bytes > len(data):
        raise CarPlayError("CarPlay display ring frame is truncated")
    pixels = data[slot_off : slot_off + height * stride]
    if len(pixels) < height * stride or stride < width * 4:
        raise CarPlayError("CarPlay display ring frame is truncated")
    return bgra_to_png(width, height, stride, pixels)


def _sample_stats(parsed: ParsedPng) -> tuple[int, float]:
    """Return unique sampled colors and the fraction of near-black pixels."""
    if parsed.color_type not in (2, 6) or parsed.interlace:
        raise CarPlayError("CarPlay capture must be a non-interlaced RGB or RGBA PNG")
    sample_bytes = parsed.bit_depth // 8
    bpp = parsed.channels * sample_bytes
    stride = parsed.width * bpp
    row = zero_row = bytes(stride)
    zero_tail = memoryview(zero_row)[bpp:]
    colors: set[tuple[int, int, int]] = set()
    black = 0
    total = 0
    step_y = max(1, parsed.height // 40)
    step_x = max(1, parsed.width // 40)
    for y in range(parsed.height):
        start = y * (stride + 1)
        raw = parsed.raw_pixels[start + 1 : start + 1 + stride]
        # Every row is decoded because later filters refer to the row above.
        row = unfilter_scanline(
            parsed.raw_pixels[start], raw, row, bpp, zero_row, zero_tail=zero_tail
        )
        if y % step_y:
            continue
        for offset in range(0, stride, step_x * bpp):
            red, green, blue = row[offset : offset + 3 * sample_bytes : sample_bytes]
            colors.add((red, green, blue))
            total += 1
            if red < 8 and green < 8 and blue < 8:
                black += 1
    return len(colors), black / total


def accept_carplay_frame(
    path: Path,
    *,
    display_id: str,
    phone_png: Path | None = None,
) -> ParsedPng:
    """Accept a frame only when it is display 2, CarPlay-sized, and not the phone."""
    if display_id != TVOUT_DISPLAY_ID:
        raise CarPlayError(
            f"CarPlay capture must come from display {TVOUT_DISPLAY_ID}, not {display_id}"
        )
    if not path.is_file() or path.stat().st_size == 0:
        raise CarPlayError("CarPlay capture is an empty buffer")
    parsed, err = parse_and_validate_png_file(path)
    if parsed is None:
        raise CarPlayError(f"CarPlay capture is not a PNG: {err.get('reason', 'invalid')}")
    if (parsed.width, parsed.height) != (IOS27_WIDTH, IOS27_HEIGHT):
        raise CarPlayError(
            "CarPlay capture is not the iOS 27 TVOut size "
            f"{IOS27_WIDTH}x{IOS27_HEIGHT}; got {parsed.width}x{parsed.height}"
        )
    if (
        phone_png is not None
        and phone_png.is_file()
        and path.read_bytes() == phone_png.read_bytes()
    ):
        raise CarPlayError("CarPlay capture matches the phone screen")
    colors, black_ratio = _sample_stats(parsed)
    if black_ratio >= _BLACK_RATIO:
        raise CarPlayError("CarPlay capture is a black frame")
    if colors < _MIN_COLORS:
        raise CarPlayError("CarPlay capture has no CarPlay content")
    return parsed


def require_ready(
    inputs: LinuxCarPlayInputs | None = None,
    *,
    action: str = "attach a CarPlay display",
) -> LinuxCarPlayInputs:
    item = inputs or load_inputs()
    missing = missing_condition(item)
    if missing is not None:
        raise CarPlayError(
            f"linux-x86sim cannot {action}",
            hint=missing,
        )
    return item


def guest_spawn_argv(binary: Path, device: str, command: list[str]) -> list[str]:
    """Build the x86Sim guest argv. `spawn` runs a program; `raw` is only an input line."""
    clean = validate_safe_segment(device, label="CarPlay device", error_cls=CarPlayError)
    if not command or any(not part for part in command):
        raise CarPlayError("guest spawn command is empty or unsafe")
    if any(part.startswith("-") for part in command[1:]):
        raise CarPlayError("guest spawn command is empty or unsafe")
    return [str(binary), "--phone", clean, "spawn", *command]


def guest_spawn(
    binary: Path,
    device: str,
    command: list[str],
    *,
    require_output: bool = False,
) -> str:
    """Run a guest program. Exit 0 is success even when the command is silent."""
    argv = guest_spawn_argv(binary, device, command)
    try:
        proc = run_argv(argv, timeout=30.0, c_locale=True)
    except SubprocessError as exc:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint=f"condition 2: guest spawn failed: {' '.join(command)}",
        ) from exc
    output = f"{proc.stdout}{proc.stderr}".strip()
    if proc.returncode != 0:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint=f"condition 2: guest spawn exited {proc.returncode}: {' '.join(command)}",
        )
    if require_output and not output:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint=f"condition 2: guest spawn produced no result: {' '.join(command)}",
        )
    return output


def _job_print(inputs: LinuxCarPlayInputs, job: str) -> str | None:
    """Return launchctl print output, or None when the job is not loaded."""
    if inputs.x86sim is None:
        return None
    argv = guest_spawn_argv(
        inputs.x86sim,
        inputs.device,
        ["launchctl", "print", f"user/0/{job}"],
    )
    try:
        proc = run_argv(argv, timeout=30.0, c_locale=True)
    except SubprocessError:
        return None
    output = f"{proc.stdout}{proc.stderr}".strip()
    if proc.returncode != 0 or not output:
        return output or None
    return output


def _start_carplay_services(inputs: LinuxCarPlayInputs) -> None:
    """Start carkitd and CarPlayApp after the shim is on the insert list."""
    if inputs.x86sim is None or inputs.shim is None:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 2: x86sim or the CarPlay shim is missing",
        )
    if any(ch.isspace() for ch in str(inputs.shim)):
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 2: the CarPlay shim path must not contain whitespace",
        )
    if inputs.screen_fix is not None and any(ch.isspace() for ch in str(inputs.screen_fix)):
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="SIMBOX_CARPLAY_SCREEN_FIX path must not contain whitespace",
        )
    libraries = dyld_insert_libraries(
        os.environ.get("X86SIM_A64_DYLD_INSERT_LIBRARIES", ""),
        inputs.shim,
        inputs.screen_fix,
    )
    guest_spawn(
        inputs.x86sim,
        inputs.device,
        ["launchctl", "setenv", "X86SIM_A64_DYLD_INSERT_LIBRARIES", libraries],
    )
    inserted = guest_spawn(
        inputs.x86sim,
        inputs.device,
        ["launchctl", "getenv", "X86SIM_A64_DYLD_INSERT_LIBRARIES"],
        require_output=True,
    )
    if str(inputs.shim) not in inserted or "libsimshim" not in inserted:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 2: the CarPlay shim is not on X86SIM_A64_DYLD_INSERT_LIBRARIES",
        )
    if inputs.runtime is None:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 2: runtime root is missing",
        )
    for job, plist_name in (
        ("com.apple.carkitd", "com.apple.carkitd.plist"),
        ("com.apple.CarPlayApp", "com.apple.CarPlayApp.plist"),
    ):
        loaded = _job_print(inputs, job)
        if loaded is None or "Could not find" in loaded or "not find service" in loaded:
            plist = inputs.runtime / "System" / "Library" / "LaunchDaemons" / plist_name
            if not plist.is_file():
                raise CarPlayError(
                    "linux-x86sim cannot attach a CarPlay display",
                    hint=f"condition 2: runtime plist is missing: {plist}",
                )
            guest_spawn(
                inputs.x86sim,
                inputs.device,
                ["launchctl", "bootstrap", "user/0", str(plist)],
            )
        guest_spawn(inputs.x86sim, inputs.device, ["launchctl", "kickstart", f"user/0/{job}"])
        printed = guest_spawn(
            inputs.x86sim,
            inputs.device,
            ["launchctl", "print", f"user/0/{job}"],
            require_output=True,
        )
        if "state = running" not in printed and "running" not in printed:
            raise CarPlayError(
                "linux-x86sim cannot attach a CarPlay display",
                hint=f"condition 2: {job} is not running",
            )


def holder_bind_argv(holder_pid: int, source: Path, target: Path) -> list[str]:
    """Bind inside the Darling holder mount namespace. Do not use a fresh unshare."""
    return [
        "nsenter",
        f"--mount=/proc/{holder_pid}/ns/mnt",
        "--",
        "mount",
        "--bind",
        str(source),
        str(target),
    ]


def bind_carplay_libraries(
    inputs: LinuxCarPlayInputs, record: Callable[[tuple[str, ...]], None]
) -> None:
    """Bind the TVOut framebuffer and the private cache copy in the holder namespace.

    ``record`` receives every bound target. It runs before each mount, and again without
    the target when that mount fails.
    """
    if (
        inputs.holder_pid is None
        or inputs.simfb is None
        or inputs.simfb_target is None
        or inputs.cache_copy is None
        or inputs.installed_cache is None
    ):
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 1: holder pid, framebuffer target, and cache paths are required",
        )
    if inputs.cache_copy.resolve() == inputs.installed_cache.resolve():
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 3: refusing to bind the installed shared cache onto itself",
        )
    bound: tuple[str, ...] = ()
    for source, target in (
        (inputs.simfb, inputs.simfb_target),
        (inputs.cache_copy, inputs.installed_cache),
    ):
        argv = holder_bind_argv(inputs.holder_pid, source, target)
        if "unshare" in argv:
            raise CarPlayError("refusing a bind outside the Darling holder mount namespace")
        record((*bound, str(target)))
        try:
            proc = run_argv(argv, timeout=15.0, c_locale=True)
        except SubprocessError as exc:
            raise CarPlayError(
                "linux-x86sim cannot attach a CarPlay display",
                hint=f"bind mount failed for {target}",
            ) from exc
        if proc.returncode != 0:
            record(bound)
            raise CarPlayError(
                "linux-x86sim cannot attach a CarPlay display",
                hint=f"bind mount failed for {target}: {proc.stderr.strip()}",
            )
        bound = (*bound, str(target))


@dataclass(frozen=True)
class ModeLogMark:
    """Where the mode log ended before enable, and enough to notice a replaced file."""

    device: int
    inode: int
    size: int
    tail: bytes


def mode_log_snapshot(path: Path | None) -> ModeLogMark | None:
    """Mark the end of the mode log, so an earlier scale-2 line is not reused."""
    if path is None or not path.is_file():
        return None
    with path.open("rb") as handle:
        stat = os.fstat(handle.fileno())
        handle.seek(max(0, stat.st_size - _MODE_LOG_TAIL))
        tail = handle.read(min(stat.st_size, _MODE_LOG_TAIL))
    return ModeLogMark(stat.st_dev, stat.st_ino, stat.st_size, tail)


def _new_mode_text(path: Path, before: ModeLogMark | None) -> str:
    """Return log text written after the mark. A rotated or truncated log is all new."""
    with path.open("rb") as handle:
        stat = os.fstat(handle.fileno())
        start = 0
        if before is not None and (stat.st_dev, stat.st_ino) == (before.device, before.inode):
            handle.seek(max(0, before.size - len(before.tail)))
            if stat.st_size >= before.size and handle.read(len(before.tail)) == before.tail:
                start = before.size
        handle.seek(max(start, stat.st_size - _MODE_LOG_MAX_READ))
        return handle.read(_MODE_LOG_MAX_READ).decode("utf-8", errors="replace")


def require_scale2_mode(inputs: LinuxCarPlayInputs, before: ModeLogMark | None) -> None:
    """Accept scale 2 from the bound library digest, or from a mode line written after enable."""
    text = ""
    if inputs.mode_log is not None and inputs.mode_log.is_file():
        text = _new_mode_text(inputs.mode_log, before)
    scale2, scale3 = text.rfind(_SCALE2_MODE), text.rfind(_SCALE3_MODE)
    if scale3 > scale2:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 5: TVOut is 240x160@3x; the framebuffer must use 360x240@2x",
        )
    if scale2 >= 0 or (inputs.simfb is not None and binary_is_scale2(inputs.simfb)):
        return
    raise CarPlayError(
        "linux-x86sim cannot attach a CarPlay display",
        hint=(
            "condition 5: scale 2 was not shown by the bound library digest "
            "or a mode line written after enable"
        ),
    )


def device_is_running(binary: Path, device: str) -> bool:
    """Return whether the named x86Sim device is running. Other devices are ignored."""
    clean = validate_safe_segment(device, label="CarPlay device", error_cls=CarPlayError)
    proc = run_argv([str(binary), "device", "list", "--json"], timeout=30.0, c_locale=True)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 2: x86sim device list produced no result",
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 2: x86sim device list was not JSON",
        ) from exc
    phones = payload.get("phones", []) if isinstance(payload, dict) else []
    for item in phones:
        if isinstance(item, dict) and item.get("name") == clean:
            return item.get("state") == "running"
    return False


def start_named_device_from_holder(inputs: LinuxCarPlayInputs) -> None:
    """Start only the named device from the Darling holder mount namespace."""
    if inputs.x86sim is None or inputs.holder_pid is None:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 1: x86sim or the Darling holder pid is missing",
        )
    clean = validate_safe_segment(inputs.device, label="CarPlay device", error_cls=CarPlayError)
    start = [
        "nsenter",
        f"--mount=/proc/{inputs.holder_pid}/ns/mnt",
        "--",
        str(inputs.x86sim),
        "start",
        clean,
    ]
    started = run_argv(start, timeout=120.0, c_locale=True)
    if started.returncode != 0:
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint=f"condition 1: could not start device {clean} from the holder namespace",
        )


@dataclass(frozen=True)
class _LinuxAttachment:
    """Host changes made by one enable, recorded so detach does not depend on the environment."""

    x86sim: str
    device: str
    holder_pid: int
    mount_namespace: int | None
    trigger: str
    stark_config: str
    binds: tuple[str, ...] = ()
    started: bool = False


def _mount_namespace(pid: int) -> int | None:
    """Identify the holder's mount namespace, or None when that process is gone."""
    try:
        return os.stat(f"/proc/{pid}/ns/mnt").st_ino
    except (FileNotFoundError, ProcessLookupError):
        return None


def _stop_device(binary: Path, device: str, *, action: str) -> None:
    stopped = run_argv([str(binary), "stop", device], timeout=60.0, c_locale=True)
    if stopped.returncode != 0:
        raise CarPlayError(
            f"linux-x86sim cannot {action} a CarPlay display",
            hint=f"condition 1: could not stop device {device}",
        )


def detach_linux_carplay(session: SessionRecord) -> None:
    """Stop the device this session started, then undo its binds and files."""
    payload = read_attachment(session)
    if payload is None:
        return
    try:
        state = _LinuxAttachment(**payload)
    except TypeError as exc:
        raise CarPlayError("CarPlay attachment record is invalid") from exc
    binary = Path(state.x86sim)
    if state.started and device_is_running(binary, state.device):
        _stop_device(binary, state.device, action="detach")
    # A different namespace means the holder restarted, and its mounts went with it.
    if state.binds and _mount_namespace(state.holder_pid) == state.mount_namespace:
        for target in reversed(state.binds):
            # Other devices may still map the cache, so the unmount has to be lazy.
            argv = ["nsenter", f"--mount=/proc/{state.holder_pid}/ns/mnt", "--"]
            proc = run_argv([*argv, "umount", "-l", target], timeout=15.0, c_locale=True)
            if proc.returncode != 0 and "not mounted" not in proc.stderr:
                raise CarPlayError(
                    "linux-x86sim cannot detach a CarPlay display",
                    hint=f"unmount failed for {target}: {proc.stderr.strip()}",
                )
    for path in (state.trigger, state.stark_config):
        if path:
            Path(path).unlink(missing_ok=True)
    clear_attachment(session)


def enable_linux_carplay(session: SessionRecord, display: DisplayProfile) -> CarPlayDisplay:
    """Apply the proven Linux start conditions that this host can supply."""
    inputs = require_ready()
    if (
        inputs.data_dir is None
        or inputs.power_dir is None
        or inputs.x86sim is None
        or inputs.holder_pid is None
    ):
        raise CarPlayError(
            "linux-x86sim cannot attach a CarPlay display",
            hint="condition 2: x86sim, holder pid, device data or power directory is missing",
        )
    chosen = linux_display_profile(display)
    # A retry must not stack a second set of bind mounts on the first.
    detach_linux_carplay(session)
    before = mode_log_snapshot(inputs.mode_log)
    if device_is_running(inputs.x86sim, inputs.device):
        _stop_device(inputs.x86sim, inputs.device, action="attach")
    trigger = inputs.power_dir / "simfb-power-tvout"
    stark_config = stark_config_path(inputs.data_dir)
    state = _LinuxAttachment(
        str(inputs.x86sim),
        inputs.device,
        inputs.holder_pid,
        _mount_namespace(inputs.holder_pid),
        str(trigger),
        "" if stark_config.exists() else str(stark_config),
    )

    def record(binds: tuple[str, ...], *, started: bool = False) -> None:
        nonlocal state
        state = replace(state, binds=binds, started=started)
        write_attachment(session, asdict(state))

    bind_carplay_libraries(inputs, record)
    record(state.binds, started=True)
    start_named_device_from_holder(inputs)
    write_stark_config(inputs.data_dir, chosen)
    existing = os.environ.get("X86SIM_A64_DYLD_INSERT_LIBRARIES", "")
    if inputs.shim is not None:
        os.environ["X86SIM_A64_DYLD_INSERT_LIBRARIES"] = dyld_insert_libraries(
            existing, inputs.shim, inputs.screen_fix
        )
    _start_carplay_services(inputs)
    trigger.write_text("on\n", encoding="utf-8")
    require_scale2_mode(inputs, before)
    return CarPlayDisplay(
        TVOUT_DISPLAY_ID,
        "TVOut",
        "tvOut",
        chosen.width,
        chosen.height,
        chosen.scale,
    )


def store_phone_frame(session: SessionRecord, ring: Path | None) -> Path | None:
    """Decode the phone ring into the session workdir. A missing ring stays empty."""
    if ring is None or not ring.is_file():
        return None
    try:
        png = read_ring_png(ring)
    except (CarPlayError, OSError):
        return None
    dest = Path(session.workdir) / "phone.png"
    tmp = dest.with_suffix(".png.tmp")
    tmp.write_bytes(png)
    tmp.replace(dest)
    return dest


def capture_linux_carplay(session: SessionRecord, dest: Path) -> Path:
    """Capture display 2 and publish it only after the frame checks pass."""
    inputs = require_ready(action="capture a CarPlay display")
    if inputs.ring is None:
        raise CarPlayError(
            "linux-x86sim cannot capture a CarPlay display",
            hint="condition 1: display 2 ring path is missing",
        )
    ring = display2_ring(inputs.ring)
    if not ring.is_file():
        raise CarPlayError(
            "linux-x86sim cannot capture a CarPlay display",
            hint="display 2 ring is missing; no TVOut frame was published",
        )
    png = read_ring_png(ring)
    phone = store_phone_frame(session, inputs.ring)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_bytes(png)
    try:
        accept_carplay_frame(tmp, display_id=TVOUT_DISPLAY_ID, phone_png=phone)
        tmp.replace(dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        dest.unlink(missing_ok=True)
        raise
    return dest

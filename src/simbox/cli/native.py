"""CLI registration and handler for ``simbox native``."""

from __future__ import annotations

import argparse
import json
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    add_ssh_options,
    build_ssh_config,
    optional_cli_path,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
)
from simbox.cli.formatting import (
    format_darling_cli_summary,
    format_native_benchmark,
    format_native_boot,
    format_native_devices,
    format_native_duo_readiness,
    format_native_gpu_report,
    format_native_models,
    format_native_pairs,
    format_native_presets,
    format_native_readiness,
    format_native_runtime_delete,
    format_native_runtimes,
)
from simbox.errors import IphoneBridgeError, SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig

_add_ssh_options = add_ssh_options
_build_ssh_config = build_ssh_config
_optional_cli_path = optional_cli_path
_require_cli_path = require_cli_path
_print_json = print_json
_print_output = print_output
_resolve_attr = resolve_attr
_format_darling_cli_summary = format_darling_cli_summary
_format_native_benchmark = format_native_benchmark
_format_native_boot = format_native_boot
_format_native_devices = format_native_devices
_format_native_duo_readiness = format_native_duo_readiness
_format_native_gpu_report = format_native_gpu_report
_format_native_models = format_native_models
_format_native_pairs = format_native_pairs
_format_native_presets = format_native_presets
_format_native_readiness = format_native_readiness
_format_native_runtime_delete = format_native_runtime_delete
_format_native_runtimes = format_native_runtimes


def register_native_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    native_parser = subparsers.add_parser(
        "native",
        help="Create and control simulators (every option).",
    )
    native_sub = native_parser.add_subparsers(dest="native_cmd", required=True)

    native_presets = native_sub.add_parser(
        "presets",
        parents=[json_parent],
        help="List device presets across iPhone, iPhone Duo, iPad, Watch, TV, and Vision Pro.",
    )
    native_presets.add_argument(
        "--platform",
        default=None,
        choices=("ios", "ipados", "watchos", "tvos", "visionos", "xros", "all"),
        help="Optional platform filter.",
    )

    native_duo = native_sub.add_parser(
        "duo-status",
        parents=[json_parent],
        help="Check dual-display iPhone Duo (24B91016s + V68.usdz hinge) readiness & disk guard.",
    )
    native_duo.add_argument(
        "--no-url",
        action="store_true",
        help="Skip live Apple CDN URL resolution.",
    )

    native_sub.add_parser(
        "dev-status",
        parents=[json_parent],
        help="Check Linux-native Darling macOS userland CLI and x86sim Swift/xtool dev toolchain.",
    )

    native_status = native_sub.add_parser(
        "status",
        parents=[json_parent],
        help="Check Linux-native x86sim host readiness, GPU transport, Darling mode, and runtimes.",
    )
    native_status.add_argument(
        "--no-aot",
        action="store_true",
        help="Skip scanning runtime AOT image status for a faster check.",
    )

    native_gpus = native_sub.add_parser(
        "gpus",
        parents=[json_parent],
        help="List host Vulkan GPUs (Intel/AMD/NVIDIA/CPU) or configure a device's GPU.",
    )
    native_gpus.add_argument("--device", default=None, help="Target native device name.")
    native_gpus.add_argument(
        "--set",
        dest="gpu_selector",
        default=None,
        help="Assign GPU for --device (auto, cpu, nvidia, amd, intel, or GPU id).",
    )

    native_setup = native_sub.add_parser(
        "setup-xcode",
        parents=[json_parent],
        help=(
            "Extract Apple's SimulatorHID & CoreSimulatorBridge from user-supplied Xcode "
            "(.xip, .app, .pkg, or an existing simbox macOS VM)."
        ),
    )
    native_setup.set_defaults(apple_notice=True)
    native_setup.add_argument("--xip", default=None, help="Path to local Xcode.xip.")
    native_setup.add_argument("--pkg", default=None, help="Path to local XcodeSystemResources.pkg.")
    native_setup.add_argument("--xcode-app", default=None, help="Path to local Xcode.app.")
    native_setup.add_argument(
        "--from-vm",
        default=None,
        help="Copy XcodeSystemResources.pkg read-only over SSH from a running simbox macOS VM.",
    )
    native_setup.add_argument(
        "--no-3d-models",
        action="store_true",
        help="Skip optional 3D device model extraction (e.g. iPhone Duo V68.usdz).",
    )
    native_setup.add_argument(
        "--timeout",
        type=float,
        default=600.0,
        help="Extraction timeout in seconds (default: 600).",
    )
    _add_ssh_options(native_setup)

    native_rt = native_sub.add_parser("runtime", help="List or fetch Apple 27.x runtimes.")
    native_rt_sub = native_rt.add_subparsers(dest="native_runtime_cmd", required=True)

    rt_list = native_rt_sub.add_parser(
        "list", parents=[json_parent], help="List Apple 27.x simulator runtimes."
    )
    rt_list.add_argument(
        "platform",
        nargs="?",
        default="ios",
        choices=("ios", "tvos", "watchos", "xros", "visionos", "all"),
        help="Platform filter (default: ios).",
    )

    rt_fetch = native_rt_sub.add_parser(
        "fetch",
        parents=[json_parent],
        help="Download and unpack an Apple simulator runtime build (no Apple ID required).",
    )
    rt_fetch.set_defaults(apple_notice=True)
    rt_fetch.add_argument("build", help="Apple runtime build ID (e.g. 24B8117, 24S118, 24K150).")
    rt_fetch.add_argument(
        "--min-free-gb",
        type=float,
        default=None,
        help=(
            "Override peak free GiB guard before download "
            "(defaults per platform: ~13-14 GiB watchOS/tvOS, ~34 GiB visionOS, ~38 GiB iOS)."
        ),
    )
    rt_fetch.add_argument(
        "--timeout",
        type=float,
        default=3600.0,
        help="Download + unpack timeout in seconds (default: 3600).",
    )

    rt_url = native_rt_sub.add_parser(
        "url",
        parents=[json_parent],
        help="Resolve Apple's direct CDN download URL for a runtime build.",
    )
    rt_url.add_argument("build", help="Apple runtime build ID (e.g. 24B91016s, 24S118, 24K150).")

    rt_delete = native_rt_sub.add_parser(
        "delete",
        parents=[json_parent],
        help="Delete an installed Apple simulator runtime (and optionally its AOT/JIT caches).",
    )
    rt_delete.add_argument("build", help="Installed runtime build ID (e.g. 24S118, 24K150).")
    rt_delete.add_argument(
        "--all",
        dest="delete_all",
        action="store_true",
        help="Also delete pre-translated AOT/JIT caches for this build.",
    )
    rt_delete.add_argument(
        "--stop",
        action="store_true",
        help="Stop running devices using this runtime before deleting.",
    )
    rt_delete.add_argument(
        "--yes",
        action="store_true",
        help="Confirm non-interactive deletion (required unless --dry-run is passed).",
    )
    rt_delete.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview sizes and affected devices without deleting anything.",
    )

    native_models = native_sub.add_parser(
        "models",
        parents=[json_parent],
        help="List 85+ supported native simulator models (iPhone, iPad, Watch, TV, Vision Pro).",
    )
    native_models.add_argument(
        "--platform",
        default=None,
        choices=("ios", "iphone", "ipados", "ipad", "tvos", "watchos", "visionos", "xros", "all"),
        help="Optional platform filter.",
    )

    native_sub.add_parser(
        "devices", parents=[json_parent], help="List created native simulator devices."
    )

    native_create = native_sub.add_parser(
        "create", parents=[json_parent], help="Create a new native simulator device."
    )
    native_create.add_argument("name", help="Device name (e.g. iphone18, ipad13, watch4, tv4k).")
    native_create.add_argument(
        "--model",
        default=None,
        help="Device model name or preset alias (e.g. 'iPhone 18 Pro Max', 'ipad-pro-13').",
    )
    native_create.add_argument(
        "--preset",
        default=None,
        help="First-class preset alias (run 'simbox native presets' to list all).",
    )
    native_create.add_argument(
        "--gpu",
        default=None,
        help="Optional GPU selector (auto, cpu, nvidia, amd, intel, or GPU id).",
    )

    native_delete = native_sub.add_parser(
        "delete", parents=[json_parent], help="Delete a native simulator device."
    )
    native_delete.add_argument("name", help="Device name.")
    native_delete.add_argument(
        "--stop",
        action="store_true",
        help="Stop the device first if it is currently running.",
    )

    native_boot = native_sub.add_parser(
        "boot", parents=[json_parent], help="Boot a native simulator device."
    )
    native_boot.add_argument("name", help="Device name.")
    native_boot.add_argument(
        "--no-wait-home",
        action="store_true",
        help="Return immediately after starting without waiting for Home Screen.",
    )
    native_boot.add_argument(
        "--wait-slot",
        type=int,
        default=0,
        help="Seconds to wait for a host memory/limit slot before refusing boot (default: 0).",
    )
    native_boot.add_argument(
        "--timeout",
        type=float,
        default=360.0,
        help=(
            "Seconds per phase for startup (minimum 60, plus --wait-slot) and then "
            "Home Screen readiness (default: %(default)g)."
        ),
    )
    native_boot.add_argument(
        "--gpu",
        default=None,
        help="Optional GPU selector to set before booting (auto, cpu, nvidia, amd, intel, id).",
    )

    native_stop = native_sub.add_parser(
        "stop", parents=[json_parent], help="Stop a running native simulator device."
    )
    native_stop.add_argument("name", help="Device name.")

    native_install = native_sub.add_parser(
        "install",
        parents=[json_parent],
        help="Install a simulator .app, .ipa, .xcarchive, or archive onto a native device.",
    )
    native_install.add_argument("name", help="Device name.")
    native_install.add_argument("app_path", help="Local path to .app / .ipa / .xcarchive / zip.")
    native_install.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Install timeout in seconds (default: 300).",
    )

    native_launch = native_sub.add_parser(
        "launch", parents=[json_parent], help="Launch an installed app by bundle ID."
    )
    native_launch.add_argument("name", help="Device name.")
    native_launch.add_argument("bundle_id", help="App bundle identifier.")
    native_launch.add_argument(
        "--terminate",
        action="store_true",
        help="Terminate an already running instance before launching.",
    )
    native_launch.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Launch timeout in seconds (default: 60).",
    )

    native_open_url = native_sub.add_parser(
        "open-url", parents=[json_parent], help="Open a URL or deep link on a device."
    )
    native_open_url.add_argument("name", help="Device name.")
    native_open_url.add_argument("url", help="URL or custom scheme deep link.")
    native_open_url.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Timeout in seconds (default: 60).",
    )

    native_shot = native_sub.add_parser(
        "screenshot",
        parents=[json_parent],
        help="Capture and RFC 2083-validate a PNG screenshot from a native device.",
    )
    native_shot.add_argument("name", help="Device name.")
    native_shot.add_argument("--out", required=True, help="Local output PNG path.")
    native_shot.add_argument(
        "--scale",
        type=int,
        default=None,
        help="Optional integer scale divisor (1..8).",
    )
    native_shot.add_argument(
        "--dual",
        action="store_true",
        help="Capture both folded (cover) and unfolded (inner) postures on iPhone Duo.",
    )
    native_shot.add_argument(
        "--settle",
        type=float,
        default=None,
        help="Seconds to settle after each hinge fold with --dual (default: 2.5).",
    )
    native_shot.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Capture timeout in seconds (default: 30).",
    )

    native_fold = native_sub.add_parser(
        "fold",
        parents=[json_parent],
        help="Control iPhone Duo hinge posture or angle (0=folded .. 180=unfolded).",
    )
    native_fold.add_argument("name", help="Device name.")
    native_fold.add_argument(
        "--posture",
        choices=("folded", "unfolded", "half", "half-portrait", "half-landscape", "closed", "open"),
        default=None,
        help="Named foldable hinge posture.",
    )
    native_fold.add_argument(
        "--angle",
        type=float,
        default=None,
        help="Explicit hinge angle in degrees (0..180).",
    )
    native_fold.add_argument(
        "--ms",
        type=int,
        default=600,
        help="Hinge transition duration in milliseconds (default: 600).",
    )

    native_aot = native_sub.add_parser(
        "aot", help="Inspect or update shared AOT translation image."
    )
    native_aot_sub = native_aot.add_subparsers(dest="native_aot_cmd", required=True)
    native_aot_sub.add_parser("status", parents=[json_parent], help="Show AOT image status.")
    aot_update_p = native_aot_sub.add_parser(
        "update", parents=[json_parent], help="Build or refresh AOT image."
    )
    aot_update_p.add_argument(
        "--timeout",
        type=float,
        default=1800.0,
        help="AOT build timeout in seconds (default: 1800).",
    )

    native_bench = native_sub.add_parser(
        "benchmark",
        parents=[json_parent],
        help="Measure live screenshot latency, FPS, GPU backend, and RAM footprint.",
    )
    native_bench.add_argument("name", help="Booted device name.")
    native_bench.add_argument(
        "--samples",
        type=int,
        default=3,
        help="Number of screenshot samples for median latency (default: 3).",
    )
    native_bench.add_argument(
        "--fps-seconds",
        type=int,
        default=3,
        help="Seconds to sample delivered FPS (default: 3).",
    )

    native_pointer = native_sub.add_parser(
        "pointer",
        parents=[json_parent],
        help="Drive iPadOS / visionOS pointer capture (move, at, click, down, up, scroll, remove).",
    )
    native_pointer.add_argument("name", help="Device name.")
    native_pointer.add_argument(
        "action",
        choices=("move", "at", "click", "down", "up", "scroll", "remove"),
        help="Pointer action.",
    )
    native_pointer.add_argument(
        "--dx", type=float, default=None, help="Horizontal delta (move/scroll)."
    )
    native_pointer.add_argument(
        "--dy", type=float, default=None, help="Vertical delta (move/scroll)."
    )
    native_pointer.add_argument("--nx", type=float, default=None, help="Normalized X 0..1 (at).")
    native_pointer.add_argument("--ny", type=float, default=None, help="Normalized Y 0..1 (at).")

    native_trackpad = native_sub.add_parser(
        "trackpad",
        parents=[json_parent],
        help="Enable or disable iPadOS simulated trackpad.",
    )
    native_trackpad.add_argument("name", help="Device name.")
    native_trackpad.add_argument("state", choices=("on", "off"), help="Trackpad state.")

    native_rotate = native_sub.add_parser(
        "rotate",
        parents=[json_parent],
        help="Rotate an iOS / iPadOS simulator left or right.",
    )
    native_rotate.add_argument("name", help="Device name.")
    native_rotate.add_argument("direction", choices=("left", "right"), help="Rotation direction.")

    native_orient = native_sub.add_parser(
        "orientation",
        parents=[json_parent],
        help="Query or set device orientation.",
    )
    native_orient.add_argument("name", help="Device name.")
    native_orient.add_argument(
        "value",
        nargs="?",
        default=None,
        choices=(
            "portrait",
            "portraitUpsideDown",
            "landscapeLeft",
            "landscapeRight",
            "faceUp",
            "faceDown",
        ),
        help="Target orientation (omit to query current orientation).",
    )

    native_pair = native_sub.add_parser(
        "pair",
        parents=[json_parent],
        help="Pair an Apple Watch simulator with an iPhone simulator.",
    )
    native_pair.add_argument("watch", help="Apple Watch device name.")
    native_pair.add_argument("phone", help="iPhone device name.")

    native_unpair = native_sub.add_parser(
        "unpair",
        parents=[json_parent],
        help="Unpair a watch-phone simulator pair by UUID.",
    )
    native_unpair.add_argument("pair_id", help="Pair UUID from 'simbox native pairs'.")

    native_pairs = native_sub.add_parser(
        "pairs",
        parents=[json_parent],
        help="List watch-phone pairs, activate a pair, or toggle start/stop-together.",
    )
    native_pairs.add_argument(
        "--activate",
        default=None,
        metavar="PAIR_ID",
        help="Set the specified pair UUID as the phone's active pair.",
    )
    native_pairs.add_argument(
        "--set-together",
        nargs=2,
        metavar=("PAIR_ID", "ON_OFF"),
        default=None,
        help="Configure whether a pair's watch and iPhone boot/stop together (on|off).",
    )

    native_crown = native_sub.add_parser(
        "crown",
        parents=[json_parent],
        help="Turn the Digital Crown on Apple Watch or Apple Vision Pro.",
    )
    native_crown.add_argument("name", help="Device name.")
    native_crown.add_argument(
        "delta", type=float, help="Crown rotation delta (positive or negative)."
    )
    native_crown.add_argument("--steps", type=int, default=None, help="Optional step count.")

    native_gesture = native_sub.add_parser(
        "gesture",
        parents=[json_parent],
        help="Trigger an Apple Watch hand gesture (doubletap or wristflick).",
    )
    native_gesture.add_argument("name", help="Apple Watch device name.")
    native_gesture.add_argument(
        "gesture_name",
        choices=("doubletap", "wristflick"),
        help="Watch hand gesture.",
    )

    native_button = native_sub.add_parser(
        "button",
        parents=[json_parent],
        help="Press a Siri Remote or hardware button (select, menu, tv, playpause, siri, ...).",
    )
    native_button.add_argument("name", help="Device name.")
    native_button.add_argument(
        "button_name",
        choices=(
            "select",
            "menu",
            "tv",
            "playpause",
            "siri",
            "home",
            "lock",
            "side",
            "volup",
            "voldown",
            "action",
            "wallet",
            "back",
            "mute",
        ),
        help="Hardware or Siri Remote button name.",
    )
    native_button.add_argument(
        "--ms",
        type=int,
        default=None,
        help="Optional hold duration in milliseconds.",
    )

    native_snapshot = native_sub.add_parser(
        "snapshot",
        parents=[json_parent],
        help="Capture fast (10-35 ms) accessibility tree snapshot of the front screen.",
    )
    native_snapshot.add_argument("name", help="Device name.")
    native_snapshot.add_argument(
        "--diff", action="store_true", help="Only changes since last snapshot."
    )
    native_snapshot.add_argument(
        "--all", dest="all_elements", action="store_true", help="All elements."
    )
    native_snapshot.add_argument("--compact", action="store_true", help="Compact single-line JSON.")
    native_snapshot.add_argument("--ocr", action="store_true", help="Include OCR text from pixels.")
    native_snapshot.add_argument(
        "--text", action="store_true", help="Return human text instead of JSON."
    )

    native_tap = native_sub.add_parser(
        "tap",
        parents=[json_parent],
        help="Tap an accessibility target (@e3, button:Save) or pixel coordinates (--x --y).",
    )
    native_tap.add_argument("name", help="Device name.")
    native_tap.add_argument("target", nargs="?", default=None, help="Accessibility target.")
    native_tap.add_argument("--x", type=int, default=None, help="Device pixel X coordinate.")
    native_tap.add_argument("--y", type=int, default=None, help="Device pixel Y coordinate.")
    native_tap.add_argument(
        "--long-press-ms",
        type=int,
        default=None,
        help="Perform a long-press for N milliseconds (requires target).",
    )

    native_type = native_sub.add_parser(
        "type",
        parents=[json_parent],
        help="Type text into the focused field or a specific accessibility target.",
    )
    native_type.add_argument("name", help="Device name.")
    native_type.add_argument("text", help="Text to enter.")
    native_type.add_argument(
        "--into", default=None, help="Focus accessibility target before typing."
    )
    native_type.add_argument("--clear", action="store_true", help="Clear field before typing.")
    native_type.add_argument("--submit", action="store_true", help="Press Return after typing.")
    native_type.add_argument("--keys", action="store_true", help="Send as hardware key presses.")

    native_swipe = native_sub.add_parser(
        "swipe",
        parents=[json_parent],
        help="Swipe directionally (up/down/left/right/home/back) or between pixel coordinates.",
    )
    native_swipe.add_argument("name", help="Device name.")
    native_swipe.add_argument(
        "direction",
        nargs="?",
        default=None,
        choices=("up", "down", "left", "right", "home", "back"),
        help="Directional swipe.",
    )
    native_swipe.add_argument(
        "--coords",
        nargs=4,
        type=int,
        metavar=("X1", "Y1", "X2", "Y2"),
        default=None,
        help="Explicit pixel coordinates X1 Y1 X2 Y2.",
    )
    native_swipe.add_argument("--ms", type=int, default=None, help="Swipe duration in ms.")

    native_bio = native_sub.add_parser(
        "biometric",
        parents=[json_parent],
        help="Simulate Face ID, Touch ID, or Optic ID enrollment / match / nomatch.",
    )
    native_bio.add_argument("name", help="Device name.")
    native_bio.add_argument(
        "action",
        choices=("enroll", "unenroll", "match", "nomatch"),
        help="Biometric action.",
    )
    native_bio.add_argument(
        "--kind",
        choices=("face", "touch", "optic"),
        default=None,
        help="Optional biometric sensor type (face, touch, optic).",
    )

    native_fid = native_sub.add_parser(
        "fidelity",
        parents=[json_parent],
        help="Query or switch device fidelity (fast=2x + reduced effects, high=native).",
    )
    native_fid.add_argument("name", help="Device name.")
    native_fid.add_argument(
        "mode",
        nargs="?",
        default=None,
        choices=("fast", "high"),
        help="Fidelity mode (omit to query current setting).",
    )

    native_open = native_sub.add_parser(
        "open",
        parents=[json_parent],
        help="Open the x86sim desktop hub GUI window (optionally for a device or page).",
    )
    native_open.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Optional device name or hub page (devices, versions, aot, settings, setup, develop).",
    )
    native_open.add_argument(
        "--viewer",
        choices=("native", "web"),
        default=None,
        help=(
            "Show the device in x86sim's native window (full size, every frame, nothing encoded) "
            "or the hub's browser page (default: x86sim's X86SIM_VIEWER, else web)."
        ),
    )

    native_window = native_sub.add_parser(
        "window",
        parents=[json_parent],
        help="Open a device's screen in x86sim's native window (open DEVICE --viewer native).",
    )
    native_window.add_argument("name", help="Device name.")

    native_serve = native_sub.add_parser(
        "serve",
        parents=[json_parent],
        help="Control the live H.264/JPEG browser viewer for all simulated Apple devices.",
    )
    native_serve.add_argument(
        "action",
        nargs="?",
        default="status",
        choices=("status", "start", "stop", "link"),
        help="Server action (default: status).",
    )
    native_serve.add_argument(
        "--listen", default=None, help="Bind address (default 127.0.0.1:7380)."
    )
    native_serve.add_argument("--phone", default=None, help="Optional single device name.")
    native_serve.add_argument(
        "--foreground",
        action="store_true",
        help="Run server in foreground instead of --bg.",
    )
    native_serve.add_argument("--ttl", default=None, help="Link/server TTL (e.g. 1h, 2h, 1d).")
    native_serve.add_argument(
        "--control", action="store_true", help="Include interactive control link."
    )
    native_serve.add_argument(
        "--open", dest="open_browser", action="store_true", help="Open in browser."
    )
    native_serve.add_argument(
        "--tunnel",
        choices=("tailscale", "funnel", "cloudflared"),
        default=None,
        help="Optional HTTPS tunnel backend.",
    )


def handle_native_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    if args.native_cmd == "presets":
        presets = _resolve_attr("list_native_device_presets")(platform_filter=args.platform)
        if args.json:
            _print_json([p.to_dict() for p in presets])
        else:
            print(_format_native_presets(presets))
        return 0

    client = _resolve_attr("NativeSimulatorClient")(paths=paths)

    if args.native_cmd == "duo-status":
        duo_rep = client.duo_readiness(resolve_url=not args.no_url)
        if args.json:
            _print_json({"ok": duo_rep.ready_to_create, **duo_rep.to_dict()})
        else:
            print(_format_native_duo_readiness(duo_rep))
        return 0 if duo_rep.ready_to_create else 1

    if args.native_cmd == "dev-status":
        dev_rep = client.dev_status()
        if args.json:
            _print_json({"ok": dev_rep.available, **dev_rep.to_dict()})
        else:
            print(_format_darling_cli_summary(dev_rep))
        return 0 if dev_rep.available else 1

    if args.native_cmd == "status":
        report = client.status(no_aot=args.no_aot)
        if args.json:
            _print_json({"ok": report.ready, **report.to_dict()})
        else:
            print(_format_native_readiness(report))
        return 0 if report.ready else 1

    if args.native_cmd == "gpus":
        if args.gpu_selector is not None:
            from simbox.config import resolve_option

            eff_device = resolve_option(
                args.device,
                env_var="SIMBOX_DEVICE",
                config_value=config.device if config is not None else None,
                default=None,
            )
            if not eff_device:
                raise SimboxError(
                    "--set requires --device <NAME>",
                    hint="Example: simbox native gpus --device iphone18 --set auto",
                )
            gpu_report = client.set_gpu(eff_device, args.gpu_selector)
        else:
            gpu_report = client.list_gpus(device=args.device)
        if args.json:
            _print_json({"ok": True, **gpu_report.to_dict()})
        else:
            print(_format_native_gpu_report(gpu_report))
        return 0

    if args.native_cmd == "setup-xcode":
        sources = [
            label
            for label, val in (
                ("--xip", args.xip),
                ("--pkg", args.pkg),
                ("--xcode-app", args.xcode_app),
                ("--from-vm", args.from_vm),
            )
            if val is not None
        ]
        if len(sources) != 1:
            raise SimboxError(
                "Specify exactly one Xcode source: --xip, --pkg, --xcode-app, or --from-vm",
                hint=(
                    "Examples: 'simbox native setup-xcode --xip /path/to/Xcode.xip' or "
                    "'simbox native setup-xcode --from-vm macos27'."
                ),
            )
        include_3d = not args.no_3d_models
        if args.from_vm is not None:
            ssh_cfg = _build_ssh_config(args.from_vm, args, paths, config=config)
            ssh_client = _resolve_attr("GuestSshClient")(ssh_cfg)
            res = _resolve_attr("setup_x86sim_xcode_parts_from_vm")(
                ssh_client,
                include_3d_models=include_3d,
                paths=paths,
                timeout=args.timeout,
            )
        else:
            if (
                args.host is not None
                or args.user is not None
                or args.port is not None
                or args.identity is not None
            ):
                raise SimboxError(
                    "SSH options (--host, --user, --port, --identity) are only valid "
                    "with --from-vm",
                    hint="Remove SSH flags when extracting from --xip, --pkg, or --xcode-app.",
                )
            raw_src = next(val for val in (args.xip, args.pkg, args.xcode_app) if val is not None)
            flag_name = sources[0]
            src_path = _require_cli_path(raw_src, flag_name, err_cls=IphoneBridgeError)
            res = _resolve_attr("setup_x86sim_xcode_parts")(
                src_path,
                include_3d_models=include_3d,
                paths=paths,
                timeout=args.timeout,
            )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("applesim_output") or "Apple simulator parts extracted.")
            for model_path in res.get("models_extracted", ()):
                print(f"Extracted 3D model: {model_path}")
            if res.get("models_warning"):
                print(f"Note: {res['models_warning']}")
        return 0

    if args.native_cmd == "runtime":
        if args.native_runtime_cmd == "list":
            runtimes = client.list_runtimes(args.platform)
            if args.json:
                _print_json([rt.to_dict() for rt in runtimes])
            else:
                print(_format_native_runtimes(runtimes))
            return 0
        if args.native_runtime_cmd == "fetch":
            dest = client.fetch_runtime(
                args.build,
                min_free_gb=args.min_free_gb,
                timeout=args.timeout,
            )
            if args.json:
                _print_json({"ok": True, "build": args.build, "path": str(dest)})
            else:
                print(f"Fetched Apple Simulator runtime {args.build} into {dest}")
            return 0
        if args.native_runtime_cmd == "url":
            url = client.runtime_url(args.build)
            if args.json:
                _print_json({"ok": True, "build": args.build, "url": url})
            else:
                print(url)
            return 0
        if args.native_runtime_cmd == "delete":
            del_res = client.delete_runtime(
                args.build,
                delete_all=args.delete_all,
                stop=args.stop,
                yes=args.yes,
                dry_run=args.dry_run,
            )
            if args.json:
                _print_json({"ok": del_res.blocker is None, **del_res.to_dict()})
            else:
                print(_format_native_runtime_delete(del_res))
            return 0 if del_res.blocker is None else 1

    if args.native_cmd == "models":
        models = client.list_models(platform_filter=args.platform)
        if args.json:
            _print_json([m.to_dict() for m in models])
        else:
            print(_format_native_models(models))
        return 0

    if args.native_cmd == "devices":
        devices = client.list_devices()
        if args.json:
            _print_json([d.to_dict() for d in devices])
        else:
            print(_format_native_devices(devices))
        return 0

    if args.native_cmd == "create":
        if (args.model is None) == (args.preset is None):
            raise SimboxError(
                "Specify exactly one of --model or --preset",
                hint=(
                    "Examples: 'simbox native create iphone18max --preset iphone-18-pro-max' or "
                    "'simbox native create ipad13 --model \"iPad Pro 13-inch (M5)\"'."
                ),
            )
        from simbox.config import resolve_option

        chosen = args.preset if args.preset is not None else args.model
        eff_gpu = resolve_option(
            args.gpu,
            env_var="SIMBOX_GPU",
            config_value=config.gpu if config is not None else None,
            default=None,
        )
        created = client.create_device(
            args.name,
            chosen,
            gpu=eff_gpu,
            strict_preset=(args.preset is not None),
        )
        if args.json:
            _print_json({"ok": True, **created})
        else:
            print(
                f"Created native simulator {created['name']} "
                f"({created['model']}): {created['path']}"
            )
        return 0

    if args.native_cmd == "delete":
        deleted = client.delete_device(args.name, stop=args.stop)
        if args.json:
            _print_json({**deleted, "ok": True})
        else:
            print(f"Deleted native simulator {args.name}")
        return 0

    if args.native_cmd == "boot":
        from simbox.config import resolve_option

        eff_gpu = resolve_option(
            args.gpu,
            env_var="SIMBOX_GPU",
            config_value=config.gpu if config is not None else None,
            default=None,
        )
        boot_res = client.start_device(
            args.name,
            wait_home=not args.no_wait_home,
            wait_slot_seconds=args.wait_slot,
            home_timeout=args.timeout,
            gpu=eff_gpu,
        )
        if not args.no_wait_home:
            boot_res.require_ready()
        if args.json:
            _print_json({"ok": True, **boot_res.to_dict()})
        else:
            print(_format_native_boot(boot_res))
        return 0

    if args.native_cmd == "stop":
        msg = client.stop_device(args.name)
        if args.json:
            _print_json({"ok": True, "device": args.name, "message": msg})
        else:
            _print_output(msg or f"Stopped native simulator {args.name}")
        return 0

    if args.native_cmd == "install":
        app_path = _require_cli_path(args.app_path, "app_path", err_cls=IphoneBridgeError)
        msg = client.install_app(args.name, app_path, timeout=args.timeout)
        if args.json:
            _print_json(
                {"ok": True, "device": args.name, "app_path": str(app_path), "message": msg}
            )
        else:
            _print_output(msg or f"Installed {app_path} on {args.name}")
        return 0

    if args.native_cmd == "launch":
        msg = client.launch_app(
            args.name,
            args.bundle_id,
            terminate_existing=args.terminate,
            timeout=args.timeout,
        )
        if args.json:
            _print_json(
                {"ok": True, "device": args.name, "bundle_id": args.bundle_id, "message": msg}
            )
        else:
            _print_output(msg or f"Launched {args.bundle_id} on {args.name}")
        return 0

    if args.native_cmd == "open-url":
        msg = client.open_url(args.name, args.url, timeout=args.timeout)
        if args.json:
            _print_json({"ok": True, "device": args.name, "url": args.url, "message": msg})
        else:
            _print_output(msg or f"Opened {args.url} on {args.name}")
        return 0

    if args.native_cmd == "screenshot":
        out_path = _require_cli_path(args.out, "--out", err_cls=IphoneBridgeError)
        if not args.dual and args.settle is not None:
            raise SimboxError(
                "--settle can only be used with --dual",
                hint="Pass --dual when specifying --settle for dual-posture screenshots.",
            )
        if args.dual:
            dual_res = client.screenshot_dual(
                args.name,
                out_path,
                settle_seconds=2.5 if args.settle is None else args.settle,
                scale=args.scale,
                timeout=args.timeout,
            )
            if args.json:
                _print_json({"ok": True, **dual_res})
            else:
                for cap in dual_res["captures"]:
                    print(f"Saved native {cap['posture']} screenshot to {cap['path']}")
            return 0
        saved = client.screenshot(
            args.name,
            out_path,
            scale=args.scale,
            timeout=args.timeout,
        )
        if args.json:
            _print_json({"ok": True, "device": args.name, "path": str(saved)})
        else:
            print(f"Saved native simulator screenshot to {saved}")
        return 0

    if args.native_cmd == "fold":
        fold_res = client.fold(
            args.name,
            posture=args.posture,
            angle=args.angle,
            ms=args.ms,
        )
        if args.json:
            _print_json({"ok": True, **fold_res})
        else:
            print(
                f"Set {args.name} hinge angle to {fold_res['angle']:g} deg over {fold_res['ms']}ms"
            )
        return 0

    if args.native_cmd == "aot":
        if args.native_aot_cmd == "status":
            aot_doc = client.aot_status()
            if args.json:
                _print_json({**aot_doc, "ok": True})
            else:
                _print_json(aot_doc)
            return 0
        if args.native_aot_cmd == "update":
            msg = client.aot_update(timeout=args.timeout)
            if args.json:
                _print_json({"ok": True, "message": msg})
            else:
                _print_output(msg or "AOT image updated.")
            return 0

    if args.native_cmd == "benchmark":
        bench = client.benchmark(
            args.name,
            samples=args.samples,
            fps_seconds=args.fps_seconds,
        )
        if args.json:
            _print_json({"ok": True, **bench.to_dict()})
        else:
            print(_format_native_benchmark(bench))
        return 0

    if args.native_cmd == "pointer":
        res = client.pointer(
            args.name,
            args.action,
            dx=args.dx,
            dy=args.dy,
            nx=args.nx,
            ny=args.ny,
        )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Pointer {args.action} sent to {args.name}")
        return 0

    if args.native_cmd == "trackpad":
        res = client.trackpad(args.name, enabled=(args.state == "on"))
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Trackpad {args.state} on {args.name}")
        return 0

    if args.native_cmd == "rotate":
        res = client.rotate(args.name, args.direction)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Rotated {args.name} {args.direction}")
        return 0

    if args.native_cmd == "orientation":
        res = client.orientation(args.name, args.value)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"{args.name} orientation: {res['orientation']}")
        return 0

    if args.native_cmd == "pair":
        res = client.pair_devices(args.watch, args.phone)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            print(f"Paired {args.watch} <-> {args.phone}: {res['pair_id']}")
        return 0

    if args.native_cmd == "unpair":
        res = client.unpair_devices(args.pair_id)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            print(f"Unpaired {args.pair_id}")
        return 0

    if args.native_cmd == "pairs":
        if args.activate is not None and args.set_together is not None:
            raise SimboxError("Cannot combine --activate with --set-together")
        if args.activate is not None:
            res = client.activate_pair(args.activate)
            if args.json:
                _print_json({"ok": True, **res})
            else:
                print(f"Activated pair {args.activate}")
            return 0
        if args.set_together is not None:
            pair_id, raw_mode = args.set_together
            mode_low = raw_mode.strip().lower()
            if mode_low not in {"on", "off"}:
                raise IphoneBridgeError(
                    f"Invalid --set-together value {raw_mode!r}; expected 'on' or 'off'"
                )
            res = client.set_pair_together(pair_id, together=(mode_low == "on"))
            if args.json:
                _print_json({"ok": True, **res})
            else:
                print(f"Set pair {pair_id} together={mode_low}")
            return 0
        pairs = client.list_pairs()
        if args.json:
            _print_json([p.to_dict() for p in pairs])
        else:
            print(_format_native_pairs(pairs))
        return 0

    if args.native_cmd == "crown":
        res = client.crown(args.name, args.delta, steps=args.steps)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(
                res.get("output") or f"Turned Digital Crown on {args.name} by {args.delta:g}"
            )
        return 0

    if args.native_cmd == "gesture":
        res = client.gesture(args.name, args.gesture_name)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Sent {args.gesture_name} gesture to {args.name}")
        return 0

    if args.native_cmd == "button":
        res = client.button(args.name, args.button_name, ms=args.ms)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Pressed {args.button_name} on {args.name}")
        return 0

    if args.native_cmd == "snapshot":
        if args.text and args.json:
            raise SimboxError(
                "Cannot combine --text with --json",
                hint="Pass either --text for plain-text output or --json/--compact for JSON.",
            )
        if args.text and args.compact:
            raise SimboxError(
                "Cannot combine --text with --compact",
                hint="--compact emits compact JSON; omit --text or omit --compact.",
            )
        snap_res = client.snapshot(
            args.name,
            diff=args.diff,
            all_elements=args.all_elements,
            as_json=not args.text,
            compact=args.compact,
            ocr=args.ocr,
        )
        if args.json or not args.text:
            payload = {"ok": True, **snap_res}
            if args.compact:
                _print_output(json.dumps(payload, separators=(",", ":"), allow_nan=False))
            else:
                _print_json(payload)
        else:
            _print_output(snap_res.get("text", ""))
        return 0

    if args.native_cmd == "tap":
        res = client.tap(
            args.name,
            args.target,
            x=args.x,
            y=args.y,
            long_press_ms=args.long_press_ms,
        )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Tapped {args.name}")
        return 0

    if args.native_cmd == "type":
        res = client.type_text(
            args.name,
            args.text,
            into=args.into,
            clear=args.clear,
            submit=args.submit,
            keys=args.keys,
        )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Typed {res['length']} char(s) on {args.name}")
        return 0

    if args.native_cmd == "swipe":
        if args.coords is not None:
            x1, y1, x2, y2 = args.coords
            res = client.swipe(
                args.name,
                direction=args.direction,
                x1=x1,
                y1=y1,
                x2=x2,
                y2=y2,
                ms=args.ms,
            )
        else:
            res = client.swipe(args.name, direction=args.direction, ms=args.ms)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Swiped on {args.name}")
        return 0

    if args.native_cmd == "biometric":
        res = client.biometric(args.name, args.action, kind=args.kind)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Biometric {args.action} on {args.name}")
        return 0

    if args.native_cmd == "fidelity":
        res = client.fidelity(args.name, args.mode)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"{args.name} fidelity: {res['mode']}")
        return 0

    if args.native_cmd in ("open", "window"):
        if args.native_cmd == "window":
            res = client.open_hub(args.name, viewer="native")
        else:
            res = client.open_hub(args.target, viewer=args.viewer)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            where = "native window" if res.get("viewer") == "native" else "x86sim hub"
            _print_output(res.get("output") or f"Opened {where} ({res['target']})")
        return 0

    if args.native_cmd == "serve":
        if args.foreground and args.json:
            raise SimboxError(
                "Cannot combine --foreground with --json",
                hint="Omit --foreground for JSON mode or omit --json for foreground mode.",
            )
        res = client.serve(
            args.action,
            listen=args.listen,
            phone=args.phone,
            background=not args.foreground,
            ttl=args.ttl,
            control=args.control,
            open_browser=args.open_browser,
            tunnel=args.tunnel,
        )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"serve {args.action}: ok")
        return 0

    raise SimboxError(f"Unhandled native subcommand: {args.native_cmd!r}")

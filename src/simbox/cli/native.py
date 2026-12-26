"""CLI registration and handler for ``simbox native``."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    add_ssh_options,
    build_ssh_config,
    emit_list,
    emit_model,
    emit_result,
    present_ssh_flags,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
)
from simbox.cli.table import build_table
from simbox.errors import IphoneBridgeError, SimboxError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.native.client import NativeSimulatorClient
    from simbox.paths import SimboxPaths


_BUTTON_CHOICES: tuple[str, ...] = (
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
)

_NATIVE_TABLE = """
native >native_cmd | $top
native presets +json | List device presets across iPhone, iPhone Duo, iPad, Watch, TV,
    | and Vision Pro.
  --platform={ios|ipados|watchos|tvos|visionos|xros|all} | Optional platform filter.
native duo-status +json | Check dual-display iPhone Duo (24B91016s + V68.usdz hinge)
    | readiness & disk guard.
  --no-url! | Skip live Apple CDN URL resolution.
native dev-status +json | Check Linux-native Darling macOS userland CLI and x86sim Swift/xtool
    | dev toolchain.
native status +json | Check Linux-native x86sim host readiness, GPU transport, Darling mode,
    | and runtimes.
  --no-aot! | Skip scanning runtime AOT image status for a faster check.
native gpus +json | List host Vulkan GPUs (Intel/AMD/NVIDIA/CPU) or configure a device's GPU.
  --device | Target native device name.
  --set->gpu_selector | Assign GPU for --device (auto, cpu, nvidia, amd, intel, or GPU id).
native setup-xcode +json apple_notice! | Extract Apple's SimulatorHID & CoreSimulatorBridge
    | from user-supplied Xcode (.xip, .app, .pkg, or an existing simbox macOS VM).
  --xip | Path to local Xcode.xip.
  --pkg | Path to local XcodeSystemResources.pkg.
  --xcode-app | Path to local Xcode.app.
  --from-vm | Copy XcodeSystemResources.pkg read-only over SSH from a running simbox macOS VM.
  --no-3d-models! | Skip optional 3D device model extraction (e.g. iPhone Duo V68.usdz).
  --timeout:float=600.0 | Extraction timeout in seconds (default: 600).
  +ssh
native runtime >native_runtime_cmd | List or fetch Apple 27.x runtimes.
native runtime list +json | List Apple 27.x simulator runtimes.
  platform?={ios|tvos|watchos|xros|visionos|all}=ios | Platform filter (default: ios).
native runtime fetch +json apple_notice! | Download and unpack an Apple simulator runtime build
    | (no Apple ID required).
  build | Apple runtime build ID (e.g. 24B8117, 24S118, 24K150).
  --min-free-gb:float | Override peak free GiB guard before download
    | (defaults per platform: ~13-14 GiB watchOS/tvOS, ~34 GiB visionOS, ~38 GiB iOS).
  --timeout:float=3600.0 | Download + unpack timeout in seconds (default: 3600).
native runtime url +json | Resolve Apple's direct CDN download URL for a runtime build.
  build | Apple runtime build ID (e.g. 24B91016s, 24S118, 24K150).
native runtime delete +json | Delete an installed Apple simulator runtime (and optionally its
    | AOT/JIT caches).
  build | Installed runtime build ID (e.g. 24S118, 24K150).
  --all!->delete_all | Also delete pre-translated AOT/JIT caches for this build.
  --stop! | Stop running devices using this runtime before deleting.
  --yes! | Confirm non-interactive deletion (required unless --dry-run is passed).
  --dry-run! | Preview sizes and affected devices without deleting anything.
native models +json | List 85+ supported native simulator models (iPhone, iPad, Watch, TV,
    | Vision Pro).
  --platform={ios|iphone|ipados|ipad|tvos|watchos|visionos|xros|all} | Optional platform filter.
native devices +json | List created native simulator devices.
native create +json | Create a new native simulator device.
  name | Device name (e.g. iphone18, ipad13, watch4, tv4k).
  --model | Device model name or preset alias (e.g. 'iPhone 18 Pro Max', 'ipad-pro-13').
  --preset | First-class preset alias (run 'simbox native presets' to list all).
  --gpu | Optional GPU selector (auto, cpu, nvidia, amd, intel, or GPU id).
native delete +json | Delete a native simulator device.
  name | Device name.
  --stop! | Stop the device first if it is currently running.
native boot +json | Boot a native simulator device.
  name | Device name.
  --no-wait-home! | Return immediately after starting without waiting for Home Screen.
  --wait-slot:int=0 | Seconds to wait for a host memory/limit slot before refusing boot
    | (default: 0).
  --timeout:float=360.0 | Seconds per phase for startup (minimum 60, plus --wait-slot) and then
    | Home Screen readiness (default: %(default)g).
  --gpu | Optional GPU selector to set before booting (auto, cpu, nvidia, amd, intel, id).
native stop +json | Stop a running native simulator device.
  name | Device name.
native install +json | Install a simulator .app, .ipa, .xcarchive, or archive onto a native device.
  name | Device name.
  app_path | Local path to .app / .ipa / .xcarchive / zip.
  --timeout:float=300.0 | Install timeout in seconds (default: 300).
native launch +json | Launch an installed app by bundle ID.
  name | Device name.
  bundle_id | App bundle identifier.
  --terminate! | Terminate an already running instance before launching.
  --timeout:float=60.0 | Launch timeout in seconds (default: 60).
native open-url +json | Open a URL or deep link on a device.
  name | Device name.
  url | URL or custom scheme deep link.
  --timeout:float=60.0 | Timeout in seconds (default: 60).
native screenshot +json | Capture and RFC 2083-validate a PNG screenshot from a native device.
  name | Device name.
  --out* | Local output PNG path.
  --scale:int | Optional integer scale divisor (1..8).
  --dual! | Capture both folded (cover) and unfolded (inner) postures on iPhone Duo.
  --settle:float | Seconds to settle after each hinge fold with --dual (default: 2.5).
  --timeout:float=30.0 | Capture timeout in seconds (default: 30).
native fold +json | Control iPhone Duo hinge posture or angle (0=folded .. 180=unfolded).
  name | Device name.
  --posture={folded|unfolded|half|half-portrait|half-landscape|closed|open} | Named foldable
    | hinge posture.
  --angle:float | Explicit hinge angle in degrees (0..180).
  --ms:int=600 | Hinge transition duration in milliseconds (default: 600).
native aot >native_aot_cmd | Inspect or update shared AOT translation image.
native aot status +json | Show AOT image status.
native aot update +json | Build or refresh AOT image.
  --timeout:float=1800.0 | AOT build timeout in seconds (default: 1800).
native benchmark +json | Measure live screenshot latency, FPS, GPU backend, and RAM footprint.
  name | Booted device name.
  --samples:int=3 | Number of screenshot samples for median latency (default: 3).
  --fps-seconds:int=3 | Seconds to sample delivered FPS (default: 3).
native pointer +json | Drive iPadOS / visionOS pointer capture (move, at, click, down, up,
    | scroll, remove).
  name | Device name.
  action={move|at|click|down|up|scroll|remove} | Pointer action.
  --dx:float | Horizontal delta (move/scroll).
  --dy:float | Vertical delta (move/scroll).
  --nx:float | Normalized X 0..1 (at).
  --ny:float | Normalized Y 0..1 (at).
native trackpad +json | Enable or disable iPadOS simulated trackpad.
  name | Device name.
  state={on|off} | Trackpad state.
native rotate +json | Rotate an iOS / iPadOS simulator left or right.
  name | Device name.
  direction={left|right} | Rotation direction.
native orientation +json | Query or set device orientation.
  name | Device name.
  value?={portrait|portraitUpsideDown|landscapeLeft|landscapeRight|faceUp|faceDown} | Target
    | orientation (omit to query current orientation).
native pair +json | Pair an Apple Watch simulator with an iPhone simulator.
  watch | Apple Watch device name.
  phone | iPhone device name.
native unpair +json | Unpair a watch-phone simulator pair by UUID.
  pair_id | Pair UUID from 'simbox native pairs'.
native pairs +json | List watch-phone pairs, activate a pair, or toggle start/stop-together.
  --activate <PAIR_ID> | Set the specified pair UUID as the phone's active pair.
  --set-together <PAIR_ID,ON_OFF> | Configure whether a pair's watch and iPhone boot/stop
    | together (on|off).
native crown +json | Turn the Digital Crown on Apple Watch or Apple Vision Pro.
  name | Device name.
  delta:float | Crown rotation delta (positive or negative).
  --steps:int | Optional step count.
native gesture +json | Trigger an Apple Watch hand gesture (doubletap or wristflick).
  name | Apple Watch device name.
  gesture_name={doubletap|wristflick} | Watch hand gesture.
native button +json | Press a Siri Remote or hardware button (select, menu, tv, playpause,
    | siri, ...).
  name | Device name.
  button_name={$buttons} | Hardware or Siri Remote button name.
  --ms:int | Optional hold duration in milliseconds.
native snapshot +json | Capture fast (10-35 ms) accessibility tree snapshot of the front screen.
  name | Device name.
  --diff! | Only changes since last snapshot.
  --all!->all_elements | All elements.
  --compact! | Compact single-line JSON.
  --ocr! | Include OCR text from pixels.
  --text! | Return human text instead of JSON.
native tap +json | Tap an accessibility target (@e3, button:Save) or pixel coordinates (--x --y).
  name | Device name.
  target? | Accessibility target.
  --x:int | Device pixel X coordinate.
  --y:int | Device pixel Y coordinate.
  --long-press-ms:int | Perform a long-press for N milliseconds (requires target).
native type +json | Type text into the focused field or a specific accessibility target.
  name | Device name.
  text | Text to enter.
  --into | Focus accessibility target before typing.
  --clear! | Clear field before typing.
  --submit! | Press Return after typing.
  --keys! | Send as hardware key presses.
native swipe +json | Swipe directionally (up/down/left/right/home/back) or between pixel
    | coordinates.
  name | Device name.
  direction?={up|down|left|right|home|back} | Directional swipe.
  --coords:int <X1,Y1,X2,Y2> | Explicit pixel coordinates X1 Y1 X2 Y2.
  --ms:int | Swipe duration in ms.
native biometric +json | Simulate Face ID, Touch ID, or Optic ID enrollment / match / nomatch.
  name | Device name.
  action={enroll|unenroll|match|nomatch} | Biometric action.
  --kind={face|touch|optic} | Optional biometric sensor type (face, touch, optic).
native fidelity +json | Query or switch device fidelity (fast=2x + reduced effects, high=native).
  name | Device name.
  mode?={fast|high} | Fidelity mode (omit to query current setting).
native open +json | Open the x86sim desktop hub GUI window (optionally for a device or page).
  target? | Optional device name or hub page (devices, versions, aot, settings, setup, develop).
native serve +json | Control the live H.264/JPEG browser viewer for all simulated Apple devices.
  action?={status|start|stop|link}=status | Server action (default: status).
  --listen | Bind address (default 127.0.0.1:7380).
  --phone | Optional single device name.
  --foreground! | Run server in foreground instead of --bg.
  --ttl | Link/server TTL (e.g. 1h, 2h, 1d).
  --control! | Include interactive control link.
  --open!->open_browser | Open in browser.
  --tunnel={tailscale|funnel|cloudflared} | Optional HTTPS tunnel backend.
"""


def register_native_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    build_table(
        subparsers,
        _NATIVE_TABLE,
        parents={"json": json_parent},
        snippets={"ssh": add_ssh_options},
        choices={"buttons": _BUTTON_CHOICES},
    )


def _resolve_gpu(raw: str | None, config: SimboxConfig | None) -> str | None:
    from simbox.config import resolve_option

    return resolve_option(
        raw,
        env_var="SIMBOX_GPU",
        config_value=config.gpu if config is not None else None,
        default=None,
    )


def _handle_setup_xcode(
    paths: SimboxPaths,
    args: argparse.Namespace,
    config: SimboxConfig | None,
) -> int:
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
        ssh_cfg = build_ssh_config(args.from_vm, args, paths, config=config)
        res = resolve_attr("setup_x86sim_xcode_parts_from_vm")(
            resolve_attr("GuestSshClient")(ssh_cfg),
            include_3d_models=include_3d,
            paths=paths,
            timeout=args.timeout,
        )
    else:
        if present_ssh_flags(args):
            raise SimboxError(
                "SSH options (--host, --user, --port, --identity) are only valid with --from-vm",
                hint="Remove SSH flags when extracting from --xip, --pkg, or --xcode-app.",
            )
        raw_src = next(val for val in (args.xip, args.pkg, args.xcode_app) if val is not None)
        src_path = require_cli_path(raw_src, sources[0], err_cls=IphoneBridgeError)
        res = resolve_attr("setup_x86sim_xcode_parts")(
            src_path,
            include_3d_models=include_3d,
            paths=paths,
            timeout=args.timeout,
        )
    if args.json:
        print_json({"ok": True, **res})
    else:
        print_output(res.get("applesim_output") or "Apple simulator parts extracted.")
        for model_path in res.get("models_extracted", ()):
            print(f"Extracted 3D model: {model_path}")
        if res.get("models_warning"):
            print(f"Note: {res['models_warning']}")
    return 0


def _handle_runtime(client: Any, args: argparse.Namespace, formatting: Any) -> int | None:
    sub = args.native_runtime_cmd
    if sub == "list":
        return emit_list(
            args.json, client.list_runtimes(args.platform), formatting.format_native_runtimes
        )
    if sub == "fetch":
        dest = client.fetch_runtime(args.build, min_free_gb=args.min_free_gb, timeout=args.timeout)
        emit_result(
            args.json,
            {"ok": True, "build": args.build, "path": str(dest)},
            f"Fetched Apple Simulator runtime {args.build} into {dest}",
        )
        return 0
    if sub == "url":
        url = client.runtime_url(args.build)
        emit_result(args.json, {"ok": True, "build": args.build, "url": url}, url)
        return 0
    if sub == "delete":
        del_res = client.delete_runtime(
            args.build,
            delete_all=args.delete_all,
            stop=args.stop,
            yes=args.yes,
            dry_run=args.dry_run,
        )
        return emit_model(
            args.json,
            del_res,
            formatting.format_native_runtime_delete,
            ok=del_res.blocker is None,
        )
    return None


def _dispatch_action(client: NativeSimulatorClient, args: argparse.Namespace) -> int:
    def emit(res: dict[str, Any], template: str, *, output: bool = True) -> int:
        emit_result(
            args.json,
            {"ok": True, **res},
            lambda: (res.get("output") if output else "") or template.format(res=res, **vars(args)),
            output=output,
        )
        return 0

    cmd = args.native_cmd
    if cmd == "fold":
        res = client.fold(args.name, posture=args.posture, angle=args.angle, ms=args.ms)
        return emit(
            res, "Set {name} hinge angle to {res[angle]:g} deg over {res[ms]}ms", output=False
        )
    if cmd == "pair":
        res = client.pair_devices(args.watch, args.phone)
        return emit(res, "Paired {watch} <-> {phone}: {res[pair_id]}", output=False)
    if cmd == "unpair":
        return emit(client.unpair_devices(args.pair_id), "Unpaired {pair_id}", output=False)
    if cmd == "pointer":
        res = client.pointer(args.name, args.action, dx=args.dx, dy=args.dy, nx=args.nx, ny=args.ny)
        return emit(res, "Pointer {action} sent to {name}")
    if cmd == "rotate":
        return emit(client.rotate(args.name, args.direction), "Rotated {name} {direction}")
    if cmd == "orientation":
        return emit(
            client.orientation(args.name, args.value), "{name} orientation: {res[orientation]}"
        )
    if cmd == "crown":
        res = client.crown(args.name, args.delta, steps=args.steps)
        return emit(res, "Turned Digital Crown on {name} by {delta:g}")
    if cmd == "gesture":
        res = client.gesture(args.name, args.gesture_name)
        return emit(res, "Sent {gesture_name} gesture to {name}")
    if cmd == "button":
        res = client.button(args.name, args.button_name, ms=args.ms)
        return emit(res, "Pressed {button_name} on {name}")
    if cmd == "tap":
        res = client.tap(
            args.name, args.target, x=args.x, y=args.y, long_press_ms=args.long_press_ms
        )
        return emit(res, "Tapped {name}")
    if cmd == "type":
        res = client.type_text(
            args.name,
            args.text,
            into=args.into,
            clear=args.clear,
            submit=args.submit,
            keys=args.keys,
        )
        return emit(res, "Typed {res[length]} char(s) on {name}")
    if cmd == "biometric":
        res = client.biometric(args.name, args.action, kind=args.kind)
        return emit(res, "Biometric {action} on {name}")
    if cmd == "fidelity":
        return emit(client.fidelity(args.name, args.mode), "{name} fidelity: {res[mode]}")
    if cmd == "open":
        return emit(client.open_hub(args.target), "Opened x86sim hub ({res[target]})")
    if cmd == "trackpad":
        res = client.trackpad(args.name, enabled=(args.state == "on"))
        fallback = f"Trackpad {args.state} on {args.name}"
    elif cmd == "swipe":
        kw: dict[str, Any] = {"direction": args.direction}
        if args.coords is not None:
            kw["x1"], kw["y1"], kw["x2"], kw["y2"] = args.coords
        kw["ms"] = args.ms
        res = client.swipe(args.name, **kw)
        fallback = f"Swiped on {args.name}"
    elif cmd == "serve":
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
        fallback = f"serve {args.action}: ok"
    else:
        raise SimboxError(f"Unhandled native subcommand: {cmd!r}")
    emit_result(args.json, {"ok": True, **res}, res.get("output") or fallback, output=True)
    return 0


def handle_native_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    import json

    from simbox.cli import formatting

    cmd = args.native_cmd
    if cmd == "presets":
        presets = resolve_attr("list_native_device_presets")(platform_filter=args.platform)
        return emit_list(args.json, presets, formatting.format_native_presets)

    client = resolve_attr("NativeSimulatorClient")(paths=paths)

    if cmd == "duo-status":
        rep = client.duo_readiness(resolve_url=not args.no_url)
        return emit_model(
            args.json, rep, formatting.format_native_duo_readiness, ok=rep.ready_to_create
        )
    if cmd == "dev-status":
        rep = client.dev_status()
        return emit_model(args.json, rep, formatting.format_darling_cli_summary, ok=rep.available)
    if cmd == "status":
        rep = client.status(no_aot=args.no_aot)
        return emit_model(args.json, rep, formatting.format_native_readiness, ok=rep.ready)

    if cmd == "gpus":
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
        return emit_model(args.json, gpu_report, formatting.format_native_gpu_report)

    if cmd == "setup-xcode":
        return _handle_setup_xcode(paths, args, config)

    if cmd == "runtime":
        rc = _handle_runtime(client, args, formatting)
        if rc is not None:
            return rc

    if cmd == "models":
        return emit_list(
            args.json,
            client.list_models(platform_filter=args.platform),
            formatting.format_native_models,
        )
    if cmd == "devices":
        return emit_list(args.json, client.list_devices(), formatting.format_native_devices)

    if cmd == "create":
        if (args.model is None) == (args.preset is None):
            raise SimboxError(
                "Specify exactly one of --model or --preset",
                hint=(
                    "Examples: 'simbox native create iphone18max --preset iphone-18-pro-max' or "
                    "'simbox native create ipad13 --model \"iPad Pro 13-inch (M5)\"'."
                ),
            )
        chosen = args.preset if args.preset is not None else args.model
        created = client.create_device(
            args.name,
            chosen,
            gpu=_resolve_gpu(args.gpu, config),
            strict_preset=(args.preset is not None),
        )
        emit_result(
            args.json,
            {"ok": True, **created},
            lambda: (
                f"Created native simulator {created['name']} ({created['model']}): "
                f"{created['path']}"
            ),
        )
        return 0

    if cmd == "delete":
        deleted = client.delete_device(args.name, stop=args.stop)
        emit_result(args.json, {**deleted, "ok": True}, f"Deleted native simulator {args.name}")
        return 0

    if cmd == "boot":
        boot_res = client.start_device(
            args.name,
            wait_home=not args.no_wait_home,
            wait_slot_seconds=args.wait_slot,
            home_timeout=args.timeout,
            gpu=_resolve_gpu(args.gpu, config),
        )
        if not args.no_wait_home:
            boot_res.require_ready()
        return emit_model(args.json, boot_res, formatting.format_native_boot)

    if cmd in ("stop", "install", "launch", "open-url"):
        extra: dict[str, Any] = {"device": args.name}
        if cmd == "stop":
            msg, fallback = client.stop_device(args.name), f"Stopped native simulator {args.name}"
        elif cmd == "install":
            app_path = require_cli_path(args.app_path, "app_path", err_cls=IphoneBridgeError)
            extra["app_path"] = str(app_path)
            msg = client.install_app(args.name, app_path, timeout=args.timeout)
            fallback = f"Installed {app_path} on {args.name}"
        elif cmd == "launch":
            extra["bundle_id"] = args.bundle_id
            msg = client.launch_app(
                args.name, args.bundle_id, terminate_existing=args.terminate, timeout=args.timeout
            )
            fallback = f"Launched {args.bundle_id} on {args.name}"
        else:
            extra["url"] = args.url
            msg = client.open_url(args.name, args.url, timeout=args.timeout)
            fallback = f"Opened {args.url} on {args.name}"
        emit_result(args.json, {"ok": True, **extra, "message": msg}, msg or fallback, output=True)
        return 0

    if cmd == "screenshot":
        out_path = require_cli_path(args.out, "--out", err_cls=IphoneBridgeError)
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
            emit_result(
                args.json,
                {"ok": True, **dual_res},
                lambda: "\n".join(
                    f"Saved native {cap['posture']} screenshot to {cap['path']}"
                    for cap in dual_res["captures"]
                ),
                output=True,
            )
            return 0
        saved = client.screenshot(args.name, out_path, scale=args.scale, timeout=args.timeout)
        emit_result(
            args.json,
            {"ok": True, "device": args.name, "path": str(saved)},
            f"Saved native simulator screenshot to {saved}",
        )
        return 0

    if cmd == "aot":
        if args.native_aot_cmd == "status":
            aot_doc = client.aot_status()
            print_json({**aot_doc, "ok": True} if args.json else aot_doc)
            return 0
        if args.native_aot_cmd == "update":
            msg = client.aot_update(timeout=args.timeout)
            emit_result(
                args.json, {"ok": True, "message": msg}, msg or "AOT image updated.", output=True
            )
            return 0

    if cmd == "benchmark":
        bench = client.benchmark(args.name, samples=args.samples, fps_seconds=args.fps_seconds)
        return emit_model(args.json, bench, formatting.format_native_benchmark)

    if cmd == "pairs":
        if args.activate is not None and args.set_together is not None:
            raise SimboxError("Cannot combine --activate with --set-together")
        if args.activate is not None:
            res = client.activate_pair(args.activate)
            emit_result(args.json, {"ok": True, **res}, f"Activated pair {args.activate}")
            return 0
        if args.set_together is not None:
            pair_id, raw_mode = args.set_together
            mode_low = raw_mode.strip().lower()
            if mode_low not in {"on", "off"}:
                raise IphoneBridgeError(
                    f"Invalid --set-together value {raw_mode!r}; expected 'on' or 'off'"
                )
            res = client.set_pair_together(pair_id, together=(mode_low == "on"))
            emit_result(args.json, {"ok": True, **res}, f"Set pair {pair_id} together={mode_low}")
            return 0
        return emit_list(args.json, client.list_pairs(), formatting.format_native_pairs)

    if cmd == "snapshot":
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
                print_output(json.dumps(payload, separators=(",", ":"), allow_nan=False))
            else:
                print_json(payload)
        else:
            print_output(snap_res.get("text", ""))
        return 0

    return _dispatch_action(client, args)

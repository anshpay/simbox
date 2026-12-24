"""CLI registration and handlers for ``simbox host`` and ``simbox turbo``."""

from __future__ import annotations

import argparse
import json
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    optional_cli_path,
    parse_int_arg,
    parse_kv_pairs,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
    resolve_native_device_arg,
    resolve_timeout_arg,
)
from simbox.cli.formatting import (
    format_app_cache_diff,
    format_app_fingerprint,
    format_frozen_devices,
    format_host_turbo_report,
)
from simbox.cli.table import register_table
from simbox.errors import IphoneBridgeError, SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig

_print_json = print_json
_print_output = print_output
_require_path = require_cli_path
_optional_path = optional_cli_path
_parse_int_arg = parse_int_arg
_parse_kv_pairs = parse_kv_pairs
_resolve_attr = resolve_attr


_TURBO_TABLE = """
host >host_cmd | Check and tune Linux performance settings.
host tune +json | Audit KVM/AVIC/APICv, KSM, zram, THP, io_uring, udmabuf, and GPU shader cache.
  --apply! | Create persistent user-space GPU shader cache dirs & env.sh (no root required).

turbo >turbo_cmd | Freeze, pool, automate, record, and profile simulators.
turbo pool >turbo_pool_cmd | Manage warm booted simulator device pools & KSM.
turbo pool status +json | Show pool members, leases, RAM, and KSM.
  --pool=pool | Pool name (default: pool).
turbo pool up +json | Clone and boot N warm simulator devices.
  count:int | Number of devices in the warm pool (1..32).
  --pool=pool | Pool name (default: pool).
  --model | Device model (e.g. 'iPhone 18 Pro').
  --preset={full|lean|minimal} | Feature preset (default: full).
  --from-saved | Create pool template from saved state.
  --watch! | Pair an Apple Watch with each phone.
  --watch-model | Specific paired Apple Watch model.
  --reserve-mb:int | Host RAM reserve in MiB.
  --force! | Override safety limits.
  --timeout:float | Timeout in seconds (default: 600).
turbo pool take +json | Lease a warm booted device immediately.
  --pool=pool | Pool name (default: pool).
  --ttl:int=1800 | Lease TTL in seconds.
  --reset={none|apps|restart|erase}=apps | Reset strategy on lease release (default: apps).
  --wait:int=0 | Seconds to wait for a free device.
  --paired-watch! | Also return paired Watch.
  --priority={background|normal|high}=normal | Queue priority (default: normal).
  --holder | Label identifying lease holder.
turbo pool release +json | Release a leased device back to the pool.
  device | Device name.
  --pool=pool | Pool name (default: pool).
  --reset={none|apps|restart|erase} | Override reset mode on release.
turbo pool renew +json | Extend an active pool device lease.
  device | Device name.
  --pool=pool | Pool name (default: pool).
  --ttl:int=1800 | New TTL in seconds.
turbo pool down +json | Stop (and optionally delete) all pool devices.
  --pool=pool | Pool name (default: pool).
  --delete! | Delete devices and template.
  --force! | Force stop active leases.
turbo pool ksm +json | Inspect or configure KSM page sharing.
  mode?={on|off|idle|boot} | Optional KSM mode (omit to inspect status).
turbo freeze +json | Freeze a running native device at 0%% CPU for instant <300ms wake.
  device | Running native device name.
turbo thaw +json | Wake a frozen native device in <300ms.
  device | Frozen native device name.
turbo frozen +json | List currently frozen native devices.
turbo saved >turbo_saved_cmd | Instant reflink saved device states.
turbo saved list +json | List saved device states.
  --sizes! | Include disk sizes.
turbo saved save +json | Save an off device's state under a name.
  device | Stopped device name.
  state_name | Saved state name.
  --replace! | Overwrite existing saved state.
turbo saved restore +json | Create a device from a saved state.
  state_name | Saved state name.
  new_device | Target device name.
  --replace! | Replace existing stopped device.
turbo saved delete +json | Delete a saved device state.
  state_name | Saved state name.
turbo limits >turbo_limits_cmd | Inspect or tune host & per-device cgroup limits.
turbo limits status +json | Show host resource limits & swap status.
turbo limits set +json | Update host-wide limits (KEY=VALUE ...).
  pairs+ | One or more X86SIM_*=VALUE pairs.
turbo limits device +json | Set per-device cgroup resource caps.
  device | Device name.
  --mem-max | Memory cap (e.g. 6G).
  --cpu-quota | CPU quota (e.g. 400%%).
  --cpu-weight:int | CPU weight (1..10000).
  --io-max | IO bandwidth cap (e.g. 40M).
  --io-iops:int | IO IOPS cap.
turbo snapshot +json | Ultra-fast 10-35ms accessibility tree snapshot (zero PNG encoding).
  device | Booted device name.
  --diff! | Only changes since previous snapshot.
  --all! | Include off-screen/hidden elements.
  --compact! | Compact one-line JSON format.
  --ocr! | Include OCR text from Metal/canvas views.
  --text! | Return human text instead of JSON.
turbo tap +json | Tap an accessibility element (@ref/label) or X Y.
  device | Booted device name.
  target | Target (@e3, id:..., label, or integer X).
  y?:int | Optional integer Y coordinate.
turbo type +json | Type text into focused or targeted input field.
  device | Booted device name.
  text | Text to type.
  --into | Tap and focus target field first.
  --clear! | Clear existing field content first.
  --submit! | Press Return after typing.
  --keys! | Send as hardware key presses.
turbo wait-for +json | Wait for an accessibility target to appear/vanish.
  device | Booted device name.
  target | Target element selector.
  --gone! | Wait until element disappears.
  --value | Expected element value.
  --timeout:float | Wait timeout in seconds (default: 15).
turbo expect +json | Assert an accessibility element state on screen.
  device | Booted device name.
  target | Target element selector.
  --gone! | Assert element is absent.
  --contains | Assert text contains substring.
  --value | Assert exact element value.
  --timeout:float | Assertion timeout in seconds (default: 10).
turbo ax-audit +json | Run WCAG/44pt/VoiceOver accessibility audit.
  device | Booted device name.
  --dynamic-type! | Audit Dynamic Type scaling.
  --all! | Run all audit rules.
turbo ps +json | List processes inside a native simulator device.
  device | Booted device name.
  --filter | Filter by name, bundle ID, or PID.
  --sort={pid|name|cpu|rss|pss} | Sort processes by column.
turbo logs +json | Read simulator or app os_log & crash reports.
  device | Device name.
  target? | Optional bundle ID or job label.
  --lines:int | Tail N lines.
turbo fidelity +json | Show or switch rendering fidelity (high|fast).
  device | Device name.
  mode?={high|fast} | high: native scale; fast: lower scale, reduced effects.
turbo compare +json | Pixel-diff live screen against a baseline PNG.
  device | Booted device name.
  --baseline* | Baseline PNG path.
  --tolerance:int | Per-channel tolerance (0..255).
  --threshold | Max changed pixels or percent (e.g. 0.1%%).
  --diff | Output diff PNG path.
  --record-missing! | Save baseline if missing.
turbo record >turbo_record_cmd | Record hardware-accelerated MP4 video.
turbo record start +json | Start background MP4 screen recording.
  device | Booted device name.
  --out* | Output MP4 file path.
  --max:int=300 | Max duration seconds (1..300).
turbo record stop +json | Stop recording and finalize MP4.
  device | Booted device name.
turbo record status +json | Show active recording status.
  device | Booted device name.
turbo serve >turbo_serve_cmd | Live H.264/JPEG browser streaming server.
turbo serve start +json | Start browser viewport streaming server.
  --listen | Bind address (e.g. 127.0.0.1:8080).
  --tailscale! | Expose via Tailscale HTTPS.
  --funnel! | Expose via Tailscale Funnel.
  --cloudflared! | Expose via Cloudflare Tunnel.
  --ttl | Link TTL (e.g. 2h).
turbo serve status +json | Show running server URLs.
turbo serve stop +json | Stop running streaming server.
turbo serve link +json | Generate an expiring device view/control link.
  --device | Specific device name.
  --control! | Allow interactive touch/key input
    | (scoped to --device / SIMBOX_DEVICE / config.toml device when set).
  --ttl | Link TTL (e.g. 1h).
turbo translator >turbo_translator_cmd | Configure ARM64->x86-64 translator
    | optimization presets & knobs.
turbo translator show +json | Show active translator settings for a device.
  device | Device name.
turbo translator preset +json | Apply a validated translator performance preset.
  device | Device name.
  preset={balanced|performance|aggressive|debug} | Translator optimization preset.
turbo translator set +json | Set explicit X86SIM_A64_*=VALUE translator knobs.
  device | Device name.
  --program | Restrict setting to one binary name.
  pairs+ | One or more X86SIM_A64_*=VALUE pairs.
turbo translator clear +json | Reset device translator overrides to default.
  device | Device name.
turbo aot-config +json | Show shared AOT translation configuration.
turbo aot-features >turbo_af_cmd | Inspect or tune per-device iOS subsystems.
turbo aot-features list +json | List device subsystem toggles and RAM savings.
  device | Device name.
turbo aot-features preset +json | Apply full/lean/minimal subsystem preset.
  device | Device name.
  preset={full|lean|minimal} | Which iOS subsystems to keep running.
turbo aot-features set +json | Toggle an individual iOS subsystem on or off.
  device | Device name.
  feature | Subsystem name (e.g. widgets, wallpaper, xctest).
  state={on|off} | Turn it on or off.
turbo profile +json | Sample app CPU profile (Instruments-style).
  device | Booted device name.
  target | App bundle ID or PID.
  --secs:int=10 | Sampling duration seconds (1..300).
  --format={text|speedscope|gecko}=text | Output profile format (default: text).
  --out | Output file path.
turbo app-cache >turbo_ac_cmd | Mach-O LC_UUID fingerprinting & incremental app install cache.
turbo app-cache inspect +json | Fingerprint all Mach-O slices in an .app bundle.
  app_path | Path to unpacked .app bundle.
turbo app-cache diff +json | Diff rebuilt .app against cached device install.
  device | Device name.
  app_path | Path to unpacked .app bundle.
turbo app-cache install +json | Install app bundle with Mach-O cache tracking
    | (--if-changed skips no-ops).
  device | Booted device name.
  app_path | Path to .app/.ipa/.xcarchive.
  --if-changed! | Skip reinstall when all Mach-O slices are identical to the cached install.
  --timeout:float | Install timeout seconds (default: 300).
turbo app-cache clear +json | Clear cached app bundle fingerprints.
  --device | Restrict clear to one device.
turbo net >turbo_net_cmd | Proxy-free app network capture and API mocking.
turbo net capture +json | Enable/disable URLSession capture for an app.
  device | Device name.
  bundle_id | App bundle identifier.
  state={on|off} | Turn it on or off.
  --relaunch! | Relaunch app with capture.
turbo net log +json | Show captured HTTP/network requests.
  device | Device name.
  --app | Filter by bundle ID.
  --filter | Filter substring.
turbo net mock-add +json | Add a proxy-free HTTP mock response.
  device | Device name.
  url | Target URL to mock.
  --status:int | HTTP status code (100..599; default 200 unless --fail is set).
  --body | Mock response body string.
  --latency:int | Artificial latency in ms.
  --fail={timeout|offline|dns|reset|tls|refused} | Simulate network error instead of HTTP response.
turbo net mock-list +json | List active network mocks.
  device | Device name.
turbo net mock-clear +json | Clear all network mocks.
  device | Device name.
turbo env +json | Apply deterministic test environment (appearance, locale, location, privacy).
  device | Device name.
  --appearance={light|dark} | System appearance.
  --language | Language list (e.g. en-US,fr-CA).
  --locale | Locale identifier (e.g. en_US).
  --timezone | IANA timezone or 'host'.
  --location | GPS coordinates LAT,LON (use --location=LAT,LON for negative latitudes).
  --grant[] | Grant permission SERVICE=BUNDLEID (repeatable).
  --keychain-reset! | Reset device keychain.
  --restart! | Restart device after applying.
"""


def register_turbo_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    register_table(subparsers, _TURBO_TABLE, parents={"json": json_parent})


def handle_host_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    _ = config
    from simbox.doctor import check_vulkan

    if args.host_cmd == "tune":
        from simbox.doctor import Severity

        vulkan_check, gpus = check_vulkan()
        vulkan_probe_ok = (vulkan_check is None) or (vulkan_check.severity is not Severity.FAIL)
        report = _resolve_attr("audit_host_turbo")(
            paths,
            gpus=gpus,
            apply_userspace=args.apply,
            vulkan_probe_ok=vulkan_probe_ok,
        )
        if args.json:
            _print_json({**report.to_dict(), "ok": True})
        else:
            print(format_host_turbo_report(report))
        return 0
    raise SimboxError(f"Unhandled host subcommand: {args.host_cmd!r}")


def handle_turbo_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    from simbox.turbo.macho import (
        clear_app_bundle_cache,
        diff_app_bundle_cache,
        inspect_app_bundle,
    )

    client = _resolve_attr("NativeTurboClient")(paths=paths)
    cmd = args.turbo_cmd

    if cmd == "pool":
        sub = args.turbo_pool_cmd
        if sub == "status":
            doc = client.pool_status(pool=args.pool)
        elif sub == "up":
            eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=600.0)
            doc = client.pool_up(
                args.count,
                pool=args.pool,
                model=args.model,
                preset=args.preset,
                from_saved=args.from_saved,
                watch=args.watch,
                watch_model=args.watch_model,
                reserve_mb=args.reserve_mb,
                force=args.force,
                timeout=eff_timeout,
            )
        elif sub == "take":
            doc = client.pool_take(
                pool=args.pool,
                ttl=args.ttl,
                reset=args.reset,
                wait=args.wait,
                paired_watch=args.paired_watch,
                priority=args.priority,
                holder=args.holder,
            )
        elif sub == "release":
            doc = client.pool_release(args.device, pool=args.pool, reset=args.reset)
        elif sub == "renew":
            doc = client.pool_renew(args.device, pool=args.pool, ttl=args.ttl)
        elif sub == "down":
            doc = client.pool_down(pool=args.pool, delete=args.delete, force=args.force)
        elif sub == "ksm":
            doc = client.pool_ksm(args.mode)
        else:
            raise SimboxError(f"Unhandled pool subcommand: {sub!r}")
        _print_json({**doc, "ok": True} if args.json else doc)
        return 0

    if cmd == "freeze":
        rec = client.freeze_device(args.device, pin_inventory_uuid=True)
        if args.json:
            _print_json({**rec.to_dict(), "ok": True})
        else:
            print(
                f"Frozen native device {rec.device} via {rec.method} "
                f"({len(rec.pids)} processes at 0% CPU)"
            )
        return 0

    if cmd == "thaw":
        res = client.thaw_device(args.device)
        if args.json:
            _print_json({**res, "ok": True})
        elif res.get("method") == "cgroup_v2":
            if res.get("stale_record_retired"):
                print(
                    f"Cleared stale freeze record for {res['device']} "
                    f"(recorded cgroup no longer exists; {res['recorded_pids']} recorded PIDs)"
                )
            else:
                print(
                    f"Unfroze cgroup for native device {res['device']} in "
                    f"{res['wake_ms']:.1f} ms ({res['recorded_pids']} recorded PIDs)"
                )
        else:
            print(
                f"Woke native device {res['device']} via {res['method']} in "
                f"{res['wake_ms']:.1f} ms ({res['resumed_processes']} processes)"
            )
        return 0

    if cmd == "frozen":
        recs = client.list_frozen_devices()
        if args.json:
            _print_json([r.to_dict() for r in recs])
        else:
            print(format_frozen_devices(recs))
        return 0

    if cmd == "saved":
        sub = args.turbo_saved_cmd
        if sub == "list":
            doc = client.saved_list(sizes=args.sizes)
            _print_json({**doc, "ok": True} if args.json else doc)
            return 0
        if sub == "save":
            msg = client.saved_save(args.device, args.state_name, replace=args.replace)
        elif sub == "restore":
            msg = client.saved_restore(args.state_name, args.new_device, replace=args.replace)
        elif sub == "delete":
            msg = client.saved_delete(args.state_name)
        else:
            raise SimboxError(f"Unhandled saved subcommand: {sub!r}")
        if args.json:
            _print_json({"ok": True, "action": sub, "message": msg})
        else:
            _print_output(msg or f"Saved state {sub} complete.")
        return 0

    if cmd == "limits":
        sub = args.turbo_limits_cmd
        if sub == "status":
            doc = client.limits_status()
            _print_json({**doc, "ok": True} if args.json else doc)
            return 0
        if sub == "set":
            doc = client.limits_set(_parse_kv_pairs(args.pairs))
            _print_json({**doc, "ok": True} if args.json else doc)
            return 0
        if sub == "device":
            msg = client.limits_device(
                args.device,
                mem_max=args.mem_max,
                cpu_quota=args.cpu_quota,
                cpu_weight=args.cpu_weight,
                io_max=args.io_max,
                io_iops=args.io_iops,
            )
            if args.json:
                _print_json({"ok": True, "device": args.device, "message": msg})
            else:
                _print_output(msg or f"Updated resource caps for {args.device}.")
            return 0

    if cmd == "snapshot":
        as_json = not args.text
        snap = client.snapshot(
            args.device,
            diff=args.diff,
            all_elements=args.all,
            compact=args.compact,
            ocr=args.ocr,
            as_json=as_json,
        )
        if args.json:
            payload = (
                {**snap, "ok": True}
                if isinstance(snap, dict)
                else {"ok": True, "device": args.device, "snapshot": snap}
            )
            if args.compact:
                print(json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False))
            else:
                _print_json(payload)
        elif isinstance(snap, dict):
            if args.compact:
                print(json.dumps(snap, separators=(",", ":"), sort_keys=True, allow_nan=False))
            else:
                _print_json(snap)
        else:
            _print_output(snap)
        return 0

    if cmd == "tap":
        msg = client.tap(args.device, args.target, args.y)
        if args.json:
            _print_json({"ok": True, "device": args.device, "message": msg})
        else:
            _print_output(msg or "Tapped.")
        return 0

    if cmd == "type":
        msg = client.type_text(
            args.device,
            args.text,
            into=args.into,
            clear=args.clear,
            submit=args.submit,
            keys=args.keys,
        )
        if args.json:
            _print_json({"ok": True, "device": args.device, "message": msg})
        else:
            _print_output(msg or "Typed.")
        return 0

    if cmd == "wait-for":
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=15.0)
        msg = client.wait_for(
            args.device,
            args.target,
            gone=args.gone,
            value=args.value,
            wait_seconds=eff_timeout,
        )
        if args.json:
            _print_json({"ok": True, "device": args.device, "message": msg})
        else:
            _print_output(msg or "Matched.")
        return 0

    if cmd == "expect":
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=10.0)
        passed, msg = client.expect(
            args.device,
            args.target,
            gone=args.gone,
            contains=args.contains,
            value=args.value,
            wait_seconds=eff_timeout,
        )
        if args.json:
            _print_json({"ok": passed, "passed": passed, "device": args.device, "message": msg})
        else:
            _print_output(msg or ("PASS" if passed else "FAIL"))
        return 0 if passed else 1

    if cmd == "ax-audit":
        passed, doc = client.ax_audit(
            args.device, dynamic_type=args.dynamic_type, all_rules=args.all
        )
        _print_json({**doc, "passed": passed, "ok": passed} if args.json else doc)
        return 0 if passed else 1

    if cmd == "ps":
        doc = client.ps(args.device, filter_text=args.filter, sort_by=args.sort)
        _print_json({**doc, "ok": True} if args.json else doc)
        return 0

    if cmd == "logs":
        msg = client.logs(args.device, args.target, lines=args.lines)
        if args.json:
            _print_json({"ok": True, "device": args.device, "logs": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "fidelity":
        msg = client.fidelity(args.device, args.mode)
        if args.json:
            _print_json({"ok": True, "device": args.device, "mode": args.mode, "message": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "compare":
        baseline = _require_path(args.baseline, "--baseline", err_cls=IphoneBridgeError)
        diff_out = _optional_path(args.diff, "--diff", err_cls=IphoneBridgeError)
        passed, doc = client.compare_screen(
            args.device,
            baseline,
            tolerance=args.tolerance,
            threshold=args.threshold,
            diff_out=diff_out,
            record_missing=args.record_missing,
        )
        if args.json:
            _print_json({**doc, "passed": passed, "ok": passed})
        else:
            _print_json(doc)
        return 0 if passed else 1

    if cmd == "record":
        sub = args.turbo_record_cmd
        if sub == "start":
            out_p = _require_path(args.out, "--out", err_cls=IphoneBridgeError)
            doc = client.record_start(args.device, out_p, max_seconds=args.max)
        elif sub == "stop":
            doc = client.record_stop(args.device)
        elif sub == "status":
            doc = client.record_status(args.device)
        else:
            raise SimboxError(f"Unhandled record subcommand: {sub!r}")
        _print_json({**doc, "ok": True} if args.json else doc)
        return 0

    if cmd == "serve":
        sub = args.turbo_serve_cmd
        if sub == "start":
            msg = client.serve_start(
                listen=args.listen,
                tailscale=args.tailscale,
                funnel=args.funnel,
                cloudflared=args.cloudflared,
                ttl=args.ttl,
            )
        elif sub == "status":
            msg = client.serve_status()
        elif sub == "stop":
            msg = client.serve_stop()
        elif sub == "link":
            if args.control:
                from simbox.config import resolve_option

                # Never silently drop a configured config.device on --control, which would
                # widen interactive control scope to all devices.
                eff_device = resolve_option(
                    args.device,
                    env_var="SIMBOX_DEVICE",
                    config_value=config.device if config is not None else None,
                    default=None,
                )
            else:
                eff_device = resolve_native_device_arg(args.device, config=config)
            msg = client.serve_link(device=eff_device, control=args.control, ttl=args.ttl)
        else:
            raise SimboxError(f"Unhandled serve subcommand: {sub!r}")
        if args.json:
            _print_json({"ok": True, "action": sub, "message": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "translator":
        sub = args.turbo_translator_cmd
        if sub == "show":
            msg = client.translator_show(args.device)
            if args.json:
                _print_json({"ok": True, "device": args.device, "output": msg})
            else:
                _print_output(msg)
            return 0
        if sub == "preset":
            res = client.translator_apply_preset(args.device, args.preset)
            if args.json:
                _print_json({**res, "ok": True})
            else:
                print(f"Applied translator preset '{args.preset}' to {args.device}")
            return 0
        if sub == "set":
            msg = client.translator_set(
                args.device, _parse_kv_pairs(args.pairs), program=args.program
            )
            if args.json:
                _print_json({"ok": True, "device": args.device, "message": msg})
            else:
                _print_output(msg or f"Updated translator settings on {args.device}")
            return 0
        if sub == "clear":
            msg = client.translator_clear(args.device)
            if args.json:
                _print_json({"ok": True, "device": args.device, "message": msg})
            else:
                _print_output(msg or f"Cleared translator overrides on {args.device}")
            return 0

    if cmd == "aot-config":
        doc = client.aot_config()
        _print_json({**doc, "ok": True} if args.json else doc)
        return 0

    if cmd == "aot-features":
        sub = args.turbo_af_cmd
        if sub == "list":
            doc = client.aot_features_list(args.device)
            _print_json({**doc, "ok": True} if args.json else doc)
            return 0
        if sub == "preset":
            msg = client.aot_features_preset(args.device, args.preset)
        elif sub == "set":
            msg = client.aot_features_set(args.device, args.feature, args.state == "on")
        else:
            raise SimboxError(f"Unhandled aot-features subcommand: {sub!r}")
        if args.json:
            _print_json({"ok": True, "device": args.device, "message": msg})
        else:
            _print_output(msg or "Updated AOT features.")
        return 0

    if cmd == "profile":
        profile_out = _optional_path(args.out, "--out", err_cls=IphoneBridgeError)
        msg = client.profile_app(
            args.device,
            args.target,
            seconds=args.secs,
            out_path=profile_out,
            fmt=args.format,
        )
        if args.json:
            _print_json({"ok": True, "device": args.device, "target": args.target, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "app-cache":
        sub = args.turbo_ac_cmd
        if sub == "inspect":
            fp = inspect_app_bundle(
                _require_path(args.app_path, "app_path", err_cls=IphoneBridgeError)
            )
            if args.json:
                _print_json({**fp.to_dict(), "ok": True})
            else:
                print(format_app_fingerprint(fp))
            return 0
        if sub == "diff":
            fp = inspect_app_bundle(
                _require_path(args.app_path, "app_path", err_cls=IphoneBridgeError)
            )
            diff = diff_app_bundle_cache(paths, args.device, fp)
            if args.json:
                _print_json({**diff.to_dict(), "ok": True})
            else:
                print(format_app_cache_diff(diff))
            return 0
        if sub == "install":
            eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=300.0)
            res = client.install_app_smart(
                args.device,
                _require_path(args.app_path, "app_path", err_cls=IphoneBridgeError),
                if_changed=args.if_changed,
                timeout=eff_timeout,
            )
            if args.json:
                _print_json({**res, "ok": True})
            elif res.get("skipped"):
                print(f"Skipped reinstall on {args.device}: app bundle Mach-O slices unchanged.")
            else:
                _print_output(res.get("output") or f"Installed {args.app_path} on {args.device}")
                if res.get("cache_warning"):
                    print(f"warning: {res['cache_warning']}")
            return 0
        if sub == "clear":
            removed = clear_app_bundle_cache(paths, device=args.device)
            if args.json:
                _print_json({"ok": True, "removed": removed, "device": args.device})
            else:
                print(f"Cleared {removed} cached app bundle fingerprint(s).")
            return 0

    if cmd == "net":
        sub = args.turbo_net_cmd
        if sub == "capture":
            msg = client.net_capture(
                args.device, args.bundle_id, args.state == "on", relaunch=args.relaunch
            )
        elif sub == "log":
            msg = client.net_log(args.device, bundle_id=args.app, filter_text=args.filter)
        elif sub == "mock-add":
            msg = client.net_mock_add(
                args.device,
                args.url,
                status_code=args.status,
                body=args.body,
                latency_ms=args.latency,
                fail_kind=args.fail,
            )
        elif sub == "mock-list":
            msg = client.net_mock_list(args.device)
        elif sub == "mock-clear":
            msg = client.net_mock_clear(args.device)
        else:
            raise SimboxError(f"Unhandled net subcommand: {sub!r}")
        if args.json:
            _print_json({"ok": True, "device": args.device, "action": sub, "message": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "env":
        doc = client.apply_env(
            args.device,
            appearance=args.appearance,
            language=args.language,
            locale=args.locale,
            timezone=args.timezone,
            location=args.location,
            grants=args.grant,
            keychain_reset=args.keychain_reset,
            restart=args.restart,
        )
        _print_json({**doc, "ok": True} if args.json else doc)
        return 0

    raise SimboxError(f"Unhandled turbo subcommand: {cmd!r}")

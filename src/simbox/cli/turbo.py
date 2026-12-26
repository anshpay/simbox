"""CLI registration and handlers for ``simbox host`` and ``simbox turbo``."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    emit_list,
    emit_result,
    optional_cli_path,
    parse_kv_pairs,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
    resolve_native_device_arg,
    resolve_timeout_arg,
)
from simbox.cli.table import register_table
from simbox.errors import IphoneBridgeError, SimboxError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.paths import SimboxPaths
    from simbox.turbo.client import NativeTurboClient


_TURBO_TABLE = """
host >host_cmd | $top
host tune +json | Audit KVM/AVIC/APICv, KSM, zram, THP, io_uring, udmabuf, and GPU shader cache.
  --apply! | Create persistent user-space GPU shader cache dirs & env.sh (no root required).

turbo >turbo_cmd | $top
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

_SUB_ATTR = {
    "pool": "turbo_pool_cmd",
    "saved": "turbo_saved_cmd",
    "limits": "turbo_limits_cmd",
    "record": "turbo_record_cmd",
    "serve": "turbo_serve_cmd",
    "translator": "turbo_translator_cmd",
    "aot-features": "turbo_af_cmd",
    "app-cache": "turbo_ac_cmd",
    "net": "turbo_net_cmd",
}
_STRICT_SUB_GROUPS = frozenset({"pool", "saved", "record", "serve", "aot-features", "net"})

_DOC_CALLS: dict[str, Callable[[NativeTurboClient, argparse.Namespace], dict[str, Any]]] = {
    "pool status": lambda client, args: client.pool_status(pool=args.pool),
    "pool take": lambda client, args: client.pool_take(
        pool=args.pool,
        ttl=args.ttl,
        reset=args.reset,
        wait=args.wait,
        paired_watch=args.paired_watch,
        priority=args.priority,
        holder=args.holder,
    ),
    "pool release": lambda client, args: client.pool_release(
        args.device, pool=args.pool, reset=args.reset
    ),
    "pool renew": lambda client, args: client.pool_renew(args.device, pool=args.pool, ttl=args.ttl),
    "pool down": lambda client, args: client.pool_down(
        pool=args.pool, delete=args.delete, force=args.force
    ),
    "pool ksm": lambda client, args: client.pool_ksm(args.mode),
    "saved list": lambda client, args: client.saved_list(sizes=args.sizes),
    "limits status": lambda client, args: client.limits_status(),
    "ps": lambda client, args: client.ps(args.device, filter_text=args.filter, sort_by=args.sort),
    "record stop": lambda client, args: client.record_stop(args.device),
    "record status": lambda client, args: client.record_status(args.device),
    "aot-config": lambda client, args: client.aot_config(),
    "aot-features list": lambda client, args: client.aot_features_list(args.device),
    "env": lambda client, args: client.apply_env(
        args.device,
        appearance=args.appearance,
        language=args.language,
        locale=args.locale,
        timezone=args.timezone,
        location=args.location,
        grants=args.grant,
        keychain_reset=args.keychain_reset,
        restart=args.restart,
    ),
}

# key -> (call, "extra_keys[->msg_key]", fallback_tpl)
_MSG_CALLS: dict[str, tuple[Callable[[NativeTurboClient, argparse.Namespace], str], str, str]] = {
    "saved save": (
        lambda client, args: client.saved_save(args.device, args.state_name, replace=args.replace),
        "action",
        "Saved state {sub} complete.",
    ),
    "saved restore": (
        lambda client, args: client.saved_restore(
            args.state_name, args.new_device, replace=args.replace
        ),
        "action",
        "Saved state {sub} complete.",
    ),
    "saved delete": (
        lambda client, args: client.saved_delete(args.state_name),
        "action",
        "Saved state {sub} complete.",
    ),
    "limits device": (
        lambda client, args: client.limits_device(
            args.device,
            mem_max=args.mem_max,
            cpu_quota=args.cpu_quota,
            cpu_weight=args.cpu_weight,
            io_max=args.io_max,
            io_iops=args.io_iops,
        ),
        "device",
        "Updated resource caps for {device}.",
    ),
    "tap": (lambda client, args: client.tap(args.device, args.target, args.y), "device", "Tapped."),
    "type": (
        lambda client, args: client.type_text(
            args.device,
            args.text,
            into=args.into,
            clear=args.clear,
            submit=args.submit,
            keys=args.keys,
        ),
        "device",
        "Typed.",
    ),
    "logs": (
        lambda client, args: client.logs(args.device, args.target, lines=args.lines),
        "device ->logs",
        "",
    ),
    "fidelity": (lambda client, args: client.fidelity(args.device, args.mode), "device mode", ""),
    "serve start": (
        lambda client, args: client.serve_start(
            listen=args.listen,
            tailscale=args.tailscale,
            funnel=args.funnel,
            cloudflared=args.cloudflared,
            ttl=args.ttl,
        ),
        "action",
        "",
    ),
    "serve status": (lambda client, args: client.serve_status(), "action", ""),
    "serve stop": (lambda client, args: client.serve_stop(), "action", ""),
    "translator show": (
        lambda client, args: client.translator_show(args.device),
        "device ->output",
        "",
    ),
    "translator clear": (
        lambda client, args: client.translator_clear(args.device),
        "device",
        "Cleared translator overrides on {device}",
    ),
    "aot-features preset": (
        lambda client, args: client.aot_features_preset(args.device, args.preset),
        "device",
        "Updated AOT features.",
    ),
    "net log": (
        lambda client, args: client.net_log(
            args.device, bundle_id=args.app, filter_text=args.filter
        ),
        "device action",
        "",
    ),
    "net mock-add": (
        lambda client, args: client.net_mock_add(
            args.device,
            args.url,
            status_code=args.status,
            body=args.body,
            latency_ms=args.latency,
            fail_kind=args.fail,
        ),
        "device action",
        "",
    ),
    "net mock-list": (lambda client, args: client.net_mock_list(args.device), "device action", ""),
    "net mock-clear": (
        lambda client, args: client.net_mock_clear(args.device),
        "device action",
        "",
    ),
}


def register_turbo_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    register_table(subparsers, _TURBO_TABLE, parents={"json": json_parent})


def _req_path(raw: str, flag: str) -> Path:
    return require_cli_path(raw, flag, err_cls=IphoneBridgeError)


def _opt_path(raw: str | None, flag: str) -> Path | None:
    return optional_cli_path(raw, flag, err_cls=IphoneBridgeError)


def _emit_doc(use_json: bool, doc: dict[str, Any]) -> int:
    print_json({**doc, "ok": True} if use_json else doc)
    return 0


def _emit_check(use_json: bool, passed: bool, doc: dict[str, Any]) -> int:
    print_json({**doc, "passed": passed, "ok": passed} if use_json else doc)
    return 0 if passed else 1


def _emit_msg(use_json: bool, payload: dict[str, Any], msg: str, fallback: str = "") -> int:
    emit_result(use_json, payload, msg or fallback, output=True)
    return 0


def handle_host_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    _ = config
    from simbox.cli.formatting import format_host_turbo_report
    from simbox.doctor import Severity, check_vulkan

    if args.host_cmd == "tune":
        vulkan_check, gpus = check_vulkan()
        report = resolve_attr("audit_host_turbo")(
            paths,
            gpus=gpus,
            apply_userspace=args.apply,
            vulkan_probe_ok=(vulkan_check is None) or (vulkan_check.severity is not Severity.FAIL),
        )
        emit_result(
            args.json,
            lambda: {**report.to_dict(), "ok": True},
            lambda: format_host_turbo_report(report),
        )
        return 0
    raise SimboxError(f"Unhandled host subcommand: {args.host_cmd!r}")


def _handle_app_cache(
    paths: SimboxPaths,
    client: Any,
    args: argparse.Namespace,
    config: SimboxConfig | None,
) -> int | None:
    from simbox.cli.formatting import format_app_cache_diff, format_app_fingerprint
    from simbox.turbo.macho import clear_app_bundle_cache, diff_app_bundle_cache, inspect_app_bundle

    sub = args.turbo_ac_cmd
    if sub in ("inspect", "diff"):
        fp = inspect_app_bundle(_req_path(args.app_path, "app_path"))
        if sub == "inspect":
            emit_result(
                args.json, lambda: {**fp.to_dict(), "ok": True}, lambda: format_app_fingerprint(fp)
            )
        else:
            diff = diff_app_bundle_cache(paths, args.device, fp)
            emit_result(
                args.json,
                lambda: {**diff.to_dict(), "ok": True},
                lambda: format_app_cache_diff(diff),
            )
        return 0
    if sub == "install":
        timeout = resolve_timeout_arg(args.timeout, config=config, default=300.0)
        res = client.install_app_smart(
            args.device,
            _req_path(args.app_path, "app_path"),
            if_changed=args.if_changed,
            timeout=timeout,
        )
        if args.json:
            print_json({**res, "ok": True})
        elif res.get("skipped"):
            print(f"Skipped reinstall on {args.device}: app bundle Mach-O slices unchanged.")
        else:
            print_output(res.get("output") or f"Installed {args.app_path} on {args.device}")
            if res.get("cache_warning"):
                print(f"warning: {res['cache_warning']}")
        return 0
    if sub == "clear":
        removed = clear_app_bundle_cache(paths, device=args.device)
        emit_result(
            args.json,
            {"ok": True, "removed": removed, "device": args.device},
            f"Cleared {removed} cached app bundle fingerprint(s).",
        )
        return 0
    return None


def _format_thaw(res: dict[str, Any]) -> str:
    if res.get("method") == "cgroup_v2":
        if res.get("stale_record_retired"):
            return (
                f"Cleared stale freeze record for {res['device']} "
                f"(recorded cgroup no longer exists; {res['recorded_pids']} recorded PIDs)"
            )
        return (
            f"Unfroze cgroup for native device {res['device']} in "
            f"{res['wake_ms']:.1f} ms ({res['recorded_pids']} recorded PIDs)"
        )
    return (
        f"Woke native device {res['device']} via {res['method']} in "
        f"{res['wake_ms']:.1f} ms ({res['resumed_processes']} processes)"
    )


def handle_turbo_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    client = resolve_attr("NativeTurboClient")(paths=paths)
    cmd = args.turbo_cmd
    sub = getattr(args, _SUB_ATTR[cmd]) if cmd in _SUB_ATTR else ""
    key = f"{cmd} {sub}".strip()

    if key in _DOC_CALLS:
        return _emit_doc(args.json, _DOC_CALLS[key](client, args))

    if key in _MSG_CALLS:
        call, key_spec, fb_tpl = _MSG_CALLS[key]
        extra_str, sep, msg_key = key_spec.partition("->")
        msg = call(client, args)
        payload = {
            "ok": True,
            **{k: sub if k == "action" else getattr(args, k) for k in extra_str.split()},
            (msg_key if sep else "message"): msg,
        }
        emit_result(
            args.json, payload, lambda: msg or fb_tpl.format(sub=sub, **vars(args)), output=True
        )
        return 0

    if key == "pool up":
        doc = client.pool_up(
            args.count,
            timeout=resolve_timeout_arg(args.timeout, config=config, default=600.0),
            pool=args.pool,
            model=args.model,
            preset=args.preset,
            from_saved=args.from_saved,
            watch=args.watch,
            watch_model=args.watch_model,
            reserve_mb=args.reserve_mb,
            force=args.force,
        )
        return _emit_doc(args.json, doc)

    if cmd == "freeze":
        rec = client.freeze_device(args.device, pin_inventory_uuid=True)
        emit_result(
            args.json,
            lambda: {**rec.to_dict(), "ok": True},
            lambda: (
                f"Frozen native device {rec.device} via {rec.method} "
                f"({len(rec.pids)} processes at 0% CPU)"
            ),
        )
        return 0

    if cmd == "thaw":
        res = client.thaw_device(args.device)
        emit_result(args.json, lambda: {**res, "ok": True}, lambda: _format_thaw(res))
        return 0

    if cmd == "frozen":
        from simbox.cli.formatting import format_frozen_devices

        return emit_list(args.json, client.list_frozen_devices(), format_frozen_devices)

    if key == "limits set":
        return _emit_doc(args.json, client.limits_set(parse_kv_pairs(args.pairs)))

    if cmd == "snapshot":
        import json

        snap = client.snapshot(
            args.device,
            as_json=not args.text,
            diff=args.diff,
            all_elements=args.all,
            compact=args.compact,
            ocr=args.ocr,
        )
        if args.json or isinstance(snap, dict):
            payload = (
                (
                    {**snap, "ok": True}
                    if isinstance(snap, dict)
                    else {"ok": True, "device": args.device, "snapshot": snap}
                )
                if args.json
                else snap
            )
            if args.compact:
                print(json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False))
            else:
                print_json(payload)
        else:
            print_output(snap)
        return 0

    if cmd == "wait-for":
        msg = client.wait_for(
            args.device,
            args.target,
            wait_seconds=resolve_timeout_arg(args.timeout, config=config, default=15.0),
            gone=args.gone,
            value=args.value,
        )
        return _emit_msg(
            args.json, {"ok": True, "device": args.device, "message": msg}, msg, "Matched."
        )

    if cmd == "expect":
        passed, msg = client.expect(
            args.device,
            args.target,
            wait_seconds=resolve_timeout_arg(args.timeout, config=config, default=10.0),
            gone=args.gone,
            contains=args.contains,
            value=args.value,
        )
        _emit_msg(
            args.json,
            {"ok": passed, "passed": passed, "device": args.device, "message": msg},
            msg,
            "PASS" if passed else "FAIL",
        )
        return 0 if passed else 1

    if cmd == "ax-audit":
        passed, doc = client.ax_audit(
            args.device, dynamic_type=args.dynamic_type, all_rules=args.all
        )
        return _emit_check(args.json, passed, doc)

    if cmd == "compare":
        passed, doc = client.compare_screen(
            args.device,
            _req_path(args.baseline, "--baseline"),
            diff_out=_opt_path(args.diff, "--diff"),
            tolerance=args.tolerance,
            threshold=args.threshold,
            record_missing=args.record_missing,
        )
        return _emit_check(args.json, passed, doc)

    if key == "record start":
        doc = client.record_start(args.device, _req_path(args.out, "--out"), max_seconds=args.max)
        return _emit_doc(args.json, doc)

    if key == "serve link":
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
        return _emit_msg(args.json, {"ok": True, "action": "link", "message": msg}, msg)

    if key == "translator preset":
        res = client.translator_apply_preset(args.device, args.preset)
        emit_result(
            args.json,
            lambda: {**res, "ok": True},
            f"Applied translator preset '{args.preset}' to {args.device}",
        )
        return 0

    if key == "translator set":
        msg = client.translator_set(args.device, parse_kv_pairs(args.pairs), program=args.program)
        return _emit_msg(
            args.json,
            {"ok": True, "device": args.device, "message": msg},
            msg,
            f"Updated translator settings on {args.device}",
        )

    if key == "aot-features set":
        msg = client.aot_features_set(args.device, args.feature, args.state == "on")
        return _emit_msg(
            args.json,
            {"ok": True, "device": args.device, "message": msg},
            msg,
            "Updated AOT features.",
        )

    if cmd == "profile":
        msg = client.profile_app(
            args.device,
            args.target,
            seconds=args.secs,
            out_path=_opt_path(args.out, "--out"),
            fmt=args.format,
        )
        return _emit_msg(
            args.json,
            {"ok": True, "device": args.device, "target": args.target, "output": msg},
            msg,
        )

    if cmd == "app-cache":
        rc = _handle_app_cache(paths, client, args, config)
        if rc is not None:
            return rc

    if key == "net capture":
        msg = client.net_capture(
            args.device, args.bundle_id, args.state == "on", relaunch=args.relaunch
        )
        return _emit_msg(
            args.json, {"ok": True, "device": args.device, "action": "capture", "message": msg}, msg
        )

    if cmd in _STRICT_SUB_GROUPS:
        raise SimboxError(f"Unhandled {cmd} subcommand: {sub!r}")
    raise SimboxError(f"Unhandled turbo subcommand: {cmd!r}")

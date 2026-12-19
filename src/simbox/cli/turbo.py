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


def register_turbo_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    host_p = subparsers.add_parser(
        "host",
        help="Check and tune Linux performance settings.",
    )
    host_sub = host_p.add_subparsers(dest="host_cmd", required=True)
    host_tune = host_sub.add_parser(
        "tune",
        parents=[json_parent],
        help="Audit KVM/AVIC/APICv, KSM, zram, THP, io_uring, udmabuf, and GPU shader cache.",
    )
    host_tune.add_argument(
        "--apply",
        action="store_true",
        help="Create persistent user-space GPU shader cache dirs & env.sh (no root required).",
    )

    # --- simbox turbo ---
    turbo_p = subparsers.add_parser(
        "turbo",
        help="Freeze, pool, automate, record, and profile simulators.",
    )
    turbo_sub = turbo_p.add_subparsers(dest="turbo_cmd", required=True)

    # pool
    pool_p = turbo_sub.add_parser("pool", help="Manage warm booted simulator device pools & KSM.")
    pool_sub = pool_p.add_subparsers(dest="turbo_pool_cmd", required=True)

    pool_status = pool_sub.add_parser(
        "status", parents=[json_parent], help="Show pool members, leases, RAM, and KSM."
    )
    pool_status.add_argument("--pool", default="pool", help="Pool name (default: pool).")

    pool_up = pool_sub.add_parser(
        "up", parents=[json_parent], help="Clone and boot N warm simulator devices."
    )
    pool_up.add_argument("count", type=int, help="Number of devices in the warm pool (1..32).")
    pool_up.add_argument("--pool", default="pool", help="Pool name (default: pool).")
    pool_up.add_argument("--model", default=None, help="Device model (e.g. 'iPhone 18 Pro').")
    pool_up.add_argument(
        "--preset",
        choices=("full", "lean", "minimal"),
        default=None,
        help="Feature preset (default: full).",
    )
    pool_up.add_argument(
        "--from-saved", default=None, help="Create pool template from saved state."
    )
    pool_up.add_argument(
        "--watch", action="store_true", help="Pair an Apple Watch with each phone."
    )
    pool_up.add_argument("--watch-model", default=None, help="Specific paired Apple Watch model.")
    pool_up.add_argument("--reserve-mb", type=int, default=None, help="Host RAM reserve in MiB.")
    pool_up.add_argument("--force", action="store_true", help="Override safety limits.")
    pool_up.add_argument(
        "--timeout", type=float, default=None, help="Timeout in seconds (default: 600)."
    )

    pool_take = pool_sub.add_parser(
        "take", parents=[json_parent], help="Lease a warm booted device immediately."
    )
    pool_take.add_argument("--pool", default="pool", help="Pool name (default: pool).")
    pool_take.add_argument("--ttl", type=int, default=1800, help="Lease TTL in seconds.")
    pool_take.add_argument(
        "--reset",
        choices=("none", "apps", "restart", "erase"),
        default="apps",
        help="Reset strategy on lease release (default: apps).",
    )
    pool_take.add_argument("--wait", type=int, default=0, help="Seconds to wait for a free device.")
    pool_take.add_argument("--paired-watch", action="store_true", help="Also return paired Watch.")
    pool_take.add_argument(
        "--priority",
        choices=("background", "normal", "high"),
        default="normal",
        help="Queue priority (default: normal).",
    )
    pool_take.add_argument("--holder", default=None, help="Label identifying lease holder.")

    pool_rel = pool_sub.add_parser(
        "release", parents=[json_parent], help="Release a leased device back to the pool."
    )
    pool_rel.add_argument("device", help="Device name.")
    pool_rel.add_argument("--pool", default="pool", help="Pool name (default: pool).")
    pool_rel.add_argument(
        "--reset",
        choices=("none", "apps", "restart", "erase"),
        default=None,
        help="Override reset mode on release.",
    )

    pool_renew = pool_sub.add_parser(
        "renew", parents=[json_parent], help="Extend an active pool device lease."
    )
    pool_renew.add_argument("device", help="Device name.")
    pool_renew.add_argument("--pool", default="pool", help="Pool name (default: pool).")
    pool_renew.add_argument("--ttl", type=int, default=1800, help="New TTL in seconds.")

    pool_down = pool_sub.add_parser(
        "down", parents=[json_parent], help="Stop (and optionally delete) all pool devices."
    )
    pool_down.add_argument("--pool", default="pool", help="Pool name (default: pool).")
    pool_down.add_argument("--delete", action="store_true", help="Delete devices and template.")
    pool_down.add_argument("--force", action="store_true", help="Force stop active leases.")

    pool_ksm = pool_sub.add_parser(
        "ksm", parents=[json_parent], help="Inspect or configure KSM page sharing."
    )
    pool_ksm.add_argument(
        "mode",
        nargs="?",
        choices=("on", "off", "idle", "boot"),
        default=None,
        help="Optional KSM mode (omit to inspect status).",
    )

    # freeze / thaw / frozen
    freeze_p = turbo_sub.add_parser(
        "freeze",
        parents=[json_parent],
        help="Pause a native simulator and keep its processes in memory.",
    )
    freeze_p.add_argument("device", help="Running native device name.")

    thaw_p = turbo_sub.add_parser(
        "thaw",
        parents=[json_parent],
        help="Resume frozen processes, optionally waiting for a responsive simulator.",
    )
    thaw_p.add_argument("device", help="Frozen native device name.")
    thaw_p.add_argument(
        "--wait-ready",
        type=float,
        metavar="SECONDS",
        help="After resuming, wait up to this many seconds for healthy Home inventory.",
    )

    turbo_sub.add_parser(
        "frozen", parents=[json_parent], help="List currently frozen native devices."
    )

    # saved
    saved_p = turbo_sub.add_parser("saved", help="Instant reflink saved device states.")
    saved_sub = saved_p.add_subparsers(dest="turbo_saved_cmd", required=True)
    saved_ls = saved_sub.add_parser("list", parents=[json_parent], help="List saved device states.")
    saved_ls.add_argument("--sizes", action="store_true", help="Include disk sizes.")
    saved_sv = saved_sub.add_parser(
        "save", parents=[json_parent], help="Save an off device's state under a name."
    )
    saved_sv.add_argument("device", help="Stopped device name.")
    saved_sv.add_argument("state_name", help="Saved state name.")
    saved_sv.add_argument("--replace", action="store_true", help="Overwrite existing saved state.")
    saved_rs = saved_sub.add_parser(
        "restore", parents=[json_parent], help="Create a device from a saved state."
    )
    saved_rs.add_argument("state_name", help="Saved state name.")
    saved_rs.add_argument("new_device", help="Target device name.")
    saved_rs.add_argument("--replace", action="store_true", help="Replace existing stopped device.")
    saved_rm = saved_sub.add_parser(
        "delete", parents=[json_parent], help="Delete a saved device state."
    )
    saved_rm.add_argument("state_name", help="Saved state name.")

    # limits
    limits_p = turbo_sub.add_parser(
        "limits", help="Inspect or tune host & per-device cgroup limits."
    )
    limits_sub = limits_p.add_subparsers(dest="turbo_limits_cmd", required=True)
    limits_sub.add_parser(
        "status", parents=[json_parent], help="Show host resource limits & swap status."
    )
    limits_set = limits_sub.add_parser(
        "set", parents=[json_parent], help="Update host-wide limits (KEY=VALUE ...)."
    )
    limits_set.add_argument("pairs", nargs="+", help="One or more X86SIM_*=VALUE pairs.")
    limits_dev = limits_sub.add_parser(
        "device", parents=[json_parent], help="Set per-device cgroup resource caps."
    )
    limits_dev.add_argument("device", help="Device name.")
    limits_dev.add_argument("--mem-max", default=None, help="Memory cap (e.g. 6G).")
    limits_dev.add_argument("--cpu-quota", default=None, help="CPU quota (e.g. 400%%).")
    limits_dev.add_argument("--cpu-weight", type=int, default=None, help="CPU weight (1..10000).")
    limits_dev.add_argument("--io-max", default=None, help="IO bandwidth cap (e.g. 40M).")
    limits_dev.add_argument("--io-iops", type=int, default=None, help="IO IOPS cap.")

    # fast UI automation & streaming
    snap_p = turbo_sub.add_parser(
        "snapshot",
        parents=[json_parent],
        help="Ultra-fast 10-35ms accessibility tree snapshot (zero PNG encoding).",
    )
    snap_p.add_argument("device", help="Booted device name.")
    snap_p.add_argument("--diff", action="store_true", help="Only changes since previous snapshot.")
    snap_p.add_argument("--all", action="store_true", help="Include off-screen/hidden elements.")
    snap_p.add_argument("--compact", action="store_true", help="Compact one-line JSON format.")
    snap_p.add_argument(
        "--ocr", action="store_true", help="Include OCR text from Metal/canvas views."
    )
    snap_p.add_argument("--text", action="store_true", help="Return human text instead of JSON.")

    tap_p = turbo_sub.add_parser(
        "tap", parents=[json_parent], help="Tap an accessibility element (@ref/label) or X Y."
    )
    tap_p.add_argument("device", help="Booted device name.")
    tap_p.add_argument("target", help="Target (@e3, id:..., label, or integer X).")
    tap_p.add_argument(
        "y", nargs="?", type=int, default=None, help="Optional integer Y coordinate."
    )

    type_p = turbo_sub.add_parser(
        "type", parents=[json_parent], help="Type text into focused or targeted input field."
    )
    type_p.add_argument("device", help="Booted device name.")
    type_p.add_argument("text", help="Text to type.")
    type_p.add_argument("--into", default=None, help="Tap and focus target field first.")
    type_p.add_argument("--clear", action="store_true", help="Clear existing field content first.")
    type_p.add_argument("--submit", action="store_true", help="Press Return after typing.")
    type_p.add_argument("--keys", action="store_true", help="Send as hardware key presses.")

    wf_p = turbo_sub.add_parser(
        "wait-for", parents=[json_parent], help="Wait for an accessibility target to appear/vanish."
    )
    wf_p.add_argument("device", help="Booted device name.")
    wf_p.add_argument("target", help="Target element selector.")
    wf_p.add_argument("--gone", action="store_true", help="Wait until element disappears.")
    wf_p.add_argument("--value", default=None, help="Expected element value.")
    wf_p.add_argument(
        "--timeout", type=float, default=None, help="Wait timeout in seconds (default: 15)."
    )

    exp_p = turbo_sub.add_parser(
        "expect", parents=[json_parent], help="Assert an accessibility element state on screen."
    )
    exp_p.add_argument("device", help="Booted device name.")
    exp_p.add_argument("target", help="Target element selector.")
    exp_p.add_argument("--gone", action="store_true", help="Assert element is absent.")
    exp_p.add_argument("--contains", default=None, help="Assert text contains substring.")
    exp_p.add_argument("--value", default=None, help="Assert exact element value.")
    exp_p.add_argument(
        "--timeout", type=float, default=None, help="Assertion timeout in seconds (default: 10)."
    )

    ax_p = turbo_sub.add_parser(
        "ax-audit", parents=[json_parent], help="Run WCAG/44pt/VoiceOver accessibility audit."
    )
    ax_p.add_argument("device", help="Booted device name.")
    ax_p.add_argument("--dynamic-type", action="store_true", help="Audit Dynamic Type scaling.")
    ax_p.add_argument("--all", action="store_true", help="Run all audit rules.")

    ps_p = turbo_sub.add_parser(
        "ps", parents=[json_parent], help="List processes inside a native simulator device."
    )
    ps_p.add_argument("device", help="Booted device name.")
    ps_p.add_argument("--filter", default=None, help="Filter by name, bundle ID, or PID.")
    ps_p.add_argument(
        "--sort",
        choices=("pid", "name", "cpu", "rss", "pss"),
        default=None,
        help="Sort processes by column.",
    )

    logs_p = turbo_sub.add_parser(
        "logs", parents=[json_parent], help="Read simulator or app os_log & crash reports."
    )
    logs_p.add_argument("device", help="Device name.")
    logs_p.add_argument("target", nargs="?", default=None, help="Optional bundle ID or job label.")
    logs_p.add_argument("--lines", type=int, default=None, help="Tail N lines.")

    fid_p = turbo_sub.add_parser(
        "fidelity", parents=[json_parent], help="Show or switch rendering fidelity (high|fast)."
    )
    fid_p.add_argument("device", help="Device name.")
    fid_p.add_argument(
        "mode",
        nargs="?",
        choices=("high", "fast"),
        default=None,
        help="high: native scale; fast: lower scale, reduced effects.",
    )

    cmp_p = turbo_sub.add_parser(
        "compare", parents=[json_parent], help="Pixel-diff live screen against a baseline PNG."
    )
    cmp_p.add_argument("device", help="Booted device name.")
    cmp_p.add_argument("--baseline", required=True, help="Baseline PNG path.")
    cmp_p.add_argument(
        "--tolerance", type=int, default=None, help="Per-channel tolerance (0..255)."
    )
    cmp_p.add_argument(
        "--threshold", default=None, help="Max changed pixels or percent (e.g. 0.1%%)."
    )
    cmp_p.add_argument("--diff", default=None, help="Output diff PNG path.")
    cmp_p.add_argument("--record-missing", action="store_true", help="Save baseline if missing.")

    rec_p = turbo_sub.add_parser("record", help="Record hardware-accelerated MP4 video.")
    rec_sub = rec_p.add_subparsers(dest="turbo_record_cmd", required=True)
    rec_st = rec_sub.add_parser(
        "start", parents=[json_parent], help="Start background MP4 screen recording."
    )
    rec_st.add_argument("device", help="Booted device name.")
    rec_st.add_argument("--out", required=True, help="Output MP4 file path.")
    rec_st.add_argument("--max", type=int, default=300, help="Max duration seconds (1..300).")
    rec_sp = rec_sub.add_parser(
        "stop", parents=[json_parent], help="Stop recording and finalize MP4."
    )
    rec_sp.add_argument("device", help="Booted device name.")
    rec_ss = rec_sub.add_parser(
        "status", parents=[json_parent], help="Show active recording status."
    )
    rec_ss.add_argument("device", help="Booted device name.")

    srv_p = turbo_sub.add_parser("serve", help="Live H.264/JPEG browser streaming server.")
    srv_sub = srv_p.add_subparsers(dest="turbo_serve_cmd", required=True)
    srv_st = srv_sub.add_parser(
        "start", parents=[json_parent], help="Start browser viewport streaming server."
    )
    srv_st.add_argument("--listen", default=None, help="Bind address (e.g. 127.0.0.1:8080).")
    srv_st.add_argument("--tailscale", action="store_true", help="Expose via Tailscale HTTPS.")
    srv_st.add_argument("--funnel", action="store_true", help="Expose via Tailscale Funnel.")
    srv_st.add_argument("--cloudflared", action="store_true", help="Expose via Cloudflare Tunnel.")
    srv_st.add_argument("--ttl", default=None, help="Link TTL (e.g. 2h).")
    srv_sub.add_parser("status", parents=[json_parent], help="Show running server URLs.")
    srv_sub.add_parser("stop", parents=[json_parent], help="Stop running streaming server.")
    srv_lk = srv_sub.add_parser(
        "link", parents=[json_parent], help="Generate an expiring device view/control link."
    )
    srv_lk.add_argument("--device", default=None, help="Specific device name.")
    srv_lk.add_argument(
        "--control",
        action="store_true",
        help=(
            "Allow interactive touch/key input "
            "(scoped to --device / SIMBOX_DEVICE / config.toml device when set)."
        ),
    )
    srv_lk.add_argument("--ttl", default=None, help="Link TTL (e.g. 1h).")

    # translator & AOT features & CPU profiling
    tr_p = turbo_sub.add_parser(
        "translator", help="Configure ARM64->x86-64 translator optimization presets & knobs."
    )
    tr_sub = tr_p.add_subparsers(dest="turbo_translator_cmd", required=True)
    tr_show = tr_sub.add_parser(
        "show", parents=[json_parent], help="Show active translator settings for a device."
    )
    tr_show.add_argument("device", help="Device name.")
    tr_pre = tr_sub.add_parser(
        "preset", parents=[json_parent], help="Apply a validated translator performance preset."
    )
    tr_pre.add_argument("device", help="Device name.")
    tr_pre.add_argument(
        "preset",
        choices=("balanced", "performance", "aggressive", "debug"),
        help="Translator optimization preset.",
    )
    tr_set = tr_sub.add_parser(
        "set", parents=[json_parent], help="Set explicit X86SIM_A64_*=VALUE translator knobs."
    )
    tr_set.add_argument("device", help="Device name.")
    tr_set.add_argument("--program", default=None, help="Restrict setting to one binary name.")
    tr_set.add_argument("pairs", nargs="+", help="One or more X86SIM_A64_*=VALUE pairs.")
    tr_clr = tr_sub.add_parser(
        "clear", parents=[json_parent], help="Reset device translator overrides to default."
    )
    tr_clr.add_argument("device", help="Device name.")

    turbo_sub.add_parser(
        "aot-config", parents=[json_parent], help="Show shared AOT translation configuration."
    )

    af_p = turbo_sub.add_parser("aot-features", help="Inspect or tune per-device iOS subsystems.")
    af_sub = af_p.add_subparsers(dest="turbo_af_cmd", required=True)
    af_ls = af_sub.add_parser(
        "list", parents=[json_parent], help="List device subsystem toggles and RAM savings."
    )
    af_ls.add_argument("device", help="Device name.")
    af_pre = af_sub.add_parser(
        "preset", parents=[json_parent], help="Apply full/lean/minimal subsystem preset."
    )
    af_pre.add_argument("device", help="Device name.")
    af_pre.add_argument(
        "preset", choices=("full", "lean", "minimal"), help="Which iOS subsystems to keep running."
    )
    af_set = af_sub.add_parser(
        "set", parents=[json_parent], help="Toggle an individual iOS subsystem on or off."
    )
    af_set.add_argument("device", help="Device name.")
    af_set.add_argument("feature", help="Subsystem name (e.g. widgets, wallpaper, xctest).")
    af_set.add_argument("state", choices=("on", "off"), help="Turn it on or off.")

    prof_p = turbo_sub.add_parser(
        "profile", parents=[json_parent], help="Sample app CPU profile (Instruments-style)."
    )
    prof_p.add_argument("device", help="Booted device name.")
    prof_p.add_argument("target", help="App bundle ID or PID.")
    prof_p.add_argument("--secs", type=int, default=10, help="Sampling duration seconds (1..300).")
    prof_p.add_argument(
        "--format",
        choices=("text", "speedscope", "gecko"),
        default="text",
        help="Output profile format (default: text).",
    )
    prof_p.add_argument("--out", default=None, help="Output file path.")

    # Mach-O incremental app-cache
    ac_p = turbo_sub.add_parser(
        "app-cache", help="Mach-O LC_UUID fingerprinting & incremental app install cache."
    )
    ac_sub = ac_p.add_subparsers(dest="turbo_ac_cmd", required=True)
    ac_ins = ac_sub.add_parser(
        "inspect", parents=[json_parent], help="Fingerprint all Mach-O slices in an .app bundle."
    )
    ac_ins.add_argument("app_path", help="Path to unpacked .app bundle.")
    ac_diff = ac_sub.add_parser(
        "diff", parents=[json_parent], help="Diff rebuilt .app against cached device install."
    )
    ac_diff.add_argument("device", help="Device name.")
    ac_diff.add_argument("app_path", help="Path to unpacked .app bundle.")
    ac_inst = ac_sub.add_parser(
        "install",
        parents=[json_parent],
        help="Install app bundle with Mach-O cache tracking (--if-changed skips no-ops).",
    )
    ac_inst.add_argument("device", help="Booted device name.")
    ac_inst.add_argument("app_path", help="Path to .app/.ipa/.xcarchive.")
    ac_inst.add_argument(
        "--if-changed",
        action="store_true",
        help="Skip reinstall when all Mach-O slices are identical to the cached install.",
    )
    ac_inst.add_argument(
        "--timeout", type=float, default=None, help="Install timeout seconds (default: 300)."
    )
    ac_clr = ac_sub.add_parser(
        "clear", parents=[json_parent], help="Clear cached app bundle fingerprints."
    )
    ac_clr.add_argument("--device", default=None, help="Restrict clear to one device.")

    # net & env
    net_p = turbo_sub.add_parser("net", help="Proxy-free app network capture and API mocking.")
    net_sub = net_p.add_subparsers(dest="turbo_net_cmd", required=True)
    net_cap = net_sub.add_parser(
        "capture", parents=[json_parent], help="Enable/disable URLSession capture for an app."
    )
    net_cap.add_argument("device", help="Device name.")
    net_cap.add_argument("bundle_id", help="App bundle identifier.")
    net_cap.add_argument("state", choices=("on", "off"), help="Turn it on or off.")
    net_cap.add_argument("--relaunch", action="store_true", help="Relaunch app with capture.")
    net_log = net_sub.add_parser(
        "log", parents=[json_parent], help="Show captured HTTP/network requests."
    )
    net_log.add_argument("device", help="Device name.")
    net_log.add_argument("--app", default=None, help="Filter by bundle ID.")
    net_log.add_argument("--filter", default=None, help="Filter substring.")
    net_ma = net_sub.add_parser(
        "mock-add", parents=[json_parent], help="Add a proxy-free HTTP mock response."
    )
    net_ma.add_argument("device", help="Device name.")
    net_ma.add_argument("url", help="Target URL to mock.")
    net_ma.add_argument(
        "--status",
        type=int,
        default=None,
        help="HTTP status code (100..599; default 200 unless --fail is set).",
    )
    net_ma.add_argument("--body", default=None, help="Mock response body string.")
    net_ma.add_argument("--latency", type=int, default=None, help="Artificial latency in ms.")
    net_ma.add_argument(
        "--fail",
        choices=("timeout", "offline", "dns", "reset", "tls", "refused"),
        default=None,
        help="Simulate network error instead of HTTP response.",
    )
    net_ml = net_sub.add_parser(
        "mock-list", parents=[json_parent], help="List active network mocks."
    )
    net_ml.add_argument("device", help="Device name.")
    net_mc = net_sub.add_parser(
        "mock-clear", parents=[json_parent], help="Clear all network mocks."
    )
    net_mc.add_argument("device", help="Device name.")

    env_p = turbo_sub.add_parser(
        "env",
        parents=[json_parent],
        help="Apply deterministic test environment (appearance, locale, location, privacy).",
    )
    env_p.add_argument("device", help="Device name.")
    env_p.add_argument(
        "--appearance", choices=("light", "dark"), default=None, help="System appearance."
    )
    env_p.add_argument("--language", default=None, help="Language list (e.g. en-US,fr-CA).")
    env_p.add_argument("--locale", default=None, help="Locale identifier (e.g. en_US).")
    env_p.add_argument("--timezone", default=None, help="IANA timezone or 'host'.")
    env_p.add_argument(
        "--location",
        default=None,
        help="GPS coordinates LAT,LON (use --location=LAT,LON for negative latitudes).",
    )
    env_p.add_argument(
        "--grant",
        action="append",
        default=[],
        help="Grant permission SERVICE=BUNDLEID (repeatable).",
    )
    env_p.add_argument("--keychain-reset", action="store_true", help="Reset device keychain.")
    env_p.add_argument("--restart", action="store_true", help="Restart device after applying.")

    # --- simbox dev (Complete Mac-free Linux Apple dev toolchain) ---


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
    from simbox.turbo import (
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
        res = (
            client.thaw_device(args.device)
            if args.wait_ready is None
            else client.thaw_and_wait(args.device, timeout=args.wait_ready)
        )
        if args.json:
            _print_json({**res, "ok": True})
        elif res.get("ready"):
            print(
                f"Simulator {res['device']} ready after {res['ready_ms']:.1f} ms "
                f"(process resume {res['wake_ms']:.1f} ms)"
            )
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
                f"Resumed processes for {res['device']} via {res['method']} in "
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

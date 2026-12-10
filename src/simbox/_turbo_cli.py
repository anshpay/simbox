from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError

if TYPE_CHECKING:
    from simbox.paths import SimboxPaths
    from simbox.turbo import AppBundleFingerprint, AppCacheDiff, FrozenDeviceRecord, HostTurboReport


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False))


def _print_output(text: str) -> None:
    if text:
        print(text, end="" if text.endswith("\n") else "\n")


def _require_path(raw: str, flag: str, *, err_cls: type[SimboxError] = HostCheckError) -> Path:
    if not raw or not raw.strip():
        raise err_cls(f"Invalid {flag} path: cannot be empty")
    return Path(raw)


def _optional_path(
    raw: str | None, flag: str, *, err_cls: type[SimboxError] = HostCheckError
) -> Path | None:
    if raw is None:
        return None
    return _require_path(raw, flag, err_cls=err_cls)


_FLAG_DEFAULT = object()


def _strip_leading_double_dash(items: Sequence[str]) -> list[str]:
    out = list(items)
    if out and out[0] == "--":
        return out[1:]
    return out


def _parse_int_arg(raw: str, flag: str) -> int:
    text = raw.strip()
    if not text or len(text) > 10 or not text.isascii() or not text.isdigit():
        display = raw if len(raw) <= 64 else f"{raw[:61]}..."
        raise HostCheckError(f"Invalid integer for {flag}: {display!r}")
    return int(text)


def format_dev_projects(doc: dict[str, Any]) -> str:
    projects = doc.get("projects")
    if not isinstance(projects, list) or not projects:
        return "No recent dev projects."
    lines = ["Recent simbox dev projects:"]
    for item in projects:
        if isinstance(item, dict):
            name = str(item.get("name") or item.get("path") or "(unnamed)")
            path = str(item.get("path") or "")
            kind = str(item.get("kind") or item.get("type") or "")
            detail = f" [{kind}]" if kind else ""
            suffix = f" — {path}" if path and path != name else ""
            lines.append(f"  - {name}{detail}{suffix}")
        else:
            lines.append(f"  - {item}")
    return "\n".join(lines)


def _parse_kv_pairs(pairs: Sequence[str], *, flag: str = "KEY=VALUE") -> dict[str, str]:
    out: dict[str, str] = {}
    for item in pairs:
        if "=" not in item:
            raise HostCheckError(f"Expected {flag} pair, got {item!r}")
        key, val = item.split("=", 1)
        out[key.strip()] = val.strip()
    return out


def format_host_turbo_report(report: HostTurboReport) -> str:
    """Format a human-readable Linux host turbo audit across Intel/AMD/NVIDIA/ARM64."""
    lines = [
        f"simbox host turbo — Score: {report.score}/{report.max_score} ({report.score_pct}%)",
        f"  Host:  {report.arch} | CPU: {report.cpu_vendor.upper()} | "
        f"GPU: {report.gpu_vendor.upper()}",
        "",
    ]
    badges = {"optimal": "[OPT] ", "tunable": "[TUNE]", "info": "[INFO]"}
    for item in report.items:
        lines.append(f"{badges.get(item.status, '[INFO]')} {item.title}")
        lines.append(f"       State:  {item.summary}")
        lines.append(f"       Impact: {item.impact}")
        if item.remediation:
            lines.append(f"       Fix:    {item.remediation}")
    if report.applied_actions:
        lines.append("")
        lines.append("Applied user-space optimizations:")
        for act in report.applied_actions:
            lines.append(f"  - {act}")
    return "\n".join(lines)


def format_frozen_devices(records: Sequence[FrozenDeviceRecord]) -> str:
    if not records:
        return "No frozen native simulator devices."
    lines = [
        f"{'DEVICE':<20} {'METHOD':<12} {'PIDS':<6} FROZEN AT",
        "-" * 72,
    ]
    for rec in records:
        lines.append(f"{rec.device:<20} {rec.method:<12} {len(rec.pids):<6} {rec.frozen_at}")
    return "\n".join(lines)


def format_app_fingerprint(fp: AppBundleFingerprint) -> str:
    mb = fp.total_macho_bytes / (1024 * 1024)
    lines = [
        f"App Bundle: {fp.bundle_name} ({len(fp.slices)} Mach-O slices, {mb:.2f} MiB)",
        f"  Bundle SHA-256: {fp.bundle_sha256}",
    ]
    for sl in fp.slices:
        uuids_str = ", ".join(sl.uuids) if sl.uuids else "-"
        lines.append(
            f"  [{sl.kind:<9}] {sl.rel_path} ({sl.size_bytes / (1024 * 1024):.2f} MiB, "
            f"UUID: {uuids_str})"
        )
    return "\n".join(lines)


def format_app_cache_diff(diff: AppCacheDiff) -> str:
    status = "IDENTICAL (safe to skip full reinstall)" if diff.identical else "CHANGED"
    lines = [
        f"App AOT Cache Diff — {diff.bundle_name} on {diff.device}: {status}",
        f"  Unchanged: {len(diff.unchanged_slices)} slices "
        f"({diff.unchanged_bytes / (1024 * 1024):.2f} MiB, {diff.reuse_ratio * 100:.1f}% reusable)",
        f"  Changed:   {len(diff.changed_slices)} slices "
        f"({diff.changed_bytes / (1024 * 1024):.2f} MiB)",
        f"  Added:     {len(diff.added_slices)} | Removed: {len(diff.removed_slices)}",
    ]
    for name in diff.changed_slices:
        lines.append(f"    ~ {name}")
    for name in diff.added_slices:
        lines.append(f"    + {name}")
    for name in diff.removed_slices:
        lines.append(f"    - {name}")
    return "\n".join(lines)


def register_turbo_parsers(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    """Register `simbox host`, `simbox turbo`, and `simbox dev` subcommands (stdlib-only)."""
    # --- simbox host ---
    host_p = subparsers.add_parser(
        "host",
        help="Audit and tune Linux host performance across Intel, AMD, NVIDIA, and ARM64.",
    )
    host_sub = host_p.add_subparsers(dest="host_cmd", required=True)
    host_tune = host_sub.add_parser(
        "tune",
        help="Audit KVM/AVIC/APICv, KSM, zram, THP, io_uring, udmabuf, and GPU shader cache.",
    )
    host_tune.add_argument(
        "--apply",
        action="store_true",
        help="Create persistent user-space GPU shader cache dirs & env.sh (no root required).",
    )
    host_tune.add_argument("--json", action="store_true", help="Output JSON.")

    # --- simbox turbo ---
    turbo_p = subparsers.add_parser(
        "turbo",
        help=(
            "Multi-tier performance & automation: warm pools, freeze/thaw, saved states, "
            "AX snapshots, live streaming, translator tuning, and Mach-O AOT caching."
        ),
    )
    turbo_sub = turbo_p.add_subparsers(dest="turbo_cmd", required=True)

    # pool
    pool_p = turbo_sub.add_parser("pool", help="Manage warm booted simulator device pools & KSM.")
    pool_sub = pool_p.add_subparsers(dest="turbo_pool_cmd", required=True)

    pool_status = pool_sub.add_parser("status", help="Show pool members, leases, RAM, and KSM.")
    pool_status.add_argument("--pool", default="pool", help="Pool name (default: pool).")
    pool_status.add_argument("--json", action="store_true", help="Output JSON.")

    pool_up = pool_sub.add_parser("up", help="Clone and boot N warm simulator devices.")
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
    pool_up.add_argument("--timeout", type=float, default=600.0, help="Timeout in seconds.")
    pool_up.add_argument("--json", action="store_true", help="Output JSON.")

    pool_take = pool_sub.add_parser("take", help="Lease a warm booted device immediately.")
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
    pool_take.add_argument("--json", action="store_true", help="Output JSON.")

    pool_rel = pool_sub.add_parser("release", help="Release a leased device back to the pool.")
    pool_rel.add_argument("device", help="Device name.")
    pool_rel.add_argument("--pool", default="pool", help="Pool name (default: pool).")
    pool_rel.add_argument(
        "--reset",
        choices=("none", "apps", "restart", "erase"),
        default=None,
        help="Override reset mode on release.",
    )
    pool_rel.add_argument("--json", action="store_true", help="Output JSON.")

    pool_renew = pool_sub.add_parser("renew", help="Extend an active pool device lease.")
    pool_renew.add_argument("device", help="Device name.")
    pool_renew.add_argument("--pool", default="pool", help="Pool name (default: pool).")
    pool_renew.add_argument("--ttl", type=int, default=1800, help="New TTL in seconds.")
    pool_renew.add_argument("--json", action="store_true", help="Output JSON.")

    pool_down = pool_sub.add_parser("down", help="Stop (and optionally delete) all pool devices.")
    pool_down.add_argument("--pool", default="pool", help="Pool name (default: pool).")
    pool_down.add_argument("--delete", action="store_true", help="Delete devices and template.")
    pool_down.add_argument("--force", action="store_true", help="Force stop active leases.")
    pool_down.add_argument("--json", action="store_true", help="Output JSON.")

    pool_ksm = pool_sub.add_parser("ksm", help="Inspect or configure KSM page sharing.")
    pool_ksm.add_argument(
        "mode",
        nargs="?",
        choices=("on", "off", "idle", "boot"),
        default=None,
        help="Optional KSM mode (omit to inspect status).",
    )
    pool_ksm.add_argument("--json", action="store_true", help="Output JSON.")

    # freeze / thaw / frozen
    freeze_p = turbo_sub.add_parser(
        "freeze", help="Freeze a running native device at 0%% CPU for instant <300ms wake."
    )
    freeze_p.add_argument("device", help="Running native device name.")
    freeze_p.add_argument("--json", action="store_true", help="Output JSON.")

    thaw_p = turbo_sub.add_parser("thaw", help="Wake a frozen native device in <300ms.")
    thaw_p.add_argument("device", help="Frozen native device name.")
    thaw_p.add_argument("--json", action="store_true", help="Output JSON.")

    frozen_p = turbo_sub.add_parser("frozen", help="List currently frozen native devices.")
    frozen_p.add_argument("--json", action="store_true", help="Output JSON.")

    # saved
    saved_p = turbo_sub.add_parser("saved", help="Instant reflink saved device states.")
    saved_sub = saved_p.add_subparsers(dest="turbo_saved_cmd", required=True)
    saved_ls = saved_sub.add_parser("list", help="List saved device states.")
    saved_ls.add_argument("--sizes", action="store_true", help="Include disk sizes.")
    saved_ls.add_argument("--json", action="store_true", help="Output JSON.")
    saved_sv = saved_sub.add_parser("save", help="Save an off device's state under a name.")
    saved_sv.add_argument("device", help="Stopped device name.")
    saved_sv.add_argument("state_name", help="Saved state name.")
    saved_sv.add_argument("--replace", action="store_true", help="Overwrite existing saved state.")
    saved_sv.add_argument("--json", action="store_true", help="Output JSON.")
    saved_rs = saved_sub.add_parser("restore", help="Create a device from a saved state.")
    saved_rs.add_argument("state_name", help="Saved state name.")
    saved_rs.add_argument("new_device", help="Target device name.")
    saved_rs.add_argument("--replace", action="store_true", help="Replace existing stopped device.")
    saved_rs.add_argument("--json", action="store_true", help="Output JSON.")
    saved_rm = saved_sub.add_parser("delete", help="Delete a saved device state.")
    saved_rm.add_argument("state_name", help="Saved state name.")
    saved_rm.add_argument("--json", action="store_true", help="Output JSON.")

    # limits
    limits_p = turbo_sub.add_parser(
        "limits", help="Inspect or tune host & per-device cgroup limits."
    )
    limits_sub = limits_p.add_subparsers(dest="turbo_limits_cmd", required=True)
    limits_st = limits_sub.add_parser("status", help="Show host resource limits & swap status.")
    limits_st.add_argument("--json", action="store_true", help="Output JSON.")
    limits_set = limits_sub.add_parser("set", help="Update host-wide limits (KEY=VALUE ...).")
    limits_set.add_argument("pairs", nargs="+", help="One or more X86SIM_*=VALUE pairs.")
    limits_set.add_argument("--json", action="store_true", help="Output JSON.")
    limits_dev = limits_sub.add_parser("device", help="Set per-device cgroup resource caps.")
    limits_dev.add_argument("device", help="Device name.")
    limits_dev.add_argument("--mem-max", default=None, help="Memory cap (e.g. 6G).")
    limits_dev.add_argument("--cpu-quota", default=None, help="CPU quota (e.g. 400%%).")
    limits_dev.add_argument("--cpu-weight", type=int, default=None, help="CPU weight (1..10000).")
    limits_dev.add_argument("--io-max", default=None, help="IO bandwidth cap (e.g. 40M).")
    limits_dev.add_argument("--io-iops", type=int, default=None, help="IO IOPS cap.")
    limits_dev.add_argument("--json", action="store_true", help="Output JSON.")

    # fast UI automation & streaming
    snap_p = turbo_sub.add_parser(
        "snapshot", help="Ultra-fast 10-35ms accessibility tree snapshot (zero PNG encoding)."
    )
    snap_p.add_argument("device", help="Booted device name.")
    snap_p.add_argument("--diff", action="store_true", help="Only changes since previous snapshot.")
    snap_p.add_argument("--all", action="store_true", help="Include off-screen/hidden elements.")
    snap_p.add_argument("--compact", action="store_true", help="Compact one-line JSON format.")
    snap_p.add_argument(
        "--ocr", action="store_true", help="Include OCR text from Metal/canvas views."
    )
    snap_p.add_argument("--text", action="store_true", help="Return human text instead of JSON.")
    snap_p.add_argument("--json", action="store_true", help="Output JSON envelope.")

    tap_p = turbo_sub.add_parser("tap", help="Tap an accessibility element (@ref/label) or X Y.")
    tap_p.add_argument("device", help="Booted device name.")
    tap_p.add_argument("target", help="Target (@e3, id:..., label, or integer X).")
    tap_p.add_argument(
        "y", nargs="?", type=int, default=None, help="Optional integer Y coordinate."
    )
    tap_p.add_argument("--json", action="store_true", help="Output JSON.")

    type_p = turbo_sub.add_parser("type", help="Type text into focused or targeted input field.")
    type_p.add_argument("device", help="Booted device name.")
    type_p.add_argument("text", help="Text to type.")
    type_p.add_argument("--into", default=None, help="Tap and focus target field first.")
    type_p.add_argument("--clear", action="store_true", help="Clear existing field content first.")
    type_p.add_argument("--submit", action="store_true", help="Press Return after typing.")
    type_p.add_argument("--keys", action="store_true", help="Send as hardware key presses.")
    type_p.add_argument("--json", action="store_true", help="Output JSON.")

    wf_p = turbo_sub.add_parser(
        "wait-for", help="Wait for an accessibility target to appear/vanish."
    )
    wf_p.add_argument("device", help="Booted device name.")
    wf_p.add_argument("target", help="Target element selector.")
    wf_p.add_argument("--gone", action="store_true", help="Wait until element disappears.")
    wf_p.add_argument("--value", default=None, help="Expected element value.")
    wf_p.add_argument("--timeout", type=float, default=15.0, help="Wait timeout in seconds.")
    wf_p.add_argument("--json", action="store_true", help="Output JSON.")

    exp_p = turbo_sub.add_parser("expect", help="Assert an accessibility element state on screen.")
    exp_p.add_argument("device", help="Booted device name.")
    exp_p.add_argument("target", help="Target element selector.")
    exp_p.add_argument("--gone", action="store_true", help="Assert element is absent.")
    exp_p.add_argument("--contains", default=None, help="Assert text contains substring.")
    exp_p.add_argument("--value", default=None, help="Assert exact element value.")
    exp_p.add_argument("--timeout", type=float, default=10.0, help="Assertion timeout in seconds.")
    exp_p.add_argument("--json", action="store_true", help="Output JSON.")

    ax_p = turbo_sub.add_parser("ax-audit", help="Run WCAG/44pt/VoiceOver accessibility audit.")
    ax_p.add_argument("device", help="Booted device name.")
    ax_p.add_argument("--dynamic-type", action="store_true", help="Audit Dynamic Type scaling.")
    ax_p.add_argument("--all", action="store_true", help="Run all audit rules.")
    ax_p.add_argument("--json", action="store_true", help="Output JSON.")

    ps_p = turbo_sub.add_parser("ps", help="List processes inside a native simulator device.")
    ps_p.add_argument("device", help="Booted device name.")
    ps_p.add_argument("--filter", default=None, help="Filter by name, bundle ID, or PID.")
    ps_p.add_argument(
        "--sort",
        choices=("pid", "name", "cpu", "rss", "pss"),
        default=None,
        help="Sort processes by column.",
    )
    ps_p.add_argument("--json", action="store_true", help="Output JSON.")

    logs_p = turbo_sub.add_parser("logs", help="Read simulator or app os_log & crash reports.")
    logs_p.add_argument("device", help="Device name.")
    logs_p.add_argument("target", nargs="?", default=None, help="Optional bundle ID or job label.")
    logs_p.add_argument("--lines", type=int, default=None, help="Tail N lines.")
    logs_p.add_argument("--json", action="store_true", help="Output JSON.")

    fid_p = turbo_sub.add_parser("fidelity", help="Show or switch rendering fidelity (high|fast).")
    fid_p.add_argument("device", help="Device name.")
    fid_p.add_argument("mode", nargs="?", choices=("high", "fast"), default=None)
    fid_p.add_argument("--json", action="store_true", help="Output JSON.")

    cmp_p = turbo_sub.add_parser("compare", help="Pixel-diff live screen against a baseline PNG.")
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
    cmp_p.add_argument("--json", action="store_true", help="Output JSON.")

    rec_p = turbo_sub.add_parser("record", help="Record hardware-accelerated MP4 video.")
    rec_sub = rec_p.add_subparsers(dest="turbo_record_cmd", required=True)
    rec_st = rec_sub.add_parser("start", help="Start background MP4 screen recording.")
    rec_st.add_argument("device", help="Booted device name.")
    rec_st.add_argument("--out", required=True, help="Output MP4 file path.")
    rec_st.add_argument("--max", type=int, default=300, help="Max duration seconds (1..300).")
    rec_st.add_argument("--json", action="store_true", help="Output JSON.")
    rec_sp = rec_sub.add_parser("stop", help="Stop recording and finalize MP4.")
    rec_sp.add_argument("device", help="Booted device name.")
    rec_sp.add_argument("--json", action="store_true", help="Output JSON.")
    rec_ss = rec_sub.add_parser("status", help="Show active recording status.")
    rec_ss.add_argument("device", help="Booted device name.")
    rec_ss.add_argument("--json", action="store_true", help="Output JSON.")

    srv_p = turbo_sub.add_parser("serve", help="Live H.264/JPEG browser streaming server.")
    srv_sub = srv_p.add_subparsers(dest="turbo_serve_cmd", required=True)
    srv_st = srv_sub.add_parser("start", help="Start browser viewport streaming server.")
    srv_st.add_argument("--listen", default=None, help="Bind address (e.g. 127.0.0.1:8080).")
    srv_st.add_argument("--tailscale", action="store_true", help="Expose via Tailscale HTTPS.")
    srv_st.add_argument("--funnel", action="store_true", help="Expose via Tailscale Funnel.")
    srv_st.add_argument("--cloudflared", action="store_true", help="Expose via Cloudflare Tunnel.")
    srv_st.add_argument("--ttl", default=None, help="Link TTL (e.g. 2h).")
    srv_st.add_argument("--json", action="store_true", help="Output JSON.")
    srv_ss = srv_sub.add_parser("status", help="Show running server URLs.")
    srv_ss.add_argument("--json", action="store_true", help="Output JSON.")
    srv_sp = srv_sub.add_parser("stop", help="Stop running streaming server.")
    srv_sp.add_argument("--json", action="store_true", help="Output JSON.")
    srv_lk = srv_sub.add_parser("link", help="Generate an expiring device view/control link.")
    srv_lk.add_argument("--device", default=None, help="Specific device name.")
    srv_lk.add_argument("--control", action="store_true", help="Allow interactive touch/key input.")
    srv_lk.add_argument("--ttl", default=None, help="Link TTL (e.g. 1h).")
    srv_lk.add_argument("--json", action="store_true", help="Output JSON.")

    # translator & AOT features & CPU profiling
    tr_p = turbo_sub.add_parser(
        "translator", help="Configure ARM64->x86-64 translator optimization presets & knobs."
    )
    tr_sub = tr_p.add_subparsers(dest="turbo_translator_cmd", required=True)
    tr_show = tr_sub.add_parser("show", help="Show active translator settings for a device.")
    tr_show.add_argument("device", help="Device name.")
    tr_show.add_argument("--json", action="store_true", help="Output JSON.")
    tr_pre = tr_sub.add_parser("preset", help="Apply a validated translator performance preset.")
    tr_pre.add_argument("device", help="Device name.")
    tr_pre.add_argument(
        "preset",
        choices=("balanced", "performance", "aggressive", "debug"),
        help="Translator optimization preset.",
    )
    tr_pre.add_argument("--json", action="store_true", help="Output JSON.")
    tr_set = tr_sub.add_parser("set", help="Set explicit X86SIM_A64_*=VALUE translator knobs.")
    tr_set.add_argument("device", help="Device name.")
    tr_set.add_argument("--program", default=None, help="Restrict setting to one binary name.")
    tr_set.add_argument("pairs", nargs="+", help="One or more X86SIM_A64_*=VALUE pairs.")
    tr_set.add_argument("--json", action="store_true", help="Output JSON.")
    tr_clr = tr_sub.add_parser("clear", help="Reset device translator overrides to default.")
    tr_clr.add_argument("device", help="Device name.")
    tr_clr.add_argument("--json", action="store_true", help="Output JSON.")

    aot_cfg = turbo_sub.add_parser("aot-config", help="Show shared AOT translation configuration.")
    aot_cfg.add_argument("--json", action="store_true", help="Output JSON.")

    af_p = turbo_sub.add_parser("aot-features", help="Inspect or tune per-device iOS subsystems.")
    af_sub = af_p.add_subparsers(dest="turbo_af_cmd", required=True)
    af_ls = af_sub.add_parser("list", help="List device subsystem toggles and RAM savings.")
    af_ls.add_argument("device", help="Device name.")
    af_ls.add_argument("--json", action="store_true", help="Output JSON.")
    af_pre = af_sub.add_parser("preset", help="Apply full/lean/minimal subsystem preset.")
    af_pre.add_argument("device", help="Device name.")
    af_pre.add_argument("preset", choices=("full", "lean", "minimal"))
    af_pre.add_argument("--json", action="store_true", help="Output JSON.")
    af_set = af_sub.add_parser("set", help="Toggle an individual iOS subsystem on or off.")
    af_set.add_argument("device", help="Device name.")
    af_set.add_argument("feature", help="Subsystem name (e.g. widgets, wallpaper, xctest).")
    af_set.add_argument("state", choices=("on", "off"))
    af_set.add_argument("--json", action="store_true", help="Output JSON.")

    prof_p = turbo_sub.add_parser("profile", help="Sample app CPU profile (Instruments-style).")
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
    prof_p.add_argument("--json", action="store_true", help="Output JSON.")

    # Mach-O incremental app-cache
    ac_p = turbo_sub.add_parser(
        "app-cache", help="Mach-O LC_UUID fingerprinting & incremental app install cache."
    )
    ac_sub = ac_p.add_subparsers(dest="turbo_ac_cmd", required=True)
    ac_ins = ac_sub.add_parser("inspect", help="Fingerprint all Mach-O slices in an .app bundle.")
    ac_ins.add_argument("app_path", help="Path to unpacked .app bundle.")
    ac_ins.add_argument("--json", action="store_true", help="Output JSON.")
    ac_diff = ac_sub.add_parser("diff", help="Diff rebuilt .app against cached device install.")
    ac_diff.add_argument("device", help="Device name.")
    ac_diff.add_argument("app_path", help="Path to unpacked .app bundle.")
    ac_diff.add_argument("--json", action="store_true", help="Output JSON.")
    ac_inst = ac_sub.add_parser(
        "install", help="Install app bundle with Mach-O cache tracking (--if-changed skips no-ops)."
    )
    ac_inst.add_argument("device", help="Booted device name.")
    ac_inst.add_argument("app_path", help="Path to .app/.ipa/.xcarchive.")
    ac_inst.add_argument(
        "--if-changed",
        action="store_true",
        help="Skip reinstall when all Mach-O slices are identical to the cached install.",
    )
    ac_inst.add_argument("--timeout", type=float, default=300.0, help="Install timeout seconds.")
    ac_inst.add_argument("--json", action="store_true", help="Output JSON.")
    ac_clr = ac_sub.add_parser("clear", help="Clear cached app bundle fingerprints.")
    ac_clr.add_argument("--device", default=None, help="Restrict clear to one device.")
    ac_clr.add_argument("--json", action="store_true", help="Output JSON.")

    # net & env
    net_p = turbo_sub.add_parser("net", help="Proxy-free app network capture and API mocking.")
    net_sub = net_p.add_subparsers(dest="turbo_net_cmd", required=True)
    net_cap = net_sub.add_parser("capture", help="Enable/disable URLSession capture for an app.")
    net_cap.add_argument("device", help="Device name.")
    net_cap.add_argument("bundle_id", help="App bundle identifier.")
    net_cap.add_argument("state", choices=("on", "off"))
    net_cap.add_argument("--relaunch", action="store_true", help="Relaunch app with capture.")
    net_cap.add_argument("--json", action="store_true", help="Output JSON.")
    net_log = net_sub.add_parser("log", help="Show captured HTTP/network requests.")
    net_log.add_argument("device", help="Device name.")
    net_log.add_argument("--app", default=None, help="Filter by bundle ID.")
    net_log.add_argument("--filter", default=None, help="Filter substring.")
    net_log.add_argument("--json", action="store_true", help="Output JSON.")
    net_ma = net_sub.add_parser("mock-add", help="Add a proxy-free HTTP mock response.")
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
    net_ma.add_argument("--json", action="store_true", help="Output JSON.")
    net_ml = net_sub.add_parser("mock-list", help="List active network mocks.")
    net_ml.add_argument("device", help="Device name.")
    net_ml.add_argument("--json", action="store_true", help="Output JSON.")
    net_mc = net_sub.add_parser("mock-clear", help="Clear all network mocks.")
    net_mc.add_argument("device", help="Device name.")
    net_mc.add_argument("--json", action="store_true", help="Output JSON.")

    env_p = turbo_sub.add_parser(
        "env", help="Apply deterministic test environment (appearance, locale, location, privacy)."
    )
    env_p.add_argument("device", help="Device name.")
    env_p.add_argument("--appearance", choices=("light", "dark"), default=None)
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
    env_p.add_argument("--json", action="store_true", help="Output JSON.")

    # --- simbox dev (Complete Mac-free Linux Apple dev toolchain) ---
    dev_p = subparsers.add_parser(
        "dev",
        help=(
            "Mac-free Apple app development on Linux "
            "(Swift, xtool, iOS SDK, XCTest, RN/Expo, Flutter, real devices, ship)."
        ),
    )
    dev_sub = dev_p.add_subparsers(dest="dev_cmd", required=True)

    dev_st = dev_sub.add_parser("status", help="Inspect Swift, xtool, iOS SDK, CocoaPods, & tools.")
    dev_st.add_argument("--json", action="store_true", help="Output JSON.")

    dev_su = dev_sub.add_parser("setup", help="Install or repair Mac-free Apple dev toolchain.")
    dev_su.add_argument(
        "step",
        nargs="?",
        default="all",
        choices=(
            "all",
            "swift",
            "swift-frontend",
            "toolchain",
            "sdk",
            "repair",
            "verify",
            "lldb",
            "cocoapods",
            "swiftbuild",
            "carthage",
            "xcodegen",
            "tuist",
            "rust",
            "dotnet",
            "flutter",
            "xcode",
        ),
        help="Toolchain component to install (default: all).",
    )
    dev_su.add_argument("--mode", choices=("full", "no-xcode"), default=None)
    dev_su.add_argument("--xip", default=None, help="Path to user-supplied Xcode.xip.")
    dev_su.add_argument(
        "--ipsw",
        nargs="?",
        const="",
        default=None,
        help=(
            "No-Xcode mode: fetch Apple iOS IPSW sysroot (omit value for latest or pass build ID)."
        ),
    )
    dev_su.add_argument(
        "--device",
        default=None,
        help="No-Xcode mode: device model for --ipsw (e.g. 'iPhone18,2').",
    )
    dev_su.add_argument("--bg", action="store_true", help="Run setup in the background.")
    dev_su.add_argument("--timeout", type=float, default=1800.0, help="Timeout in seconds.")
    dev_su.add_argument("--json", action="store_true", help="Output JSON.")

    dev_nw = dev_sub.add_parser("new", help="Scaffold a new SwiftUI Apple app project on Linux.")
    dev_nw.add_argument("name", help="Project name.")
    dev_nw.add_argument("--parent", default=None, help="Parent directory.")
    dev_nw.add_argument("--json", action="store_true", help="Output JSON.")

    dev_bd = dev_sub.add_parser("build", help="Build SwiftUI/Xcode/RN/Expo app on Linux.")
    dev_bd.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_bd.add_argument("--device", default=None, help="Target simulator device name.")
    dev_bd.add_argument(
        "--platform",
        choices=("ios", "tvos", "watchos", "xros", "visionos"),
        default=None,
        help="Target platform.",
    )
    dev_bd.add_argument("--release", action="store_true", help="Release build configuration.")
    dev_bd.add_argument("--timeout", type=float, default=1800.0, help="Build timeout seconds.")
    dev_bd.add_argument("--json", action="store_true", help="Output JSON.")

    dev_rn = dev_sub.add_parser("run", help="Build, install, and launch app on simulator.")
    dev_rn.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_rn.add_argument("--device", default=None, help="Target simulator device name.")
    dev_rn.add_argument("--start", action="store_true", help="Boot simulator if stopped.")
    dev_rn.add_argument("--release", action="store_true", help="Release build configuration.")
    dev_rn.add_argument("--no-build", action="store_true", help="Skip rebuild and reuse last .app.")
    dev_rn.add_argument("--timeout", type=float, default=1800.0, help="Timeout in seconds.")
    dev_rn.add_argument("--json", action="store_true", help="Output JSON.")

    dev_ts = dev_sub.add_parser("test", help="Run app smoke test or XCTest / Swift Testing suite.")
    dev_ts.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_ts.add_argument("--device", default=None, help="Target simulator device name.")
    dev_ts.add_argument("--start", action="store_true", help="Boot simulator if stopped.")
    dev_ts.add_argument("--xctest", action="store_true", help="Run XCTest / Swift Testing tests.")
    dev_ts.add_argument("--timeout", type=float, default=1800.0, help="Timeout in seconds.")
    dev_ts.add_argument("--json", action="store_true", help="Output JSON.")

    dev_xt = dev_sub.add_parser("xctest", help="Run XCTest / XCUITest bundles on a simulator.")
    dev_xt.add_argument("device", help="Booted device name.")
    dev_xt.add_argument("--spm", default=None, help="SwiftPM package directory.")
    dev_xt.add_argument("--xctestrun", default=None, help="Path to .xctestrun file.")
    dev_xt.add_argument("--app", default=None, help="Path to target .app bundle.")
    dev_xt.add_argument("--test-bundle", default=None, help="Path to .xctest bundle.")
    dev_xt.add_argument("--only-testing", default=None, help="Filter to specific test identifier.")
    dev_xt.add_argument("--json-out", default=None, help="Write detailed JSON report to file.")
    dev_xt.add_argument("--junit-out", default=None, help="Write JUnit XML report to file.")
    dev_xt.add_argument("--timeout", type=float, default=1800.0, help="Timeout in seconds.")
    dev_xt.add_argument("--json", action="store_true", help="Output JSON.")

    dev_cv = dev_sub.add_parser("convert", help="Convert an .xcodeproj into a Linux xtool package.")
    dev_cv.add_argument("xcodeproj", help="Path to App.xcodeproj.")
    dev_cv.add_argument("--target", default=None, help="Xcode target name.")
    dev_cv.add_argument("--out", default=None, help="Output directory.")
    dev_cv.add_argument("--bundle-id", default=None, help="Override bundle identifier.")
    dev_cv.add_argument("--json", action="store_true", help="Output JSON.")

    dev_mt = dev_sub.add_parser(
        "metro", help="Start or stop Metro bundler for RN/Expo Fast Refresh."
    )
    dev_mt.add_argument("project_dir", nargs="?", default=None, help="RN/Expo project directory.")
    dev_mt.add_argument("--stop", action="store_true", help="Stop running Metro server.")
    dev_mt.add_argument("--json", action="store_true", help="Output JSON.")

    dev_rl = dev_sub.add_parser("reload", help="Trigger instant JS reload on Metro-connected apps.")
    dev_rl.add_argument("--json", action="store_true", help="Output JSON.")

    dev_sh = dev_sub.add_parser(
        "ship", help="Build, sign, validate, and optionally upload iOS/macOS releases on Linux."
    )
    dev_sh.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_sh.add_argument("--upload", action="store_true", help="Upload signed IPA to TestFlight.")
    dev_sh.add_argument("--simulator", action="store_true", help="Build simulator bundle instead.")
    dev_sh.add_argument("--mac", action="store_true", help="Ship macOS .app (ship-mac).")
    dev_sh.add_argument("--notarize", action="store_true", help="Notarize & staple macOS .app.")
    dev_sh.add_argument("--timeout", type=float, default=1800.0, help="Timeout in seconds.")
    dev_sh.add_argument("--json", action="store_true", help="Output JSON.")

    # dev device (USB / RSD / Tailscale real iPhone deploy, LLDB, crash symbolication)
    dev_dv = dev_sub.add_parser(
        "device",
        help="Deploy, debug (LLDB), pair, or symbolicate crashes on a real iPhone (USB/tailnet).",
    )
    dev_dv_sub = dev_dv.add_subparsers(dest="dev_device_cmd", required=True)

    dev_dv_dep = dev_dv_sub.add_parser(
        "deploy", help="Build, sign, install, launch, or attach LLDB on a real iPhone."
    )
    dev_dv_dep.add_argument("project_dir", nargs="?", default=None, help="Project directory.")
    dev_dv_dep.add_argument(
        "--lldb", action="store_true", help="Attach LLDB after USB install & launch."
    )
    dev_dv_dep.add_argument(
        "--attach", action="store_true", help="Attach LLDB to an app already on the iPhone."
    )
    dev_dv_dep.add_argument(
        "--sudo",
        dest="use_sudo",
        action="store_true",
        help="Use kernel tunnel (sudo) with --lldb/--attach.",
    )
    dev_dv_dep.add_argument("--network", action="store_true", help="Deploy over local Wi-Fi.")
    dev_dv_dep.add_argument("-u", "--udid", default=None, help="Target iPhone UDID.")
    dev_dv_dep.add_argument(
        "--rsd",
        nargs=3,
        metavar=("HOST", "PORT", "PACKAGE"),
        default=None,
        help="Install and launch signed .app/.ipa through an RSD address.",
    )
    dev_dv_dep.add_argument(
        "--over-tailnet",
        nargs=2,
        metavar=("HOST", "PACKAGE"),
        default=None,
        help="Install and launch signed .app/.ipa over Tailscale (iOS 27).",
    )
    dev_dv_dep.add_argument(
        "--console",
        nargs="?",
        const=_FLAG_DEFAULT,
        default=None,
        help="With --rsd/--over-tailnet: stream console output for SECONDS (default 20).",
    )
    dev_dv_dep.add_argument(
        "--symbolicate",
        nargs="?",
        const=_FLAG_DEFAULT,
        default=None,
        help="With --rsd/--over-tailnet: pull and symbolicate crash reports (optional output DIR).",
    )
    dev_dv_dep.add_argument("--timeout", type=float, default=1800.0, help="Timeout in seconds.")
    dev_dv_dep.add_argument("--json", action="store_true", help="Output JSON.")

    dev_dv_sym = dev_dv_sub.add_parser(
        "symbolicate", help="Symbolicate an iOS .ips crash report against local Mach-O files."
    )
    dev_dv_sym.add_argument("report", help="Path to .ips crash report.")
    dev_dv_sym.add_argument(
        "--binary",
        action="append",
        default=[],
        help="Mach-O binary (thin or fat) to resolve frames against (repeatable).",
    )
    dev_dv_sym.add_argument("--timeout", type=float, default=60.0, help="Timeout in seconds.")
    dev_dv_sym.add_argument("--json", action="store_true", help="Output JSON.")

    dev_dv_tp = dev_dv_sub.add_parser(
        "tailnet-pair", help="One-time USB RemotePairing setup for Tailscale deploys."
    )
    dev_dv_tp.add_argument("--timeout", type=float, default=180.0, help="Timeout in seconds.")
    dev_dv_tp.add_argument("--json", action="store_true", help="Output JSON.")

    dev_dv_tn = dev_dv_sub.add_parser(
        "tailnet", help="Open and hold a RemotePairing tunnel to an iPhone at HOST."
    )
    dev_dv_tn.add_argument("host", help="iPhone Tailscale IP or MagicDNS hostname.")
    dev_dv_tn.add_argument("--port", type=int, default=None, help="RemotePairing port.")
    dev_dv_tn.add_argument("--hold", type=int, default=None, help="Seconds to hold tunnel.")
    dev_dv_tn.add_argument("-u", "--udid", default=None, help="Target iPhone UDID.")
    dev_dv_tn.add_argument("--timeout", type=float, default=3660.0, help="Timeout in seconds.")
    dev_dv_tn.add_argument("--json", action="store_true", help="Output JSON.")

    dev_dv_ls = dev_dv_sub.add_parser(
        "lldb-shadow", help="Print Swift-expression lldb and iPhoneOS SDK path."
    )
    dev_dv_ls.add_argument("--timeout", type=float, default=30.0, help="Timeout in seconds.")
    dev_dv_ls.add_argument("--json", action="store_true", help="Output JSON.")

    # dev flutter (build / ship)
    dev_fl = dev_sub.add_parser("flutter", help="Build and ship Flutter iOS apps on Linux.")
    dev_fl_sub = dev_fl.add_subparsers(dest="dev_flutter_cmd", required=True)

    dev_fl_bd = dev_fl_sub.add_parser(
        "build", help="Build Flutter iOS app (.ipa or simulator .app)."
    )
    dev_fl_bd.add_argument(
        "project_dir", nargs="?", default=None, help="Flutter project directory."
    )
    dev_fl_bd.add_argument(
        "--install", action="store_true", help="Install built app on a connected USB iPhone."
    )
    dev_fl_bd.add_argument(
        "--simulator", action="store_true", help="Build debug Runner.app for iOS Simulator."
    )
    dev_fl_bd.add_argument(
        "--define",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Dart define passed as KEY=VALUE (repeatable).",
    )
    dev_fl_bd.add_argument("--timeout", type=float, default=1800.0, help="Timeout in seconds.")
    dev_fl_bd.add_argument("--json", action="store_true", help="Output JSON.")

    dev_fl_sh = dev_fl_sub.add_parser(
        "ship", help="Sign, validate, and optionally upload a Flutter iOS release."
    )
    dev_fl_sh.add_argument(
        "project_dir", nargs="?", default=None, help="Flutter project directory."
    )
    dev_fl_sh.add_argument("--upload", action="store_true", help="Upload signed IPA to TestFlight.")
    dev_fl_sh.add_argument("--timeout", type=float, default=1800.0, help="Timeout in seconds.")
    dev_fl_sh.add_argument("--json", action="store_true", help="Output JSON.")

    # dev pod (CocoaPods passthrough)
    dev_pod = dev_sub.add_parser("pod", help="Run CocoaPods commands via managed Ruby/CocoaPods.")
    dev_pod.add_argument(
        "--dir", dest="project_dir", default=None, help="Directory containing Podfile."
    )
    dev_pod.add_argument("--timeout", type=float, default=600.0, help="Timeout in seconds.")
    dev_pod.add_argument("--json", action="store_true", help="Output JSON.")
    dev_pod.add_argument(
        "pod_args",
        nargs=argparse.REMAINDER,
        help="Arguments passed to CocoaPods (e.g. install --repo-update).",
    )

    # dev nosdk (no-Xcode iOS build tools)
    dev_ns = dev_sub.add_parser(
        "nosdk", help="Run no-Xcode iOS toolchain commands (cc, swiftc, swiftui-build, etc.)."
    )
    dev_ns.add_argument("--timeout", type=float, default=600.0, help="Timeout in seconds.")
    dev_ns.add_argument("--json", action="store_true", help="Output JSON.")
    dev_ns.add_argument(
        "nosdk_cmd",
        choices=(
            "cc",
            "rncc",
            "swiftc",
            "swiftui-build",
            "flutter-build",
            "ship",
            "rn-build",
            "rn-js",
            "chk-undef",
            "dumpgen",
            "fixplist",
            "setmin",
        ),
        help="No-Xcode build tool subcommand.",
    )
    dev_ns.add_argument(
        "nosdk_args",
        nargs=argparse.REMAINDER,
        help="Arguments forwarded to `x86sim dev nosdk <cmd>`.",
    )

    # dev auth / env / projects
    dev_au = dev_sub.add_parser(
        "auth", help="Sign in with an Apple ID (`xtool auth`) for real-iPhone installs."
    )
    dev_au.add_argument("--timeout", type=float, default=300.0, help="Timeout in seconds.")
    dev_au.add_argument("--json", action="store_true", help="Output JSON.")

    dev_en = dev_sub.add_parser(
        "env", help='Print shell exports for xtool/swift (`eval "$(simbox dev env)"`).'
    )
    dev_en.add_argument("--json", action="store_true", help="Output JSON.")

    dev_pr = dev_sub.add_parser("projects", help="List recent Linux Apple dev projects.")
    dev_pr.add_argument("--json", action="store_true", help="Output JSON.")


def handle_host_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    from simbox.cli import _resolve_attr
    from simbox.doctor import _check_vulkan

    if args.host_cmd == "tune":
        from simbox.doctor import Severity

        vulkan_check, gpus = _check_vulkan()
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


def handle_turbo_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    from simbox.cli import _resolve_attr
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
                timeout=args.timeout,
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
        rec = client.freeze_device(args.device)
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
        msg = client.wait_for(
            args.device,
            args.target,
            gone=args.gone,
            value=args.value,
            wait_seconds=args.timeout,
        )
        if args.json:
            _print_json({"ok": True, "device": args.device, "message": msg})
        else:
            _print_output(msg or "Matched.")
        return 0

    if cmd == "expect":
        passed, msg = client.expect(
            args.device,
            args.target,
            gone=args.gone,
            contains=args.contains,
            value=args.value,
            wait_seconds=args.timeout,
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
            msg = client.serve_link(device=args.device, control=args.control, ttl=args.ttl)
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
        out_p = _optional_path(args.out, "--out", err_cls=IphoneBridgeError)
        msg = client.profile_app(
            args.device,
            args.target,
            seconds=args.secs,
            out_path=out_p,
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
            res = client.install_app_smart(
                args.device,
                _require_path(args.app_path, "app_path", err_cls=IphoneBridgeError),
                if_changed=args.if_changed,
                timeout=args.timeout,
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


def handle_dev_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    from simbox.cli import _resolve_attr

    client = _resolve_attr("NativeTurboClient")(paths=paths)
    cmd = args.dev_cmd

    if cmd == "status":
        doc = client.dev_status()
        _print_json({**doc, "ok": True} if args.json else doc)
        return 0

    if cmd == "setup":
        xip_p = _optional_path(args.xip, "--xip")
        msg = client.dev_setup(
            args.step,
            mode=args.mode,
            xip_path=xip_p,
            ipsw=args.ipsw,
            device_model=args.device,
            background=args.bg,
            timeout=args.timeout,
        )
        if args.json:
            _print_json({"ok": True, "step": args.step, "message": msg})
        else:
            _print_output(msg or f"Dev setup '{args.step}' complete.")
        return 0

    if cmd == "new":
        parent = _optional_path(args.parent, "--parent")
        msg = client.dev_new(args.name, parent_dir=parent)
        if args.json:
            _print_json({"ok": True, "name": args.name, "message": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "build":
        proj = _optional_path(args.project_dir, "project_dir")
        msg = client.dev_build(
            proj,
            device=args.device,
            platform_name=args.platform,
            release=args.release,
            timeout=args.timeout,
        )
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "run":
        proj = _optional_path(args.project_dir, "project_dir")
        msg = client.dev_run(
            proj,
            device=args.device,
            start=args.start,
            release=args.release,
            no_build=args.no_build,
            timeout=args.timeout,
        )
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "test":
        proj = _optional_path(args.project_dir, "project_dir")
        passed, msg = client.dev_test(
            proj,
            device=args.device,
            start=args.start,
            xctest=args.xctest,
            timeout=args.timeout,
        )
        if args.json:
            _print_json({"ok": passed, "passed": passed, "output": msg})
        else:
            _print_output(msg)
        return 0 if passed else 1

    if cmd == "xctest":
        passed, msg = client.run_xctest(
            args.device,
            spm_dir=_optional_path(args.spm, "--spm"),
            xctestrun=_optional_path(args.xctestrun, "--xctestrun"),
            app_path=_optional_path(args.app, "--app"),
            test_bundle=_optional_path(args.test_bundle, "--test-bundle"),
            only_testing=args.only_testing,
            json_out=_optional_path(args.json_out, "--json-out"),
            junit_out=_optional_path(args.junit_out, "--junit-out"),
            timeout=args.timeout,
        )
        if args.json:
            _print_json({"ok": passed, "passed": passed, "device": args.device, "output": msg})
        else:
            _print_output(msg)
        return 0 if passed else 1

    if cmd == "convert":
        msg = client.dev_convert(
            _require_path(args.xcodeproj, "xcodeproj"),
            target=args.target,
            out_dir=_optional_path(args.out, "--out"),
            bundle_id=args.bundle_id,
        )
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "metro":
        proj = _optional_path(args.project_dir, "project_dir")
        msg = client.dev_metro(proj, stop=args.stop)
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "reload":
        msg = client.dev_reload()
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg or "Reloaded Metro JS bundle.")
        return 0

    if cmd == "ship":
        proj = _optional_path(args.project_dir, "project_dir")
        msg = client.dev_ship(
            proj,
            upload=args.upload,
            simulator=args.simulator,
            mac=args.mac,
            notarize=args.notarize,
            timeout=args.timeout,
        )
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "device":
        sub = args.dev_device_cmd
        if sub == "deploy":
            proj = _optional_path(args.project_dir, "project_dir")
            rsd_tuple: tuple[str, int, Path] | None = None
            if args.rsd is not None:
                r_host, r_port_raw, r_pkg_raw = args.rsd
                rsd_tuple = (
                    r_host,
                    _parse_int_arg(r_port_raw, "--rsd PORT"),
                    _require_path(r_pkg_raw, "--rsd PACKAGE"),
                )
            tailnet_tuple: tuple[str, Path] | None = None
            if args.over_tailnet is not None:
                t_host, t_pkg_raw = args.over_tailnet
                tailnet_tuple = (t_host, _require_path(t_pkg_raw, "--over-tailnet PACKAGE"))
            console_val: bool | int | None = None
            if args.console is not None:
                console_val = (
                    True
                    if args.console is _FLAG_DEFAULT
                    else _parse_int_arg(str(args.console), "--console")
                )
            sym_val: bool | Path | None = None
            if args.symbolicate is not None:
                sym_val = (
                    True
                    if args.symbolicate is _FLAG_DEFAULT
                    else _require_path(str(args.symbolicate), "--symbolicate")
                )
            interactive = (args.lldb or args.attach) and not args.json
            msg = client.dev_device_deploy(
                proj,
                lldb=args.lldb,
                attach=args.attach,
                use_sudo=args.use_sudo,
                network=args.network,
                udid=args.udid,
                rsd=rsd_tuple,
                over_tailnet=tailnet_tuple,
                console=console_val,
                symbolicate=sym_val,
                interactive=interactive,
                timeout=args.timeout,
            )
            if args.json:
                _print_json({"ok": True, "action": "deploy", "output": msg})
            else:
                _print_output(msg)
            return 0
        if sub == "symbolicate":
            binaries = [_require_path(b, "--binary") for b in args.binary]
            msg = client.dev_device_symbolicate(
                _require_path(args.report, "report"),
                binaries=binaries,
                timeout=args.timeout,
            )
            if args.json:
                _print_json({"ok": True, "action": "symbolicate", "output": msg})
            else:
                _print_output(msg)
            return 0
        if sub == "tailnet-pair":
            msg = client.dev_device_tailnet_pair(
                interactive=not args.json,
                timeout=args.timeout,
            )
            if args.json:
                _print_json({"ok": True, "action": "tailnet-pair", "output": msg})
            else:
                _print_output(msg)
            return 0
        if sub == "tailnet":
            msg = client.dev_device_tailnet(
                args.host,
                port=args.port,
                hold=args.hold,
                udid=args.udid,
                timeout=args.timeout,
            )
            if args.json:
                _print_json({"ok": True, "action": "tailnet", "host": args.host, "output": msg})
            else:
                _print_output(msg)
            return 0
        if sub == "lldb-shadow":
            msg = client.dev_device_lldb_shadow(timeout=args.timeout)
            if args.json:
                _print_json({"ok": True, "action": "lldb-shadow", "output": msg})
            else:
                _print_output(msg)
            return 0
        raise SimboxError(f"Unhandled dev device subcommand: {sub!r}")

    if cmd == "flutter":
        sub = args.dev_flutter_cmd
        proj = _optional_path(args.project_dir, "project_dir")
        if sub == "build":
            msg = client.dev_flutter_build(
                proj,
                install=args.install,
                simulator=args.simulator,
                dart_defines=args.define,
                timeout=args.timeout,
            )
        elif sub == "ship":
            msg = client.dev_flutter_ship(
                proj,
                upload=args.upload,
                timeout=args.timeout,
            )
        else:
            raise SimboxError(f"Unhandled dev flutter subcommand: {sub!r}")
        if args.json:
            _print_json({"ok": True, "action": sub, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "pod":
        proj = _optional_path(args.project_dir, "--dir")
        pod_args = _strip_leading_double_dash(args.pod_args)
        msg = client.dev_pod(pod_args, project_dir=proj, timeout=args.timeout)
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "nosdk":
        nosdk_args = _strip_leading_double_dash(args.nosdk_args)
        msg = client.dev_nosdk(args.nosdk_cmd, nosdk_args, timeout=args.timeout)
        if args.json:
            _print_json({"ok": True, "command": args.nosdk_cmd, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "auth":
        msg = client.dev_auth(interactive=not args.json, timeout=args.timeout)
        if args.json:
            _print_json({"ok": True, "output": msg})
        else:
            _print_output(msg)
        return 0

    if cmd == "env":
        from simbox.turbo import parse_dev_env_exports

        raw = client.dev_env()
        if args.json:
            _print_json({"ok": True, "exports": raw, "env": parse_dev_env_exports(raw)})
        else:
            _print_output(raw)
        return 0

    if cmd == "projects":
        doc = client.dev_projects()
        if args.json:
            _print_json({**doc, "ok": True})
        else:
            print(format_dev_projects(doc))
        return 0

    raise SimboxError(f"Unhandled dev subcommand: {cmd!r}")

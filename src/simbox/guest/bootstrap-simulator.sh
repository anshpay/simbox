#!/usr/bin/env bash
set -euo pipefail

# simbox guest iOS Simulator bootstrapper (macOS Bash 3.2 compatible).
# Inspects macOS/Xcode/simctl runtimes, ensures a default simulator exists
# (default name: simbox-iphone), optionally boots it (--boot), and prints JSON.

SIM_NAME="simbox-iphone"
DO_BOOT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --boot)
      DO_BOOT=1
      shift
      ;;
    --name)
      if [[ $# -lt 2 ]]; then
        echo "error: --name requires a value" >&2
        exit 2
      fi
      SIM_NAME="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: bootstrap-simulator.sh [--boot] [--name SIMULATOR_NAME]"
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

MACOS_VERSION="$(sw_vers -productVersion </dev/null 2>/dev/null || echo "")"
MACOS_BUILD="$(sw_vers -buildVersion </dev/null 2>/dev/null || echo "")"
# shellcheck disable=SC2217 # Explicit </dev/null protects piped `bash -s --` stdin.
ARCH="$(uname -m </dev/null 2>/dev/null || echo "")"
XCODE_PATH="$(xcode-select -p </dev/null 2>/dev/null || echo "")"
XCODE_VERSION=""
xcode_info() {
  defaults read "$XCODE_PATH/../Info" "$1" </dev/null 2>/dev/null || true
}
if [ -n "$XCODE_PATH" ] && [ -f "$XCODE_PATH/../Info.plist" ] \
  && [ "$(xcode_info CFBundleIdentifier)" = "com.apple.dt.Xcode" ]; then
  XCODE_VERSION="$(xcode_info CFBundleShortVersionString)"
  XCODE_VERSION="${XCODE_VERSION:+Xcode $XCODE_VERSION}"
fi
if [ -z "$XCODE_VERSION" ]; then
  XCODE_VERSION="$(xcodebuild -version </dev/null 2>/dev/null | head -n 1 || echo "")"
fi

# Probe real Python execution: macOS ships /usr/bin/python3 as an xcselect stub
# that exits non-zero when Xcode Command Line Tools are not installed.
if python3 -c 'import sys' </dev/null >/dev/null 2>&1; then
  MACOS_VERSION="$MACOS_VERSION" \
  MACOS_BUILD="$MACOS_BUILD" \
  ARCH="$ARCH" \
  XCODE_PATH="$XCODE_PATH" \
  XCODE_VERSION="$XCODE_VERSION" \
  SIM_NAME="$SIM_NAME" \
  DO_BOOT="$DO_BOOT" \
  python3 - <<'PY'
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess


def ver_key(text: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", text)]
    return tuple(nums) if nums else (0,)


def _is_exec_file(path: str) -> bool:
    return os.path.isfile(path) and os.access(path, os.X_OK)


def resolve_simctl_argv() -> list[str] | None:
    override = os.environ.get("SIMBOX_SIMCTL_BIN", "").strip()
    if "/" in override and _is_exec_file(override):
        return [override]
    if override != "xcrun" and os.environ.get("SIMBOX_DISABLE_DIRECT_SIMCTL", "") != "1":
        candidates = [
            "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/Resources/bin/simctl"
        ]
        xcode_path = os.environ["XCODE_PATH"].strip()
        if xcode_path:
            candidates.append(os.path.join(xcode_path, "usr", "bin", "simctl"))
        for candidate in candidates:
            if _is_exec_file(candidate):
                return [candidate]
    return ["xcrun", "simctl"] if shutil.which("xcrun") else None


SIMCTL = resolve_simctl_argv()


def run_simctl(args: list[str], timeout: float = 120.0) -> str | None:
    """Return what simctl printed, or None if it is missing, failed or took too long."""
    if SIMCTL is None:
        return None
    try:
        proc = subprocess.run(
            [*SIMCTL, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.returncode == 0 else None


def simctl_list(kind: str) -> dict | None:
    try:
        parsed = json.loads(run_simctl(["list", kind, "--json"]) or "")
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def label(item: dict) -> str:
    return str(item.get("name") or item.get("identifier") or "")


def newest_iphone_type(runtime: dict) -> str:
    types = runtime.get("supportedDeviceTypes")
    if not isinstance(types, list):
        types = (simctl_list("devicetypes") or {}).get("devicetypes")
    if not isinstance(types, list):
        return ""
    iphones = [
        dt
        for dt in types
        if isinstance(dt, dict) and "iphone" in label(dt).lower() and dt.get("identifier")
    ]
    newest = max(iphones, key=lambda dt: ver_key(label(dt)), default={})
    return str(newest.get("identifier", ""))


def boot(sim_udid: str, already_booted: bool) -> str:
    # Cold boots can spend several minutes preparing the shared cache.
    timeout = 360.0
    try:
        requested = float(os.environ.get("SIMBOX_BOOTSTATUS_TIMEOUT", "").strip())
        if 1.0 <= requested <= 600.0:
            timeout = requested
    except ValueError:
        pass
    if not already_booted and run_simctl(["boot", sim_udid]) is None:
        return "boot_failed"
    if run_simctl(["bootstatus", sim_udid, "-b"], timeout=timeout) is None:
        return "bootstatus_failed"
    return "already_booted" if already_booted else "booted"


def ensure_simulator(target_name: str, available_runtimes: list[dict]) -> dict:
    ios_runtimes = [r for r in available_runtimes if "ios" in str(r.get("identifier", "")).lower()]
    newest = max(
        ios_runtimes,
        key=lambda r: ver_key(str(r.get("version") or r.get("name") or "")),
        default={},
    )
    runtime = str(newest.get("identifier", ""))
    available_ios_runtime_ids = {str(r["identifier"]) for r in ios_runtimes}
    info = {
        "name": target_name,
        "udid": None,
        "runtime": runtime or None,
        "created": False,
        "booted": False,
        "boot_status": "skipped",
    }
    devices = (simctl_list("devices") or {}).get("devices")
    if not isinstance(devices, dict):
        return {**info, "boot_status": "device_discovery_failed"}

    for rt, devs in devices.items():
        if rt not in available_ios_runtime_ids or not isinstance(devs, list):
            continue
        for d in devs:
            if (
                info["udid"] is None
                and isinstance(d, dict)
                and d.get("name") == target_name
                and d.get("isAvailable", False)
                and d.get("udid")
            ):
                info.update(udid=str(d["udid"]), runtime=rt, booted=d.get("state") == "Booted")

    if info["udid"] is None and runtime:
        device_type = newest_iphone_type(newest)
        if not device_type:
            return {**info, "boot_status": "no_supported_iphone_devicetype"}
        created = run_simctl(["create", target_name, device_type, runtime])
        if created is None:
            return {**info, "boot_status": "create_failed"}
        info["udid"] = created.strip() or None
        info["created"] = info["udid"] is not None

    if os.environ["DO_BOOT"] == "1" and info["udid"]:
        info["boot_status"] = boot(info["udid"], info["booted"])
        info["booted"] = info["boot_status"] in ("already_booted", "booted")
    return info


runtimes: list[str] = []
simulator_info: dict | None = None
rt_doc = simctl_list("runtimes")
if rt_doc is not None:
    listed = rt_doc.get("runtimes")
    available_runtimes = [
        r
        for r in (listed if isinstance(listed, list) else [])
        if isinstance(r, dict) and r.get("isAvailable", False)
    ]
    runtimes = [label(r) for r in available_runtimes if label(r)]
    simulator_info = ensure_simulator(os.environ["SIM_NAME"], available_runtimes)

summary = {
    "macos_version": os.environ["MACOS_VERSION"],
    "macos_build": os.environ["MACOS_BUILD"],
    "arch": os.environ["ARCH"],
    "xcode_path": os.environ["XCODE_PATH"] or None,
    "xcode_version": os.environ["XCODE_VERSION"] or None,
    "simctl_available": rt_doc is not None,
    "runtimes": runtimes,
    "simulator": simulator_info,
}
print(json.dumps(summary, indent=2, sort_keys=True))
PY
else
  # Minimal POSIX / macOS Bash 3.2 fallback JSON when working python3 is absent.
  direct_simctl="/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/Resources/bin/simctl"
  xcode_simctl="${XCODE_PATH:+$XCODE_PATH/usr/bin/simctl}"
  simctl=(xcrun simctl)
  if [[ "${SIMBOX_SIMCTL_BIN:-}" == */* && -f "$SIMBOX_SIMCTL_BIN" && -x "$SIMBOX_SIMCTL_BIN" ]]; then
    simctl=("$SIMBOX_SIMCTL_BIN")
  elif [[ "${SIMBOX_SIMCTL_BIN:-}" != "xcrun" && "${SIMBOX_DISABLE_DIRECT_SIMCTL:-0}" != "1" ]]; then
    if [[ -f "$direct_simctl" && -x "$direct_simctl" ]]; then
      simctl=("$direct_simctl")
    elif [[ -f "$xcode_simctl" && -x "$xcode_simctl" ]]; then
      simctl=("$xcode_simctl")
    fi
  fi
  simctl_bool="false"
  if "${simctl[@]}" list runtimes --json </dev/null >/dev/null 2>&1; then
    simctl_bool="true"
  fi

  json_escape() {
    # One character at a time: Bash versions disagree on backslashes inside ${s//old/new}.
    local s=$1 out="" c i
    for ((i = 0; i < ${#s}; i++)); do
      c=${s:i:1}
      case "$c" in
        \" | \\) out+="\\$c" ;;
        $'\n') out+='\n' ;;
        $'\t') out+='\t' ;;
        $'\r') out+='\r' ;;
        *) out+=$c ;;
      esac
    done
    printf '%s' "$out"
  }

  json_str_or_null() {
    if [[ -n "$1" ]]; then
      printf '"%s"' "$(json_escape "$1")"
    else
      printf 'null'
    fi
  }

  printf '{\n'
  printf '  "arch": "%s",\n' "$(json_escape "$ARCH")"
  printf '  "macos_build": "%s",\n' "$(json_escape "$MACOS_BUILD")"
  printf '  "macos_version": "%s",\n' "$(json_escape "$MACOS_VERSION")"
  printf '  "runtimes": [],\n'
  printf '  "simctl_available": %s,\n' "$simctl_bool"
  printf '  "simulator": null,\n'
  printf '  "xcode_path": %s,\n' "$(json_str_or_null "$XCODE_PATH")"
  printf '  "xcode_version": %s\n' "$(json_str_or_null "$XCODE_VERSION")"
  printf '}\n'
fi

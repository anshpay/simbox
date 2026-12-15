#!/usr/bin/env bash
# shellcheck disable=SC2217 # Streamed via `ssh ... bash -s --`: explicit </dev/null protects script stdin.
set -euo pipefail

# simbox guest optimizer for macOS VMs (idempotent, non-destructive, Bash 3.2 compatible).
# Default mode is 100% lossless visually and functionally: it preserves user accessibility
# preferences (restoring only exact pre-`--minimal-ui` values if a state snapshot exists)
# while preserving Metal 3, Audio, Clipboard, Biometrics, and Keychain, disabling Spotlight
# indexing, Siri prompts, Dock autohide delay, screensaver, power sleep, background
# ML/telemetry daemons, capping Xcode compile concurrency for 8 GiB RAM VMs, and
# configuring safe OpenSSH multiplexing limits.
# Pass --minimal-ui to snapshot current UI preferences and opt in to reduceMotion,
# reduceTransparency, and disabling automatic window animations.
# Pass --restore-ui to explicitly reset those three UI preferences to macOS defaults
# (e.g. on a legacy pre-Wave-1 VM without a saved state snapshot).

MINIMAL_UI=0
RESTORE_UI=0
SIM_TUNE=1
SIM_UDID=""
SIM_UUID_RE='^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'

SSHD_STAGE_TMP=""
SSHD_BACKUP_TMP=""
SSHD_PRESERVE_BACKUP=0
SSHD_VALIDATION_PENDING=0
SSHD_HAD_BACKUP=0
SSHD_TARGET_CONF=""
SSHD_LOCK_DIR=""
UI_STATE_LOCK_DIR=""
UI_STATE_TMP=""
TIMEOUT_WORK_DIR=""
TIMEOUT_SEQ=0
TIMEOUT_FLAG_TMP=""
TIMEOUT_OUT_FILE=""
TIMEOUT_CAPTURED_OUT=""
TIMEOUT_CMD_PID=""
TIMEOUT_WD_PID=""
_SBX_TREE=""

_raw_simctl_to="${SIMBOX_SIMCTL_TIMEOUT_SECS:-15}"
case "$_raw_simctl_to" in
  ''|*[!0-9]*)
    SIMCTL_TIMEOUT_SECS=15
    ;;
  *)
    if [[ "${#_raw_simctl_to}" -gt 9 ]]; then
      SIMCTL_TIMEOUT_SECS=15
    else
      _simctl_to_dec=$((10#$_raw_simctl_to))
      if [[ "$_simctl_to_dec" -lt 1 ]]; then
        SIMCTL_TIMEOUT_SECS=15
      elif [[ "$_simctl_to_dec" -gt 3600 ]]; then
        SIMCTL_TIMEOUT_SECS=3600
      else
        SIMCTL_TIMEOUT_SECS="$_simctl_to_dec"
      fi
    fi
    ;;
esac

usage() {
  echo "Usage: debloat-macos.sh [--minimal-ui | --restore-ui] [--no-sim-tune] [--sim-udid <UDID>]"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --minimal-ui)
      MINIMAL_UI=1
      shift
      ;;
    --restore-ui)
      RESTORE_UI=1
      shift
      ;;
    --no-sim-tune)
      SIM_TUNE=0
      shift
      ;;
    --sim-udid)
      if [[ $# -lt 2 ]]; then
        echo "error: --sim-udid requires a UDID argument" >&2
        exit 2
      fi
      SIM_UDID="$2"
      case "$SIM_UDID" in
        ''|-*|*[!0-9A-Fa-f-]*)
          echo "error: invalid --sim-udid value: $SIM_UDID" >&2
          exit 2
          ;;
      esac
      if ! [[ "$SIM_UDID" =~ $SIM_UUID_RE ]]; then
        echo "error: invalid --sim-udid value: $SIM_UDID" >&2
        exit 2
      fi
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "$MINIMAL_UI" -eq 1 && "$RESTORE_UI" -eq 1 ]]; then
  echo "error: cannot combine --minimal-ui with --restore-ui" >&2
  exit 2
fi

APPLIED=()
SKIPPED=()

CURRENT_UID="${EUID:-$(id -u </dev/null)}"

has_privilege() {
  if [[ "$CURRENT_UID" -eq 0 ]]; then
    return 0
  fi
  if command -v sudo >/dev/null 2>&1 && sudo -n true </dev/null >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

exec_privileged() {
  if [[ "$CURRENT_UID" -eq 0 ]]; then
    "$@" </dev/null
  else
    sudo -n "$@" </dev/null
  fi
}

write_privileged() {
  if [[ "$CURRENT_UID" -eq 0 ]]; then
    "$@"
  else
    sudo -n "$@"
  fi
}

rollback_sshd_dropin() {
  local rc=0
  if [[ "${SSHD_HAD_BACKUP:-0}" -eq 1 ]]; then
    if [[ -n "${SSHD_BACKUP_TMP:-}" ]] \
      && exec_privileged test -e "$SSHD_BACKUP_TMP" >/dev/null 2>&1 \
      && exec_privileged mv -f -- "$SSHD_BACKUP_TMP" "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
      SSHD_BACKUP_TMP=""
      SSHD_PRESERVE_BACKUP=0
      SSHD_HAD_BACKUP=0
      SSHD_TARGET_CONF=""
    else
      SSHD_PRESERVE_BACKUP=1
      echo "warning: sshd rollback failed; backup preserved at: ${SSHD_BACKUP_TMP:-<missing>}" >&2
      rc=1
    fi
  elif [[ -n "${SSHD_TARGET_CONF:-}" ]]; then
    SSHD_PRESERVE_BACKUP=0
    if exec_privileged rm -f -- "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
      SSHD_TARGET_CONF=""
    else
      echo "warning: sshd rollback failed; could not remove unvalidated config at: ${SSHD_TARGET_CONF}" >&2
      rc=1
    fi
  fi
  SSHD_VALIDATION_PENDING=0
  return "$rc"
}

cleanup_ui_state_temps() {
  if [[ -n "${UI_STATE_TMP:-}" ]]; then
    rm -f -- "$UI_STATE_TMP" </dev/null >/dev/null 2>&1 || true
    UI_STATE_TMP=""
  fi
  if [[ -n "${UI_STATE_LOCK_DIR:-}" ]]; then
    if ! rmdir -- "$UI_STATE_LOCK_DIR" </dev/null >/dev/null 2>&1; then
      echo "warning: failed to remove ui state lock directory: ${UI_STATE_LOCK_DIR}" >&2
    fi
    UI_STATE_LOCK_DIR=""
  fi
}

cleanup_sshd_temps() {
  if [[ "${SSHD_VALIDATION_PENDING:-0}" -eq 1 ]]; then
    rollback_sshd_dropin || true
  fi
  if [[ -n "${SSHD_STAGE_TMP:-}" ]]; then
    exec_privileged rm -f -- "$SSHD_STAGE_TMP" >/dev/null 2>&1 || true
    SSHD_STAGE_TMP=""
  fi
  if [[ "${SSHD_PRESERVE_BACKUP:-0}" -eq 0 && -n "${SSHD_BACKUP_TMP:-}" ]]; then
    exec_privileged rm -f -- "$SSHD_BACKUP_TMP" >/dev/null 2>&1 || true
    SSHD_BACKUP_TMP=""
  fi
  if [[ -n "${SSHD_LOCK_DIR:-}" ]]; then
    if ! exec_privileged rmdir -- "$SSHD_LOCK_DIR" >/dev/null 2>&1; then
      echo "warning: failed to remove sshd lock directory: ${SSHD_LOCK_DIR}" >&2
    fi
    SSHD_LOCK_DIR=""
  fi
}

_sbx_collect_tree() {
  local _p="$1" _c=""
  if command -v pgrep >/dev/null 2>&1; then
    for _c in $(pgrep -P "$_p" </dev/null 2>/dev/null || true); do
      _sbx_collect_tree "$_c"
    done
  fi
  _SBX_TREE="$_SBX_TREE $_p"
}

_sbx_any_alive() {
  local _p=""
  for _p in "$@"; do
    if kill -0 "$_p" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}

_sbx_kill_tree() {
  local _p="$1" _sig="$2" _c=""
  if command -v pgrep >/dev/null 2>&1; then
    for _c in $(pgrep -P "$_p" </dev/null 2>/dev/null || true); do
      _sbx_kill_tree "$_c" "$_sig"
    done
  elif command -v pkill >/dev/null 2>&1; then
    pkill "-$_sig" -P "$_p" </dev/null 2>/dev/null || true
  fi
  kill "-$_sig" "$_p" 2>/dev/null || true
}

cleanup_timeout_temps() {
  if [[ -n "${TIMEOUT_WD_PID:-}" ]]; then
    kill -TERM "$TIMEOUT_WD_PID" 2>/dev/null || true
    wait "$TIMEOUT_WD_PID" 2>/dev/null || true
    TIMEOUT_WD_PID=""
  fi
  if [[ -n "${TIMEOUT_CMD_PID:-}" ]]; then
    if kill -0 "$TIMEOUT_CMD_PID" 2>/dev/null; then
      _SBX_TREE=""
      _sbx_collect_tree "$TIMEOUT_CMD_PID"
      local _cleanup_tree="$_SBX_TREE"
      _sbx_kill_tree "$TIMEOUT_CMD_PID" TERM
      # shellcheck disable=SC2086 # Intentional word-splitting of numeric PID list (Bash 3.2).
      if kill -0 "$TIMEOUT_CMD_PID" 2>/dev/null || _sbx_any_alive $_cleanup_tree; then
        sleep 1 || true
      fi
      # shellcheck disable=SC2086 # Intentional word-splitting of numeric PID list (Bash 3.2).
      if kill -0 "$TIMEOUT_CMD_PID" 2>/dev/null || _sbx_any_alive $_cleanup_tree; then
        _sbx_kill_tree "$TIMEOUT_CMD_PID" KILL
        local _k=""
        for _k in $_cleanup_tree; do
          kill -KILL "$_k" 2>/dev/null || true
        done
      fi
    fi
    wait "$TIMEOUT_CMD_PID" 2>/dev/null || true
    TIMEOUT_CMD_PID=""
  fi
  if [[ -n "${TIMEOUT_FLAG_TMP:-}" ]]; then
    if [[ -e "$TIMEOUT_FLAG_TMP" ]]; then
      rm -f -- "$TIMEOUT_FLAG_TMP" </dev/null >/dev/null 2>&1 || true
    fi
    TIMEOUT_FLAG_TMP=""
  fi
  if [[ -n "${TIMEOUT_OUT_FILE:-}" ]]; then
    if [[ -e "$TIMEOUT_OUT_FILE" ]]; then
      rm -f -- "$TIMEOUT_OUT_FILE" </dev/null >/dev/null 2>&1 || true
    fi
    TIMEOUT_OUT_FILE=""
  fi
  if [[ -n "${TIMEOUT_WORK_DIR:-}" ]]; then
    rm -rf -- "$TIMEOUT_WORK_DIR" </dev/null >/dev/null 2>&1 || true
    TIMEOUT_WORK_DIR=""
  fi
}

_ensure_timeout_work_dir() {
  if [[ -n "${TIMEOUT_WORK_DIR:-}" && -d "$TIMEOUT_WORK_DIR" ]]; then
    return 0
  fi
  TIMEOUT_WORK_DIR=""
  local work_dir=""

  PENDING_SIGNAL=0
  trap 'PENDING_SIGNAL=129' HUP
  trap 'PENDING_SIGNAL=130' INT
  trap 'PENDING_SIGNAL=143' TERM

  work_dir="$(mktemp -d "${TMPDIR:-/tmp}/.simbox-to.XXXXXX" </dev/null 2>/dev/null || mktemp -d "/tmp/.simbox-to.XXXXXX" </dev/null 2>/dev/null || true)"
  if [[ -n "$work_dir" && -d "$work_dir" ]]; then
    TIMEOUT_WORK_DIR="$work_dir"
  fi

  install_signal_traps

  if [[ "$PENDING_SIGNAL" -ne 0 ]]; then
    local sig_exit="$PENDING_SIGNAL"
    PENDING_SIGNAL=0
    cleanup_temps
    exit "$sig_exit"
  fi

  if [[ -z "${TIMEOUT_WORK_DIR:-}" ]]; then
    return 1
  fi
  return 0
}

# A fast command can finish before the watchdog subshell resets inherited
# traps. Early TERM must not let that subshell remove the parent's capture.
CLEANUP_OWNER_DEPTH=$BASH_SUBSHELL
cleanup_temps() {
  if [[ "$BASH_SUBSHELL" -ne "$CLEANUP_OWNER_DEPTH" ]]; then
    return 0
  fi
  cleanup_timeout_temps
  cleanup_ui_state_temps
  cleanup_sshd_temps
}

run_with_timeout() {
  local raw_secs="$1"
  shift
  local secs=15
  case "$raw_secs" in
    ''|*[!0-9]*)
      secs=15
      ;;
    *)
      if [[ "${#raw_secs}" -le 9 ]]; then
        local parsed=$((10#$raw_secs))
        if [[ "$parsed" -ge 1 && "$parsed" -le 3600 ]]; then
          secs="$parsed"
        fi
      fi
      ;;
  esac

  if ! _ensure_timeout_work_dir; then
    echo "simbox: failed to create guest watchdog workspace" >&2
    return 125
  fi
  TIMEOUT_SEQ=$((TIMEOUT_SEQ + 1))
  local flag_file="${TIMEOUT_WORK_DIR}/flag.${TIMEOUT_SEQ}"
  TIMEOUT_FLAG_TMP="$flag_file"

  "$@" &
  local cmd_pid=$!
  TIMEOUT_CMD_PID="$cmd_pid"

  (
    _sbx_slp=""
    _sbx_cancel=0
    trap '_sbx_cancel=1; if [[ -n "${_sbx_slp:-}" ]]; then kill -KILL "$_sbx_slp" 2>/dev/null || true; fi' TERM INT HUP
    elapsed=0
    while [[ "$elapsed" -lt "$secs" ]]; do
      if [[ "$_sbx_cancel" -ne 0 ]] || ! kill -0 "$cmd_pid" 2>/dev/null; then
        exit 0
      fi
      sleep 1 </dev/null >/dev/null 2>&1 &
      _sbx_slp=$!
      if [[ "$_sbx_cancel" -ne 0 ]]; then
        kill -KILL "$_sbx_slp" 2>/dev/null || true
        wait "$_sbx_slp" 2>/dev/null || true
        exit 0
      fi
      wait "$_sbx_slp" 2>/dev/null || true
      if [[ "$_sbx_cancel" -ne 0 ]]; then
        kill -KILL "$_sbx_slp" 2>/dev/null || true
        wait "$_sbx_slp" 2>/dev/null || true
        exit 0
      fi
      _sbx_slp=""
      elapsed=$((elapsed + 1))
    done
    if [[ "$_sbx_cancel" -eq 0 ]] && kill -0 "$cmd_pid" 2>/dev/null; then
      printf '1\n' > "$flag_file" 2>/dev/null || true
      _SBX_TREE=""
      _sbx_collect_tree "$cmd_pid"
      _wd_tree="$_SBX_TREE"
      _sbx_kill_tree "$cmd_pid" TERM
      # shellcheck disable=SC2086 # Intentional word-splitting of numeric PID list (Bash 3.2).
      if [[ "$_sbx_cancel" -eq 0 ]] && { kill -0 "$cmd_pid" 2>/dev/null || _sbx_any_alive $_wd_tree; }; then
        sleep 1 </dev/null >/dev/null 2>&1 &
        _sbx_slp=$!
        if [[ "$_sbx_cancel" -ne 0 ]]; then
          kill -KILL "$_sbx_slp" 2>/dev/null || true
          wait "$_sbx_slp" 2>/dev/null || true
        else
          wait "$_sbx_slp" 2>/dev/null || true
          if [[ "$_sbx_cancel" -ne 0 ]]; then
            kill -KILL "$_sbx_slp" 2>/dev/null || true
            wait "$_sbx_slp" 2>/dev/null || true
          fi
        fi
        _sbx_slp=""
      fi
      # shellcheck disable=SC2086 # Intentional word-splitting of numeric PID list (Bash 3.2).
      if [[ "$_sbx_cancel" -eq 0 ]] && { kill -0 "$cmd_pid" 2>/dev/null || _sbx_any_alive $_wd_tree; }; then
        sleep 1 </dev/null >/dev/null 2>&1 &
        _sbx_slp=$!
        if [[ "$_sbx_cancel" -ne 0 ]]; then
          kill -KILL "$_sbx_slp" 2>/dev/null || true
          wait "$_sbx_slp" 2>/dev/null || true
        else
          wait "$_sbx_slp" 2>/dev/null || true
          if [[ "$_sbx_cancel" -ne 0 ]]; then
            kill -KILL "$_sbx_slp" 2>/dev/null || true
            wait "$_sbx_slp" 2>/dev/null || true
          fi
        fi
        _sbx_slp=""
      fi
      # Always enforce SIGKILL on surviving descendants captured in $_wd_tree, even
      # if the already-expired watchdog is canceled mid-grace after $cmd_pid exited
      # and reparented a TERM-ignoring grandchild.
      # shellcheck disable=SC2086 # Intentional word-splitting of numeric PID list (Bash 3.2).
      if kill -0 "$cmd_pid" 2>/dev/null || _sbx_any_alive $_wd_tree; then
        _sbx_kill_tree "$cmd_pid" KILL
        for _k in $_wd_tree; do
          kill -KILL "$_k" 2>/dev/null || true
        done
      fi
    fi
  ) </dev/null >/dev/null 2>&1 &
  local wd_pid=$!
  TIMEOUT_WD_PID="$wd_pid"

  local cmd_rc=0
  wait "$cmd_pid" || cmd_rc=$?
  TIMEOUT_CMD_PID=""

  if [[ -s "$flag_file" ]]; then
    wait "$wd_pid" 2>/dev/null || true
  else
    kill -TERM "$wd_pid" 2>/dev/null || true
    wait "$wd_pid" 2>/dev/null || true
  fi
  TIMEOUT_WD_PID=""

  local timed_out=0
  if [[ -s "$flag_file" ]]; then
    timed_out=1
    rm -f -- "$flag_file" </dev/null >/dev/null 2>&1 || true
  fi
  TIMEOUT_FLAG_TMP=""

  if [[ "$timed_out" -eq 1 ]]; then
    return 124
  fi
  return "$cmd_rc"
}

run_with_timeout_capture() {
  local raw_secs="$1"
  shift
  TIMEOUT_CAPTURED_OUT=""
  if ! _ensure_timeout_work_dir; then
    echo "simbox: failed to create guest watchdog workspace" >&2
    return 125
  fi
  TIMEOUT_SEQ=$((TIMEOUT_SEQ + 1))
  local out_file="${TIMEOUT_WORK_DIR}/out.${TIMEOUT_SEQ}"
  TIMEOUT_OUT_FILE="$out_file"

  local rc=0
  run_with_timeout "$raw_secs" "$@" </dev/null >"$out_file" 2>/dev/null || rc=$?
  if [[ "$rc" -eq 0 && -r "$out_file" ]]; then
    TIMEOUT_CAPTURED_OUT="$(cat -- "$out_file" </dev/null 2>/dev/null || true)"
  fi
  rm -f -- "$out_file" </dev/null >/dev/null 2>&1 || true
  TIMEOUT_OUT_FILE=""
  return "$rc"
}

is_confirmed_headless_audio() {
  local raw_out="$1"
  if [[ -z "$raw_out" ]]; then
    return 1
  fi
  local re_blank='^[[:space:]]*$'
  local re_audio='^[[:space:]]*Audio[[:space:]]*:$'
  local re_devices='^[[:space:]]*Devices[[:space:]]*:$'
  local saw_audio=0
  local saw_devices=0
  local saw_other=0
  local line=""
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "$line" =~ $re_blank ]]; then
      continue
    elif [[ "$line" =~ $re_audio ]]; then
      saw_audio=1
    elif [[ "$line" =~ $re_devices ]]; then
      saw_devices=1
    else
      saw_other=1
      break
    fi
  done <<< "$raw_out"
  if [[ "$saw_audio" -eq 1 && "$saw_devices" -eq 1 && "$saw_other" -eq 0 ]]; then
    return 0
  fi
  return 1
}

PENDING_SIGNAL=0

install_signal_traps() {
  trap cleanup_temps EXIT
  trap 'cleanup_temps; exit 129' HUP
  trap 'cleanup_temps; exit 130' INT
  trap 'cleanup_temps; exit 143' TERM
}

install_signal_traps

acquire_lockdir() {
  local mode="$1"
  local lock_path="$2"
  local rc=0

  PENDING_SIGNAL=0
  trap 'PENDING_SIGNAL=129' HUP
  trap 'PENDING_SIGNAL=130' INT
  trap 'PENDING_SIGNAL=143' TERM

  if [[ "$mode" == "privileged" ]]; then
    exec_privileged mkdir -- "$lock_path" >/dev/null 2>&1 || rc=$?
  else
    mkdir -- "$lock_path" </dev/null >/dev/null 2>&1 || rc=$?
  fi

  if [[ "$rc" -eq 0 ]]; then
    if [[ "$mode" == "privileged" ]]; then
      SSHD_LOCK_DIR="$lock_path"
    else
      UI_STATE_LOCK_DIR="$lock_path"
    fi
  fi

  install_signal_traps

  if [[ "$PENDING_SIGNAL" -ne 0 ]]; then
    local sig_exit="$PENDING_SIGNAL"
    PENDING_SIGNAL=0
    cleanup_temps
    exit "$sig_exit"
  fi

  return "$rc"
}

acquire_ui_state_lock() {
  acquire_lockdir "user" "$UI_STATE_LOCK_PATH"
}

acquire_sshd_lock() {
  acquire_lockdir "privileged" "$1"
}

LAST_PRIVILEGED_APPLIED=0

run_privileged() {
  local label="$1"
  shift
  LAST_PRIVILEGED_APPLIED=0
  if [[ "$CURRENT_UID" -eq 0 ]]; then
    if "$@" </dev/null >/dev/null 2>&1; then
      APPLIED+=("$label")
      LAST_PRIVILEGED_APPLIED=1
    else
      SKIPPED+=("$label (command failed)")
    fi
  elif command -v sudo >/dev/null 2>&1 && sudo -n true </dev/null >/dev/null 2>&1; then
    if sudo -n "$@" </dev/null >/dev/null 2>&1; then
      APPLIED+=("$label")
      LAST_PRIVILEGED_APPLIED=1
    else
      SKIPPED+=("$label (sudo command failed)")
    fi
  else
    SKIPPED+=("$label (requires root/passwordless sudo)")
  fi
}

run_user_default() {
  local label="$1"
  shift
  if command -v defaults >/dev/null 2>&1; then
    if "$@" </dev/null >/dev/null 2>&1; then
      APPLIED+=("$label")
    else
      SKIPPED+=("$label (defaults write failed)")
    fi
  else
    SKIPPED+=("$label (defaults command not available)")
  fi
}

# 1. Disable Spotlight indexing to eliminate background disk I/O spikes.
if command -v mdutil >/dev/null 2>&1; then
  run_privileged "spotlight:off" mdutil -a -i off
else
  SKIPPED+=("spotlight:off (mdutil not available)")
fi

# 2. Disable Siri / Assistant prompts and menu icon.
run_user_default "siri:assistant-off" defaults write com.apple.assistant.support "Assistant Enabled" -bool false
run_user_default "siri:menu-hidden" defaults write com.apple.Siri StatusMenuVisible -bool false
run_user_default "siri:declined" defaults write com.apple.Siri UserHasDeclinedEnable -bool true

# 3. Remove Dock autohide delay; preserve user accessibility preferences by default,
# restore only previously snapshotted --minimal-ui values if present, apply --minimal-ui
# with pre-change state capture, or explicitly reset via --restore-ui.
if [[ -n "${SIMBOX_GUEST_STATE_DIR:-}" ]]; then
  STATE_DIR="$SIMBOX_GUEST_STATE_DIR"
elif [[ -n "${HOME:-}" ]]; then
  STATE_DIR="${HOME}/.local/state/simbox"
else
  STATE_DIR=""
fi
while [[ "$STATE_DIR" != "/" && ( "$STATE_DIR" == */ || "$STATE_DIR" == */. ) ]]; do
  if [[ "$STATE_DIR" == */ ]]; then
    STATE_DIR="${STATE_DIR%/}"
  else
    STATE_DIR="${STATE_DIR%/.}"
    if [[ -z "$STATE_DIR" ]]; then
      STATE_DIR="/"
    fi
  fi
done
if [[ -n "$STATE_DIR" ]]; then
  if [[ "$STATE_DIR" == "/" ]]; then
    MINIMAL_UI_STATE_FILE="/minimal-ui.state"
    UI_STATE_LOCK_PATH="/.minimal-ui.lock.d"
  else
    MINIMAL_UI_STATE_FILE="${STATE_DIR}/minimal-ui.state"
    UI_STATE_LOCK_PATH="${STATE_DIR}/.minimal-ui.lock.d"
  fi
else
  MINIMAL_UI_STATE_FILE=""
  UI_STATE_LOCK_PATH=""
fi

is_defaults_absence_error() {
  local msg="$1"
  if [[ -z "$msg" ]]; then
    return 1
  fi
  printf '%s\n' "$msg" | LC_ALL=C grep -Eiq '(domain/default pair of .*does not exist|domain[[:space:]]+[^[:space:]].*(does not exist|not found))'
}

read_user_default_bool() {
  local domain="$1"
  local key="$2"
  local out=""
  local rc=0
  out="$(defaults read "$domain" "$key" </dev/null 2>&1)" || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    if is_defaults_absence_error "$out"; then
      printf '%s\n' "__UNSET__"
      return 0
    fi
    return 1
  fi
  local raw=""
  raw="$(printf '%s' "$out" | tr -d '[:space:]')"
  case "$raw" in
    1|true|TRUE|True|yes|YES|Yes)
      printf '%s\n' "true"
      return 0
      ;;
    0|false|FALSE|False|no|NO|No)
      printf '%s\n' "false"
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

PARSED_UI_STATE_STATUS=""
PARSED_UI_MOTION=""
PARSED_UI_TRANS=""
PARSED_UI_ANIM=""

parse_minimal_ui_state_file() {
  local state_file="$1"
  PARSED_UI_STATE_STATUS="invalid"
  PARSED_UI_MOTION=""
  PARSED_UI_TRANS=""
  PARSED_UI_ANIM=""

  if [[ -L "$state_file" || ! -f "$state_file" ]]; then
    PARSED_UI_STATE_STATUS="invalid"
    return 1
  fi
  if [[ ! -r "$state_file" ]]; then
    PARSED_UI_STATE_STATUS="unreadable"
    return 1
  fi

  local state_content=""
  if ! state_content="$(cat -- "$state_file" </dev/null 2>/dev/null)"; then
    PARSED_UI_STATE_STATUS="unreadable"
    return 1
  fi

  local line=""
  local key=""
  local val=""
  local non_empty_lines=0
  local saw_restored_marker=0
  local saved_motion=""
  local saved_trans=""
  local saved_anim=""
  local seen_motion=0
  local seen_trans=0
  local seen_anim=0

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ -z "$line" ]]; then
      continue
    fi
    non_empty_lines=$((non_empty_lines + 1))
    if [[ "$line" == "# simbox: restored" ]]; then
      if [[ "$saw_restored_marker" -ne 0 || "$non_empty_lines" -gt 1 ]]; then
        PARSED_UI_STATE_STATUS="invalid"
        return 1
      fi
      saw_restored_marker=1
      continue
    fi
    if [[ "$saw_restored_marker" -ne 0 ]]; then
      PARSED_UI_STATE_STATUS="invalid"
      return 1
    fi
    case "$line" in
      *=*)
        key="${line%%=*}"
        val="${line#*=}"
        ;;
      *)
        PARSED_UI_STATE_STATUS="invalid"
        return 1
        ;;
    esac
    case "$val" in
      true|false|__UNSET__) ;;
      *)
        PARSED_UI_STATE_STATUS="invalid"
        return 1
        ;;
    esac
    case "$key" in
      reduceMotion)
        if [[ "$seen_motion" -ne 0 ]]; then
          PARSED_UI_STATE_STATUS="invalid"
          return 1
        fi
        seen_motion=1
        saved_motion="$val"
        ;;
      reduceTransparency)
        if [[ "$seen_trans" -ne 0 ]]; then
          PARSED_UI_STATE_STATUS="invalid"
          return 1
        fi
        seen_trans=1
        saved_trans="$val"
        ;;
      NSAutomaticWindowAnimationsEnabled)
        if [[ "$seen_anim" -ne 0 ]]; then
          PARSED_UI_STATE_STATUS="invalid"
          return 1
        fi
        seen_anim=1
        saved_anim="$val"
        ;;
      *)
        PARSED_UI_STATE_STATUS="invalid"
        return 1
        ;;
    esac
  done <<EOF
$state_content
EOF

  if [[ "$saw_restored_marker" -eq 1 && "$non_empty_lines" -eq 1 ]]; then
    PARSED_UI_STATE_STATUS="restored"
    return 0
  fi

  if [[ "$seen_motion" -ne 1 || "$seen_trans" -ne 1 || "$seen_anim" -ne 1 ]]; then
    PARSED_UI_STATE_STATUS="invalid"
    return 1
  fi

  PARSED_UI_MOTION="$saved_motion"
  PARSED_UI_TRANS="$saved_trans"
  PARSED_UI_ANIM="$saved_anim"
  PARSED_UI_STATE_STATUS="valid"
  return 0
}

clear_minimal_ui_state_file() {
  if [[ -z "$STATE_DIR" || -z "$MINIMAL_UI_STATE_FILE" ]]; then
    return 0
  fi
  if [[ -L "$STATE_DIR" || ! -d "$STATE_DIR" || -L "$MINIMAL_UI_STATE_FILE" || ! -f "$MINIMAL_UI_STATE_FILE" ]]; then
    return 0
  fi
  if rm -f -- "$MINIMAL_UI_STATE_FILE" </dev/null >/dev/null 2>&1; then
    return 0
  fi
  SKIPPED+=("ui:restore-state (restored prefs, but failed to remove ${MINIMAL_UI_STATE_FILE})")
  if [[ ! -L "$MINIMAL_UI_STATE_FILE" && -f "$MINIMAL_UI_STATE_FILE" && -w "$MINIMAL_UI_STATE_FILE" ]]; then
    if ! printf '# simbox: restored\n' 2>/dev/null > "$MINIMAL_UI_STATE_FILE"; then
      echo "warning: failed to remove or mark restored state file: ${MINIMAL_UI_STATE_FILE}" >&2
    fi
  else
    echo "warning: failed to remove or mark restored state file: ${MINIMAL_UI_STATE_FILE}" >&2
  fi
  return 0
}

ensure_ui_state_dir() {
  local label="$1"
  if [[ -z "$STATE_DIR" || -z "$MINIMAL_UI_STATE_FILE" || -z "$UI_STATE_LOCK_PATH" ]]; then
    SKIPPED+=("${label} (HOME and SIMBOX_GUEST_STATE_DIR are unset)")
    return 1
  fi
  if [[ -L "$STATE_DIR" || ( -e "$STATE_DIR" && ! -d "$STATE_DIR" ) ]]; then
    SKIPPED+=("${label} (${STATE_DIR} is a symlink or non-directory)")
    return 1
  fi
  if [[ ! -d "$STATE_DIR" ]]; then
    case "/$STATE_DIR/" in
      */../*)
        SKIPPED+=("${label} (refusing to create ${STATE_DIR})")
        return 1
        ;;
    esac
    local state_parent=""
    if [[ "$STATE_DIR" == */* ]]; then
      state_parent="${STATE_DIR%/*}"
      while [[ "$state_parent" == */ && "$state_parent" != "/" ]]; do
        state_parent="${state_parent%/}"
      done
      if [[ -z "$state_parent" ]]; then
        state_parent="/"
      fi
    else
      state_parent="."
    fi
    if ! mkdir -p -- "$state_parent" </dev/null >/dev/null 2>&1; then
      SKIPPED+=("${label} (failed to create ${STATE_DIR})")
      return 1
    fi
    if ! ( umask 077 && mkdir -- "$STATE_DIR" ) </dev/null >/dev/null 2>&1; then
      if [[ -L "$STATE_DIR" || ! -d "$STATE_DIR" ]]; then
        SKIPPED+=("${label} (failed to create ${STATE_DIR})")
        return 1
      fi
    fi
  fi
  if [[ -L "$STATE_DIR" || ! -d "$STATE_DIR" ]]; then
    SKIPPED+=("${label} (${STATE_DIR} is a symlink or non-directory)")
    return 1
  fi
  return 0
}

save_minimal_ui_state_if_needed() {
  if ! ensure_ui_state_dir "ui:save-state"; then
    return 1
  fi

  if ! acquire_ui_state_lock; then
    if [[ -e "$UI_STATE_LOCK_PATH" || -L "$UI_STATE_LOCK_PATH" ]]; then
      SKIPPED+=("ui:save-state (concurrent ui state update in progress)")
    else
      SKIPPED+=("ui:save-state (could not lock ${STATE_DIR})")
    fi
    return 1
  fi

  local had_restored_marker=0
  if [[ -L "$MINIMAL_UI_STATE_FILE" || ( -e "$MINIMAL_UI_STATE_FILE" && ! -f "$MINIMAL_UI_STATE_FILE" ) ]]; then
    cleanup_ui_state_temps
    SKIPPED+=("ui:save-state (${MINIMAL_UI_STATE_FILE} is a symlink or non-regular file)")
    return 1
  fi
  if [[ -f "$MINIMAL_UI_STATE_FILE" ]]; then
    if parse_minimal_ui_state_file "$MINIMAL_UI_STATE_FILE"; then
      if [[ "$PARSED_UI_STATE_STATUS" == "valid" ]]; then
        # Keep UI_STATE_LOCK_DIR held across the caller's defaults writes.
        return 0
      fi
      had_restored_marker=1
    else
      cleanup_ui_state_temps
      SKIPPED+=("ui:save-state (existing snapshot is invalid or unusable)")
      return 1
    fi
  fi

  local prev_motion=""
  local prev_trans=""
  local prev_anim=""
  if ! prev_motion="$(read_user_default_bool com.apple.universalaccess reduceMotion)"; then
    cleanup_ui_state_temps
    SKIPPED+=("ui:save-state (failed to read reduceMotion preference)")
    return 1
  fi
  if ! prev_trans="$(read_user_default_bool com.apple.universalaccess reduceTransparency)"; then
    cleanup_ui_state_temps
    SKIPPED+=("ui:save-state (failed to read reduceTransparency preference)")
    return 1
  fi
  if ! prev_anim="$(read_user_default_bool NSGlobalDomain NSAutomaticWindowAnimationsEnabled)"; then
    cleanup_ui_state_temps
    SKIPPED+=("ui:save-state (failed to read NSAutomaticWindowAnimationsEnabled preference)")
    return 1
  fi

  local state_dir_prefix="${STATE_DIR%/}"
  UI_STATE_TMP="$(mktemp "${state_dir_prefix}/.minimal-ui.state.tmp.XXXXXX" </dev/null 2>/dev/null || true)"
  if [[ -z "$UI_STATE_TMP" ]]; then
    cleanup_ui_state_temps
    SKIPPED+=("ui:save-state (mktemp failed)")
    return 1
  fi
  if ! chmod -- 600 "$UI_STATE_TMP" </dev/null >/dev/null 2>&1 \
    || ! printf 'reduceMotion=%s\nreduceTransparency=%s\nNSAutomaticWindowAnimationsEnabled=%s\n' \
         "$prev_motion" "$prev_trans" "$prev_anim" > "$UI_STATE_TMP"; then
    cleanup_ui_state_temps
    SKIPPED+=("ui:save-state (failed to write ${MINIMAL_UI_STATE_FILE})")
    return 1
  fi
  if [[ "$had_restored_marker" -eq 1 ]]; then
    if ! rm -f -- "$MINIMAL_UI_STATE_FILE" </dev/null >/dev/null 2>&1; then
      cleanup_ui_state_temps
      SKIPPED+=("ui:save-state (failed to replace restored marker ${MINIMAL_UI_STATE_FILE})")
      return 1
    fi
  fi
  if ! ln -- "$UI_STATE_TMP" "$MINIMAL_UI_STATE_FILE" </dev/null >/dev/null 2>&1; then
    cleanup_ui_state_temps
    SKIPPED+=("ui:save-state (could not atomically publish ${MINIMAL_UI_STATE_FILE}; concurrent update or write error)")
    return 1
  fi
  # Remove staging temp only; keep UI_STATE_LOCK_DIR held until defaults writes finish.
  rm -f -- "$UI_STATE_TMP" </dev/null >/dev/null 2>&1 || true
  UI_STATE_TMP=""
  return 0
}

restore_user_default_bool() {
  local label="$1"
  local domain="$2"
  local key="$3"
  local val="$4"
  if [[ "$val" == "__UNSET__" ]]; then
    local del_out=""
    local del_rc=0
    del_out="$(defaults delete "$domain" "$key" </dev/null 2>&1)" || del_rc=$?
    if [[ "$del_rc" -eq 0 ]]; then
      APPLIED+=("$label")
      return 0
    fi
    if is_defaults_absence_error "$del_out"; then
      APPLIED+=("$label")
      return 0
    fi
    local read_out=""
    local read_rc=0
    read_out="$(defaults read "$domain" "$key" </dev/null 2>&1)" || read_rc=$?
    if [[ "$read_rc" -ne 0 ]] && is_defaults_absence_error "$read_out"; then
      APPLIED+=("$label")
      return 0
    fi
    SKIPPED+=("$label (defaults delete failed)")
    return 1
  fi
  if defaults write "$domain" "$key" -bool "$val" </dev/null >/dev/null 2>&1; then
    APPLIED+=("$label")
    return 0
  fi
  SKIPPED+=("$label (defaults write failed)")
  return 1
}

restore_minimal_ui_from_state() {
  if [[ -z "$STATE_DIR" || -z "$MINIMAL_UI_STATE_FILE" || -z "$UI_STATE_LOCK_PATH" ]]; then
    return 0
  fi
  if [[ -L "$STATE_DIR" || ( -e "$STATE_DIR" && ! -d "$STATE_DIR" ) ]]; then
    SKIPPED+=("ui:restore-state (${STATE_DIR} is a symlink or non-directory)")
    return 0
  fi
  if [[ ! -d "$STATE_DIR" ]]; then
    return 0
  fi
  if ! acquire_ui_state_lock; then
    if [[ -e "$UI_STATE_LOCK_PATH" || -L "$UI_STATE_LOCK_PATH" ]]; then
      SKIPPED+=("ui:restore-state (concurrent ui state update in progress)")
    elif [[ -e "$MINIMAL_UI_STATE_FILE" || -L "$MINIMAL_UI_STATE_FILE" ]]; then
      SKIPPED+=("ui:restore-state (could not lock ${STATE_DIR})")
    fi
    return 0
  fi

  if [[ -L "$MINIMAL_UI_STATE_FILE" || ( -e "$MINIMAL_UI_STATE_FILE" && ! -f "$MINIMAL_UI_STATE_FILE" ) ]]; then
    cleanup_ui_state_temps
    SKIPPED+=("ui:restore-state (${MINIMAL_UI_STATE_FILE} is a symlink or non-regular file)")
    return 0
  fi
  if [[ ! -f "$MINIMAL_UI_STATE_FILE" ]]; then
    cleanup_ui_state_temps
    return 0
  fi
  if ! parse_minimal_ui_state_file "$MINIMAL_UI_STATE_FILE"; then
    cleanup_ui_state_temps
    if [[ "$PARSED_UI_STATE_STATUS" == "unreadable" ]]; then
      SKIPPED+=("ui:restore-state (state file unreadable)")
    else
      SKIPPED+=("ui:restore-state (invalid state file ${MINIMAL_UI_STATE_FILE})")
    fi
    return 0
  fi
  if [[ "$PARSED_UI_STATE_STATUS" == "restored" ]]; then
    cleanup_ui_state_temps
    return 0
  fi
  if ! command -v defaults >/dev/null 2>&1; then
    cleanup_ui_state_temps
    SKIPPED+=("ui:restore-state (defaults command not available)")
    return 0
  fi

  local restore_ok=1
  restore_user_default_bool "ui:restore-motion" com.apple.universalaccess reduceMotion "$PARSED_UI_MOTION" || restore_ok=0
  restore_user_default_bool "ui:restore-transparency" com.apple.universalaccess reduceTransparency "$PARSED_UI_TRANS" || restore_ok=0
  restore_user_default_bool "ui:restore-window-anim" NSGlobalDomain NSAutomaticWindowAnimationsEnabled "$PARSED_UI_ANIM" || restore_ok=0

  if [[ "$restore_ok" -eq 1 ]]; then
    clear_minimal_ui_state_file
  fi
  cleanup_ui_state_temps
}

run_user_default "ui:dock-no-delay" defaults write com.apple.dock autohide-time-modifier -float 0
if [[ "$MINIMAL_UI" -eq 1 ]]; then
  if ! command -v defaults >/dev/null 2>&1; then
    SKIPPED+=("ui:reduce-motion (defaults command not available)")
    SKIPPED+=("ui:reduce-transparency (defaults command not available)")
    SKIPPED+=("ui:disable-window-anim (defaults command not available)")
  elif save_minimal_ui_state_if_needed; then
    run_user_default "ui:reduce-motion" defaults write com.apple.universalaccess reduceMotion -bool true
    run_user_default "ui:reduce-transparency" defaults write com.apple.universalaccess reduceTransparency -bool true
    run_user_default "ui:disable-window-anim" defaults write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool false
    cleanup_ui_state_temps
  else
    SKIPPED+=("ui:minimal-ui (skipped because pre-change state could not be saved)")
  fi
elif [[ "$RESTORE_UI" -eq 1 ]]; then
  if ! command -v defaults >/dev/null 2>&1; then
    SKIPPED+=("ui:restore-motion (defaults command not available)")
    SKIPPED+=("ui:restore-transparency (defaults command not available)")
    SKIPPED+=("ui:restore-window-anim (defaults command not available)")
  elif ensure_ui_state_dir "ui:restore-ui"; then
    if acquire_ui_state_lock; then
      restore_ui_ok=1
      restore_user_default_bool "ui:restore-motion" com.apple.universalaccess reduceMotion "false" || restore_ui_ok=0
      restore_user_default_bool "ui:restore-transparency" com.apple.universalaccess reduceTransparency "false" || restore_ui_ok=0
      restore_user_default_bool "ui:restore-window-anim" NSGlobalDomain NSAutomaticWindowAnimationsEnabled "true" || restore_ui_ok=0
      if [[ "$restore_ui_ok" -eq 1 ]]; then
        clear_minimal_ui_state_file
      fi
      cleanup_ui_state_temps
    elif [[ -e "$UI_STATE_LOCK_PATH" || -L "$UI_STATE_LOCK_PATH" ]]; then
      SKIPPED+=("ui:restore-ui (concurrent ui state update in progress)")
    else
      SKIPPED+=("ui:restore-ui (could not lock ${STATE_DIR})")
    fi
  fi
else
  restore_minimal_ui_from_state
fi

# 4. Disable idle screensaver and system/display sleep.
run_user_default "screensaver:off" defaults -currentHost write com.apple.screensaver idleTime -int 0

if command -v pmset >/dev/null 2>&1; then
  run_privileged "pmset:no-sleep" pmset -a sleep 0 displaysleep 0 disksleep 0
else
  SKIPPED+=("pmset:no-sleep (pmset not available)")
fi

# 5. Lossless iOS Simulator daemon throttling (zero-feature-loss ANE ML & telemetry only).
SIM_ZERO_LOSS_DAEMONS=(
  "com.apple.mediaanalysisd"
  "com.apple.mediaanalysisd.service"
  "com.apple.photoanalysisd"
  "com.apple.triald"
  "com.apple.geoanalyticsd"
  "com.apple.feedbackd"
  "com.apple.parsecd"
  "com.apple.parsec-fbf"
  "com.apple.suggestd"
  "com.apple.siriinferenced"
  "com.apple.siriknowledged"
  "com.apple.siriactionsd"
  "com.apple.sirittsd"
  "com.apple.corespeechd"
  "com.apple.modelcatalogd"
  "com.apple.intelligenceplatformd"
  "com.apple.intelligencecontextd"
  "com.apple.intelligenceflowd"
  "com.apple.intelligencetasksd"
  "com.apple.financed"
  "com.apple.fitnessintelligenced"
  "com.apple.spotlightknowledged"
  "com.apple.spotlightknowledged.updater"
)

SIMCTL_MODE=""
SIMCTL_BIN=""
resolve_simctl_cmd() {
  SIMCTL_MODE=""
  SIMCTL_BIN=""
  local override="${SIMBOX_SIMCTL_BIN:-}"
  if [[ "$override" == "xcrun" ]]; then
    if command -v xcrun >/dev/null 2>&1; then
      SIMCTL_MODE="xcrun"
      SIMCTL_BIN="xcrun"
      return 0
    fi
    return 1
  fi
  if [[ -n "$override" ]]; then
    if [[ "$override" == */* && -f "$override" && -x "$override" ]]; then
      SIMCTL_MODE="direct"
      SIMCTL_BIN="$override"
      return 0
    fi
  fi
  if [[ "${SIMBOX_DISABLE_DIRECT_SIMCTL:-0}" != "1" ]]; then
    local direct_bin="/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/Resources/bin/simctl"
    if [[ -f "$direct_bin" && -x "$direct_bin" ]]; then
      SIMCTL_MODE="direct"
      SIMCTL_BIN="$direct_bin"
      return 0
    fi
    local xdp=""
    if command -v xcode-select >/dev/null 2>&1; then
      xdp="$(xcode-select -p </dev/null 2>/dev/null || true)"
    fi
    if [[ -n "$xdp" && -f "${xdp}/usr/bin/simctl" && -x "${xdp}/usr/bin/simctl" ]]; then
      SIMCTL_MODE="direct"
      SIMCTL_BIN="${xdp}/usr/bin/simctl"
      return 0
    fi
  fi
  if command -v xcrun >/dev/null 2>&1; then
    SIMCTL_MODE="xcrun"
    SIMCTL_BIN="xcrun"
    return 0
  fi
  return 1
}

run_simctl_with_timeout() {
  local secs="$1"
  shift
  if [[ "$SIMCTL_MODE" == "direct" ]]; then
    run_with_timeout "$secs" "$SIMCTL_BIN" "$@"
  else
    run_with_timeout "$secs" xcrun simctl "$@"
  fi
}

run_simctl_capture_with_timeout() {
  local secs="$1"
  shift
  if [[ "$SIMCTL_MODE" == "direct" ]]; then
    run_with_timeout_capture "$secs" "$SIMCTL_BIN" "$@"
  else
    run_with_timeout_capture "$secs" xcrun simctl "$@"
  fi
}

if [[ "$SIM_TUNE" -eq 1 ]]; then
  if resolve_simctl_cmd; then
    TARGET_SIM_UDIDS=()
    sim_list_timed_out=0
    if [[ -n "$SIM_UDID" ]]; then
      TARGET_SIM_UDIDS+=("$SIM_UDID")
    else
      booted_rc=0
      run_simctl_capture_with_timeout "$SIMCTL_TIMEOUT_SECS" list devices booted || booted_rc=$?
      booted_raw="$TIMEOUT_CAPTURED_OUT"
      if [[ "$booted_rc" -eq 124 ]]; then
        sim_list_timed_out=1
        SKIPPED+=("sim:daemons (simctl list devices booted timed out)")
      elif [[ "$booted_rc" -eq 0 && -n "$booted_raw" ]]; then
        in_ios_section=0
        while IFS= read -r sim_line; do
          trimmed_sim="$(printf '%s\n' "$sim_line" | LC_ALL=C sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
          case "$trimmed_sim" in
            "-- iOS "*" --")
              in_ios_section=1
              continue
              ;;
            "-- "*" --"|"=="*"==")
              in_ios_section=0
              continue
              ;;
          esac
          if [[ "$in_ios_section" -eq 1 ]]; then
            discovered_udid="$(printf '%s\n' "$sim_line" | LC_ALL=C sed -n 's/.*(\([0-9A-Fa-f]\{8\}-[0-9A-Fa-f]\{4\}-[0-9A-Fa-f]\{4\}-[0-9A-Fa-f]\{4\}-[0-9A-Fa-f]\{12\}\))[[:space:]]*(Booted)[[:space:]]*$/\1/p')"
            if [[ -n "$discovered_udid" ]]; then
              TARGET_SIM_UDIDS+=("$discovered_udid")
            fi
          fi
        done <<< "$booted_raw"
      fi
    fi

    if [[ "$sim_list_timed_out" -eq 1 ]]; then
      :
    elif [[ "${#TARGET_SIM_UDIDS[@]}" -eq 0 ]]; then
      SKIPPED+=("sim:daemons (no booted iOS Simulator; pass --sim-udid <UDID>)")
    else
      for target_udid in "${TARGET_SIM_UDIDS[@]}"; do
        for svc in "${SIM_ZERO_LOSS_DAEMONS[@]}"; do
          sim_rc=0
          run_simctl_with_timeout "$SIMCTL_TIMEOUT_SECS" spawn "$target_udid" launchctl disable "user/foreground/$svc" </dev/null >/dev/null 2>&1 || sim_rc=$?
          if [[ "$sim_rc" -eq 0 ]]; then
            run_simctl_with_timeout "$SIMCTL_TIMEOUT_SECS" spawn "$target_udid" launchctl remove "$svc" </dev/null >/dev/null 2>&1 || true
            APPLIED+=("sim:${target_udid}:${svc}")
          elif [[ "$sim_rc" -eq 124 ]]; then
            SKIPPED+=("sim:${target_udid}:${svc} (timed out)")
          else
            SKIPPED+=("sim:${target_udid}:${svc} (simctl launchctl disable failed)")
          fi
        done
      done
    fi
  else
    SKIPPED+=("sim:daemons (simctl/xcrun not available)")
  fi
else
  SKIPPED+=("sim:daemons (disabled via --no-sim-tune)")
fi

# 6. Lossless macOS background daemon throttling.
# Note: use `user/<uid>/<svc>` first because `gui/<uid>/<svc>` returns exit 125 on
# headless macOS SSH sessions with no logged-in Aqua console session; both share the
# persistent per-user disabled overrides plist (/var/db/com.apple.xpc.launchd/disabled.<uid>.plist).
MACOS_USER_DAEMONS=(
  "com.apple.photoanalysisd"
  "com.apple.mediaanalysisd"
  "com.apple.triald"
  "com.apple.spotlightknowledged"
  "com.apple.spotlightknowledged.importer"
  "com.apple.spotlightknowledged.updater"
  "com.apple.visualintelligenced"
  "com.apple.tipsd"
  "com.apple.ap.adprivacyd"
  "com.apple.corespeechd"
  "com.apple.ModelCatalogAgent"
  "com.apple.intelligenceplatformd"
  "com.apple.intelligencecontextd"
  "com.apple.intelligenceflowd"
  "com.apple.intelligencetasksd"
  "com.apple.financed"
  "com.apple.siriinferenced"
  "com.apple.siriknowledged"
  "com.apple.siriactionsd"
  "com.apple.suggestd"
  "com.apple.parsecd"
  "com.apple.feedbackd"
)

MACOS_SYSTEM_DAEMONS=(
  "com.apple.SubmitDiagInfo"
  "com.apple.corespeechd_system"
  "com.apple.modelcatalogd"
  "com.apple.triald.system"
)

STILL_RUNNING_SYS_DAEMONS=()

disable_macos_user_daemon() {
  local svc="$1"
  if launchctl disable "user/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1; then
    launchctl kill SIGTERM "user/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1 || true
    launchctl kill SIGTERM "gui/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1 || true
    APPLIED+=("macos:disable:${svc}")
    return 0
  fi
  if launchctl disable "gui/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1; then
    launchctl kill SIGTERM "gui/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1 || true
    APPLIED+=("macos:disable:${svc}")
    return 0
  fi
  SKIPPED+=("macos:disable:${svc} (launchctl disable failed)")
  return 0
}

check_still_running_sys_daemon() {
  local proc_name="$1"
  local label="$2"
  if command -v pgrep >/dev/null 2>&1 && pgrep -x "$proc_name" </dev/null >/dev/null 2>&1; then
    STILL_RUNNING_SYS_DAEMONS+=("$label")
  fi
}

if command -v launchctl >/dev/null 2>&1; then
  for svc in "${MACOS_USER_DAEMONS[@]}"; do
    disable_macos_user_daemon "$svc"
  done
  for sys_svc in "${MACOS_SYSTEM_DAEMONS[@]}"; do
    run_privileged "macos:disable:${sys_svc}" launchctl disable "system/${sys_svc}"
    if [[ "$LAST_PRIVILEGED_APPLIED" -eq 1 ]]; then
      case "$sys_svc" in
        com.apple.corespeechd_system)
          check_still_running_sys_daemon "corespeechd" "$sys_svc"
          ;;
        com.apple.modelcatalogd)
          check_still_running_sys_daemon "modelcatalogd" "$sys_svc"
          ;;
        com.apple.triald.system)
          check_still_running_sys_daemon "triald" "$sys_svc"
          ;;
      esac
    fi
  done

  # Conditional headless audiomxd tuning: ONLY disable when LC_ALL=C system_profiler
  # positively confirms zero attached audio devices (Audio: + Devices: headers ONLY).
  if command -v system_profiler >/dev/null 2>&1; then
    audio_rc=0
    run_with_timeout_capture "$SIMCTL_TIMEOUT_SECS" env LC_ALL=C system_profiler SPAudioDataType || audio_rc=$?
    audio_out="$TIMEOUT_CAPTURED_OUT"
    if [[ "$audio_rc" -eq 0 ]] && is_confirmed_headless_audio "$audio_out"; then
      run_privileged "macos:disable:com.apple.audiomxd" launchctl disable system/com.apple.audiomxd
      if [[ "$LAST_PRIVILEGED_APPLIED" -eq 1 ]]; then
        check_still_running_sys_daemon "audiomxd" "com.apple.audiomxd"
      fi
    fi
  fi
else
  SKIPPED+=("macos:daemons (launchctl not available)")
fi

# 7. Xcode 8 GiB RAM build concurrency tuning (clamp hw.ncpu into [1..4]).
ncpu_raw="$(sysctl -n hw.ncpu </dev/null 2>/dev/null || echo 4)"
ncpu_clean="$(printf '%s' "$ncpu_raw" | tr -d '[:space:]')"
case "$ncpu_clean" in
  ''|*[!0-9]*)
    max_jobs=4
    ;;
  *)
    ncpu_dec=$((10#$ncpu_clean))
    if [[ "$ncpu_dec" -lt 1 ]]; then
      max_jobs=1
    elif [[ "$ncpu_dec" -gt 4 ]]; then
      max_jobs=4
    else
      max_jobs="$ncpu_dec"
    fi
    ;;
esac
run_user_default "xcode:max-compile-tasks" defaults write com.apple.dt.Xcode IDEBuildOperationMaxNumberOfConcurrentCompileTasks -int "$max_jobs"

# 8. Safe OpenSSH multiplexing tuning (validated with sshd -t; never restarts sshd).
is_simbox_managed_sshd_dropin() {
  local conf_path="$1"
  local content=""
  if ! content="$(exec_privileged cat -- "$conf_path" 2>/dev/null)"; then
    return 1
  fi
  local line_num=0
  local line=""
  local trimmed=""
  while IFS= read -r line || [[ -n "$line" ]]; do
    line_num=$((line_num + 1))
    line="${line%$'\r'}"
    if [[ "$line_num" -eq 1 ]]; then
      case "$line" in
        "# Managed by simbox"*) ;;
        *) return 1 ;;
      esac
      continue
    fi
    trimmed="$(printf '%s\n' "$line" | LC_ALL=C sed 's/^[[:space:]]*//')"
    if [[ -z "$trimmed" ]]; then
      continue
    fi
    case "$trimmed" in
      \#*) continue ;;
    esac
    if ! printf '%s\n' "$trimmed" | LC_ALL=C grep -Eiq '^(MaxSessions|MaxStartups|UseDNS)([[:space:]]+|=)[[:graph:]]+([[:space:]]*(#.*)?)?$'; then
      return 1
    fi
  done <<EOF
$content
EOF
  if [[ "$line_num" -eq 0 ]]; then
    return 1
  fi
  return 0
}

tune_sshd_multiplexing() {
  local etc_dir="${SIMBOX_SSHD_ETC_DIR:-/etc/ssh}"
  local sshd_conf="${etc_dir}/sshd_config"
  local sshd_conf_d="${etc_dir}/sshd_config.d"
  local target_conf="${sshd_conf_d}/99-simbox.conf"

  if ! has_privilege; then
    SKIPPED+=("sshd:multiplexing (requires root/passwordless sudo)")
    return 0
  fi

  local sshd_bin=""
  if command -v sshd >/dev/null 2>&1; then
    sshd_bin="$(command -v sshd)"
  elif exec_privileged test -x /usr/sbin/sshd >/dev/null 2>&1; then
    sshd_bin="/usr/sbin/sshd"
  fi
  if [[ -z "$sshd_bin" ]]; then
    SKIPPED+=("sshd:multiplexing (sshd binary not available)")
    return 0
  fi

  if exec_privileged test -L "$sshd_conf_d" >/dev/null 2>&1 \
    || ! exec_privileged test -d "$sshd_conf_d" >/dev/null 2>&1; then
    SKIPPED+=("sshd:multiplexing (${sshd_conf_d} directory not found)")
    return 0
  fi

  local stage_tmp=""
  local backup_tmp=""
  local had_backup=0
  local lock_dir="${sshd_conf_d}/.99-simbox.lock.d"
  SSHD_STAGE_TMP=""
  SSHD_BACKUP_TMP=""
  SSHD_PRESERVE_BACKUP=0
  SSHD_VALIDATION_PENDING=0
  SSHD_HAD_BACKUP=0
  SSHD_TARGET_CONF=""
  SSHD_LOCK_DIR=""

  if ! acquire_sshd_lock "$lock_dir"; then
    if exec_privileged test -e "$lock_dir" >/dev/null 2>&1 \
      || exec_privileged test -L "$lock_dir" >/dev/null 2>&1; then
      SKIPPED+=("sshd:multiplexing (another simbox sshd update is in progress)")
    else
      SKIPPED+=("sshd:multiplexing (could not lock ${sshd_conf_d})")
    fi
    return 0
  fi

  if exec_privileged test -L "$sshd_conf" >/dev/null 2>&1 \
    || ! exec_privileged test -f "$sshd_conf" >/dev/null 2>&1 \
    || ! exec_privileged grep -Eiq -e '^[[:space:]]*include[[:space:]]+[^#]*sshd_config\.d/(\*|\*\.conf)([[:space:]]|$|")' -- "$sshd_conf" >/dev/null 2>&1; then
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (sshd_config does not include sshd_config.d)")
    return 0
  fi
  if exec_privileged test -L "$target_conf" >/dev/null 2>&1 \
    || { exec_privileged test -e "$target_conf" >/dev/null 2>&1 && ! exec_privileged test -f "$target_conf" >/dev/null 2>&1; }; then
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (${target_conf} is a symlink or non-regular file)")
    return 0
  fi

  if ! exec_privileged test -L "$target_conf" >/dev/null 2>&1 \
    && exec_privileged test -f "$target_conf" >/dev/null 2>&1; then
    if ! is_simbox_managed_sshd_dropin "$target_conf"; then
      cleanup_sshd_temps
      SKIPPED+=("sshd:multiplexing (existing drop-in has custom administrator settings; left untouched)")
      return 0
    fi
    backup_tmp="$(exec_privileged mktemp "${sshd_conf_d}/.99-simbox.tmp.XXXXXX" 2>/dev/null || true)"
    if [[ -z "$backup_tmp" ]]; then
      cleanup_sshd_temps
      SKIPPED+=("sshd:multiplexing (backup mktemp failed)")
      return 0
    fi
    SSHD_BACKUP_TMP="$backup_tmp"
    if ! exec_privileged cp -p -- "$target_conf" "$backup_tmp" >/dev/null 2>&1; then
      cleanup_sshd_temps
      SKIPPED+=("sshd:multiplexing (backup failed)")
      return 0
    fi
    had_backup=1
  fi

  stage_tmp="$(exec_privileged mktemp "${sshd_conf_d}/.99-simbox.tmp.XXXXXX" 2>/dev/null || true)"
  if [[ -z "$stage_tmp" ]]; then
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (stage mktemp failed)")
    return 0
  fi
  SSHD_STAGE_TMP="$stage_tmp"

  if ! write_privileged tee -- "$stage_tmp" >/dev/null 2>&1 <<'EOF'
# Managed by simbox (safe OpenSSH multiplexing defaults)
MaxSessions 32
MaxStartups 32:30:64
EOF
  then
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (stage write failed)")
    return 0
  fi

  if ! exec_privileged chmod -- 644 "$stage_tmp" >/dev/null 2>&1; then
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (install failed)")
    return 0
  fi

  SSHD_TARGET_CONF="$target_conf"
  SSHD_HAD_BACKUP="$had_backup"
  SSHD_PRESERVE_BACKUP=1
  SSHD_VALIDATION_PENDING=1
  if ! exec_privileged mv -f -- "$stage_tmp" "$target_conf" >/dev/null 2>&1; then
    SSHD_VALIDATION_PENDING=0
    SSHD_PRESERVE_BACKUP=0
    SSHD_HAD_BACKUP=0
    SSHD_TARGET_CONF=""
    cleanup_sshd_temps
    SKIPPED+=("sshd:multiplexing (install failed)")
    return 0
  fi
  SSHD_STAGE_TMP=""

  if exec_privileged "$sshd_bin" -t -f "$sshd_conf" >/dev/null 2>&1; then
    SSHD_VALIDATION_PENDING=0
    SSHD_PRESERVE_BACKUP=0
    SSHD_HAD_BACKUP=0
    SSHD_TARGET_CONF=""

    local target_user=""
    target_user="$(id -un </dev/null 2>/dev/null || printf '%s' "${USER:-simbox}")"
    case "$target_user" in
      ''|*[!A-Za-z0-9._-]*)
        target_user="simbox"
        ;;
    esac
    local eff_out=""
    local eff_rc=0
    local eff_max=""
    eff_out="$(exec_privileged "$sshd_bin" -T -f "$sshd_conf" -C "user=${target_user},host=localhost,addr=127.0.0.1" 2>/dev/null)" || eff_rc=$?
    if [[ "$eff_rc" -eq 0 && -n "$eff_out" ]]; then
      eff_max="$(printf '%s\n' "$eff_out" | tr -d '\r' | LC_ALL=C grep -Eim 1 '^[[:space:]]*maxsessions[[:space:]]+[0-9]+[[:space:]]*$' | LC_ALL=C awk '{print $2}' || true)"
    fi

    cleanup_sshd_temps

    case "$eff_max" in
      ''|*[!0-9]*)
        SKIPPED+=("sshd:multiplexing (installed and syntax-valid, but effective MaxSessions could not be verified)")
        ;;
      *)
        local eff_max_dec=$((10#$eff_max))
        if [[ "$eff_max_dec" -lt 32 ]]; then
          SKIPPED+=("sshd:multiplexing (overridden by sshd_config: effective MaxSessions=${eff_max_dec})")
        else
          APPLIED+=("sshd:multiplexing")
        fi
        ;;
    esac
  else
    local saved_backup="${SSHD_BACKUP_TMP:-}"
    local saved_target="${SSHD_TARGET_CONF:-}"
    local saved_had_backup="${SSHD_HAD_BACKUP:-0}"
    if rollback_sshd_dropin; then
      SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rolled back)")
    elif [[ "$saved_had_backup" -eq 1 && -n "$saved_backup" ]]; then
      SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rollback failed; backup preserved at ${saved_backup})")
    else
      SKIPPED+=("sshd:multiplexing (sshd -t validation failed; rollback failed; could not remove ${saved_target})")
    fi
    cleanup_sshd_temps
  fi
}

tune_sshd_multiplexing

echo "=== simbox macOS debloat summary ==="
echo "Applied (${#APPLIED[@]}):"
if [[ "${#APPLIED[@]}" -gt 0 ]]; then
  for item in "${APPLIED[@]}"; do
    echo "  + $item"
  done
fi
echo "Skipped/Warnings (${#SKIPPED[@]}):"
if [[ "${#SKIPPED[@]}" -gt 0 ]]; then
  for item in "${SKIPPED[@]}"; do
    echo "  - $item"
  done
fi
if [[ "${#STILL_RUNNING_SYS_DAEMONS[@]}" -gt 0 ]]; then
  echo "Reboot note: still-running disabled system daemon(s) under SIP (reboot VM once to reclaim CPU):"
  for item in "${STILL_RUNNING_SYS_DAEMONS[@]}"; do
    echo "  ! $item"
  done
fi

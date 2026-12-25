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
SSHD_VALIDATION_PENDING=0
SSHD_TARGET_CONF=""
SSHD_LOCK_DIR=""
UI_STATE_LOCK_DIR=""
UI_STATE_TMP=""
TIMEOUT_WORK_DIR=""
TIMEOUT_SEQ=0
TIMEOUT_CAPTURED_OUT=""
TIMEOUT_CMD_PID=""
TIMEOUT_WD_PID=""
PENDING_SIGNAL=0
_SBX_TREE=""

# Usage: bounded_int RAW FALLBACK BELOW_ONE MAX
bounded_int() {
  case "$1" in
    ''|*[!0-9]*|??????????*) echo "$2" ;;
    *)
      local value=$((10#$1))
      if [[ "$value" -lt 1 ]]; then
        echo "$3"
      elif [[ "$value" -gt "$4" ]]; then
        echo "$4"
      else
        echo "$value"
      fi
      ;;
  esac
}

SIMCTL_TIMEOUT_SECS="$(bounded_int "${SIMBOX_SIMCTL_TIMEOUT_SECS:-15}" 15 15 3600)"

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

# Like exec_privileged, but leaves stdin open for the command.
write_privileged() {
  if [[ "$CURRENT_UID" -eq 0 ]]; then
    "$@"
  else
    sudo -n "$@"
  fi
}

exec_privileged() {
  write_privileged "$@" </dev/null
}

rollback_sshd_dropin() {
  local rc=0
  if [[ -n "$SSHD_BACKUP_TMP" ]]; then
    if ! exec_privileged test -e "$SSHD_BACKUP_TMP" >/dev/null 2>&1 \
      || ! exec_privileged mv -f -- "$SSHD_BACKUP_TMP" "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
      echo "warning: sshd rollback failed; backup preserved at: ${SSHD_BACKUP_TMP}" >&2
      rc=1
    fi
    # Restored, or kept for the administrator: cleanup must not delete it.
    SSHD_BACKUP_TMP=""
  elif ! exec_privileged rm -f -- "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
    echo "warning: sshd rollback failed; could not remove unvalidated config at: ${SSHD_TARGET_CONF}" >&2
    rc=1
  fi
  SSHD_VALIDATION_PENDING=0
  return "$rc"
}

cleanup_ui_state_temps() {
  if [[ -n "$UI_STATE_TMP" ]]; then
    rm -f -- "$UI_STATE_TMP" </dev/null >/dev/null 2>&1 || true
    UI_STATE_TMP=""
  fi
  if [[ -n "$UI_STATE_LOCK_DIR" ]]; then
    if ! rmdir -- "$UI_STATE_LOCK_DIR" </dev/null >/dev/null 2>&1; then
      echo "warning: failed to remove ui state lock directory: ${UI_STATE_LOCK_DIR}" >&2
    fi
    UI_STATE_LOCK_DIR=""
  fi
}

cleanup_sshd_temps() {
  if [[ "$SSHD_VALIDATION_PENDING" -eq 1 ]]; then
    rollback_sshd_dropin || true
  fi
  if [[ -n "$SSHD_STAGE_TMP" ]]; then
    exec_privileged rm -f -- "$SSHD_STAGE_TMP" >/dev/null 2>&1 || true
    SSHD_STAGE_TMP=""
  fi
  if [[ -n "$SSHD_BACKUP_TMP" ]]; then
    exec_privileged rm -f -- "$SSHD_BACKUP_TMP" >/dev/null 2>&1 || true
    SSHD_BACKUP_TMP=""
  fi
  if [[ -n "$SSHD_LOCK_DIR" ]]; then
    if ! exec_privileged rmdir -- "$SSHD_LOCK_DIR" >/dev/null 2>&1; then
      echo "warning: failed to remove sshd lock directory: ${SSHD_LOCK_DIR}" >&2
    fi
    SSHD_LOCK_DIR=""
  fi
}

# Append a process and its descendants to _SBX_TREE, children first.
_sbx_collect_tree() {
  local _p="$1" _c=""
  if command -v pgrep >/dev/null 2>&1; then
    for _c in $(pgrep -P "$_p" </dev/null 2>/dev/null || true); do
      _sbx_collect_tree "$_c"
    done
  fi
  _SBX_TREE="$_SBX_TREE $_p"
}

_sbx_tree_alive() {
  local _p=""
  for _p in $_SBX_TREE; do
    if kill -0 "$_p" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}

# Signal a process, its descendants and everything collected before them.
_sbx_signal_tree() {
  local _root="$1" _sig="$2" _p=""
  _sbx_collect_tree "$_root"
  if ! command -v pgrep >/dev/null 2>&1 && command -v pkill >/dev/null 2>&1; then
    pkill "-$_sig" -P "$_root" </dev/null 2>/dev/null || true
  fi
  for _p in $_SBX_TREE; do
    kill "-$_sig" "$_p" 2>/dev/null || true
  done
}

# Usage: _sbx_stop_tree PID GRACE_COMMAND...
# SIGKILL reaches descendants seen at the start even if their parent has exited since.
_sbx_stop_tree() {
  local _root="$1"
  shift
  _SBX_TREE=""
  _sbx_signal_tree "$_root" TERM
  if _sbx_tree_alive; then
    "$@" || true
  fi
  if _sbx_tree_alive; then
    _sbx_signal_tree "$_root" KILL
  fi
}

cleanup_timeout_temps() {
  if [[ -n "$TIMEOUT_WD_PID" ]]; then
    kill -TERM "$TIMEOUT_WD_PID" 2>/dev/null || true
    wait "$TIMEOUT_WD_PID" 2>/dev/null || true
    TIMEOUT_WD_PID=""
  fi
  if [[ -n "$TIMEOUT_CMD_PID" ]]; then
    if kill -0 "$TIMEOUT_CMD_PID" 2>/dev/null; then
      _sbx_stop_tree "$TIMEOUT_CMD_PID" sleep 1
    fi
    wait "$TIMEOUT_CMD_PID" 2>/dev/null || true
    TIMEOUT_CMD_PID=""
  fi
  if [[ -n "$TIMEOUT_WORK_DIR" ]]; then
    rm -rf -- "$TIMEOUT_WORK_DIR" </dev/null >/dev/null 2>&1 || true
    TIMEOUT_WORK_DIR=""
  fi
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

install_signal_traps() {
  trap cleanup_temps EXIT
  trap 'cleanup_temps; exit 129' HUP
  trap 'cleanup_temps; exit 130' INT
  trap 'cleanup_temps; exit 143' TERM
}

# Hold signals back while a new process, lock or folder is not yet recorded for cleanup.
defer_signals() {
  PENDING_SIGNAL=0
  trap 'PENDING_SIGNAL=129' HUP
  trap 'PENDING_SIGNAL=130' INT
  trap 'PENDING_SIGNAL=143' TERM
}

resume_signals() {
  install_signal_traps
  if [[ "$PENDING_SIGNAL" -ne 0 ]]; then
    cleanup_temps
    exit "$PENDING_SIGNAL"
  fi
}

# Usage: acquire_lockdir OWNER_VARIABLE PATH MKDIR_COMMAND...
acquire_lockdir() {
  local owner="$1"
  local lock_path="$2"
  local rc=0
  shift 2
  defer_signals
  "$@" -- "$lock_path" </dev/null >/dev/null 2>&1 || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf -v "$owner" '%s' "$lock_path"
  fi
  resume_signals
  return "$rc"
}

_ensure_timeout_work_dir() {
  if [[ -d "$TIMEOUT_WORK_DIR" ]]; then
    return 0
  fi
  defer_signals
  TIMEOUT_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/.simbox-to.XXXXXX" </dev/null 2>/dev/null || mktemp -d "/tmp/.simbox-to.XXXXXX" </dev/null 2>/dev/null || true)"
  resume_signals
  if [[ ! -d "$TIMEOUT_WORK_DIR" ]]; then
    TIMEOUT_WORK_DIR=""
    echo "simbox: failed to create guest watchdog workspace" >&2
    return 1
  fi
}

# The watchdog's cancellable one-second sleep. Fails once the watchdog is cancelled.
_sbx_nap() {
  sleep 1 </dev/null >/dev/null 2>&1 &
  _sbx_slp=$!
  if [[ "$_sbx_cancel" -eq 0 ]]; then
    wait "$_sbx_slp" 2>/dev/null || true
  fi
  if [[ "$_sbx_cancel" -ne 0 ]]; then
    kill -KILL "$_sbx_slp" 2>/dev/null || true
    wait "$_sbx_slp" 2>/dev/null || true
  fi
  _sbx_slp=""
  [[ "$_sbx_cancel" -eq 0 ]]
}

_sbx_grace() {
  [[ "$_sbx_cancel" -eq 0 ]] && _sbx_nap && _sbx_tree_alive && _sbx_nap
}

run_with_timeout() {
  local secs="$1"
  shift
  _ensure_timeout_work_dir || return 125
  TIMEOUT_SEQ=$((TIMEOUT_SEQ + 1))
  local flag_file="${TIMEOUT_WORK_DIR}/flag.${TIMEOUT_SEQ}"

  defer_signals
  "$@" &
  local cmd_pid=$!
  TIMEOUT_CMD_PID="$cmd_pid"

  (
    _sbx_slp=""
    _sbx_cancel=0
    trap '_sbx_cancel=1; if [[ -n "$_sbx_slp" ]]; then kill -KILL "$_sbx_slp" 2>/dev/null || true; fi' TERM INT HUP
    elapsed=0
    while [[ "$elapsed" -lt "$secs" ]]; do
      if [[ "$_sbx_cancel" -ne 0 ]] || ! kill -0 "$cmd_pid" 2>/dev/null; then
        exit 0
      fi
      _sbx_nap || exit 0
      elapsed=$((elapsed + 1))
    done
    if [[ "$_sbx_cancel" -eq 0 ]] && kill -0 "$cmd_pid" 2>/dev/null; then
      printf '1\n' > "$flag_file" 2>/dev/null || true
      _sbx_stop_tree "$cmd_pid" _sbx_grace
    fi
  ) </dev/null >/dev/null 2>&1 &
  TIMEOUT_WD_PID=$!
  resume_signals

  local cmd_rc=0
  wait "$cmd_pid" || cmd_rc=$?
  TIMEOUT_CMD_PID=""

  if [[ ! -s "$flag_file" ]]; then
    kill -TERM "$TIMEOUT_WD_PID" 2>/dev/null || true
  fi
  wait "$TIMEOUT_WD_PID" 2>/dev/null || true
  TIMEOUT_WD_PID=""

  if [[ -s "$flag_file" ]]; then
    rm -f -- "$flag_file" </dev/null >/dev/null 2>&1 || true
    return 124
  fi
  return "$cmd_rc"
}

run_with_timeout_capture() {
  TIMEOUT_CAPTURED_OUT=""
  _ensure_timeout_work_dir || return 125
  local out_file="${TIMEOUT_WORK_DIR}/out"
  local rc=0
  run_with_timeout "$@" </dev/null >"$out_file" 2>/dev/null || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    TIMEOUT_CAPTURED_OUT="$(cat -- "$out_file" </dev/null 2>/dev/null || true)"
  fi
  rm -f -- "$out_file" </dev/null >/dev/null 2>&1 || true
  return "$rc"
}

install_signal_traps

# True only for an "Audio:" and a "Devices:" header with nothing listed under them.
is_confirmed_headless_audio() {
  local re_blank='^[[:space:]]*$'
  local re_audio='^[[:space:]]*Audio[[:space:]]*:$'
  local re_devices='^[[:space:]]*Devices[[:space:]]*:$'
  local saw_audio=0
  local saw_devices=0
  local line=""
  while IFS= read -r line; do
    line="${line%$'\r'}"
    if [[ "$line" =~ $re_audio ]]; then
      saw_audio=1
    elif [[ "$line" =~ $re_devices ]]; then
      saw_devices=1
    elif ! [[ "$line" =~ $re_blank ]]; then
      return 1
    fi
  done <<< "$1"
  [[ "$saw_audio" -eq 1 && "$saw_devices" -eq 1 ]]
}

LAST_PRIVILEGED_APPLIED=0

run_privileged() {
  local label="$1"
  shift
  LAST_PRIVILEGED_APPLIED=0
  if ! command -v "$1" >/dev/null 2>&1; then
    SKIPPED+=("$label ($1 not available)")
  elif ! has_privilege; then
    SKIPPED+=("$label (requires root/passwordless sudo)")
  elif exec_privileged "$@" >/dev/null 2>&1; then
    APPLIED+=("$label")
    LAST_PRIVILEGED_APPLIED=1
  elif [[ "$CURRENT_UID" -eq 0 ]]; then
    SKIPPED+=("$label (command failed)")
  else
    SKIPPED+=("$label (sudo command failed)")
  fi
}

run_user_default() {
  local label="$1"
  shift
  if ! command -v defaults >/dev/null 2>&1; then
    SKIPPED+=("$label (defaults command not available)")
  elif defaults "$@" </dev/null >/dev/null 2>&1; then
    APPLIED+=("$label")
  else
    SKIPPED+=("$label (defaults write failed)")
  fi
}

# 1. Disable Spotlight indexing to eliminate background disk I/O spikes.
run_privileged "spotlight:off" mdutil -a -i off

# 2. Disable Siri / Assistant prompts and menu icon.
run_user_default "siri:assistant-off" write com.apple.assistant.support "Assistant Enabled" -bool false
run_user_default "siri:menu-hidden" write com.apple.Siri StatusMenuVisible -bool false
run_user_default "siri:declined" write com.apple.Siri UserHasDeclinedEnable -bool true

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
MINIMAL_UI_STATE_FILE="${STATE_DIR%/}/minimal-ui.state"
UI_STATE_LOCK_PATH="${STATE_DIR%/}/.minimal-ui.lock.d"

is_defaults_absence_error() {
  LC_ALL=C grep -Eiq '(domain/default pair of .*does not exist|domain[[:space:]]+[^[:space:]].*(does not exist|not found))' <<<"$1"
}

read_user_default_bool() {
  local out=""
  if ! out="$(defaults read "$1" "$2" </dev/null 2>&1)"; then
    is_defaults_absence_error "$out" || return 1
    echo "__UNSET__"
    return 0
  fi
  case "$(printf '%s' "$out" | tr -d '[:space:]')" in
    1|true|TRUE|True|yes|YES|Yes) echo "true" ;;
    0|false|FALSE|False|no|NO|No) echo "false" ;;
    *) return 1 ;;
  esac
}

# Sets PARSED_UI_STATE_STATUS to valid, restored, unreadable or invalid. Fails on the last two.
parse_minimal_ui_state_file() {
  PARSED_UI_STATE_STATUS="invalid"
  PARSED_UI_MOTION=""
  PARSED_UI_TRANS=""
  PARSED_UI_ANIM=""

  local state_content=""
  if ! state_content="$(cat -- "$MINIMAL_UI_STATE_FILE" </dev/null 2>/dev/null)"; then
    PARSED_UI_STATE_STATUS="unreadable"
    return 1
  fi

  local line=""
  local val=""
  local non_empty_lines=0
  local saw_restored_marker=0
  while IFS= read -r line; do
    line="${line%$'\r'}"
    if [[ -z "$line" ]]; then
      continue
    fi
    non_empty_lines=$((non_empty_lines + 1))
    # The marker stands alone.
    if [[ "$saw_restored_marker" -eq 1 ]]; then
      return 1
    fi
    if [[ "$line" == "# simbox: restored" && "$non_empty_lines" -eq 1 ]]; then
      saw_restored_marker=1
      continue
    fi
    val="${line#*=}"
    case "$val" in
      true|false|__UNSET__) ;;
      *) return 1 ;;
    esac
    # Every key appears exactly once.
    case "${line%%=*}:${PARSED_UI_MOTION:+M}${PARSED_UI_TRANS:+T}${PARSED_UI_ANIM:+A}" in
      reduceMotion:*M*|reduceTransparency:*T*|NSAutomaticWindowAnimationsEnabled:*A*) return 1 ;;
      reduceMotion:*) PARSED_UI_MOTION="$val" ;;
      reduceTransparency:*) PARSED_UI_TRANS="$val" ;;
      NSAutomaticWindowAnimationsEnabled:*) PARSED_UI_ANIM="$val" ;;
      *) return 1 ;;
    esac
  done <<< "$state_content"

  if [[ "$saw_restored_marker" -eq 1 ]]; then
    PARSED_UI_STATE_STATUS="restored"
  elif [[ -n "$PARSED_UI_MOTION" && -n "$PARSED_UI_TRANS" && -n "$PARSED_UI_ANIM" ]]; then
    PARSED_UI_STATE_STATUS="valid"
  else
    return 1
  fi
}

clear_minimal_ui_state_file() {
  if [[ -L "$STATE_DIR" || -L "$MINIMAL_UI_STATE_FILE" || ! -f "$MINIMAL_UI_STATE_FILE" ]]; then
    return 0
  fi
  if rm -f -- "$MINIMAL_UI_STATE_FILE" </dev/null >/dev/null 2>&1; then
    return 0
  fi
  SKIPPED+=("ui:restore-state (restored prefs, but failed to remove ${MINIMAL_UI_STATE_FILE})")
  if [[ -L "$MINIMAL_UI_STATE_FILE" || ! -f "$MINIMAL_UI_STATE_FILE" || ! -w "$MINIMAL_UI_STATE_FILE" ]] \
    || ! printf '# simbox: restored\n' 2>/dev/null > "$MINIMAL_UI_STATE_FILE"; then
    echo "warning: failed to remove or mark restored state file: ${MINIMAL_UI_STATE_FILE}" >&2
  fi
}

ensure_ui_state_dir() {
  local label="$1"
  if [[ -z "$STATE_DIR" ]]; then
    SKIPPED+=("${label} (HOME and SIMBOX_GUEST_STATE_DIR are unset)")
    return 1
  fi
  if [[ ! -L "$STATE_DIR" && ! -e "$STATE_DIR" ]]; then
    case "/$STATE_DIR/" in
      */../*)
        SKIPPED+=("${label} (refusing to create ${STATE_DIR})")
        return 1
        ;;
    esac
    # Not dirname: $(...) would drop a newline at the end of the parent's name.
    local parent="./"
    if [[ "$STATE_DIR" == */* ]]; then
      parent="${STATE_DIR%/*}/"
    fi
    if ! mkdir -p -- "$parent" </dev/null >/dev/null 2>&1 \
      || { ! ( umask 077 && mkdir -- "$STATE_DIR" ) </dev/null >/dev/null 2>&1 \
        && [[ -L "$STATE_DIR" || ! -d "$STATE_DIR" ]]; }; then
      SKIPPED+=("${label} (failed to create ${STATE_DIR})")
      return 1
    fi
  fi
  if [[ -L "$STATE_DIR" || ! -d "$STATE_DIR" ]]; then
    SKIPPED+=("${label} (${STATE_DIR} is a symlink or non-directory)")
    return 1
  fi
}

lock_ui_state() {
  local label="$1"
  if acquire_lockdir UI_STATE_LOCK_DIR "$UI_STATE_LOCK_PATH" mkdir; then
    return 0
  fi
  if [[ -e "$UI_STATE_LOCK_PATH" || -L "$UI_STATE_LOCK_PATH" ]]; then
    SKIPPED+=("${label} (concurrent ui state update in progress)")
  # Without a snapshot there was nothing to restore, so a read-only folder is not worth a line.
  elif [[ "$label" != "ui:restore-state" || -e "$MINIMAL_UI_STATE_FILE" || -L "$MINIMAL_UI_STATE_FILE" ]]; then
    SKIPPED+=("${label} (could not lock ${STATE_DIR})")
  fi
  return 1
}

skip_ui_state() {
  cleanup_ui_state_temps
  SKIPPED+=("$1")
}

ui_state_file_is_unsafe() {
  [[ -L "$MINIMAL_UI_STATE_FILE" || ( -e "$MINIMAL_UI_STATE_FILE" && ! -f "$MINIMAL_UI_STATE_FILE" ) ]]
}

# On success UI_STATE_LOCK_DIR stays held until the caller has written the new preferences.
save_minimal_ui_state_if_needed() {
  local label="ui:save-state"
  if ! ensure_ui_state_dir "$label" || ! lock_ui_state "$label"; then
    return 1
  fi

  if ui_state_file_is_unsafe; then
    skip_ui_state "$label (${MINIMAL_UI_STATE_FILE} is a symlink or non-regular file)"
    return 1
  fi
  local had_restored_marker=0
  if [[ -f "$MINIMAL_UI_STATE_FILE" ]]; then
    if ! parse_minimal_ui_state_file; then
      skip_ui_state "$label (existing snapshot is invalid or unusable)"
      return 1
    fi
    if [[ "$PARSED_UI_STATE_STATUS" == "valid" ]]; then
      return 0
    fi
    had_restored_marker=1
  fi

  local pref=""
  local value=""
  local snapshot=""
  for pref in "com.apple.universalaccess reduceMotion" "com.apple.universalaccess reduceTransparency" \
    "NSGlobalDomain NSAutomaticWindowAnimationsEnabled"; do
    if ! value="$(read_user_default_bool "${pref% *}" "${pref#* }")"; then
      skip_ui_state "$label (failed to read ${pref#* } preference)"
      return 1
    fi
    snapshot="${snapshot}${pref#* }=${value}"$'\n'
  done

  UI_STATE_TMP="$(mktemp "${STATE_DIR%/}/.minimal-ui.state.tmp.XXXXXX" </dev/null 2>/dev/null || true)"
  if [[ -z "$UI_STATE_TMP" ]]; then
    skip_ui_state "$label (mktemp failed)"
    return 1
  fi
  if ! chmod -- 600 "$UI_STATE_TMP" </dev/null >/dev/null 2>&1 \
    || ! printf '%s' "$snapshot" > "$UI_STATE_TMP"; then
    skip_ui_state "$label (failed to write ${MINIMAL_UI_STATE_FILE})"
    return 1
  fi
  if [[ "$had_restored_marker" -eq 1 ]] \
    && ! rm -f -- "$MINIMAL_UI_STATE_FILE" </dev/null >/dev/null 2>&1; then
    skip_ui_state "$label (failed to replace restored marker ${MINIMAL_UI_STATE_FILE})"
    return 1
  fi
  if ! ln -- "$UI_STATE_TMP" "$MINIMAL_UI_STATE_FILE" </dev/null >/dev/null 2>&1; then
    skip_ui_state "$label (could not atomically publish ${MINIMAL_UI_STATE_FILE}; concurrent update or write error)"
    return 1
  fi
  rm -f -- "$UI_STATE_TMP" </dev/null >/dev/null 2>&1 || true
  UI_STATE_TMP=""
}

restore_user_default_bool() {
  local label="$1"
  local domain="$2"
  local key="$3"
  local val="$4"
  local out=""
  if [[ "$val" != "__UNSET__" ]]; then
    if ! defaults write "$domain" "$key" -bool "$val" </dev/null >/dev/null 2>&1; then
      SKIPPED+=("$label (defaults write failed)")
      return 1
    fi
  # A preference that is already gone counts as deleted.
  elif ! out="$(defaults delete "$domain" "$key" </dev/null 2>&1)" \
    && ! is_defaults_absence_error "$out" \
    && { out="$(defaults read "$domain" "$key" </dev/null 2>&1)" || ! is_defaults_absence_error "$out"; }; then
    SKIPPED+=("$label (defaults delete failed)")
    return 1
  fi
  APPLIED+=("$label")
}

# Usage: restore_ui_prefs MOTION TRANSPARENCY WINDOW_ANIMATIONS (UI_STATE_LOCK_DIR is held)
restore_ui_prefs() {
  local restore_ok=1
  restore_user_default_bool "ui:restore-motion" com.apple.universalaccess reduceMotion "$1" || restore_ok=0
  restore_user_default_bool "ui:restore-transparency" com.apple.universalaccess reduceTransparency "$2" || restore_ok=0
  restore_user_default_bool "ui:restore-window-anim" NSGlobalDomain NSAutomaticWindowAnimationsEnabled "$3" || restore_ok=0
  if [[ "$restore_ok" -eq 1 ]]; then
    clear_minimal_ui_state_file
  fi
  cleanup_ui_state_temps
}

restore_minimal_ui_from_state() {
  local label="ui:restore-state"
  if [[ -z "$STATE_DIR" ]]; then
    return 0
  fi
  if [[ -L "$STATE_DIR" || ( -e "$STATE_DIR" && ! -d "$STATE_DIR" ) ]]; then
    SKIPPED+=("$label (${STATE_DIR} is a symlink or non-directory)")
    return 0
  fi
  if [[ ! -d "$STATE_DIR" ]] || ! lock_ui_state "$label"; then
    return 0
  fi

  if ui_state_file_is_unsafe; then
    skip_ui_state "$label (${MINIMAL_UI_STATE_FILE} is a symlink or non-regular file)"
  elif [[ ! -f "$MINIMAL_UI_STATE_FILE" ]]; then
    cleanup_ui_state_temps
  elif ! parse_minimal_ui_state_file; then
    if [[ "$PARSED_UI_STATE_STATUS" == "unreadable" ]]; then
      skip_ui_state "$label (state file unreadable)"
    else
      skip_ui_state "$label (invalid state file ${MINIMAL_UI_STATE_FILE})"
    fi
  elif [[ "$PARSED_UI_STATE_STATUS" == "restored" ]]; then
    cleanup_ui_state_temps
  elif ! command -v defaults >/dev/null 2>&1; then
    skip_ui_state "$label (defaults command not available)"
  else
    restore_ui_prefs "$PARSED_UI_MOTION" "$PARSED_UI_TRANS" "$PARSED_UI_ANIM"
  fi
}

run_user_default "ui:dock-no-delay" write com.apple.dock autohide-time-modifier -float 0
if [[ "$MINIMAL_UI" -eq 1 ]]; then
  if ! command -v defaults >/dev/null 2>&1; then
    SKIPPED+=("ui:reduce-motion (defaults command not available)")
    SKIPPED+=("ui:reduce-transparency (defaults command not available)")
    SKIPPED+=("ui:disable-window-anim (defaults command not available)")
  elif save_minimal_ui_state_if_needed; then
    run_user_default "ui:reduce-motion" write com.apple.universalaccess reduceMotion -bool true
    run_user_default "ui:reduce-transparency" write com.apple.universalaccess reduceTransparency -bool true
    run_user_default "ui:disable-window-anim" write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool false
    cleanup_ui_state_temps
  else
    SKIPPED+=("ui:minimal-ui (skipped because pre-change state could not be saved)")
  fi
elif [[ "$RESTORE_UI" -eq 1 ]]; then
  if ! command -v defaults >/dev/null 2>&1; then
    SKIPPED+=("ui:restore-motion (defaults command not available)")
    SKIPPED+=("ui:restore-transparency (defaults command not available)")
    SKIPPED+=("ui:restore-window-anim (defaults command not available)")
  elif ensure_ui_state_dir "ui:restore-ui" && lock_ui_state "ui:restore-ui"; then
    restore_ui_prefs false false true
  fi
else
  restore_minimal_ui_from_state
fi

# 4. Disable idle screensaver and system/display sleep.
run_user_default "screensaver:off" -currentHost write com.apple.screensaver idleTime -int 0

run_privileged "pmset:no-sleep" pmset -a sleep 0 displaysleep 0 disksleep 0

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

SIMCTL_CMD=()
resolve_simctl_cmd() {
  local override="${SIMBOX_SIMCTL_BIN:-}"
  local candidate=""
  if [[ "$override" == */* && -f "$override" && -x "$override" ]]; then
    SIMCTL_CMD=("$override")
    return 0
  fi
  if [[ "$override" != "xcrun" && "${SIMBOX_DISABLE_DIRECT_SIMCTL:-0}" != "1" ]]; then
    candidate="/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/Resources/bin/simctl"
    if [[ ! -f "$candidate" || ! -x "$candidate" ]]; then
      candidate="$(xcode-select -p </dev/null 2>/dev/null || true)"
      candidate="${candidate:+${candidate}/usr/bin/simctl}"
    fi
    if [[ -f "$candidate" && -x "$candidate" ]]; then
      SIMCTL_CMD=("$candidate")
      return 0
    fi
  fi
  command -v xcrun >/dev/null 2>&1 || return 1
  SIMCTL_CMD=(xcrun simctl)
}

run_simctl_quietly() {
  run_with_timeout "$SIMCTL_TIMEOUT_SECS" "${SIMCTL_CMD[@]}" "$@" </dev/null >/dev/null 2>&1
}

if [[ "$SIM_TUNE" -eq 1 ]]; then
  if resolve_simctl_cmd; then
    TARGET_SIM_UDIDS=()
    sim_list_timed_out=0
    if [[ -n "$SIM_UDID" ]]; then
      TARGET_SIM_UDIDS+=("$SIM_UDID")
    else
      booted_rc=0
      run_with_timeout_capture "$SIMCTL_TIMEOUT_SECS" "${SIMCTL_CMD[@]}" list devices booted || booted_rc=$?
      if [[ "$booted_rc" -eq 124 ]]; then
        sim_list_timed_out=1
        SKIPPED+=("sim:daemons (simctl list devices booted timed out)")
      elif [[ "$booted_rc" -eq 0 ]]; then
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
        done <<< "$TIMEOUT_CAPTURED_OUT"
      fi
    fi

    if [[ "${#TARGET_SIM_UDIDS[@]}" -gt 0 ]]; then
      for target_udid in "${TARGET_SIM_UDIDS[@]}"; do
        for svc in "${SIM_ZERO_LOSS_DAEMONS[@]}"; do
          sim_rc=0
          run_simctl_quietly spawn "$target_udid" launchctl disable "user/foreground/$svc" || sim_rc=$?
          if [[ "$sim_rc" -eq 0 ]]; then
            run_simctl_quietly spawn "$target_udid" launchctl remove "$svc" || true
            APPLIED+=("sim:${target_udid}:${svc}")
          elif [[ "$sim_rc" -eq 124 ]]; then
            SKIPPED+=("sim:${target_udid}:${svc} (timed out)")
          else
            SKIPPED+=("sim:${target_udid}:${svc} (simctl launchctl disable failed)")
          fi
        done
      done
    elif [[ "$sim_list_timed_out" -eq 0 ]]; then
      SKIPPED+=("sim:daemons (no booted iOS Simulator; pass --sim-udid <UDID>)")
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

STILL_RUNNING_SYS_DAEMONS=()

disable_macos_user_daemon() {
  local svc="$1"
  if launchctl disable "user/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1; then
    launchctl kill SIGTERM "user/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1 || true
  elif ! launchctl disable "gui/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1; then
    SKIPPED+=("macos:disable:${svc} (launchctl disable failed)")
    return 0
  fi
  launchctl kill SIGTERM "gui/${CURRENT_UID}/${svc}" </dev/null >/dev/null 2>&1 || true
  APPLIED+=("macos:disable:${svc}")
}

# Usage: disable_macos_system_daemon SERVICE [PROCESS_NAME]
disable_macos_system_daemon() {
  local svc="$1"
  run_privileged "macos:disable:${svc}" launchctl disable "system/${svc}"
  if [[ "$LAST_PRIVILEGED_APPLIED" -eq 1 && -n "${2:-}" ]] \
    && command -v pgrep >/dev/null 2>&1 && pgrep -x "$2" </dev/null >/dev/null 2>&1; then
    STILL_RUNNING_SYS_DAEMONS+=("$svc")
  fi
}

if command -v launchctl >/dev/null 2>&1; then
  for svc in "${MACOS_USER_DAEMONS[@]}"; do
    disable_macos_user_daemon "$svc"
  done
  disable_macos_system_daemon com.apple.SubmitDiagInfo
  disable_macos_system_daemon com.apple.corespeechd_system corespeechd
  disable_macos_system_daemon com.apple.modelcatalogd modelcatalogd
  disable_macos_system_daemon com.apple.triald.system triald

  # Conditional headless audiomxd tuning: ONLY disable when LC_ALL=C system_profiler
  # positively confirms zero attached audio devices (Audio: + Devices: headers ONLY).
  if command -v system_profiler >/dev/null 2>&1 \
    && run_with_timeout_capture "$SIMCTL_TIMEOUT_SECS" env LC_ALL=C system_profiler SPAudioDataType \
    && is_confirmed_headless_audio "$TIMEOUT_CAPTURED_OUT"; then
    disable_macos_system_daemon com.apple.audiomxd audiomxd
  fi
else
  SKIPPED+=("macos:daemons (launchctl not available)")
fi

# 7. Xcode 8 GiB RAM build concurrency tuning (clamp hw.ncpu into [1..4]).
ncpu_raw="$(sysctl -n hw.ncpu </dev/null 2>/dev/null || echo 4)"
max_jobs="$(bounded_int "$(printf '%s' "$ncpu_raw" | tr -d '[:space:]')" 4 1 4)"
run_user_default "xcode:max-compile-tasks" write com.apple.dt.Xcode IDEBuildOperationMaxNumberOfConcurrentCompileTasks -int "$max_jobs"

# 8. Safe OpenSSH multiplexing tuning (validated with sshd -t; never restarts sshd).
# Managed means our heading followed only by comments and the settings simbox may write.
is_simbox_managed_sshd_dropin() {
  local content=""
  content="$(exec_privileged cat -- "$1" 2>/dev/null)" || return 1
  case "$content" in
    "# Managed by simbox"*) ;;
    *) return 1 ;;
  esac
  local rc=0
  LC_ALL=C grep -Eivq '^[[:space:]]*(#.*|(MaxSessions|MaxStartups|UseDNS)([[:space:]]+|=)[[:graph:]]+([[:space:]]*(#.*)?)?)?$' <<<"${content#*$'\n'}" || rc=$?
  # Only "no other line found" counts; a failing grep must not hand over the file.
  [[ "$rc" -eq 1 ]]
}

skip_sshd() {
  cleanup_sshd_temps
  SKIPPED+=("sshd:multiplexing ($1)")
}

tune_sshd_multiplexing() {
  local etc_dir="${SIMBOX_SSHD_ETC_DIR:-/etc/ssh}"
  local sshd_conf="${etc_dir}/sshd_config"
  local sshd_conf_d="${etc_dir}/sshd_config.d"
  local lock_dir="${sshd_conf_d}/.99-simbox.lock.d"
  SSHD_TARGET_CONF="${sshd_conf_d}/99-simbox.conf"

  if ! has_privilege; then
    skip_sshd "requires root/passwordless sudo"
    return 0
  fi

  local sshd_bin=""
  if command -v sshd >/dev/null 2>&1; then
    sshd_bin="$(command -v sshd)"
  elif exec_privileged test -x /usr/sbin/sshd >/dev/null 2>&1; then
    sshd_bin="/usr/sbin/sshd"
  else
    skip_sshd "sshd binary not available"
    return 0
  fi

  if exec_privileged test -L "$sshd_conf_d" >/dev/null 2>&1 \
    || ! exec_privileged test -d "$sshd_conf_d" >/dev/null 2>&1; then
    skip_sshd "${sshd_conf_d} directory not found"
    return 0
  fi

  if ! acquire_lockdir SSHD_LOCK_DIR "$lock_dir" write_privileged mkdir; then
    if exec_privileged test -e "$lock_dir" >/dev/null 2>&1 \
      || exec_privileged test -L "$lock_dir" >/dev/null 2>&1; then
      skip_sshd "another simbox sshd update is in progress"
    else
      skip_sshd "could not lock ${sshd_conf_d}"
    fi
    return 0
  fi

  if exec_privileged test -L "$sshd_conf" >/dev/null 2>&1 \
    || ! exec_privileged test -f "$sshd_conf" >/dev/null 2>&1 \
    || ! exec_privileged grep -Eiq -e '^[[:space:]]*include[[:space:]]+[^#]*sshd_config\.d/(\*|\*\.conf)([[:space:]]|$|")' -- "$sshd_conf" >/dev/null 2>&1; then
    skip_sshd "sshd_config does not include sshd_config.d"
    return 0
  fi

  if ! exec_privileged test -L "$SSHD_TARGET_CONF" >/dev/null 2>&1 \
    && exec_privileged test -f "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
    if ! is_simbox_managed_sshd_dropin "$SSHD_TARGET_CONF"; then
      skip_sshd "existing drop-in has custom administrator settings; left untouched"
      return 0
    fi
    SSHD_BACKUP_TMP="$(exec_privileged mktemp "${sshd_conf_d}/.99-simbox.tmp.XXXXXX" 2>/dev/null || true)"
    if [[ -z "$SSHD_BACKUP_TMP" ]]; then
      skip_sshd "backup mktemp failed"
      return 0
    fi
    if ! exec_privileged cp -p -- "$SSHD_TARGET_CONF" "$SSHD_BACKUP_TMP" >/dev/null 2>&1; then
      skip_sshd "backup failed"
      return 0
    fi
  elif exec_privileged test -L "$SSHD_TARGET_CONF" >/dev/null 2>&1 \
    || exec_privileged test -e "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
    skip_sshd "${SSHD_TARGET_CONF} is a symlink or non-regular file"
    return 0
  fi

  SSHD_STAGE_TMP="$(exec_privileged mktemp "${sshd_conf_d}/.99-simbox.tmp.XXXXXX" 2>/dev/null || true)"
  if [[ -z "$SSHD_STAGE_TMP" ]]; then
    skip_sshd "stage mktemp failed"
    return 0
  fi
  if ! write_privileged tee -- "$SSHD_STAGE_TMP" >/dev/null 2>&1 <<'EOF'
# Managed by simbox (safe OpenSSH multiplexing defaults)
MaxSessions 32
MaxStartups 32:30:64
EOF
  then
    skip_sshd "stage write failed"
    return 0
  fi
  if ! exec_privileged chmod -- 644 "$SSHD_STAGE_TMP" >/dev/null 2>&1; then
    skip_sshd "install failed"
    return 0
  fi

  # From here until sshd accepts the file, any exit restores the previous one.
  SSHD_VALIDATION_PENDING=1
  if ! exec_privileged mv -f -- "$SSHD_STAGE_TMP" "$SSHD_TARGET_CONF" >/dev/null 2>&1; then
    SSHD_VALIDATION_PENDING=0
    skip_sshd "install failed"
    return 0
  fi
  SSHD_STAGE_TMP=""

  if ! exec_privileged "$sshd_bin" -t -f "$sshd_conf" >/dev/null 2>&1; then
    local saved_backup="$SSHD_BACKUP_TMP"
    if rollback_sshd_dropin; then
      skip_sshd "sshd -t validation failed; rolled back"
    elif [[ -n "$saved_backup" ]]; then
      skip_sshd "sshd -t validation failed; rollback failed; backup preserved at ${saved_backup}"
    else
      skip_sshd "sshd -t validation failed; rollback failed; could not remove ${SSHD_TARGET_CONF}"
    fi
    return 0
  fi
  SSHD_VALIDATION_PENDING=0

  local target_user=""
  target_user="$(id -un </dev/null 2>/dev/null || printf '%s' "${USER:-simbox}")"
  case "$target_user" in
    ''|*[!A-Za-z0-9._-]*) target_user="simbox" ;;
  esac
  local eff_out=""
  local eff_max=""
  if eff_out="$(exec_privileged "$sshd_bin" -T -f "$sshd_conf" -C "user=${target_user},host=localhost,addr=127.0.0.1" 2>/dev/null)"; then
    eff_max="$(printf '%s\n' "$eff_out" | tr -d '\r' | LC_ALL=C grep -Ei '^[[:space:]]*maxsessions[[:space:]]+[0-9]+[[:space:]]*$' | LC_ALL=C awk 'NR == 1 {print $2}' || true)"
  fi
  case "$eff_max" in
    ''|*[!0-9]*) skip_sshd "installed and syntax-valid, but effective MaxSessions could not be verified" ;;
    *)
      if [[ "$((10#$eff_max))" -lt 32 ]]; then
        skip_sshd "overridden by sshd_config: effective MaxSessions=$((10#$eff_max))"
      else
        cleanup_sshd_temps
        APPLIED+=("sshd:multiplexing")
      fi
      ;;
  esac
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

"""State transitions for observations, cooldown aborts and interrupted operations."""

from __future__ import annotations

COOLED_STATES: frozenset[str] = frozenset({"cold", "frozen", "standby"})


INTERRUPTED_COOLING_ERROR_PREFIX = "Reconciled interrupted cooling operation:"


def normalize_live_device_state(raw_state: object, *, frozen: bool = False) -> str:
    """Map driver-reported live device state to ``running``/``frozen``/``standby``/``cold``."""
    if frozen:
        return "frozen"
    if not isinstance(raw_state, str) or not raw_state.strip():
        return "unknown"
    lower = raw_state.strip().lower()
    if lower in {"running", "booted", "started", "warm"}:
        return "running"
    if lower == "frozen":
        return "frozen"
    if lower in {"paused", "standby", "suspended", "prelaunch"}:
        return "standby"
    if lower in {"stopped", "shutdown", "off", "poweroff", "created", "cold", "missing"}:
        return "cold"
    return "unknown"


def compute_cool_abort_fallback_state(
    probe_live_state: str,
    previous_state: str,
    *,
    slot_changed_since_probe: bool,
    ambiguous_display_name: bool = False,
) -> str:
    """Select the safest slot state when a cooling attempt aborts before dispatch."""
    # CodeRabbit R8 #9, R9 #8, R10 #4 & R11 #2:
    # - Confirmed non-running observations ('cold', 'frozen', 'standby') always win over stale
    #   cached 'warm' state.
    # - If the row changed after a 'running' probe or the display name is ambiguous, preserve the
    #   newer committed state instead of fabricating 'warm'.
    if probe_live_state == "unready":
        return "cold"
    if probe_live_state in {"cold", "frozen", "standby"}:
        return probe_live_state
    if slot_changed_since_probe or ambiguous_display_name:
        return "cold" if previous_state in {"cooling", "warming"} else previous_state
    if probe_live_state == "running":
        return "warm"
    if previous_state in {"cooling", "warming"}:
        return "cold"
    return previous_state

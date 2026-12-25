from __future__ import annotations

import os
import shutil
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from simbox.core.fs import (
    MAX_TOML_BYTES,
    atomic_write_json,
    atomic_write_text,
    fsync_dir,
    read_bounded_regular_bytes,
)
from simbox.core.validate import has_control_chars, is_executable_file
from simbox.errors import SimboxError

SIMBOX_HOME_ENV = "SIMBOX_HOME"
SIMBOX_X86SIM_BIN_ENV = "SIMBOX_X86SIM_BIN"
XDG_DATA_HOME_ENV = "XDG_DATA_HOME"
XDG_CONFIG_HOME_ENV = "XDG_CONFIG_HOME"
XDG_RUNTIME_DIR_ENV = "XDG_RUNTIME_DIR"
REIMS_CTL_DATA_DIR_ENV = "REIMS_CTL_DATA_DIR"
REIMS_CTL_CONFIG_DIR_ENV = "REIMS_CTL_CONFIG_DIR"
_OPT_REIMS_DIR = Path("/opt/reims-vgpu")

_QEMU_ARCH_ALIASES: dict[str, str] = {
    "x86_64": "x86_64",
    "x64": "x86_64",
    "amd64": "x86_64",
    "arm64": "aarch64",
    "aarch64": "aarch64",
}


def _safe_home() -> Path | None:
    """Return Path.home(), or None if the user's home directory cannot be determined."""
    try:
        return Path.home()
    except (RuntimeError, OSError):
        return None


def _safe_reims_data_dir() -> Path | None:
    """Return reims_data_dir(), or None if override is invalid or HOME cannot be resolved."""
    try:
        return reims_data_dir()
    except (ValueError, RuntimeError, OSError):
        return None


def _resolved(path: Path) -> Path:
    """Return path.resolve(), or path itself when it cannot be resolved."""
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return path


def _xdg_home(env_name: str, *default: str) -> Path:
    raw = os.environ.get(env_name, "")
    if has_control_chars(raw):
        raise ValueError(f"Invalid {env_name}: {raw!r} contains control characters")
    candidate = Path(raw.strip())
    return candidate if candidate.is_absolute() else Path.home().joinpath(*default)


def xdg_data_home() -> Path:
    """Return $XDG_DATA_HOME if absolute and non-empty, otherwise ~/.local/share."""
    return _xdg_home(XDG_DATA_HOME_ENV, ".local", "share")


def xdg_config_home() -> Path:
    """Return $XDG_CONFIG_HOME if absolute and non-empty, otherwise ~/.config."""
    return _xdg_home(XDG_CONFIG_HOME_ENV, ".config")


def _safe_expanduser(raw: str) -> Path | None:
    """Expand leading ``~`` safely, returning None when ``~user`` cannot be expanded."""
    path = Path(raw)
    try:
        expanded = path.expanduser()
    except (RuntimeError, ValueError, OSError):
        return None
    if str(expanded).startswith("~"):
        return None
    return expanded


def _reims_override(env_name: str) -> Path | None:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return None
    expanded = _safe_expanduser(raw)
    if expanded is None:
        raise ValueError(f"Invalid {env_name} override: {raw!r}")
    return expanded


def reims_data_dir() -> Path:
    """Return reims-ctl's data directory (REIMS_CTL_DATA_DIR, else $XDG_DATA_HOME/reims-ctl)."""
    return _reims_override(REIMS_CTL_DATA_DIR_ENV) or xdg_data_home() / "reims-ctl"


def reims_config_dir() -> Path:
    """Return reims-ctl's config directory (REIMS_CTL_CONFIG_DIR -> XDG_CONFIG_HOME/reims-ctl)."""
    return _reims_override(REIMS_CTL_CONFIG_DIR_ENV) or xdg_config_home() / "reims-ctl"


def reims_runtime_dirs() -> list[Path]:
    """Return ordered deduplicated runtime directories reims-ctl uses for QMP sockets."""
    dirs: list[Path] = []
    uid = os.getuid()
    runtime_dir = Path(os.environ.get(XDG_RUNTIME_DIR_ENV, "").strip())
    if runtime_dir.is_absolute():
        dirs.append(runtime_dir / "reims-ctl")
    if env_tmp := os.environ.get("TMPDIR", "").strip():
        dirs.append(Path(env_tmp) / f"reims-ctl-{uid}")
    dirs.append(Path(f"/tmp/reims-ctl-{uid}"))  # noqa: S108  # short Unix socket fallback dir (0o700, UID-scoped)
    return list(dict.fromkeys(dirs))


def lookup_reims_vm_dir(
    vm_name: str,
    *,
    config_dir: Path | None = None,
    data_dir: Path | None = None,
) -> Path:
    """Resolve a VM's directory from vms.toml, falling back to <data_dir>/vms/<name>."""
    cfg_root = Path(config_dir).expanduser() if config_dir is not None else reims_config_dir()
    registry_path = cfg_root / "vms.toml"
    if registry_path.is_file():
        raw_bytes = read_bounded_regular_bytes(registry_path, max_bytes=MAX_TOML_BYTES)
        doc = tomllib.loads(raw_bytes.decode("utf-8"))
        raw_vms = doc.get("vm", [])
        if isinstance(raw_vms, list):
            for entry in raw_vms:
                if not isinstance(entry, dict) or entry.get("name") != vm_name:
                    continue
                raw_dir = entry.get("dir")
                if isinstance(raw_dir, str) and raw_dir.strip():
                    if has_control_chars(raw_dir):
                        raise ValueError(
                            f"VM directory path for {vm_name!r} contains control characters"
                        )
                    return Path(raw_dir).expanduser()

    data_root = Path(data_dir).expanduser() if data_dir is not None else reims_data_dir()
    return data_root / "vms" / vm_name


_SIMBOX_HOME_HINT = (
    "Set SIMBOX_HOME to a valid path without control characters "
    "(with an expandable leading ~ if used), or unset it to use $XDG_DATA_HOME/simbox."
)
_XDG_DATA_HOME_HINT = (
    "Set XDG_DATA_HOME to a valid absolute path without control characters, "
    "unset XDG_DATA_HOME, or set SIMBOX_HOME explicitly."
)


def _require_home_text(text: str, source: str, kind: str = "") -> None:
    if has_control_chars(text):
        raise SimboxError(
            f"Invalid {source}: {kind}{text!r} contains control characters",
            hint=_SIMBOX_HOME_HINT,
        )
    if not text.strip():
        raise SimboxError(f"Invalid {source}: path must not be empty", hint=_SIMBOX_HOME_HINT)


def _normalize_simbox_home(raw: str | Path, *, source: str) -> Path:
    """Validate and expand a SIMBOX_HOME path, raising SimboxError on invalid input."""
    raw_str = os.fspath(raw)
    _require_home_text(raw_str, source)
    expanded = _safe_expanduser(raw_str)
    if expanded is None:
        raise SimboxError(f"Invalid {source}: {raw_str!r}", hint=_SIMBOX_HOME_HINT)
    _require_home_text(str(expanded), source, "expanded path ")
    return expanded


def _default_simbox_home() -> Path:
    raw_home = os.environ.get(SIMBOX_HOME_ENV, "")
    if raw_home.strip() or has_control_chars(raw_home):
        source = f"{SIMBOX_HOME_ENV} override"
        _require_home_text(raw_home, source)
        return _normalize_simbox_home(raw_home.strip(), source=source)

    try:
        base_dir = xdg_data_home()
    except ValueError as exc:
        raise SimboxError(str(exc), hint=_XDG_DATA_HOME_HINT) from exc
    except (RuntimeError, OSError) as exc:
        raise SimboxError(
            f"Could not determine default {SIMBOX_HOME_ENV} directory: {exc}",
            hint=_SIMBOX_HOME_HINT,
        ) from exc

    base_str = str(base_dir)
    _require_home_text(base_str, f"default {SIMBOX_HOME_ENV} directory")
    if base_str.startswith("~") or not base_dir.is_absolute():
        raise SimboxError(
            f"Invalid default {SIMBOX_HOME_ENV} directory derived from HOME: {base_str!r}",
            hint="Set HOME to an absolute path without control characters, or set SIMBOX_HOME.",
        )
    return base_dir / "simbox"


def is_generic_system_root(root: Path) -> bool:
    """Return True for shared system/toolchain prefixes (/, /usr, /usr/local, ~/.cargo)."""
    generic_roots = {Path("/"), Path("/usr"), Path("/usr/local")}
    home = _safe_home()
    if home is not None:
        generic_roots.add(_resolved(home / ".cargo"))
    return _resolved(root) in generic_roots


@dataclass(frozen=True)
class SimboxPaths:
    """Resolved runtime paths under SIMBOX_HOME (default ~/.local/share/simbox)."""

    home: Path = field(default_factory=_default_simbox_home)

    def __post_init__(self) -> None:
        normalized = _normalize_simbox_home(self.home, source=SIMBOX_HOME_ENV)
        object.__setattr__(self, "home", normalized)

    @classmethod
    def resolve(cls, home: Path | str | None = None) -> SimboxPaths:
        if home is None:
            return cls()
        normalized = _normalize_simbox_home(home, source=SIMBOX_HOME_ENV)
        return cls(home=normalized)

    @property
    def engine_dir(self) -> Path:
        return self.home / "engine"

    @property
    def engine_releases_dir(self) -> Path:
        return self.engine_dir / "releases"

    @property
    def engine_current_link(self) -> Path:
        return self.engine_dir / "current"

    @property
    def engine_source_dir(self) -> Path:
        return self.engine_dir / "src" / "reims-vgpu"

    @property
    def x86sim_dir(self) -> Path:
        return self.engine_dir / "x86sim"

    @property
    def x86sim_releases_dir(self) -> Path:
        return self.x86sim_dir / "releases"

    @property
    def x86sim_current_link(self) -> Path:
        return self.x86sim_dir / "current"

    @property
    def x86sim_manifest_file(self) -> Path:
        return self.x86sim_dir / "install-manifest.json"

    @property
    def vms_dir(self) -> Path:
        return self.home / "vms"

    @property
    def downloads_dir(self) -> Path:
        return self.home / "downloads"

    @property
    def snapshots_dir(self) -> Path:
        return self.home / "snapshots"

    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"

    @property
    def native_freeze_dir(self) -> Path:
        return self.home / "native-freeze"

    @property
    def app_aot_cache_dir(self) -> Path:
        return self.home / "app-aot-cache"

    @property
    def shader_cache_dir(self) -> Path:
        return self.home / "shader-cache"

    @property
    def state_file(self) -> Path:
        return self.home / "state.json"

    def ensure_dirs(self) -> None:
        for directory in (
            self.home,
            self.engine_dir,
            self.engine_releases_dir,
            self.vms_dir,
            self.downloads_dir,
            self.snapshots_dir,
            self.logs_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


def _find_program(name: str, candidates: Iterable[Path]) -> Path | None:
    """Return the first executable candidate, else name's location on PATH."""
    for candidate in candidates:
        if is_executable_file(candidate):
            return candidate
    which_hit = shutil.which(name)
    return Path(which_hit) if which_hit else None


def _cargo_bin(name: str) -> list[Path]:
    home = _safe_home()
    return [] if home is None else [home / ".cargo" / "bin" / name]


def _qemu_candidates(qemu_roots: Iterable[Path], name: str) -> list[Path]:
    """Look for name in each QEMU root's bin/, then in the root itself (legacy layout)."""
    return [folder / name for root in qemu_roots for folder in (root / "bin", root)]


def _reims_ctl_qemu_roots() -> list[Path]:
    reims_data = _safe_reims_data_dir()
    return [] if reims_data is None else [reims_data / "qemu" / "current"]


def _install_root(ctl_path: Path) -> list[Path]:
    """Return the engine root holding bin/reims-ctl, or nothing for a shared system prefix."""
    root = ctl_path.parent.parent
    return [] if is_generic_system_root(root) else [root]


def find_reims_ctl(paths: SimboxPaths | None = None) -> Path | None:
    """Locate the reims-ctl binary across managed, cargo, system, and PATH locations."""
    engine = (paths or SimboxPaths()).engine_current_link
    return _find_program(
        "reims-ctl",
        [
            engine / "bin" / "reims-ctl",
            *_cargo_bin("reims-ctl"),
            _OPT_REIMS_DIR / "bin" / "reims-ctl",
        ],
    )


def _reims_ctl_locations(paths: SimboxPaths) -> list[Path]:
    """Return the discovered reims-ctl as found and with symlinks resolved."""
    reims_ctl = find_reims_ctl(paths)
    return [] if reims_ctl is None else [reims_ctl, _resolved(reims_ctl)]


def find_qemu_binary(arch: str, paths: SimboxPaths | None = None) -> Path | None:
    """Locate qemu-system-<arch> under engine qemu/bin, reims-ctl XDG cache, bin, or PATH."""
    normalized_arch = _QEMU_ARCH_ALIASES.get(arch.strip().lower())
    if normalized_arch is None:
        raise ValueError(f"Unsupported QEMU architecture: {arch!r}")

    binary_name = f"qemu-system-{normalized_arch}"
    resolved_paths = paths or SimboxPaths()
    engine_roots = [resolved_paths.engine_current_link]
    for ctl_path in _reims_ctl_locations(resolved_paths):
        engine_roots += _install_root(ctl_path)
    qemu_roots = [
        *(root / "qemu" for root in engine_roots),
        *_reims_ctl_qemu_roots(),
        _OPT_REIMS_DIR / "qemu",
    ]
    return _find_program(
        binary_name,
        [
            *_qemu_candidates(qemu_roots, binary_name),
            *(root / "bin" / binary_name for root in engine_roots),
        ],
    )


def find_engine_tool(tool_name: str, paths: SimboxPaths | None = None) -> Path | None:
    """Locate a companion reims-vgpu executable (e.g. reims-vgpu-compile, reims-restore)."""
    resolved_paths = paths or SimboxPaths()
    engine = resolved_paths.engine_current_link
    candidates = [engine / "bin" / tool_name, *_qemu_candidates([engine / "qemu"], tool_name)]
    for ctl_path in _reims_ctl_locations(resolved_paths):
        candidates.append(ctl_path.parent / tool_name)
        qemu_roots = [root / "qemu" for root in _install_root(ctl_path)]
        candidates += _qemu_candidates(qemu_roots, tool_name)
    candidates += _qemu_candidates(_reims_ctl_qemu_roots(), tool_name)
    # Parent directories of discovered QEMU binaries (where reims-vgpu-compile lives).
    for arch in ("x86_64", "aarch64"):
        qemu_bin = find_qemu_binary(arch, resolved_paths)
        if qemu_bin is not None:
            candidates += [
                qemu_bin.parent / tool_name,
                _resolved(qemu_bin).parent / tool_name,
            ]
    candidates += [
        *_cargo_bin(tool_name),
        _OPT_REIMS_DIR / "bin" / tool_name,
        _OPT_REIMS_DIR / "qemu" / "bin" / tool_name,
    ]
    return _find_program(tool_name, candidates)


def find_x86sim_binary(paths: SimboxPaths | None = None) -> Path | None:
    """Locate the managed or system `x86sim` binary / AppImage.

    When ``SIMBOX_X86SIM_BIN`` is explicitly set to a non-empty value, it is treated
    authoritatively (never silently falling back to another binary if the configured
    path is invalid, missing, or non-executable).
    """
    env_bin = os.environ.get(SIMBOX_X86SIM_BIN_ENV, "").strip()
    if env_bin:
        expanded = None if has_control_chars(env_bin) else _safe_expanduser(env_bin)
        return expanded if expanded is not None and is_executable_file(expanded) else None

    current = (paths or SimboxPaths()).x86sim_current_link
    found = _find_program("x86sim", [current / "x86sim.AppImage", current / "x86sim"])
    if found is not None and is_executable_file(found):
        return found
    try:
        xdg_candidate = xdg_data_home() / "x86sim" / "x86sim.AppImage"
    except (RuntimeError, OSError, ValueError):
        return None
    return xdg_candidate if is_executable_file(xdg_candidate) else None


__all__ = [
    "REIMS_CTL_CONFIG_DIR_ENV",
    "REIMS_CTL_DATA_DIR_ENV",
    "SIMBOX_HOME_ENV",
    "SIMBOX_X86SIM_BIN_ENV",
    "XDG_CONFIG_HOME_ENV",
    "XDG_DATA_HOME_ENV",
    "XDG_RUNTIME_DIR_ENV",
    "SimboxPaths",
    "atomic_write_json",
    "atomic_write_text",
    "find_engine_tool",
    "find_qemu_binary",
    "find_reims_ctl",
    "find_x86sim_binary",
    "fsync_dir",
    "is_generic_system_root",
    "lookup_reims_vm_dir",
    "reims_config_dir",
    "reims_data_dir",
    "reims_runtime_dirs",
    "xdg_config_home",
    "xdg_data_home",
]

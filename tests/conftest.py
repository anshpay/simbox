from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_host_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate every test from host HOME, XDG dirs, REIMS_CTL_* env, /opt/reims-vgpu, and PATH."""
    fake_home = tmp_path / "_isolated_home"
    fake_xdg_data = tmp_path / "_isolated_xdg_data"
    fake_xdg_config = tmp_path / "_isolated_xdg_config"
    fake_xdg_runtime = tmp_path / "_isolated_xdg_runtime"
    fake_opt = tmp_path / "_isolated_opt_reims"
    fake_home.mkdir(parents=True, exist_ok=True)
    fake_xdg_data.mkdir(parents=True, exist_ok=True)
    fake_xdg_config.mkdir(parents=True, exist_ok=True)
    fake_xdg_runtime.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg_data))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_xdg_config))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(fake_xdg_runtime))
    monkeypatch.delenv("SIMBOX_HOME", raising=False)
    monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)
    monkeypatch.delenv("REIMS_CTL_CONFIG_DIR", raising=False)
    monkeypatch.setattr("simbox.paths._OPT_REIMS_DIR", fake_opt)
    monkeypatch.setattr("simbox.paths.shutil.which", lambda _name: None)
    monkeypatch.setattr("simbox.engine._SPICE_LIB_CANDIDATES", ())
    monkeypatch.setattr("simbox.engine._LDCONFIG_FALLBACK_PATHS", ())

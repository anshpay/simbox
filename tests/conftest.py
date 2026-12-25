from __future__ import annotations

import signal
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest


@pytest.fixture(autouse=True)
def _isolate_host_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Isolate every test from host HOME, XDG dirs, TMPDIR, REIMS_CTL_* env, /opt, and PATH."""
    fake_home = tmp_path / "_isolated_home"
    fake_xdg_data = tmp_path / "_isolated_xdg_data"
    fake_xdg_config = tmp_path / "_isolated_xdg_config"
    fake_xdg_cache = tmp_path / "_isolated_xdg_cache"
    fake_opt = tmp_path / "_isolated_opt_reims"
    fake_home.mkdir(parents=True, exist_ok=True)
    fake_xdg_data.mkdir(parents=True, exist_ok=True)
    fake_xdg_config.mkdir(parents=True, exist_ok=True)
    fake_xdg_cache.mkdir(parents=True, exist_ok=True)

    # Use a short /tmp root for XDG_RUNTIME_DIR and TMPDIR so Unix sockets (QMP & SSH ControlPath)
    # stay strictly under 100 bytes without ever touching real host mux sockets.
    with tempfile.TemporaryDirectory(prefix="sbx-rt-", dir="/tmp") as short_rt:
        short_root = Path(short_rt)
        fake_xdg_runtime = short_root / "rt"
        fake_tmpdir = short_root / "tmp"
        fake_xdg_runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
        fake_tmpdir.mkdir(mode=0o700, parents=True, exist_ok=True)

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg_data))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_xdg_config))
        monkeypatch.setenv("XDG_CACHE_HOME", str(fake_xdg_cache))
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(fake_xdg_runtime))
        monkeypatch.setenv("TMPDIR", str(fake_tmpdir))
        monkeypatch.setattr(tempfile, "tempdir", str(fake_tmpdir))
        monkeypatch.delenv("SIMBOX_HOME", raising=False)
        monkeypatch.delenv("SIMBOX_CONFIG", raising=False)
        monkeypatch.delenv("SIMBOX_STRUCTURED_EXIT_CODES", raising=False)
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.delenv("SIMBOX_GPU", raising=False)
        monkeypatch.delenv("SIMBOX_PROFILE", raising=False)
        monkeypatch.delenv("SIMBOX_VM_NAME", raising=False)
        monkeypatch.delenv("SIMBOX_DEVICE", raising=False)
        monkeypatch.delenv("SIMBOX_SSH_USER", raising=False)
        monkeypatch.delenv("SIMBOX_TIMEOUT", raising=False)
        monkeypatch.delenv("SIMBOX_X86SIM_TAG", raising=False)
        monkeypatch.delenv("SIMBOX_REIMS_TAG", raising=False)
        monkeypatch.delenv("SIMBOX_X86SIM_BIN", raising=False)
        monkeypatch.delenv("APPIMAGE_EXTRACT_AND_RUN", raising=False)
        monkeypatch.delenv("X86SIM_DATA", raising=False)
        monkeypatch.delenv("X86SIM_CACHE", raising=False)
        monkeypatch.delenv("X86SIM_SCRATCH", raising=False)
        monkeypatch.delenv("X86SIM_APPLESIM", raising=False)
        monkeypatch.delenv("X86SIM_DEVICEMODELS", raising=False)
        monkeypatch.delenv("X86SIM_XCTEST_PLATFORMS", raising=False)
        monkeypatch.delenv("X86SIM_ROOT", raising=False)
        monkeypatch.delenv("REIMS_CTL_DATA_DIR", raising=False)
        monkeypatch.delenv("REIMS_CTL_CONFIG_DIR", raising=False)
        monkeypatch.delenv("PKG_CONFIG", raising=False)
        monkeypatch.delenv("PKG_CONFIG_PATH", raising=False)
        monkeypatch.delenv("PKG_CONFIG_LIBDIR", raising=False)
        monkeypatch.delenv("RUSTFLAGS", raising=False)
        monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)
        monkeypatch.delenv("CARGO_INSTALL_ROOT", raising=False)
        monkeypatch.delenv("CARGO_HOME", raising=False)
        monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
        monkeypatch.delenv("SIMBOX_SIMCTL_TIMEOUT_SECS", raising=False)
        monkeypatch.delenv("SIMBOX_SIMCTL_BIN", raising=False)
        monkeypatch.setenv("SIMBOX_DISABLE_DIRECT_SIMCTL", "1")
        monkeypatch.setenv("SIMBOX_SSHD_ETC_DIR", str(tmp_path / "_isolated_etc_ssh"))
        monkeypatch.setenv("SIMBOX_GUEST_STATE_DIR", str(tmp_path / "_isolated_guest_state"))
        monkeypatch.setattr("simbox.paths._OPT_REIMS_DIR", fake_opt)
        monkeypatch.setattr("simbox.paths.shutil.which", lambda _name, path=None: None)
        monkeypatch.setattr("simbox.engine.libs._SPICE_LIB_CANDIDATES", ())
        monkeypatch.setattr("simbox.engine.libs._LDCONFIG_FALLBACK_PATHS", ())
        monkeypatch.setattr(
            "simbox.engine.patches._PROC_MEMINFO", tmp_path / "_isolated_proc_meminfo"
        )
        monkeypatch.setattr("simbox.optimize.jemalloc._JEMALLOC_FALLBACK_CANDIDATES", ())
        monkeypatch.setattr("simbox.optimize.jemalloc._JEMALLOC_LDCONFIG_FALLBACK_PATHS", ())
        monkeypatch.setattr("simbox.optimize.jemalloc._TRUSTED_SYSTEM_LIB_ROOTS", ())
        fake_sys = tmp_path / "_isolated_sys"
        monkeypatch.setattr("simbox.doctor._PROC_CPUINFO", tmp_path / "_isolated_proc_cpuinfo")
        monkeypatch.setattr("simbox.doctor._PROC_SWAPS", tmp_path / "_isolated_proc_swaps")
        monkeypatch.setattr("simbox.doctor._SYS_MGLRU_MIN_TTL_MS", fake_sys / "mglru_min_ttl_ms")
        monkeypatch.setattr("simbox.doctor._SYS_THP_ENABLED", fake_sys / "thp_enabled")
        monkeypatch.setattr("simbox.doctor._SYS_THP_SHMEM_ENABLED", fake_sys / "thp_shmem_enabled")
        monkeypatch.setattr("simbox.doctor._SYS_KVM_HALT_POLL_NS", fake_sys / "kvm_halt_poll_ns")
        monkeypatch.setattr("simbox.doctor._SYS_KVM_AMD_AVIC", fake_sys / "kvm_amd_avic")
        monkeypatch.setattr("simbox.native.models._DEV_FUSE", tmp_path / "_isolated_dev_fuse")
        monkeypatch.setattr("simbox.native.models._DEV_UDMABUF", tmp_path / "_isolated_dev_udmabuf")
        monkeypatch.setattr("simbox.native.models._LIBFUSE2_FALLBACK_PATHS", ())
        monkeypatch.setattr("simbox.native.models._LDCONFIG_FALLBACK_PATHS", ())
        monkeypatch.setattr(
            "simbox.native.models.shutil.which",
            lambda _name, path=None: None,
        )
        monkeypatch.delenv("MESA_SHADER_CACHE_DIR", raising=False)
        monkeypatch.delenv("MESA_SHADER_CACHE_DISABLE", raising=False)
        monkeypatch.delenv("__GL_SHADER_DISK_CACHE_PATH", raising=False)
        monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
        monkeypatch.delenv("SIMBOX_JOIN_CODE", raising=False)
        monkeypatch.delenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", raising=False)
        monkeypatch.setattr("simbox.turbo.freeze._PROC_ROOT", tmp_path / "_isolated_proc")
        monkeypatch.setattr(
            "simbox.turbo.host_tune._PROC_CPUINFO", tmp_path / "_isolated_proc_cpuinfo"
        )
        monkeypatch.setattr("simbox.turbo.host_tune._PROC_SWAPS", tmp_path / "_isolated_proc_swaps")
        monkeypatch.setattr(
            "simbox.turbo.host_tune._PROC_MOUNTS", tmp_path / "_isolated_proc_mounts"
        )
        monkeypatch.setattr("simbox.turbo.freeze._SYS_CGROUP_ROOT", tmp_path / "_isolated_cgroup")
        monkeypatch.setattr("simbox.turbo.host_tune._SYS_KSM_DIR", fake_sys / "ksm")
        monkeypatch.setattr("simbox.turbo.host_tune._SYS_THP_ENABLED", fake_sys / "thp_enabled")
        monkeypatch.setattr("simbox.turbo.host_tune._SYS_KVM_AMD_AVIC", fake_sys / "kvm_amd_avic")
        monkeypatch.setattr(
            "simbox.turbo.host_tune._SYS_KVM_INTEL_APICV", fake_sys / "kvm_intel_apicv"
        )
        monkeypatch.setattr(
            "simbox.turbo.host_tune._PROC_IO_URING_DISABLED",
            tmp_path / "_isolated_io_uring_disabled",
        )
        monkeypatch.setattr("simbox.turbo.host_tune._DEV_KVM", tmp_path / "_isolated_dev_kvm")
        monkeypatch.setattr(
            "simbox.doctor._SYS_KVM_INTEL_APICV", fake_sys / "kvm_intel_enable_apicv"
        )
        monkeypatch.setattr("simbox.doctor._SYS_KVM_INTEL_EPT", fake_sys / "kvm_intel_ept")
        monkeypatch.setattr(
            "simbox.optimize.jemalloc._SYS_PCI_DEVICES_ROOT", fake_sys / "pci_devices"
        )
        for deploy_var in (
            "container",
            "PORT",
            "SIMBOX_PORT",
            "SIMBOX_LISTEN_HOST",
            "SIMBOX_UPSTREAM_PORT",
            "SIMBOX_AUTH_TOKEN",
            "SIMBOX_AUTO_TOKEN",
            "SIMBOX_SECURE_COOKIE",
            "SIMBOX_TRUSTED_PROXIES",
            "SIMBOX_AUTO_BOOTSTRAP",
            "SIMBOX_AUTO_INSTALL_ENGINE",
            "SIMBOX_AUTO_FETCH_RUNTIME",
            "SIMBOX_DEV_MODE",
            "SIMBOX_XCODE_URL",
            "SIMBOX_DEFAULT_DEVICE",
            "SIMBOX_DEFAULT_PRESET",
            "SIMBOX_GPU",
            "SIMBOX_MAX_UPLOAD_MB",
            "SIMBOX_WORKER_OFFLINE_SECONDS",
            "FLY_APP_NAME",
            "FLY_MACHINE_ID",
            "RAILWAY_ENVIRONMENT",
            "RAILWAY_PROJECT_ID",
            "RENDER",
            "RENDER_SERVICE_ID",
            "RUNPOD_POD_ID",
            "COOLIFY_APP_ID",
            "COOLIFY_URL",
            "KUBERNETES_SERVICE_HOST",
        ):
            monkeypatch.delenv(deploy_var, raising=False)
        monkeypatch.setattr("simbox.deploy.probe._CGROUP", tmp_path / "_isolated_cgroup")
        monkeypatch.setattr("simbox.deploy.probe._DEV_KVM", tmp_path / "_isolated_deploy_kvm")
        monkeypatch.setattr("simbox.deploy.probe._DEV_DRI", tmp_path / "_isolated_deploy_dri")
        monkeypatch.setattr(
            "simbox.deploy.probe._DEV_NVIDIA0", tmp_path / "_isolated_deploy_nvidia0"
        )
        monkeypatch.setattr(
            "simbox.deploy.probe._DOCKERENV", tmp_path / "_isolated_deploy_dockerenv"
        )
        monkeypatch.setattr(
            "simbox.deploy.probe._PROC_MEMINFO", tmp_path / "_isolated_deploy_meminfo"
        )
        monkeypatch.setattr(
            "simbox.deploy.probe._USERNS_SYSCTL", tmp_path / "_isolated_deploy_userns"
        )
        monkeypatch.setattr("simbox.deploy.probe.shutil.which", lambda _name, path=None: None)
        yield


# Deterministic 16-bucket balanced scheduling for pytest-xdist (`--dist=worksteal`):
# Worksteal initially assigns contiguous N/W slices to W workers (W=4 on GitHub
# Actions, W=8 locally). Dealing heavy subprocess/timeout items round-robin across
# 16 buckets (divisible by 2, 4, 8, and 16) with slow items at the front of each
# bucket ensures every worker gets an equal share of slow tests at t=0 and finishes
# with tiny millisecond unit tests so tail imbalance stays near zero.
# `test_architecture.py` stays grouped inside a single bucket so its shared AST
# cache parses src/simbox/ exactly once across the entire run.
_HEAVY_TEST_FILES: frozenset[str] = frozenset(
    {
        "test_iphone_bridge.py",
        "test_guest_scripts.py",
        "test_fabric_driver_android.py",
        "test_mesh_delivery_recovery.py",
        "test_ssh.py",
        "test_mesh_cas_and_remote_exec.py",
    }
)
_ARCH_TEST_FILE = "test_architecture.py"
_SCHEDULE_BUCKETS = 16
_WORKSTEAL_BALANCE_KEY = "simbox_worksteal_balance"
# Serpentine bucket order across 4-worker (0,4,8,12) and 8-worker (2,6,10,14) slices so
# the slowest real-time subprocess/timeout tests start at t=0 on distinct workers and never
# stack on Worker 0.
_SLOW_BUCKET_ORDER: tuple[int, ...] = (0, 4, 8, 12, 14, 10, 6, 2, 15, 11, 7, 3, 1, 5, 9, 13)
_SLOW_TEST_WEIGHTS: dict[str, float] = {
    "test_wave5_watchdog_uses_wall_clock_seconds_not_sleep_count": 6.1,
    "test_debloat_script_round4_hardening_under_compat32": 4.9,
    "test_debloat_script_round2_hardening_under_compat32": 3.6,
    "test_wave5_install_app_compat32_timeout_and_cleanup": 3.3,
    "test_wrap_guest_timeout_compat32_kill_on_stall": 2.6,
    "test_debloat_script_wave4_spawn_timeout": 2.5,
    "test_debloat_script_wave4_nested_grandchild_timeout": 2.5,
    "test_debloat_script_wave4_headless_timeout_and_macos27_daemons": 2.5,
    "test_wrap_guest_timeout_compat32_nested_grandchild": 2.5,
    "test_cli_host_turbo_and_dev_full_dispatch": 2.5,
    "test_coderabbit_fixes_booted_ambiguity_lone_udid_preflight_budget_and_bootstrap_timeout": 2.4,
    "test_debloat_script_round3_hardening_under_compat32": 2.0,
    "test_wrap_guest_timeout_compat32_bad_tmpdir": 2.0,
    "test_run_stream_stdin_real_subprocess_no_deadlock_early_exit_and_timeout": 1.7,
    "test_debloat_script_wave2_sim_daemons_xcode_and_sshd_rollback_under_compat32": 1.6,
    "test_debloat_watchdog_zero_orphan_sleeps_exit_125_and_mktemp_signal_cleanup": 1.5,
}


@pytest.hookimpl(optionalhook=True)
def pytest_configure_node(node: Any) -> None:
    """Propagate controller xdist worksteal selection to workers before collection.

    pytest-xdist resets ``config.option.dist`` to ``"no"`` and ``numprocesses`` to
    ``None`` inside worker processes, so workers read this flag from ``workerinput``.
    """
    node.workerinput[_WORKSTEAL_BALANCE_KEY] = getattr(
        node.config.option, "dist", None
    ) == "worksteal" and bool(getattr(node.config.option, "numprocesses", None))


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Balance heavy subprocess/timeout tests evenly across xdist worksteal worker slices."""
    workerinput = getattr(config, "workerinput", None)
    worksteal_active = (
        bool(workerinput.get(_WORKSTEAL_BALANCE_KEY, False))
        if isinstance(workerinput, dict)
        else (
            getattr(config.option, "dist", None) == "worksteal"
            and bool(getattr(config.option, "numprocesses", None))
        )
    )
    if not worksteal_active or len(items) < _SCHEDULE_BUCKETS * 2:
        return
    slow: list[tuple[float, str, pytest.Item]] = []
    heavy: list[pytest.Item] = []
    arch: list[pytest.Item] = []
    fast: list[pytest.Item] = []
    for item in items:
        name = item.path.name
        base_name = getattr(item, "originalname", item.name)
        weight = _SLOW_TEST_WEIGHTS.get(base_name)
        if name == _ARCH_TEST_FILE:
            arch.append(item)
        elif weight is not None:
            slow.append((weight, item.nodeid, item))
        elif name in _HEAVY_TEST_FILES:
            heavy.append(item)
        else:
            fast.append(item)
    if not slow and not heavy and not arch:
        return
    buckets: list[list[pytest.Item]] = [[] for _ in range(_SCHEDULE_BUCKETS)]
    slow.sort(key=lambda entry: (-entry[0], entry[1]))
    for idx, (_weight, _nodeid, item) in enumerate(slow):
        buckets[_SLOW_BUCKET_ORDER[idx % _SCHEDULE_BUCKETS]].append(item)
    for idx, item in enumerate(heavy):
        buckets[idx % _SCHEDULE_BUCKETS].append(item)
    # Keep all architecture AST tests contiguous in the last bucket so one worker
    # populates and reuses `_load_src_asts()` once.
    buckets[-1].extend(arch)
    # Distribute remaining fast unit tests evenly across all buckets (keeping each
    # module's items mostly contiguous within its bucket for fixture/import locality).
    fast_per_bucket = (len(fast) + _SCHEDULE_BUCKETS - 1) // _SCHEDULE_BUCKETS
    for b_idx in range(_SCHEDULE_BUCKETS):
        start = b_idx * fast_per_bucket
        if start < len(fast):
            buckets[b_idx].extend(fast[start : start + fast_per_bucket])
    reordered: list[pytest.Item] = []
    for bucket in buckets:
        reordered.extend(bucket)
    items[:] = reordered


@pytest.fixture
def python_sigint_handler() -> Iterator[None]:
    """Background shells can start pytest with SIGINT ignored."""
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)

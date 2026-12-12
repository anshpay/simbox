from __future__ import annotations

import tempfile
from collections.abc import Iterator
from pathlib import Path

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
        monkeypatch.setattr("simbox.paths.shutil.which", lambda _name: None)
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
        monkeypatch.delenv("__GL_SHADER_DISK_CACHE_PATH", raising=False)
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
        monkeypatch.setattr("simbox.deploy.probe.shutil.which", lambda _name: None)
        yield

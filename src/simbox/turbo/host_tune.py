"""Multi-vendor Linux host performance audit and persistent Vulkan shader cache tuning."""

from __future__ import annotations

import contextlib
import os
import platform
import secrets
import shlex
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import simbox.turbo.freeze as _fz
from simbox.core.host import is_software_vulkan_gpu, parse_mount_fstype
from simbox.errors import HostCheckError
from simbox.native.models import classify_gpu_vendor, has_usable_udmabuf
from simbox.paths import SimboxPaths

_PROC_CPUINFO = Path("/proc/cpuinfo")
_PROC_SWAPS = Path("/proc/swaps")
_PROC_MOUNTS = Path("/proc/self/mounts")
_SYS_KSM_DIR = Path("/sys/kernel/mm/ksm")
_SYS_THP_ENABLED = Path("/sys/kernel/mm/transparent_hugepage/enabled")
_SYS_KVM_AMD_AVIC = Path("/sys/module/kvm_amd/parameters/avic")
_SYS_KVM_INTEL_APICV = Path("/sys/module/kvm_intel/parameters/enable_apicv")
_PROC_IO_URING_DISABLED = Path("/proc/sys/kernel/io_uring_disabled")
_DEV_KVM = Path("/dev/kvm")

_CREATE_PRIVATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _fz.O_NOFOLLOW | _fz.O_CLOEXEC


@dataclass(frozen=True)
class HostTuneItem:
    """Single Linux host performance tuning audit item."""

    key: str
    title: str
    status: str  # "optimal" | "tunable" | "info"
    summary: str
    impact: str
    remediation: str = ""
    weight: int = 10

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key": self.key,
            "title": self.title,
            "status": self.status,
            "summary": self.summary,
            "impact": self.impact,
            "weight": self.weight,
        }
        if self.remediation:
            out["remediation"] = self.remediation
        return out


@dataclass(frozen=True)
class HostTurboReport:
    """Cross-vendor (Intel/AMD/NVIDIA + x86_64/aarch64) host performance tuning report."""

    arch: str
    cpu_vendor: str
    gpu_vendor: str
    score: int
    max_score: int
    items: tuple[HostTuneItem, ...]
    shader_cache_env: dict[str, str] = field(default_factory=dict)
    applied_actions: tuple[str, ...] = ()

    @property
    def score_pct(self) -> int:
        return 100 if self.max_score <= 0 else round((self.score / self.max_score) * 100)

    def to_dict(self) -> dict[str, Any]:
        return {
            "arch": self.arch,
            "cpu_vendor": self.cpu_vendor,
            "gpu_vendor": self.gpu_vendor,
            "score": self.score,
            "max_score": self.max_score,
            "score_pct": self.score_pct,
            "items": [item.to_dict() for item in self.items],
            "shader_cache_env": dict(self.shader_cache_env),
            "applied_actions": list(self.applied_actions),
        }


def _detect_cpu_vendor(cpuinfo_path: Path | None = None) -> str:
    low = (
        _fz.read_bounded_sysfs_text(cpuinfo_path or _PROC_CPUINFO, max_bytes=32768) or ""
    ).lower()
    if "authenticamd" in low:
        return "amd"
    if "genuineintel" in low:
        return "intel"
    return "arm64" if platform.machine().lower() in {"aarch64", "arm64"} else "unknown"


def _detect_zram_and_disk_swap(swaps_path: Path | None = None) -> tuple[bool, bool]:
    txt = _fz.read_bounded_sysfs_text(swaps_path or _PROC_SWAPS, max_bytes=16384) or ""
    has_zram = has_disk = False
    for line in txt.splitlines()[1:]:
        parts = line.split()
        if parts:
            if parts[0].startswith("/dev/zram"):
                has_zram = True
            else:
                has_disk = True
    return has_zram, has_disk


def _detect_reflink_fstype(target_dir: Path, mounts_path: Path | None = None) -> str | None:
    txt = _fz.read_bounded_sysfs_text(mounts_path or _PROC_MOUNTS, max_bytes=65536) or ""
    try:
        resolved = target_dir.expanduser().resolve()
    except (OSError, RuntimeError):
        resolved = target_dir.absolute()
    return parse_mount_fstype(txt, resolved)


def build_turbo_gpu_env(
    paths: SimboxPaths, gpu_vendor: str, *, driver_name: str = ""
) -> dict[str, str]:
    """Build persistent Vulkan shader pipeline cache env vars for AMD, Intel, NVIDIA, or NVK."""
    use_mesa = gpu_vendor in {"amd", "intel", "cpu", "other", "virtual"} or (
        gpu_vendor == "nvidia" and "nvk" in driver_name.lower()
    )
    if use_mesa:
        return {
            "MESA_SHADER_CACHE_DIR": str(paths.shader_cache_dir / "mesa"),
            "MESA_SHADER_CACHE_MAX_SIZE": "2G",
            "MESA_SHADER_CACHE_DISABLE": "false",
        }
    if gpu_vendor == "nvidia":
        return {
            "__GL_SHADER_DISK_CACHE": "1",
            "__GL_SHADER_DISK_CACHE_PATH": str(paths.shader_cache_dir / "nvidia"),
            "__GL_SHADER_DISK_CACHE_SIZE": str(2 * 1024 * 1024 * 1024),
            "__GL_SHADER_DISK_CACHE_SKIP_CLEANUP": "1",
        }
    return {}


def _open_private_dir_no_follow(
    target: Path | str, *, dir_fd: int | None = None, display_path: Path | None = None
) -> int:
    """Create or open a non-symlink directory owned by current UID, chmod 0o700, and return fd."""
    label = display_path if display_path is not None else Path(target)
    if dir_fd is None:
        p = Path(target)
        if os.path.islink(p):
            raise HostCheckError(f"Refusing symlinked shader cache directory: {label}")
        p.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileExistsError):
            os.mkdir(p, 0o700)
        open_target: str | Path = p
    else:
        open_target = str(target)
        try:
            st0 = os.lstat(open_target, dir_fd=dir_fd)
        except FileNotFoundError:
            st0 = None
        if st0 is not None and stat.S_ISLNK(st0.st_mode):
            raise HostCheckError(f"Refusing symlinked shader cache directory: {label}")
        with contextlib.suppress(FileExistsError):
            os.mkdir(open_target, 0o700, dir_fd=dir_fd)

    fd = -1
    try:
        fd = (
            os.open(open_target, _fz.O_DIR_RO)
            if dir_fd is None
            else os.open(open_target, _fz.O_DIR_RO, dir_fd=dir_fd)
        )
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise HostCheckError(f"Shader cache path is not a directory: {label}")
        if st.st_uid != os.geteuid():
            raise HostCheckError(f"Shader cache directory not owned by current user: {label}")
        os.fchmod(fd, 0o700)
        out_fd, fd = fd, -1
        return out_fd
    finally:
        _fz.close_fds(fd)


def apply_host_shader_cache(
    paths: SimboxPaths, gpu_vendor: str, *, driver_name: str = ""
) -> tuple[dict[str, str], list[str]]:
    """Create persistent 0o700 GPU shader cache directories and write `env.sh` atomically."""
    env = build_turbo_gpu_env(paths, gpu_vendor, driver_name=driver_name)
    applied: list[str] = []
    root_fd = -1
    try:
        root_fd = _open_private_dir_no_follow(paths.shader_cache_dir)
        for key in ("MESA_SHADER_CACHE_DIR", "__GL_SHADER_DISK_CACHE_PATH"):
            if raw_dir := env.get(key):
                d = Path(raw_dir)
                _fz.close_fds(_open_private_dir_no_follow(d.name, dir_fd=root_fd, display_path=d))
                applied.append(f"Prepared persistent shader cache directory: {d}")

        lines = [
            "# Generated by simbox host tune --apply (persistent Vulkan/Metal shader cache)",
            *[f"export {k}={shlex.quote(v)}" for k, v in sorted(env.items())],
            "",
        ]
        payload = "\n".join(lines).encode("utf-8")
        env_script = paths.shader_cache_dir / "env.sh"
        try:
            st = os.lstat("env.sh", dir_fd=root_fd)
        except FileNotFoundError:
            st = None
        if st is not None and not stat.S_ISREG(st.st_mode):
            raise HostCheckError(
                f"Refusing to overwrite symlink or non-regular file at {env_script}"
            )
        tmp_name = f".env-{secrets.token_hex(6)}.tmp"
        tmp_fd = -1
        published = False
        try:
            tmp_fd = os.open(tmp_name, _CREATE_PRIVATE_FLAGS, 0o600, dir_fd=root_fd)
            view = memoryview(payload)
            while view:
                written = os.write(tmp_fd, view)
                if written <= 0:
                    raise OSError("Short write creating shader cache env.sh")
                view = view[written:]
            os.fchmod(tmp_fd, 0o600)
            os.fsync(tmp_fd)
            os.close(tmp_fd)
            tmp_fd = -1
            os.replace(tmp_name, "env.sh", src_dir_fd=root_fd, dst_dir_fd=root_fd)
            published = True
            with contextlib.suppress(OSError):
                os.fsync(root_fd)
        finally:
            _fz.close_fds(tmp_fd)
            if not published:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name, dir_fd=root_fd)
        applied.append(f"Wrote portable shader cache profile: {env_script}")
    except HostCheckError:
        raise
    except (OSError, UnicodeEncodeError) as exc:
        raise HostCheckError(f"Failed to configure persistent GPU shader cache: {exc}") from exc
    finally:
        _fz.close_fds(root_fd)
    return env, applied


def _primary_gpu_vendor(
    gpus: Sequence[Mapping[str, str]], vulkan_probe_ok: bool
) -> tuple[str, str]:
    hw_gpus = [g for g in gpus if not is_software_vulkan_gpu(dict(g))]
    if hw_gpus:
        primary = hw_gpus[0]
        vid = str(primary.get("vendor_id", "")).strip().lower().removeprefix("0x").lstrip("0")
        driver = str(primary.get("driver_name", ""))
        gpu_type = (
            "virtual" if primary.get("device_type") == "PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU" else ""
        )
        vendor = classify_gpu_vendor(
            pci=f"{vid}:0000" if vid else "",
            name=str(primary.get("device_name", "")),
            driver=driver,
            gpu_type=gpu_type,
        )
        return vendor, driver
    return ("unknown" if (not gpus and not vulkan_probe_ok) else "cpu"), ""


def _shader_cache_item(
    paths: SimboxPaths, gpu_vendor: str, shader_env: Mapping[str, str]
) -> HostTuneItem:
    title = f"Vulkan Shader Pipeline Cache ({gpu_vendor.upper()})"
    if gpu_vendor == "unknown":
        return HostTuneItem(
            "shader_cache",
            title,
            "tunable",
            "Vulkan GPU probe unavailable; skipped shader cache configuration",
            "Cannot configure vendor shader cache until Vulkan GPU detection succeeds",
            "Install vulkan-tools (vulkaninfo) and GPU Vulkan ICD drivers, "
            "then run 'simbox host tune --apply'.",
            15,
        )
    env_script = paths.shader_cache_dir / "env.sh"
    use_nv = "__GL_SHADER_DISK_CACHE_PATH" in shader_env
    vendor_dir = paths.shader_cache_dir / ("nvidia" if use_nv else "mesa")
    vendor_key = "__GL_SHADER_DISK_CACHE_PATH" if use_nv else "MESA_SHADER_CACHE_DIR"
    prepared = (
        not paths.shader_cache_dir.is_symlink()
        and env_script.is_file()
        and not env_script.is_symlink()
        and vendor_dir.is_dir()
        and not vendor_dir.is_symlink()
    )
    host_ready = bool(os.environ.get(vendor_key, "").strip())
    if use_nv:
        disabled_var = (
            "__GL_SHADER_DISK_CACHE=0"
            if os.environ.get("__GL_SHADER_DISK_CACHE", "").strip() == "0"
            else ""
        )
    else:
        raw_dis = os.environ.get("MESA_SHADER_CACHE_DISABLE", "").strip()
        disabled_var = (
            f"MESA_SHADER_CACHE_DISABLE={raw_dis}"
            if raw_dis.lower() in {"1", "true", "yes"}
            else ""
        )
    enabled = (prepared or host_ready) and not disabled_var
    if disabled_var:
        summary = (
            f"Shader cache prepared ({env_script}) but disabled by {disabled_var}"
            if prepared
            else f"Shader cache explicitly disabled by {disabled_var}"
        )
        fix = f"Unset {disabled_var.split('=', 1)[0]} to enable caching."
    elif prepared:
        summary, fix = f"Persistent shader cache enabled ({env_script})", ""
    elif host_ready:
        summary, fix = f"Host {vendor_key} configured", ""
    else:
        summary = (
            f"Default ephemeral cache ({gpu_vendor.upper()}); first-launch Metal shaders recompile"
        )
        fix = "Run 'simbox host tune --apply' (no root required)."
    return HostTuneItem(
        "shader_cache",
        title,
        "optimal" if enabled else "tunable",
        summary,
        "Eliminates Metal->SPIR-V pipeline compilation stutters across boots",
        fix,
        15,
    )


def _toggle(
    key: str,
    title: str,
    ok: bool,
    summary: str,
    impact: str,
    fix: str,
    weight: int = 10,
) -> HostTuneItem:
    return HostTuneItem(
        key, title, "optimal" if ok else "tunable", summary, impact, "" if ok else fix, weight
    )


def _gpu_zero_copy_item(gpu_vendor: str, driver_name: str, udmabuf_ok: bool) -> HostTuneItem:
    if gpu_vendor == "nvidia":
        return HostTuneItem(
            "gpu_zero_copy",
            "GPU Zero-Copy Transport (NVIDIA)",
            "optimal",
            "NVIDIA uses VK_EXT_external_memory_host direct zero-copy (/dev/udmabuf not needed)",
            "Full 60fps Metal IOSurface zero-copy on NVIDIA Vulkan",
            weight=20,
        )
    if gpu_vendor in {"amd", "intel"}:
        return _toggle(
            "gpu_zero_copy",
            f"GPU Zero-Copy Transport ({gpu_vendor.upper()} /dev/udmabuf)",
            udmabuf_ok,
            "/dev/udmabuf is R/W (zero-copy DMA-BUF active)"
            if udmabuf_ok
            else "/dev/udmabuf not R/W — falling back to mirrored CPU copies",
            "Eliminates per-frame IOSurface memcpy overhead (~60fps Metal)",
            'Add udev rule: KERNEL=="udmabuf", GROUP="kvm", MODE="0660" and re-login.',
            20,
        )
    if gpu_vendor in {"virtual", "other"}:
        return HostTuneItem(
            "gpu_zero_copy",
            f"GPU Rendering Mode ({gpu_vendor.upper()} Vulkan)",
            "info",
            f"Hardware/virtualized Vulkan GPU detected ({driver_name or gpu_vendor})",
            "Vulkan Metal acceleration active via host driver",
        )
    if gpu_vendor == "unknown":
        return HostTuneItem(
            "gpu_zero_copy",
            "GPU Rendering Mode (Vulkan Probe Unavailable)",
            "tunable",
            "Vulkan GPU detection unavailable (install vulkan-tools / vulkaninfo)",
            "Cannot verify hardware GPU zero-copy transport until Vulkan is detected",
            "Install vulkan-tools (vulkaninfo) and GPU Vulkan ICD drivers.",
        )
    return HostTuneItem(
        "gpu_zero_copy",
        "GPU Rendering Mode (CPU / Lavapipe)",
        "info",
        "Software Vulkan (lavapipe) — portable headless/CI rendering",
        "Functional without hardware GPU; attach AMD/Intel/NVIDIA GPU for 60fps Metal",
    )


def audit_host_turbo(
    paths: SimboxPaths,
    *,
    gpus: Sequence[Mapping[str, str]] = (),
    apply_userspace: bool = False,
    vulkan_probe_ok: bool = True,
) -> HostTurboReport:
    """Audit host performance across Intel, AMD, NVIDIA, x86_64, and ARM64 Linux."""
    arch = platform.machine().lower()
    cpu_vendor = _detect_cpu_vendor()
    gpu_vendor, driver_name = _primary_gpu_vendor(gpus, vulkan_probe_ok)
    applied: list[str] = []
    if gpu_vendor == "unknown":
        shader_env: dict[str, str] = {}
    elif apply_userspace:
        shader_env, applied = apply_host_shader_cache(paths, gpu_vendor, driver_name=driver_name)
    else:
        shader_env = build_turbo_gpu_env(paths, gpu_vendor, driver_name=driver_name)

    page_sz = os.sysconf("SC_PAGESIZE") if hasattr(os, "sysconf") else 4096
    items: list[HostTuneItem] = [
        _shader_cache_item(paths, gpu_vendor, shader_env),
        _gpu_zero_copy_item(gpu_vendor, driver_name, has_usable_udmabuf()),
    ]

    kvm_irq_specs = {
        "amd": (_SYS_KVM_AMD_AVIC, "AMD-V", "AVIC", "kvm_amd", "avic"),
        "intel": (_SYS_KVM_INTEL_APICV, "Intel VT-x", "APICv", "kvm_intel", "enable_apicv"),
    }
    if cpu_vendor in kvm_irq_specs:
        sysfs_path, brand, feat, mod, param = kvm_irq_specs[cpu_vendor]
        val = (_fz.read_bounded_sysfs_text(sysfs_path) or "").lower()
        items.append(
            _toggle(
                "kvm_irq_accel",
                f"{brand} Hardware Interrupt Virtualization ({feat})",
                val in {"1", "y", "yes", "true"},
                f"{mod}.{param}={val or 'unknown'}",
                "Reduces macOS KVM VM-exits by 10-20% under high I/O & UI frame rates",
                f"Add 'options {mod} {param}=1' to /etc/modprobe.d/kvm.conf and reboot.",
                15,
            )
        )
    elif arch in {"aarch64", "arm64"}:
        try:
            kvm_ok = stat.S_ISCHR(os.stat(_DEV_KVM).st_mode) and os.access(
                _DEV_KVM, os.R_OK | os.W_OK
            )
        except OSError:
            kvm_ok = False
        items.append(
            _toggle(
                "kvm_irq_accel",
                "ARM64 Native KVM Acceleration",
                kvm_ok,
                f"/dev/kvm {'R/W' if kvm_ok else 'unavailable'} "
                f"(host page size: {page_sz // 1024} KiB)",
                "Zero-translation native ARM64 KVM speed (98-100% native)",
                "Enable KVM and add user to the 'kvm' group.",
                20,
            )
        )

    ksm_on = _fz.read_bounded_sysfs_text(_SYS_KSM_DIR / "run") == "1"
    ksm_pages = _fz.parse_bounded_ascii_int(
        _fz.read_bounded_sysfs_text(_SYS_KSM_DIR / "pages_sharing") or ""
    )
    saved_mib = ((ksm_pages * page_sz) / (1024 * 1024)) if ksm_pages is not None else 0.0
    has_zram, has_disk_swap = _detect_zram_and_disk_swap()
    zram_only = has_zram and not has_disk_swap
    thp_raw = _fz.read_bounded_sysfs_text(_SYS_THP_ENABLED) or ""
    thp_ok = "[madvise]" in thp_raw or "[always]" in thp_raw
    uring_raw = _fz.read_bounded_sysfs_text(_PROC_IO_URING_DISABLED)
    uring_item = (
        HostTuneItem(
            "io_uring",
            "Linux io_uring Async Disk I/O",
            "info",
            "kernel.io_uring_disabled sysctl unavailable on this kernel",
            "Accelerates QEMU macOS NVMe/virtio-blk disk queues when supported",
        )
        if uring_raw is None
        else _toggle(
            "io_uring",
            "Linux io_uring Async Disk I/O",
            uring_raw == "0",
            "Enabled (kernel.io_uring_disabled=0)"
            if uring_raw == "0"
            else f"Restricted (kernel.io_uring_disabled={uring_raw})",
            "Accelerates QEMU macOS NVMe/virtio-blk disk queues",
            "sudo sysctl -w kernel.io_uring_disabled=0",
        )
    )
    fs_type = _detect_reflink_fstype(paths.home)
    reflink_ok = fs_type in {"btrfs", "xfs", "bcachefs"}
    items.extend(
        [
            _toggle(
                "ksm",
                "Kernel Same-page Merging (KSM)",
                ksm_on,
                f"Active (deduplicating ~{saved_mib:.0f} MiB across devices)"
                if ksm_on
                else "Inactive — multi-device pools won't deduplicate shared iOS runtime pages",
                "Cuts RAM usage by 30-45% when running multiple warm iOS/iPadOS/watchOS devices",
                "Enable KSM: echo 1000 | sudo tee /sys/kernel/mm/ksm/pages_to_scan && "
                "echo 1 | sudo tee /sys/kernel/mm/ksm/run",
                15,
            ),
            _toggle(
                "zram",
                "zram Compressed Memory Swap",
                zram_only,
                "zram-only swap active (fast compressed memory for paused/pooled devices)"
                if zram_only
                else (
                    "zram + disk swap active (x86sim auto mode avoids disk swap to prevent stalls)"
                    if has_zram
                    else "No zram swap detected"
                ),
                "Shrinks idle/frozen devices from ~2.5 GiB to ~600-900 MiB in RAM",
                "Configure systemd zram-generator (zstd) for instant compressed memory pooling.",
            ),
            _toggle(
                "thp",
                "Transparent Huge Pages (THP)",
                thp_ok,
                thp_raw or "unavailable",
                "Cuts TLB misses on 2-8 GiB VM & AOT code caches without statically reserving RAM",
                "echo madvise | sudo tee /sys/kernel/mm/transparent_hugepage/enabled",
            ),
            uring_item,
            HostTuneItem(
                "reflink_fs",
                "Copy-on-Write (Reflink) Filesystem",
                "optimal" if reflink_ok else "info",
                f"{fs_type} (instant zero-copy device cloning & saved states)"
                if reflink_ok
                else f"{fs_type or 'unknown'} (standard copies; btrfs/xfs enables instant clones)",
                "Instant sub-second saved-state restore & multi-device pool cloning",
                weight=5,
            ),
        ]
    )

    score = sum(it.weight for it in items if it.status == "optimal")
    max_score = sum(it.weight for it in items if it.status != "info")
    return HostTurboReport(
        arch, cpu_vendor, gpu_vendor, score, max_score, tuple(items), shader_env, tuple(applied)
    )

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

from simbox.core.host import is_software_vulkan_gpu
from simbox.errors import HostCheckError
from simbox.native.models import classify_gpu_vendor, has_usable_udmabuf
from simbox.paths import SimboxPaths
from simbox.turbo.freeze import parse_bounded_ascii_int, read_bounded_sysfs_text

_PROC_CPUINFO = Path("/proc/cpuinfo")
_PROC_SWAPS = Path("/proc/swaps")
_PROC_MOUNTS = Path("/proc/self/mounts")
_SYS_KSM_DIR = Path("/sys/kernel/mm/ksm")
_SYS_THP_ENABLED = Path("/sys/kernel/mm/transparent_hugepage/enabled")
_SYS_KVM_AMD_AVIC = Path("/sys/module/kvm_amd/parameters/avic")
_SYS_KVM_INTEL_APICV = Path("/sys/module/kvm_intel/parameters/enable_apicv")
_PROC_IO_URING_DISABLED = Path("/proc/sys/kernel/io_uring_disabled")
_DEV_KVM = Path("/dev/kvm")

_parse_bounded_ascii_int = parse_bounded_ascii_int
_read_bounded_sysfs_text = read_bounded_sysfs_text
_is_software_vulkan_gpu = is_software_vulkan_gpu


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
        if self.max_score <= 0:
            return 100
        return round((self.score / self.max_score) * 100)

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
    path = cpuinfo_path if cpuinfo_path is not None else _PROC_CPUINFO
    txt = _read_bounded_sysfs_text(path, max_bytes=32768) or ""
    low = txt.lower()
    if "authenticamd" in low:
        return "amd"
    if "genuineintel" in low:
        return "intel"
    arch = platform.machine().lower()
    if arch in {"aarch64", "arm64"}:
        return "arm64"
    return "unknown"


def _detect_zram_and_disk_swap(swaps_path: Path | None = None) -> tuple[bool, bool]:
    path = swaps_path if swaps_path is not None else _PROC_SWAPS
    txt = _read_bounded_sysfs_text(path, max_bytes=16384) or ""
    has_zram = False
    has_disk_swap = False
    for line in txt.splitlines()[1:]:
        parts = line.split()
        if not parts:
            continue
        dev = parts[0]
        if dev.startswith("/dev/zram"):
            has_zram = True
        else:
            has_disk_swap = True
    return has_zram, has_disk_swap


def _detect_reflink_fstype(target_dir: Path, mounts_path: Path | None = None) -> str | None:
    from simbox.core.host import parse_mount_fstype

    path = mounts_path if mounts_path is not None else _PROC_MOUNTS
    txt = _read_bounded_sysfs_text(path, max_bytes=65536) or ""
    try:
        resolved = target_dir.expanduser().resolve()
    except (OSError, RuntimeError):
        resolved = target_dir.absolute()
    return parse_mount_fstype(txt, resolved)


def build_turbo_gpu_env(
    paths: SimboxPaths,
    gpu_vendor: str,
    *,
    driver_name: str = "",
) -> dict[str, str]:
    """Build persistent Vulkan shader pipeline cache env vars for AMD, Intel, NVIDIA, or NVK."""
    mesa_dir = paths.shader_cache_dir / "mesa"
    nv_dir = paths.shader_cache_dir / "nvidia"
    use_mesa = gpu_vendor in {"amd", "intel", "cpu", "other", "virtual"} or (
        gpu_vendor == "nvidia" and "nvk" in driver_name.lower()
    )
    env: dict[str, str] = {}
    if use_mesa:
        env["MESA_SHADER_CACHE_DIR"] = str(mesa_dir)
        env["MESA_SHADER_CACHE_MAX_SIZE"] = "2G"
        env["MESA_SHADER_CACHE_DISABLE"] = "false"
    if gpu_vendor == "nvidia" and not use_mesa:
        env["__GL_SHADER_DISK_CACHE"] = "1"
        env["__GL_SHADER_DISK_CACHE_PATH"] = str(nv_dir)
        env["__GL_SHADER_DISK_CACHE_SIZE"] = str(2 * 1024 * 1024 * 1024)
        env["__GL_SHADER_DISK_CACHE_SKIP_CLEANUP"] = "1"
    return env


def _open_private_dir_no_follow(
    target: Path | str,
    *,
    dir_fd: int | None = None,
    display_path: Path | None = None,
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
        name = str(target)
        try:
            existing_st = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing_st = None
        if existing_st is not None and stat.S_ISLNK(existing_st.st_mode):
            raise HostCheckError(f"Refusing symlinked shader cache directory: {label}")
        with contextlib.suppress(FileExistsError):
            os.mkdir(name, 0o700, dir_fd=dir_fd)
        open_target = name

    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = (
            os.open(open_target, flags)
            if dir_fd is None
            else os.open(open_target, flags, dir_fd=dir_fd)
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
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def apply_host_shader_cache(
    paths: SimboxPaths,
    gpu_vendor: str,
    *,
    driver_name: str = "",
) -> tuple[dict[str, str], list[str]]:
    """Create persistent 0o700 GPU shader cache directories and write `env.sh` atomically."""
    env = build_turbo_gpu_env(paths, gpu_vendor, driver_name=driver_name)
    applied: list[str] = []
    root_fd = -1
    try:
        root_fd = _open_private_dir_no_follow(paths.shader_cache_dir)
        for key in ("MESA_SHADER_CACHE_DIR", "__GL_SHADER_DISK_CACHE_PATH"):
            raw_dir = env.get(key)
            if raw_dir:
                d = Path(raw_dir)
                sub_fd = _open_private_dir_no_follow(d.name, dir_fd=root_fd, display_path=d)
                with contextlib.suppress(OSError):
                    os.close(sub_fd)
                applied.append(f"Prepared persistent shader cache directory: {d}")

        lines = [
            "# Generated by simbox host tune --apply (persistent Vulkan/Metal shader cache)",
            *[f"export {k}={shlex.quote(v)}" for k, v in sorted(env.items())],
            "",
        ]
        payload = ("\n".join(lines)).encode("utf-8")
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
        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        tmp_fd = -1
        published = False
        try:
            tmp_fd = os.open(tmp_name, create_flags, 0o600, dir_fd=root_fd)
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
            if tmp_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(tmp_fd)
            if not published:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name, dir_fd=root_fd)
        applied.append(f"Wrote portable shader cache profile: {env_script}")
    except HostCheckError:
        raise
    except (OSError, UnicodeEncodeError) as exc:
        raise HostCheckError(f"Failed to configure persistent GPU shader cache: {exc}") from exc
    finally:
        if root_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(root_fd)
    return env, applied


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
    hw_gpus = [g for g in gpus if not _is_software_vulkan_gpu(dict(g))]
    driver_name = ""
    if hw_gpus:
        primary = hw_gpus[0]
        raw_vid = str(primary.get("vendor_id", "")).strip().lower()
        if raw_vid.startswith("0x"):
            raw_vid = raw_vid[2:]
        vid = raw_vid.lstrip("0")
        driver_name = str(primary.get("driver_name", ""))
        gpu_type_arg = (
            "virtual" if primary.get("device_type") == "PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU" else ""
        )
        gpu_vendor = classify_gpu_vendor(
            pci=f"{vid}:0000" if vid else "",
            name=str(primary.get("device_name", "")),
            driver=driver_name,
            gpu_type=gpu_type_arg,
        )
    elif gpus:
        gpu_vendor = "cpu"
    elif not vulkan_probe_ok:
        gpu_vendor = "unknown"
    else:
        gpu_vendor = "cpu"

    applied: list[str] = []
    if gpu_vendor == "unknown":
        shader_env: dict[str, str] = {}
    elif apply_userspace:
        shader_env, applied = apply_host_shader_cache(paths, gpu_vendor, driver_name=driver_name)
    else:
        shader_env = build_turbo_gpu_env(paths, gpu_vendor, driver_name=driver_name)

    items: list[HostTuneItem] = []

    # 1. Persistent Vulkan / Metal shader pipeline cache (vendor-matched + effective env check)
    if gpu_vendor == "unknown":
        items.append(
            HostTuneItem(
                key="shader_cache",
                title="Vulkan Shader Pipeline Cache (UNKNOWN)",
                status="tunable",
                summary="Vulkan GPU probe unavailable; skipped shader cache configuration",
                impact="Cannot configure vendor shader cache until Vulkan GPU detection succeeds",
                remediation=(
                    "Install vulkan-tools (vulkaninfo) and GPU Vulkan ICD drivers, "
                    "then run 'simbox host tune --apply'."
                ),
                weight=15,
            )
        )
    else:
        env_script = paths.shader_cache_dir / "env.sh"
        use_nv_cache = "__GL_SHADER_DISK_CACHE_PATH" in shader_env
        vendor_cache_dir = paths.shader_cache_dir / ("nvidia" if use_nv_cache else "mesa")
        vendor_env_key = "__GL_SHADER_DISK_CACHE_PATH" if use_nv_cache else "MESA_SHADER_CACHE_DIR"
        simbox_cache_prepared = (
            not paths.shader_cache_dir.is_symlink()
            and env_script.is_file()
            and not env_script.is_symlink()
            and vendor_cache_dir.is_dir()
            and not vendor_cache_dir.is_symlink()
        )
        host_env_cache_ready = bool(os.environ.get(vendor_env_key, "").strip())
        if use_nv_cache:
            explicit_disable_var = (
                "__GL_SHADER_DISK_CACHE=0"
                if os.environ.get("__GL_SHADER_DISK_CACHE", "").strip() == "0"
                else ""
            )
        else:
            mesa_disable_val = os.environ.get("MESA_SHADER_CACHE_DISABLE", "").strip().lower()
            explicit_disable_var = (
                f"MESA_SHADER_CACHE_DISABLE="
                f"{os.environ.get('MESA_SHADER_CACHE_DISABLE', '').strip()}"
                if mesa_disable_val in {"1", "true", "yes"}
                else ""
            )

        cache_enabled = (simbox_cache_prepared or host_env_cache_ready) and not explicit_disable_var
        if explicit_disable_var:
            cache_summary = (
                f"Shader cache prepared ({env_script}) but disabled by {explicit_disable_var}"
                if simbox_cache_prepared
                else f"Shader cache explicitly disabled by {explicit_disable_var}"
            )
            cache_remediation = f"Unset {explicit_disable_var.split('=', 1)[0]} to enable caching."
        elif simbox_cache_prepared:
            cache_summary = f"Persistent shader cache enabled ({env_script})"
            cache_remediation = ""
        elif host_env_cache_ready:
            cache_summary = f"Host {vendor_env_key} configured"
            cache_remediation = ""
        else:
            cache_summary = (
                f"Default ephemeral cache ({gpu_vendor.upper()}); "
                "first-launch Metal shaders recompile"
            )
            cache_remediation = "Run 'simbox host tune --apply' (no root required)."

        items.append(
            HostTuneItem(
                key="shader_cache",
                title=f"Vulkan Shader Pipeline Cache ({gpu_vendor.upper()})",
                status="optimal" if cache_enabled else "tunable",
                summary=cache_summary,
                impact="Eliminates Metal->SPIR-V pipeline compilation stutters across boots",
                remediation=cache_remediation,
                weight=15,
            )
        )

    # 2. Zero-copy GPU buffer sharing (/dev/udmabuf vs NVIDIA direct)
    udmabuf_ok = has_usable_udmabuf()
    if gpu_vendor == "nvidia":
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title="GPU Zero-Copy Transport (NVIDIA)",
                status="optimal",
                summary=(
                    "NVIDIA uses VK_EXT_external_memory_host direct zero-copy "
                    "(/dev/udmabuf not needed)"
                ),
                impact="Full 60fps Metal IOSurface zero-copy on NVIDIA Vulkan",
                weight=20,
            )
        )
    elif gpu_vendor in {"amd", "intel"}:
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title=f"GPU Zero-Copy Transport ({gpu_vendor.upper()} /dev/udmabuf)",
                status="optimal" if udmabuf_ok else "tunable",
                summary=(
                    "/dev/udmabuf is R/W (zero-copy DMA-BUF active)"
                    if udmabuf_ok
                    else "/dev/udmabuf not R/W — falling back to mirrored CPU copies"
                ),
                impact="Eliminates per-frame IOSurface memcpy overhead (~60fps Metal)",
                remediation=(
                    ""
                    if udmabuf_ok
                    else 'Add udev rule: KERNEL=="udmabuf", GROUP="kvm", MODE="0660" and re-login.'
                ),
                weight=20,
            )
        )
    elif gpu_vendor in {"virtual", "other"}:
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title=f"GPU Rendering Mode ({gpu_vendor.upper()} Vulkan)",
                status="info",
                summary=f"Hardware/virtualized Vulkan GPU detected ({driver_name or gpu_vendor})",
                impact="Vulkan Metal acceleration active via host driver",
                weight=10,
            )
        )
    elif gpu_vendor == "unknown":
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title="GPU Rendering Mode (Vulkan Probe Unavailable)",
                status="tunable",
                summary="Vulkan GPU detection unavailable (install vulkan-tools / vulkaninfo)",
                impact="Cannot verify hardware GPU zero-copy transport until Vulkan is detected",
                remediation="Install vulkan-tools (vulkaninfo) and GPU Vulkan ICD drivers.",
                weight=10,
            )
        )
    else:
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title="GPU Rendering Mode (CPU / Lavapipe)",
                status="info",
                summary="Software Vulkan (lavapipe) — portable headless/CI rendering",
                impact=(
                    "Functional without hardware GPU; attach AMD/Intel/NVIDIA GPU for 60fps Metal"
                ),
                weight=10,
            )
        )

    # 3. KVM interrupt virtualization (AMD AVIC / Intel APICv / ARM64 native KVM)
    if cpu_vendor == "amd":
        avic_val = (_read_bounded_sysfs_text(_SYS_KVM_AMD_AVIC) or "").lower()
        avic_on = avic_val in {"1", "y", "yes", "true"}
        items.append(
            HostTuneItem(
                key="kvm_irq_accel",
                title="AMD-V Hardware Interrupt Virtualization (AVIC)",
                status="optimal" if avic_on else "tunable",
                summary=f"kvm_amd.avic={avic_val or 'unknown'}",
                impact="Reduces macOS KVM VM-exits by 10-20% under high I/O & UI frame rates",
                remediation=(
                    ""
                    if avic_on
                    else "Add 'options kvm_amd avic=1' to /etc/modprobe.d/kvm.conf and reboot."
                ),
                weight=15,
            )
        )
    elif cpu_vendor == "intel":
        apicv_val = (_read_bounded_sysfs_text(_SYS_KVM_INTEL_APICV) or "").lower()
        apicv_on = apicv_val in {"1", "y", "yes", "true"}
        items.append(
            HostTuneItem(
                key="kvm_irq_accel",
                title="Intel VT-x Hardware Interrupt Virtualization (APICv)",
                status="optimal" if apicv_on else "tunable",
                summary=f"kvm_intel.enable_apicv={apicv_val or 'unknown'}",
                impact="Reduces macOS KVM VM-exits by 10-20% under high I/O & UI frame rates",
                remediation=(
                    ""
                    if apicv_on
                    else (
                        "Add 'options kvm_intel enable_apicv=1' to "
                        "/etc/modprobe.d/kvm.conf and reboot."
                    )
                ),
                weight=15,
            )
        )
    elif arch in {"aarch64", "arm64"}:
        try:
            kvm_st = os.stat(_DEV_KVM)
            kvm_ok = stat.S_ISCHR(kvm_st.st_mode) and os.access(_DEV_KVM, os.R_OK | os.W_OK)
        except OSError:
            kvm_ok = False
        page_sz = os.sysconf("SC_PAGESIZE") if hasattr(os, "sysconf") else 4096
        items.append(
            HostTuneItem(
                key="kvm_irq_accel",
                title="ARM64 Native KVM Acceleration",
                status="optimal" if kvm_ok else "tunable",
                summary=(
                    f"/dev/kvm {'R/W' if kvm_ok else 'unavailable'} "
                    f"(host page size: {page_sz // 1024} KiB)"
                ),
                impact="Zero-translation native ARM64 KVM speed (98-100% native)",
                remediation="" if kvm_ok else "Enable KVM and add user to the 'kvm' group.",
                weight=20,
            )
        )

    # 4. KSM (Kernel Same-page Merging) for multi-device warm pools
    ksm_run = _read_bounded_sysfs_text(_SYS_KSM_DIR / "run")
    ksm_sharing = _read_bounded_sysfs_text(_SYS_KSM_DIR / "pages_sharing") or ""
    ksm_on = ksm_run == "1"
    saved_mib = 0.0
    ksm_pages = _parse_bounded_ascii_int(ksm_sharing)
    if ksm_pages is not None:
        page_sz = os.sysconf("SC_PAGESIZE") if hasattr(os, "sysconf") else 4096
        saved_mib = (ksm_pages * page_sz) / (1024 * 1024)
    items.append(
        HostTuneItem(
            key="ksm",
            title="Kernel Same-page Merging (KSM)",
            status="optimal" if ksm_on else "tunable",
            summary=(
                f"Active (deduplicating ~{saved_mib:.0f} MiB across devices)"
                if ksm_on
                else "Inactive — multi-device pools won't deduplicate shared iOS runtime pages"
            ),
            impact="Cuts RAM usage by 30-45% when running multiple warm iOS/iPadOS/watchOS devices",
            remediation=(
                ""
                if ksm_on
                else (
                    "Enable KSM: echo 1000 | sudo tee /sys/kernel/mm/ksm/pages_to_scan && "
                    "echo 1 | sudo tee /sys/kernel/mm/ksm/run"
                )
            ),
            weight=15,
        )
    )

    # 5. zram compressed RAM swap (enables x86sim device swap without SSD wear)
    has_zram, has_disk_swap = _detect_zram_and_disk_swap()
    zram_only = has_zram and not has_disk_swap
    items.append(
        HostTuneItem(
            key="zram",
            title="zram Compressed Memory Swap",
            status="optimal" if zram_only else "tunable",
            summary=(
                "zram-only swap active (fast compressed memory for paused/pooled devices)"
                if zram_only
                else (
                    "zram + disk swap active (x86sim auto mode avoids disk swap to prevent stalls)"
                    if has_zram
                    else "No zram swap detected"
                )
            ),
            impact="Shrinks idle/frozen devices from ~2.5 GiB to ~600-900 MiB in RAM",
            remediation=(
                ""
                if zram_only
                else (
                    "Configure systemd zram-generator (zstd) for instant compressed memory pooling."
                )
            ),
            weight=10,
        )
    )

    # 6. Transparent Huge Pages (madvise/always — zero static RAM reservation)
    thp_raw = _read_bounded_sysfs_text(_SYS_THP_ENABLED) or ""
    thp_ok = "[madvise]" in thp_raw or "[always]" in thp_raw
    items.append(
        HostTuneItem(
            key="thp",
            title="Transparent Huge Pages (THP)",
            status="optimal" if thp_ok else "tunable",
            summary=thp_raw or "unavailable",
            impact=(
                "Cuts TLB misses on 2-8 GiB VM & AOT code caches without statically reserving RAM"
            ),
            remediation=(
                ""
                if thp_ok
                else "echo madvise | sudo tee /sys/kernel/mm/transparent_hugepage/enabled"
            ),
            weight=10,
        )
    )

    # 7. Linux io_uring asynchronous disk I/O
    uring_raw = _read_bounded_sysfs_text(_PROC_IO_URING_DISABLED)
    if uring_raw is None:
        items.append(
            HostTuneItem(
                key="io_uring",
                title="Linux io_uring Async Disk I/O",
                status="info",
                summary="kernel.io_uring_disabled sysctl unavailable on this kernel",
                impact="Accelerates QEMU macOS NVMe/virtio-blk disk queues when supported",
                weight=10,
            )
        )
    else:
        uring_ok = uring_raw == "0"
        items.append(
            HostTuneItem(
                key="io_uring",
                title="Linux io_uring Async Disk I/O",
                status="optimal" if uring_ok else "tunable",
                summary=(
                    "Enabled (kernel.io_uring_disabled=0)"
                    if uring_ok
                    else f"Restricted (kernel.io_uring_disabled={uring_raw})"
                ),
                impact="Accelerates QEMU macOS NVMe/virtio-blk disk queues",
                remediation=("" if uring_ok else "sudo sysctl -w kernel.io_uring_disabled=0"),
                weight=10,
            )
        )

    # 8. Reflink / CoW filesystem for instant saved-state & pool device cloning
    fs_type = _detect_reflink_fstype(paths.home)
    reflink_ok = fs_type in {"btrfs", "xfs", "bcachefs"}
    items.append(
        HostTuneItem(
            key="reflink_fs",
            title="Copy-on-Write (Reflink) Filesystem",
            status="optimal" if reflink_ok else "info",
            summary=(
                f"{fs_type} (instant zero-copy device cloning & saved states)"
                if reflink_ok
                else f"{fs_type or 'unknown'} (standard copies; btrfs/xfs enables instant clones)"
            ),
            impact="Instant sub-second saved-state restore & multi-device pool cloning",
            weight=5,
        )
    )

    score = sum(it.weight for it in items if it.status == "optimal")
    max_score = sum(it.weight for it in items if it.status != "info")
    return HostTurboReport(
        arch=arch,
        cpu_vendor=cpu_vendor,
        gpu_vendor=gpu_vendor,
        score=score,
        max_score=max_score,
        items=tuple(items),
        shader_cache_env=shader_env,
        applied_actions=tuple(applied),
    )

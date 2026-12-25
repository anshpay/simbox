#!/usr/bin/env bash
set -euo pipefail

# Idempotent OpenCore overlay installer for reims-vgpu macOS 27 x86-64 hybrid drivers.
# Compatible with macOS /bin/bash 3.2 and Apple Xcode/CLT Python 3.9+.

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <path-to-EFI/OC-or-config.plist>" >&2
  exit 2
fi

TARGET_ARG="$1"
# shellcheck disable=SC1007
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd -P)"
MANIFEST_PATH="$SCRIPT_DIR/driver-manifest.json"
OVERLAY_PLIST="$SCRIPT_DIR/opencore-reims-overlay.plist"

if [ ! -f "$MANIFEST_PATH" ] || [ ! -f "$OVERLAY_PLIST" ]; then
  echo "error: driver-manifest.json or opencore-reims-overlay.plist missing in $SCRIPT_DIR" >&2
  exit 1
fi

PYTHON_BIN=""
for candidate in python3 /usr/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  if "$candidate" -c 'import sys' >/dev/null 2>&1; then
    PYTHON_BIN="$candidate"
    break
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  echo "error: a working python3 (Xcode/CLT or Homebrew) is required" >&2
  exit 1
fi

"$PYTHON_BIN" - "$SCRIPT_DIR" "$TARGET_ARG" <<'PYEOF'
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import shutil
import stat
import sys
import tempfile
from collections.abc import Iterator
from contextlib import suppress
from pathlib import Path
from typing import Any, BinaryIO

APPLE_BOOT_ARGS_GUID = "__APPLE_BOOT_ARGS_GUID__"
HASH_CHUNK = 1024 * 1024
MAX_SYMLINK_HOPS = 40


def fail(message: str) -> SystemExit:
    return SystemExit("error: " + message)


def fsync_dir(directory: Path) -> None:
    try:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        with suppress(OSError):
            os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def open_regular_nofollow(path: Path) -> tuple[BinaryIO, os.stat_result]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise RuntimeError(f"Unsupported non-regular file: {path}")
    return os.fdopen(fd, "rb"), st


def rmtree_writable(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
        return
    with suppress(OSError):
        path.chmod(0o700)
    for dirpath, dirnames, _ in os.walk(path):
        for name in dirnames:
            sub = Path(dirpath, name)
            if not sub.is_symlink():
                with suppress(OSError):
                    sub.chmod(0o700)
    shutil.rmtree(path)


def validate_symlink(entry_path: Path, raw_target: str, resolved_root: Path) -> None:
    if not raw_target or "\x00" in raw_target or os.path.isabs(raw_target):
        raise RuntimeError(f"Unsafe symlink target at {entry_path}")
    cur_parts = list(entry_path.parent.relative_to(resolved_root).parts)
    pending = raw_target.split("/")
    hops = 0
    while pending:
        part = pending.pop(0)
        if not part or part == ".":
            continue
        if part == "..":
            if not cur_parts:
                raise RuntimeError(f"Escaping symlink at {entry_path}")
            cur_parts.pop()
            continue
        cur_parts.append(part)
        cand = resolved_root.joinpath(*cur_parts)
        try:
            st = os.lstat(cand)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > MAX_SYMLINK_HOPS:
                raise RuntimeError(f"Symlink loop at {entry_path}")
            nxt = os.readlink(cand)
            if not nxt or "\x00" in nxt or os.path.isabs(nxt):
                raise RuntimeError(f"Unsafe chained symlink at {cand}")
            cur_parts.pop()
            pending = nxt.split("/") + pending


def bundle_entries(root: Path) -> Iterator[tuple[Path, os.stat_result]]:
    """Yield every entry below ``root``, folders before their contents, in a fixed order.

    Links are checked to stay inside ``root``; anything but a link, folder or file is refused.
    """
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            entry = Path(dirpath, name)
            st = os.lstat(entry)
            if stat.S_ISLNK(st.st_mode):
                validate_symlink(entry, os.readlink(entry), root)
            elif not stat.S_ISDIR(st.st_mode) and not stat.S_ISREG(st.st_mode):
                raise RuntimeError(f"Unsupported special entry: {entry}")
            yield entry, st


def hash_artifact(artifact_path: Path) -> str:
    mode = os.lstat(artifact_path).st_mode
    if stat.S_ISLNK(mode):
        raise RuntimeError(f"Staged artifact must not be a symlink: {artifact_path}")
    h = hashlib.sha256()

    def add_file(path: Path, rel: bytes | None = None) -> None:
        fh, st = open_regular_nofollow(path)
        with fh:
            if rel is not None:
                h.update(b"F\0" + rel + b"\0" + str(st.st_size).encode() + b"\0")
            while chunk := fh.read(HASH_CHUNK):
                h.update(chunk)

    if stat.S_ISREG(mode):
        add_file(artifact_path)
    elif stat.S_ISDIR(mode):
        root = artifact_path.resolve()
        for entry, st in bundle_entries(root):
            rel = entry.relative_to(root).as_posix().encode()
            if stat.S_ISLNK(st.st_mode):
                h.update(b"L\0" + rel + b"\0" + os.readlink(entry).encode() + b"\0")
            elif stat.S_ISDIR(st.st_mode):
                h.update(b"D\0" + rel + b"\0")
            else:
                add_file(entry, rel)
    else:
        raise RuntimeError(f"Unsupported artifact type: {artifact_path}")
    return h.hexdigest()


def atomic_write_bytes(target: Path, payload: bytes, mode: int) -> None:
    fd, name = tempfile.mkstemp(dir=target.parent, prefix=".simbox-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(name, mode)
        os.replace(name, target)
    except BaseException:
        with suppress(OSError):
            os.unlink(name)
        raise
    fsync_dir(target.parent)


def copy_regular_file_safe(src: Path, dst: Path) -> None:
    src_fh, st = open_regular_nofollow(src)
    with src_fh, dst.open("wb") as dst_fh:
        shutil.copyfileobj(src_fh, dst_fh, HASH_CHUNK)
        dst_fh.flush()
        os.fsync(dst_fh.fileno())
    dst.chmod((st.st_mode & 0o777) | 0o600)


def stage_kext_dir(src: Path, stage_kext: Path) -> None:
    src_mode = os.lstat(src).st_mode
    if not stat.S_ISDIR(src_mode):
        raise RuntimeError(f"Staged kext must be a real directory: {src}")
    root = src.resolve()
    stage_kext.mkdir()
    stage_kext.chmod((src_mode & 0o777) | 0o700)
    for entry, st in bundle_entries(root):
        dst = stage_kext / entry.relative_to(root)
        if stat.S_ISLNK(st.st_mode):
            os.symlink(os.readlink(entry), dst)
        elif stat.S_ISDIR(st.st_mode):
            dst.mkdir()
            dst.chmod((st.st_mode & 0o777) | 0o700)
        else:
            copy_regular_file_safe(entry, dst)
    fsync_dir(stage_kext)


def is_safe_artifact_name(name: str) -> bool:
    return (
        name not in ("", ".")
        and name == name.strip()
        and not any(part in name for part in ("/", "\\", ".."))
        and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name)
    )


def check_digest(path: Path, label: str, expected: str) -> None:
    actual = hash_artifact(path)
    if actual != expected:
        raise fail(f"checksum mismatch for {label}: expected {expected}, got {actual}")


def section(parent: dict[str, Any], key: str, label: str, kind: type = dict) -> Any:
    value = parent.setdefault(key, kind())
    if not isinstance(value, kind):
        raise fail(f"config.plist {label} is not a {kind.__name__}")
    return value


def merge_overlay(config: dict[str, Any], overlay: dict[str, Any], kext_names: set[str]) -> None:
    kernel = section(config, "Kernel", "Kernel section")
    kernel["Add"] = [
        item
        for item in section(kernel, "Add", "Kernel -> Add", list)
        if not (isinstance(item, dict) and str(item.get("BundlePath", "")).lower() in kext_names)
    ] + [dict(item) for item in overlay.get("Kernel", {}).get("Add", [])]

    overlay_nvram = overlay.get("NVRAM", {}).get("Add", {}).get(APPLE_BOOT_ARGS_GUID, {})
    overlay_boot_args = overlay_nvram.get("boot-args", "")
    if not isinstance(overlay_boot_args, str) or not overlay_boot_args.strip():
        return
    nvram = section(config, "NVRAM", "NVRAM section")
    nvram_add = section(nvram, "Add", "NVRAM -> Add")
    guid_map = section(
        nvram_add, APPLE_BOOT_ARGS_GUID, f"NVRAM -> Add -> {APPLE_BOOT_ARGS_GUID}"
    )
    boot_args = guid_map.get("boot-args", "")
    if not isinstance(boot_args, str):
        raise fail("config.plist NVRAM boot-args is not a string")
    args = boot_args.split()
    for token in overlay_boot_args.split():
        if token not in args:
            args.append(token)
    guid_map["boot-args"] = " ".join(args)

    nvram_delete = section(nvram, "Delete", "NVRAM -> Delete")
    delete_list = section(
        nvram_delete, APPLE_BOOT_ARGS_GUID, f"NVRAM -> Delete -> {APPLE_BOOT_ARGS_GUID}", list
    )
    if "boot-args" not in delete_list:
        delete_list.append("boot-args")


def roll_back(swaps: list[tuple[Path, Path, Path | None]]) -> list[str]:
    """Put the previous kexts back, newest swap first, and report what could not be restored."""
    errors: list[str] = []
    for staged, dst, backup in reversed(swaps):
        if backup is None:
            # Still staged means this run never placed ``dst``.
            if not os.path.lexists(staged):
                try:
                    rmtree_writable(dst)
                except OSError as exc:
                    errors.append(f"failed to remove newly staged kext {dst}: {exc}")
        elif os.path.lexists(backup):
            with suppress(OSError):
                rmtree_writable(dst)
            try:
                os.rename(backup, dst)
            except OSError as exc:
                errors.append(
                    f"previous kext backup preserved at {backup} (restore to {dst} failed: {exc})"
                )
    return errors


def main() -> int:
    stage_dir = Path(sys.argv[1]).resolve()
    target_path = Path(sys.argv[2]).expanduser().resolve()
    config_plist = target_path / "config.plist" if target_path.is_dir() else target_path
    if not config_plist.is_file():
        raise fail(f"OpenCore config.plist not found at {config_plist}")

    manifest = json.loads((stage_dir / "driver-manifest.json").read_text(encoding="utf-8"))
    overlay = plistlib.loads((stage_dir / "opencore-reims-overlay.plist").read_bytes())
    artifacts = manifest.get("artifacts", [])
    if not artifacts:
        raise fail("driver-manifest.json contains no artifacts")

    kexts: dict[str, str] = {}
    for art in artifacts:
        name = str(art["name"])
        if not is_safe_artifact_name(name):
            raise fail(f"unsafe artifact name in manifest: {name}")
        if not os.path.lexists(stage_dir / name):
            raise fail(f"missing staged artifact {name}")
        expected = str(art["sha256"]).lower()
        check_digest(stage_dir / name, name, expected)
        if name.lower().endswith(".kext"):
            kexts[name] = expected

    overlay_kexts = overlay.get("Kernel", {}).get("Add", [])
    if not isinstance(overlay_kexts, list):
        raise fail("opencore-reims-overlay.plist Kernel -> Add must be a list")
    kext_names = {name.lower() for name in kexts}
    if kext_names != {
        str(item.get("BundlePath", "")).lower() for item in overlay_kexts if isinstance(item, dict)
    }:
        raise fail("opencore-reims-overlay.plist kext entries do not match driver-manifest.json")

    original_bytes = config_plist.read_bytes()
    config_mode = stat.S_IMODE(os.stat(config_plist).st_mode)
    try:
        config = plistlib.loads(original_bytes)
    except Exception as exc:
        raise fail(f"invalid OpenCore config.plist: {exc}") from None
    if not isinstance(config, dict):
        raise fail("OpenCore config.plist root must be a dict")
    merge_overlay(config, overlay, kext_names)
    updated_bytes = plistlib.dumps(config, fmt=plistlib.FMT_XML, sort_keys=True)

    kexts_dir = config_plist.parent / "Kexts"
    kexts_dir.mkdir(parents=True, exist_ok=True)
    tx_stage_root = Path(tempfile.mkdtemp(prefix=".simbox-tx-", dir=kexts_dir))
    swaps: list[tuple[Path, Path, Path | None]] = []
    committed = False
    try:
        # Copy and re-verify every kext before touching a live one.
        for name, expected in kexts.items():
            stage_kext_dir(stage_dir / name, tx_stage_root / name)
            check_digest(tx_stage_root / name, f"privately staged {name}", expected)

        try:
            for name in kexts:
                staged, dst = tx_stage_root / name, kexts_dir / name
                backup = None
                if os.path.lexists(dst):
                    backup = kexts_dir / (".simbox-kext-bak-" + os.urandom(6).hex())
                # Recorded first, so an interruption between the two renames is rolled back.
                swaps.append((staged, dst, backup))
                if backup is not None:
                    os.rename(dst, backup)
                os.rename(staged, dst)
                fsync_dir(kexts_dir)

            backup_path = config_plist.with_name(config_plist.name + ".bak")
            if not os.path.lexists(backup_path):
                atomic_write_bytes(backup_path, original_bytes, config_mode)
            if updated_bytes != original_bytes:
                atomic_write_bytes(config_plist, updated_bytes, config_mode)
            committed = True
        except BaseException as tx_exc:
            # An interruption can land after the new config was already in place.
            if not committed and updated_bytes != original_bytes:
                with suppress(OSError):
                    committed = config_plist.read_bytes() == updated_bytes
            if committed:
                raise
            rollback_errors = roll_back(swaps)
            fsync_dir(kexts_dir)
            if rollback_errors:
                raise RuntimeError(
                    f"Overlay install transaction failed ({tx_exc}); rollback notes: "
                    + "; ".join(rollback_errors)
                ) from tx_exc
            raise
    finally:
        with suppress(OSError):
            rmtree_writable(tx_stage_root)
        if committed:
            for _, _, backup in swaps:
                if backup is not None:
                    with suppress(OSError):
                        rmtree_writable(backup)

    print(f"Installed reims-vgpu OpenCore overlay into {config_plist}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PYEOF

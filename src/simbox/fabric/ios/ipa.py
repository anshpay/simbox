"""Bounded preflight of unchanged, single-target Xcode device exports.

Only codesign on the exporting Mac and the device evaluate Apple code trust.
"""

from __future__ import annotations

import hashlib
import io
import os
import plistlib
import re
import shutil
import stat
import struct
import sys
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.parsers.expat import ExpatError

from simbox.core.fs import atomic_write_bytes, read_bounded_regular_bytes
from simbox.core.subproc import c_locale_env, run_process_group_bounded
from simbox.core.validate import has_control_chars
from simbox.errors import FabricError

MAX_IPA = 256 << 20
MAX_EXPANDED = 1 << 30
_OPENSSL_VERIFY = (
    *("openssl", "cms", "-verify", "-binary", "-noverify"),
    *("-inform", "DER", "-in"),
)


@dataclass(frozen=True)
class DeviceApp:
    bundle: str
    build: str
    digest: str
    team: str
    profile: str
    sharing: bool
    devices: tuple[str, ...] = field(repr=False)


def private_root(home: Path) -> Path:
    root = (home / "physical-ios").absolute()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise FabricError("Expected a private, owner-only physical-ios directory")
    return root


def validate_identity(bundle: str, revision: str) -> None:
    if (
        len(bundle) > 255
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+", bundle)
        or bundle.lower().startswith("com.apple.")
    ):
        raise FabricError("Expected a non-system reverse DNS bundle ID")
    if not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", revision):
        raise FabricError("Expected a full lowercase Git revision")


def _check(condition: object, message: str) -> None:
    if not condition:
        raise FabricError(message)


def _plist(raw: bytes) -> dict[str, Any]:
    try:
        result = plistlib.loads(raw)
    except (
        plistlib.InvalidFileException,
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        LookupError,
        ExpatError,
        OverflowError,
        RecursionError,
        struct.error,
    ) as exc:
        raise FabricError("Malformed IPA property list") from exc
    if not isinstance(result, dict):
        raise FabricError("Expected a property list dictionary")
    return result


def check_simulator_probe(app: Path, revision: str) -> None:
    info = _plist(read_bounded_regular_bytes(app / "Info.plist", 4 << 20))
    _check(
        info.get("SimboxRevision") == revision
        and info.get("CFBundleSupportedPlatforms") == ["iPhoneSimulator"],
        "Expected a simulator probe built at the selected revision",
    )


def _payload(archive: zipfile.ZipFile) -> str:
    entries = archive.infolist()
    _check(
        len(entries) <= 20000 and sum(i.file_size for i in entries) <= MAX_EXPANDED,
        "Oversized IPA contents",
    )
    names: set[str] = set()
    files: set[str] = set()
    roots: set[str] = set()
    for item in entries:
        name = item.filename.removesuffix("/")
        parts = name.split("/")
        key = unicodedata.normalize("NFC", name).casefold()
        mode = stat.S_IFMT(item.external_attr >> 16)
        _check(
            item.orig_filename == item.filename
            and len(name) <= 1024
            and not has_control_chars(name)
            and "\\" not in name
            and not {"", ".", ".."}.intersection(parts)
            and key not in names
            and not item.flag_bits & 1
            and mode in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG)
            and item.compress_type in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED),
            "Unsafe or ambiguous IPA member",
        )
        names.add(key)
        if not item.is_dir():
            files.add(key)
        if parts[0].casefold() == "payload":
            _check(parts[0] == "Payload", "Ambiguous Payload directory")
            if len(parts) > 1:
                roots.add(parts[1])
                _check(
                    not any(p.lower().endswith((".app", ".appex")) for p in parts[2:]),
                    "Nested apps and extensions are unsupported",
                )
    for key in names:
        parent = key.rpartition("/")[0]
        while parent:
            _check(parent not in files, "IPA file also used as a directory")
            parent = parent.rpartition("/")[0]
    _check(len(roots) == 1, "Expected one Payload application")
    root = roots.pop()
    _check(root.endswith(".app") and len(root) > 4, "Expected an app under Payload")
    return f"Payload/{root}/"


def _cms_tool_ok(work: Path, argv: list[str], purpose: str) -> bool:
    tool = shutil.which(argv[0], path="/usr/bin:/bin")
    if not tool:
        name = "OpenSSL" if argv[0] == "openssl" else argv[0]
        raise FabricError(f"Install {name} to {purpose}")
    code, *_ = run_process_group_bounded(
        [tool, *argv[1:]],
        cwd=work,
        env=c_locale_env({"PATH": "/usr/bin:/bin"}),
        timeout_seconds=10,
        max_stream_bytes=1024,
    )
    return code == 0


def _verify_cms(work: Path, directory: bytes, signature: bytes) -> None:
    # Verify the detached CMS over the primary CodeDirectory. Apple trust and
    # resource/page hashes still require Mac codesign and device validation.
    if sys.platform == "darwin":
        return
    atomic_write_bytes(work / "directory", directory, mode=0o600)
    atomic_write_bytes(work / "signature", signature, mode=0o600)
    argv = [*_OPENSSL_VERIFY, "signature", "-content", "directory", "-out", "/dev/null"]
    _check(
        _cms_tool_ok(work, argv, "check the detached CMS signature"),
        "Cannot verify detached CMS signature",
    )


def _macho(data: bytes, work: Path) -> None:
    # Thin arm64 MH_EXECUTE, LC_BUILD_VERSION (iOS=2, simulator=7), LC_CODE_SIGNATURE.
    magic, cpu, _, kind, count, size = struct.unpack_from("<6I", data)
    _check(
        (magic, cpu, kind) == (0xFEEDFACF, 0x100000C, 2)
        and count <= 4096
        and size <= len(data) - 32,
        "Expected a thin arm64 executable",
    )
    pos = 32
    platform = False
    signed = False
    for _ in range(count):
        cmd, length = struct.unpack_from("<II", data, pos)
        _check(length >= 8 and pos + length <= 32 + size, "Invalid Mach-O load command")
        if cmd == 0x32:
            _check(
                not platform and length >= 24 and struct.unpack_from("<I", data, pos + 8)[0] == 2,
                "Expected an iOS device platform",
            )
            platform = True
        if cmd == 0x1D:
            offset, n = struct.unpack_from("<II", data, pos + 8)
            _check(
                length == 16 and offset >= 32 + size and offset + n <= len(data) and not signed,
                "Invalid signature range",
            )
            magic, total, slots = struct.unpack_from(">III", data, offset)
            _check(
                magic == 0xFADE0CC0 and 12 + 8 * slots <= total <= min(n, 8 << 20) and slots <= 128,
                "Invalid code signature",
            )
            blobs: dict[int, bytes] = {}
            ranges: list[tuple[int, int]] = []
            for i in range(slots):
                slot, start = struct.unpack_from(">II", data, offset + 12 + 8 * i)
                tag, span = struct.unpack_from(">II", data, offset + start)
                _check(
                    slot not in blobs
                    and 12 + slots * 8 <= start
                    and span >= 8
                    and start + span <= total
                    and all(start >= end or start + span <= begin for begin, end in ranges),
                    "Ambiguous code signature slot",
                )
                ranges.append((start, start + span))
                if slot == 0:
                    _check(tag == 0xFADE0C02 and span >= 44, "Invalid CodeDirectory")
                if slot == 0x10000:
                    _check(tag == 0xFADE0B01 and span > 8, "Empty CMS signature")
                blobs[slot] = data[offset + start : offset + start + span]
            _check(0 in blobs and 0x10000 in blobs, "Missing CodeDirectory or CMS signature")
            _verify_cms(work, blobs[0], blobs[0x10000][8:])
            signed = True
        pos += length
    _check(pos == 32 + size and signed and platform, "Missing iOS platform or CMS code signature")


def _decode_profile(raw: bytes, work: Path) -> dict[str, Any]:
    source = work / "profile.cms"
    decoded = work / "profile.plist"
    atomic_write_bytes(source, raw, mode=0o600)
    if sys.platform == "darwin":
        cmd = ["security", "cms", "-D", "-i", str(source), "-o", str(decoded)]
    else:
        # Verify CMS content integrity. The profile's own certs are not a trust anchor.
        cmd = [*_OPENSSL_VERIFY, str(source), "-out", str(decoded)]
    _check(
        _cms_tool_ok(work, cmd, "decode the provisioning profile"),
        "Cannot decode the signed provisioning profile",
    )
    return _plist(read_bounded_regular_bytes(decoded, 4 << 20))


def _profile(profile: dict[str, Any], bundle: str, store: bool) -> tuple[str, tuple[str, ...]]:
    expires = profile.get("ExpirationDate")
    _check(
        isinstance(expires, datetime) and expires.replace(tzinfo=UTC) > datetime.now(UTC),
        "Missing or expired provisioning profile",
    )
    teams = profile["TeamIdentifier"]
    ent = profile["Entitlements"]
    _check(
        isinstance(profile.get("UUID"), str)
        and re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", profile["UUID"])
        and isinstance(teams, list)
        and len(teams) == 1
        and isinstance(teams[0], str)
        and re.fullmatch("[A-Z0-9]{10}", teams[0])
        and isinstance(ent, dict)
        and ent.get("application-identifier") == f"{teams[0]}.{bundle}"
        and ent.get("get-task-allow") is (not store)
        and not profile.get("ProvisionsAllDevices"),
        "Profile does not match bundle or export method",
    )
    devices = profile.get("ProvisionedDevices", [])
    _check(
        isinstance(devices, list)
        and all(isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F-]{24,40}", v) for v in devices)
        and (
            ("ProvisionedDevices" not in profile and ent.get("beta-reports-active") is True)
            if store
            else bool(devices)
        ),
        "Expected an eligible provisioning profile",
    )
    return teams[0], tuple(hashlib.sha256(d.encode()).hexdigest() for d in devices)


def inspect_ipa(
    path: Path,
    work: Path,
    bundle: str,
    *,
    expected: str | None = None,
    store: bool = False,
    extract: bool = False,
    probe_revision: str | None = None,
) -> DeviceApp:
    """Stage the exact bytes whose digest was checked. Only unpack on the exporting Mac."""
    try:
        data = read_bounded_regular_bytes(path, MAX_IPA)
        digest = hashlib.sha256(data).hexdigest()
        _check(expected is None or digest == expected, "IPA SHA-256 mismatch")
        # Bound central-directory allocation before ZipFile eagerly creates ZipInfo objects.
        end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
        _check(
            end >= 0
            and end + 22 == len(data)
            and data[end - 20 : end - 16] != b"PK\x06\x07"
            and data.startswith(b"PK\x03\x04")
            and struct.unpack_from("<I", data, end + 12)[0] <= 4 << 20,
            "Expected a bounded, comment-free IPA",
        )
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            root = _payload(archive)

            def read(name: str, limit: int = 4 << 20) -> bytes:
                entry = archive.getinfo(root + name)
                _check(0 < entry.file_size <= limit, "Missing or oversized app component")
                return archive.read(entry)

            info = _plist(read("Info.plist"))
            if probe_revision is not None:
                _check(info.get("SimboxRevision") == probe_revision, "Wrong probe revision")
            exe = info["CFBundleExecutable"]
            build = info["CFBundleVersion"]
            _check(
                info.get("CFBundleIdentifier") == bundle
                and info.get("CFBundlePackageType") == "APPL"
                and info.get("CFBundleSupportedPlatforms") == ["iPhoneOS"]
                and info.get("DTPlatformName") == "iphoneos"
                and isinstance(info.get("UIDeviceFamily"), list)
                and all(type(f) is int for f in info["UIDeviceFamily"])
                and 1 in info["UIDeviceFamily"]
                and isinstance(exe, str)
                and exe not in ("", ".", "..")
                and "/" not in exe
                and isinstance(build, str)
                and re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,6}){0,2}", build),
                "Wrong bundle, build or iPhone platform",
            )
            _macho(read(exe, 128 << 20), work)
            read("_CodeSignature/CodeResources", 16 << 20)
            profile = _decode_profile(read("embedded.mobileprovision"), work)
            team, devices = _profile(profile, bundle, store)
            _check(archive.testzip() is None, "Corrupt IPA")
            if extract:
                for item in archive.infolist():
                    if item.filename.startswith(root):
                        dest = Path(archive.extract(item, work))
                        if not item.is_dir() and item.external_attr >> 16 & 0o111:
                            dest.chmod(0o700)
            atomic_write_bytes(work / "app.ipa", data, mode=0o600)
            return DeviceApp(
                bundle,
                build,
                digest,
                team,
                profile.get("UUID", ""),
                info.get("UIFileSharingEnabled") is True,
                devices,
            )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        RuntimeError,
        EOFError,
        zipfile.BadZipFile,
        struct.error,
        zlib.error,
        OverflowError,
    ) as exc:
        raise FabricError("Unreadable or malformed device IPA (maximum 256 MiB)") from exc

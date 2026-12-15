"""Read a package ID from an APK's compiled AndroidManifest.xml without extracting files."""

from __future__ import annotations

import io
import re
import stat
import struct
import zipfile
import zlib

from simbox.errors import FabricError

_MANIFEST = "AndroidManifest.xml"
_MAX_XML = 4 * 1024 * 1024
_NONE = 0xFFFFFFFF
_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")


class _ArchiveReader(io.BufferedReader):
    """Bound zipfile's allocation for the untrusted central directory (including ZIP64)."""

    def read(self, size: int | None = -1, /) -> bytes:
        limit = 8 * 1024 * 1024
        if size is None or size < 0:
            # zipfile reads to EOF when looking for the archive comment.
            size = limit + 1
        elif size > limit:
            raise FabricError("Android APK ZIP directory exceeds size limit")
        data = super().read(size)
        if len(data) > limit:
            raise FabricError("Android APK ZIP directory exceeds size limit")
        return data


def inspect_apk_package(fd: int) -> str:
    """Read from an open regular file descriptor owned by the caller."""
    try:
        with _ArchiveReader(io.FileIO(fd, closefd=False)) as stream, zipfile.ZipFile(stream) as apk:
            entries = [entry for entry in apk.infolist() if entry.filename == _MANIFEST]
            if len(entries) != 1 or entries[0].orig_filename != _MANIFEST:
                raise FabricError("Android APK requires exactly one AndroidManifest.xml")
            entry = entries[0]
            if (
                stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG)
                or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                or not 0 < entry.file_size <= _MAX_XML
                or not 0 < entry.compress_size <= _MAX_XML + 65536
                or entry.file_size > 200 * entry.compress_size
                or entry.flag_bits & 1
            ):
                raise FabricError("Unsafe Android APK AndroidManifest.xml entry or size")
            with apk.open(entry) as member:
                data = member.read(_MAX_XML + 1)
            if len(data) != entry.file_size:
                raise FabricError("Truncated Android APK AndroidManifest.xml")
        return _parse_xml(memoryview(data))
    except (
        OSError,
        ValueError,
        EOFError,
        OverflowError,
        RuntimeError,
        zipfile.BadZipFile,
        zlib.error,
        struct.error,
        IndexError,
    ) as exc:
        raise FabricError("Invalid Android APK ZIP or binary AndroidManifest.xml") from exc


def _require(condition: bool) -> None:
    if not condition:
        raise FabricError("Malformed Android APK binary AndroidManifest.xml")


def _length(data: memoryview, pos: int, width: int) -> tuple[int, int]:
    # UTF-8 lengths use 7+8 bits, UTF-16 uses 15+16. unpack_from checks each read.
    fmt = "<B" if width == 1 else "<H"
    first = int(struct.unpack_from(fmt, data, pos)[0])
    pos += width
    flag = 1 << (8 * width - 1)
    if first & flag:
        second = int(struct.unpack_from(fmt, data, pos)[0])
        return ((first ^ flag) << (8 * width)) | second, pos + width
    return first, pos


def _strings(chunk: memoryview, header: int) -> list[str]:
    count, styles, flags, start, style_start = struct.unpack_from("<5I", chunk, 8)
    _require(header == 28 and 0 < count <= 65536 and flags & ~0x101 == 0)
    # Compiled manifests use plain strings. Never interpret style data as strings.
    _require(
        styles == style_start == 0 and header + count * 4 <= start < len(chunk) and start % 4 == 0
    )
    width = 1 if flags & 0x100 else 2
    strings = []
    budget = _MAX_XML
    for i in range(count):
        pos = start + struct.unpack_from("<I", chunk, header + i * 4)[0]
        _require(pos % width == 0)
        units, pos = _length(chunk, pos, width)
        if width == 1:
            size, pos = _length(chunk, pos, 1)
        else:
            size = units * 2
        end = pos + size
        budget -= size  # Aliased offsets must not amplify decoding work.
        _require(
            budget >= 0 and end + width <= len(chunk) and chunk[end : end + width] == bytes(width)
        )
        value = bytes(chunk[pos:end]).decode("utf-8" if width == 1 else "utf-16-le")
        _require(len(value.encode("utf-16-le")) == units * 2 and "\x00" not in value)
        strings.append(value)
    return strings


def _attributes(chunk: memoryview, strings: list[str], *, root: bool) -> str | None:
    """Validate ResXMLTree_attrExt and its attributes, reading identity only on the root."""
    package = None
    start, stride, count, id_idx, class_idx, style_idx = struct.unpack_from("<6H", chunk, 24)
    _require(start == stride == 20 and 36 + count * stride == len(chunk))
    _require(max(id_idx, class_idx, style_idx) <= count)
    for offset in range(16 + start, len(chunk), stride):
        attr_ns, key, raw, length, reserved, typ, value = struct.unpack_from(
            "<IIIHBBI", chunk, offset
        )
        _require(attr_ns == _NONE or attr_ns < len(strings))
        _require(key < len(strings) and (raw == _NONE or raw < len(strings)))
        _require(length == 8 and reserved == 0 and (typ != 3 or value < len(strings)))
        if root and attr_ns == _NONE and strings[key] == "package":
            _require(package is None and typ == 3)
            package = strings[value]
            _require(raw == _NONE or strings[raw] == package)
            if len(package) > 255 or _PACKAGE.fullmatch(package) is None:
                raise FabricError("Invalid Android APK package identifier")
    return package


def _parse_xml(data: memoryview) -> str:
    _require(struct.unpack_from("<HHI", data) == (3, 8, len(data)))
    pos = 8
    strings: list[str] = []
    elements: list[tuple[int, int]] = []
    namespaces: list[tuple[int, int, int]] = []
    package = None
    mapped = False
    while pos < len(data):
        kind, header, size = struct.unpack_from("<HHI", data, pos)
        _require(8 <= header <= size <= len(data) - pos and size % 4 == 0)
        chunk = data[pos : pos + size]
        pos += size
        if kind == 1:
            _require(not strings)
            strings = _strings(chunk, header)
            continue
        _require(bool(strings))
        if kind == 0x180:  # Resource map
            _require(header == 8 and not mapped and not namespaces and package is None)
            _require(size <= 8 + 4 * len(strings))
            mapped = True
            continue
        _require(header == 16)
        comment = struct.unpack_from("<I", chunk, 12)[0]
        _require(comment == _NONE or comment < len(strings))
        ns, name = struct.unpack_from("<II", chunk, header)
        _require((ns == _NONE or ns < len(strings)) and name < len(strings))
        if kind == 0x100:
            _require(size == 24 and (package is None or bool(elements)))
            namespaces.append((ns, name, len(elements)))
        elif kind == 0x101:
            _require(
                size == 24 and bool(namespaces) and namespaces.pop() == (ns, name, len(elements))
            )
        elif kind == 0x103:
            _require(size == 24 and bool(elements) and elements.pop() == (ns, name))
        elif kind == 0x102:
            root = not elements
            if root:
                _require(package is None and ns == _NONE and strings[name] == "manifest")
            identity = _attributes(chunk, strings, root=root)
            if root:
                package = identity
                if package is None:
                    raise FabricError("Android APK manifest lacks an unqualified package attribute")
            elements.append((ns, name))
        else:
            raise FabricError("Unsupported Android APK binary XML chunk")
    if elements or namespaces or package is None:
        raise FabricError("Incomplete Android APK manifest or missing package")
    return package

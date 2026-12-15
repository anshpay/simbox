"""Small compiled Android manifests for workflow and CAS tests."""

from __future__ import annotations

import io
import struct
import zipfile


def axml(
    package: str = "com.ex.demo",
    *,
    utf8: bool = True,
    key: str = "package",
    root: str = "manifest",
    padding: str = "",
    namespace: int = 0xFFFFFFFF,
    typ: int = 3,
    raw: int = 0xFFFFFFFF,
) -> bytes:
    def chunk(kind: int, header: int, payload: bytes) -> bytes:
        return struct.pack("<HHI", kind, header, len(payload) + 8) + payload

    def length(n: int, width: int) -> bytes:
        if width == 1:
            return bytes([n]) if n < 128 else bytes([128 | (n >> 8), n & 255])
        return (
            struct.pack("<H", n) if n < 32768 else struct.pack("<HH", 32768 | (n >> 16), n & 65535)
        )

    strings = [
        root,
        key,
        package,
        "android",
        "http://schemas.android.com/apk/res/android",
        "application",
        padding,
    ]
    offsets = bytearray()
    data = bytearray()
    for text in strings:
        offsets.extend(struct.pack("<I", len(data)))
        encoded = text.encode("utf-16-le")
        data.extend(length(len(encoded) // 2, 1 if utf8 else 2))
        if utf8:
            encoded = text.encode()
            data.extend(length(len(encoded), 1))
        data.extend(encoded + bytes(1 if utf8 else 2))
    data.extend(bytes(-len(data) % 4))
    pool = chunk(
        1,
        28,
        struct.pack("<5I", len(strings), 0, 256 if utf8 else 0, 28 + len(offsets), 0)
        + offsets
        + data,
    )

    def node(kind: int, ns: int, name: int, rest: bytes = b"") -> bytes:
        return chunk(kind, 16, struct.pack("<4I", 1, 0xFFFFFFFF, ns, name) + rest)

    def element(name: int, attrs: bytes = b"") -> bytes:
        return node(
            0x102, 0xFFFFFFFF, name, struct.pack("<6H", 20, 20, len(attrs) // 20, 0, 0, 0) + attrs
        )

    attr = struct.pack("<IIIHBBI", namespace, 1, raw, 8, 0, typ, 2)
    return chunk(
        3,
        8,
        pool
        + chunk(0x180, 8, b"")
        + node(0x100, 3, 4)
        + element(0, attr)
        + element(5)
        + node(0x103, 0xFFFFFFFF, 5)
        + node(0x103, 0xFFFFFFFF, 0)
        + node(0x101, 3, 4),
    )


def apk_bytes(
    xml: bytes | None = None, *, name: str = "AndroidManifest.xml", compressed: bool = False
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(
            zipfile.ZipInfo(name),
            axml() if xml is None else xml,
            compress_type=zipfile.ZIP_DEFLATED if compressed else zipfile.ZIP_STORED,
        )
    return buf.getvalue()

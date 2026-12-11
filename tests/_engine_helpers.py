"""Shared fixtures and helpers for prebuilt and source-build engine tests."""

from __future__ import annotations

import hashlib
import io
import shutil
import tarfile
from pathlib import Path
from typing import Any

_REAL_SHUTIL_WHICH = shutil.which


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_exec(path: Path, content: str = "#!/bin/sh\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


def _build_tar_gz(path: Path, entries: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with tarfile.open(path, mode="w:gz") as tf:
        for info, payload in entries:
            if payload is not None:
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            else:
                tf.addfile(info)
    return path


class _FakeHttpResponse:
    def __init__(
        self,
        chunks: list[bytes],
        *,
        interrupt_after: int | None = None,
        content_length: int | str | None = None,
        headers: Any | None = None,
    ) -> None:
        self._chunks = list(chunks)
        self._reads = 0
        self._interrupt_after = interrupt_after
        if headers is not None:
            self.headers: Any = headers
        elif content_length is not None:
            self.headers = {"Content-Length": str(content_length)}
        else:
            self.headers = {}

    def read(self, _size: int = -1) -> bytes:
        self._reads += 1
        if self._interrupt_after is not None and self._reads > self._interrupt_after:
            raise KeyboardInterrupt("user cancelled")
        if not self._chunks:
            return b""
        return self._chunks.pop(0)

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None

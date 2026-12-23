"""Record acceptance must be independent of CPython's JSON recursion behavior."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from simbox.errors import IphoneBridgeError
from simbox.fabric.warm_pool_index import inspect_x86sim_freeze_file_with_digest
from simbox.turbo.freeze import (
    FrozenDeviceRecord,
    read_bounded_json_file,
    read_strict_freeze_json_file,
)


@pytest.mark.parametrize("kind", ["array", "object"])
@pytest.mark.parametrize("levels", [31, 32, 33])
def test_all_readers_share_the_same_depth_limit(tmp_path: Path, kind: str, levels: int) -> None:
    path = tmp_path / "record.json"
    record = FrozenDeviceRecord(
        device="phone", method="sigstop", pids=((512, 123),), frozen_at="2026-12-14T00:00:00Z"
    ).to_dict()
    nested: object = 'escaped "\\\\' + "[{]}\\" * 100
    for _ in range(levels - 1):
        nested = [nested] if kind == "array" else {"key": nested}
    record["extra"] = nested
    path.write_text(json.dumps(record), encoding="utf-8")
    if levels <= 32:
        assert read_strict_freeze_json_file(path, max_bytes=65536) == record
        assert read_bounded_json_file(path, max_bytes=65536) == record
        assert inspect_x86sim_freeze_file_with_digest(path)[:2] == (True, True)
    else:
        with pytest.raises(IphoneBridgeError, match=r"record\.json"):
            read_strict_freeze_json_file(path, max_bytes=65536)
        assert read_bounded_json_file(path, max_bytes=65536) == {}
        assert inspect_x86sim_freeze_file_with_digest(path)[:2] == (True, False)

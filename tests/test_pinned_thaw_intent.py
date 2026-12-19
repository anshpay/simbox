"""Pinned thaw retries against synthetic procfs and cgroup files."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from simbox.errors import IphoneBridgeError
from simbox.paths import SimboxPaths
from simbox.turbo import FrozenDeviceRecord, NativeTurboClient, pool


@pytest.mark.parametrize("prior", ["none", "active", "older-copy", "recovery"])
def test_missing_pinned_control_before_thaw(tmp_path: Path, prior: str) -> None:
    paths = SimboxPaths(tmp_path / "home")
    client = NativeTurboClient(paths=paths)
    journal = paths.native_freeze_dir
    journal.mkdir(parents=True)
    group = tmp_path / "x86sim-phone.scope"
    group.mkdir()
    control = group / "cgroup.freeze"
    pin = (control, group.stat().st_dev, group.stat().st_ino)
    proc = tmp_path / "proc"
    live, zombie = [p for p in range(70001, 70005) if p not in {os.getpid(), os.getppid()}][:2]
    for pid, mode in [(live, "S"), (zombie, "Z")]:
        folder = proc / str(pid)
        folder.mkdir(parents=True)
        (folder / "status").write_text(f"Uid: {os.geteuid()}\n")
        (folder / "stat").write_text(f"{pid} (fake) {mode} " + "0 " * 16 + "1 0 555\n")
        (folder / "cgroup").write_text(f"0::/{group.name}\n")
    members = group / "cgroup.procs"
    recovery = prior in {"active", "recovery"}
    members.write_text(f"{live}\n{zombie}\n" if recovery else f"{live}\n")
    uuid = "00000000-1111-2222-3333-444444444444"
    record = FrozenDeviceRecord(
        "phone",
        "cgroup_v2",
        "now",
        str(control),
        ((live, 555), (zombie, 555)),
        pin[1],
        pin[2],
        uuid,
        thaw_recovery_needed=prior == "recovery",
        pinned_cgroup=True,
    )
    state = journal / "phone.json"
    raw = json.dumps(record.to_dict()).encode()
    state.write_bytes(raw)
    if prior in {"active", "older-copy"}:
        old = record if prior == "active" else replace(record, pids=((live, 444),))
        copy = state if prior == "active" else journal / "older.json"
        old_raw = json.dumps(old.to_dict()).encode()
        copy.write_bytes(old_raw)
        pool._write_thaw_intent(
            journal,
            clean_dev="phone",
            state_file=state,
            record_sha256=pool.hash_freeze_record_bytes(old_raw),
            record_fingerprint=pool.freeze_record_fingerprint(old),
            device_uuid=uuid,
        )

    def thaw() -> None:
        client.thaw_device(
            "phone",
            expected_uuid=uuid,
            expected_record=record,
            cgroup_root=tmp_path,
            proc_root=proc,
            expected_cgroup=pin,
        )

    with pytest.raises(pool.CgroupGoneError) as failure:
        thaw()
    assert state.read_bytes() == raw
    assert not control.exists()
    assert getattr(failure.value, "thaw_left_running", None) is False
    index = pool._index_thaw_intents(journal)
    if prior in {"active", "older-copy"}:
        assert copy.read_bytes() == old_raw
        assert index.guards(copy, old, old_raw)
    control.write_text("1\n")
    with pytest.raises(IphoneBridgeError, match="requires the pinned cgroup"):
        client.thaw_device("phone", cgroup_root=tmp_path, proc_root=proc)
    assert control.read_text() == "1\n"
    assert state.read_bytes() == raw
    if recovery:
        members.write_text(f"{live}\n")
        with pytest.raises(IphoneBridgeError, match="membership changed"):
            thaw()
        assert control.read_text() == "1\n"
        assert state.read_bytes() == raw
    else:
        thaw()
        assert control.read_text() == "0\n"
        assert not state.exists()
    assert index.guards(state, record, raw) == (prior == "active")

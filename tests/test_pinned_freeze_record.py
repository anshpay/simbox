"""Exercise the real journal and cgroup checks against temporary files only."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from simbox.errors import IphoneBridgeError
from simbox.paths import SimboxPaths
from simbox.turbo import FrozenDeviceRecord, NativeTurboClient, freeze, pool

UUID = "00000000-1111-2222-3333-444444444444"


@pytest.mark.parametrize(
    "change",
    [
        "lost",
        "rediscovery",
        "procs",
        "uid",
        "start",
        "child",
        "replaced",
        "stable",
        "rollback_failed",
        "uncertain",
        "legacy",
    ],
)
def test_pinned_freeze(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    proc, cg = tmp_path / "proc", tmp_path / "cg"
    group = cg / "x86sim-phone.scope"
    group.mkdir(parents=True)
    control = group / "cgroup.freeze"
    control.write_text("0")
    (group / "cgroup.events").write_text("frozen 1\n")
    members = group / "cgroup.procs"
    ids = [i for i in range(70001, 70005) if i not in {1, os.getpid(), os.getppid()}][:2]
    pairs = [(pid, 555) for pid in ids]
    members.write_text("".join(f"{pid}\n" for pid in ids))
    for pid, start in pairs:
        folder = proc / str(pid)
        folder.mkdir(parents=True)
        # Pinned thaw reads procfs directly, independently of freeze-time discovery.
        (folder / "status").write_text(f"Uid:\t{os.geteuid()}\nThreads:\t1\n")
        (folder / "stat").write_text(f"{pid} (sim) S " + "0 " * 16 + f"1 0 {start}\n")
        (folder / "cgroup").write_text(f"0::/{group.name}\n")
    pin = (control, group.stat().st_dev, group.stat().st_ino)
    paths = SimboxPaths(tmp_path / "home")
    client = NativeTurboClient(paths=paths)
    monkeypatch.setattr(
        pool, "_stop_verified_pids", Mock(side_effect=AssertionError("signal fallback"))
    )
    monkeypatch.setattr(client, "_probe_device_uuid", Mock(return_value=UUID))
    monkeypatch.setattr(client, "_discover_freeze_targets", Mock(return_value=(pairs, {}, {UUID})))
    monkeypatch.setattr(client, "_collect_ps_discovery_hints", Mock(return_value=([], set(), {})))
    monkeypatch.setattr(pool, "verify_pids_uuid_binding", Mock())
    monkeypatch.setattr(
        pool,
        "read_proc_uid_state_and_starttime",
        Mock(return_value=(os.geteuid() + int(change == "uid"), "S", 555 + int(change == "start"))),
    )

    def rediscover(*args: object, **kwargs: object) -> list[tuple[int, int]]:
        assert control.read_text() == "1\n"
        provisional = json.loads((paths.native_freeze_dir / "phone.json").read_text())
        assert provisional.get("pinned_cgroup", False) is (change != "legacy")
        if change == "rollback_failed":
            raise IphoneBridgeError("post-freeze failure")
        if change in {"lost", "procs", "legacy"}:
            members.write_text(f"{ids[0]}\n")
        if change == "replaced":
            group.rename(cg / "original")
            group.mkdir()
            control.write_text("1")
            members.write_text("".join(f"{pid}\n" for pid in ids))
            (group / "cgroup.events").write_text("frozen 1\n")
        if change == "child":
            (group / "child").mkdir()
        return pairs[:1] if change in {"lost", "rediscovery", "legacy"} else pairs[::-1]

    monkeypatch.setattr(pool, "_discover_device_pids", rediscover)

    def freeze_phone() -> FrozenDeviceRecord:
        return client.freeze_device(
            "phone",
            proc_root=proc,
            cgroup_root=cg,
            expected_uuid=UUID,
            exclusive_cgroup=True,
            expected_cgroup=None if change == "legacy" else pin,
        )

    if change == "legacy":
        legacy = replace(freeze_phone(), thaw_recovery_needed=True)
        assert "pinned_cgroup" not in legacy.to_dict()
        pool.atomic_write_json(paths.native_freeze_dir / "phone.json", legacy.to_dict())
        client.thaw_device("phone", proc_root=proc, cgroup_root=cg)
        assert control.read_text() == "0\n"
        return
    if change == "uncertain":
        with monkeypatch.context() as patch:
            patch.setattr(
                pool,
                "_write_cgroup_freeze_value",
                Mock(
                    side_effect=freeze.CgroupFreezeUncertainError(
                        "uncertain", cgroup_dev=pin[1], cgroup_ino=pin[2]
                    )
                ),
            )
            with pytest.raises(IphoneBridgeError, match="Uncertain"):
                freeze_phone()
    elif change == "rollback_failed":
        with monkeypatch.context() as patch:
            patch.setattr(client, "_thaw_record_best_effort", Mock(return_value=False))
            with pytest.raises(IphoneBridgeError, match="post-freeze failure"):
                freeze_phone()
        assert control.read_text() == "1\n"
    elif change == "stable":
        assert freeze_phone().pids == tuple(pairs)
    else:
        with pytest.raises(IphoneBridgeError):
            freeze_phone()
        if change == "replaced":
            assert control.read_text() == "1"
            assert (cg / "original" / "cgroup.freeze").read_text() == "1\n"
            return
        assert control.read_text() == "0\n"
        assert not client.list_frozen_devices(strict=True)
        return

    (record,) = client.list_frozen_devices(strict=True)
    with monkeypatch.context() as patch:
        patch.setattr(pool, "_write_thaw_intent", Mock(side_effect=AssertionError("early intent")))
        patch.setattr(
            pool, "_write_cgroup_freeze_value", Mock(side_effect=AssertionError("early thaw"))
        )
        with pytest.raises(IphoneBridgeError, match="pinned"):
            client.thaw_device("phone", proc_root=proc, cgroup_root=cg)
        with pytest.raises(IphoneBridgeError, match="pinned"):
            client.thaw_and_wait("phone", timeout=1)
        with pytest.raises(IphoneBridgeError, match="changed"):
            client.thaw_device(
                "phone",
                expected_record=replace(record, pinned_cgroup=False),
                expected_uuid=UUID,
                expected_cgroup=pin,
                proc_root=proc,
                cgroup_root=cg,
            )
    assert record.to_dict()["pinned_cgroup"] is True
    assert record.thaw_recovery_needed == (change == "uncertain")
    assert freeze.freeze_record_fingerprint(record) != freeze.freeze_record_fingerprint(
        replace(record, pinned_cgroup=False)
    )
    for invalid in (
        {"pinned_cgroup": 1},
        {"device_uuid": None},
        {"pids": []},
        {"pids": record.to_dict()["pids"] * 2},
    ):
        assert FrozenDeviceRecord.from_dict(record.to_dict() | invalid) is None
    client.thaw_device(
        "phone",
        expected_uuid=UUID,
        expected_record=record,
        expected_cgroup=pin,
        proc_root=proc,
        cgroup_root=cg,
    )
    assert control.read_text() == "0\n"
    assert not client.list_frozen_devices(strict=True)

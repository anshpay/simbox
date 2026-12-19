"""Exercise the real journal and cgroup checks against temporary files only."""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from simbox.errors import IphoneBridgeError
from simbox.paths import SimboxPaths
from simbox.turbo import NativeTurboClient, freeze, pool

UUID = "00000000-1111-2222-3333-444444444444"


@pytest.mark.parametrize(
    "case",
    [
        "mixed",
        "alias",
        "refreeze",
        "recovery",
        "zombie",
        "retarget",
        "missing",
        "replacement",
        "space",
        "duplicate",
    ],
)
def test_pinned_cycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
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
    if case != "alias":
        for pid in ids:
            (proc / str(pid) / "cgroup").write_text(
                f"7:cpu,cpuacct:/legacy.slice\n0::/{group.name}\n1:name=systemd:/\n"
            )
    if case != "mixed":
        alias = tmp_path / "alias"
        alias.symlink_to(cg)
        cg = alias
    pin = freeze.find_dedicated_cgroup(
        pairs, "phone", proc_root=proc, cgroup_root=cg, required=True
    )
    assert pin == (control, group.stat().st_dev, group.stat().st_ino)
    paths = SimboxPaths(tmp_path / "home")
    client = NativeTurboClient(paths=paths)
    monkeypatch.setattr(
        pool, "_stop_verified_pids", Mock(side_effect=AssertionError("signal fallback"))
    )
    monkeypatch.setattr(client, "_probe_device_uuid", Mock(return_value=UUID))
    monkeypatch.setattr(client, "_discover_freeze_targets", Mock(return_value=(pairs, {}, {UUID})))
    monkeypatch.setattr(client, "_collect_ps_discovery_hints", Mock(return_value=([], set(), {})))
    monkeypatch.setattr(pool, "verify_pids_uuid_binding", Mock())
    monkeypatch.setattr(pool, "_discover_device_pids", Mock(return_value=pairs))
    record = client.freeze_device(
        "phone",
        proc_root=proc,
        cgroup_root=cg,
        expected_uuid=UUID,
        exclusive_cgroup=True,
        expected_cgroup=pin,
    )
    assert control.read_text() == "1\n"
    state = paths.native_freeze_dir / "phone.json"
    if case == "recovery":
        record = replace(record, thaw_recovery_needed=True)
        pool.atomic_write_json(state, record.to_dict())

    def thaw() -> None:
        client.thaw_device(
            "phone",
            expected_uuid=UUID,
            expected_record=record,
            expected_cgroup=pin,
            proc_root=proc,
            cgroup_root=cg,
        )

    if case in {"missing", "zombie"}:
        members.write_text(f"{ids[0]}\n")
        if case == "zombie":
            stat = proc / str(ids[1]) / "stat"
            stat.write_text(stat.read_text().replace(") S ", ") Z "))
    if case == "retarget":
        cg.unlink()
        cg.symlink_to(tmp_path)
    if case == "replacement":
        group.rename(tmp_path / "old")
        group.mkdir()
        control.write_text("1\n")
        members.write_text("".join(f"{pid}\n" for pid in ids))
    if case in {"space", "duplicate"}:
        row = f"0::/{group.name}"
        (proc / str(ids[1]) / "cgroup").write_text(
            row + (" " if case == "space" else "\n" + row) + "\n"
        )
    if case in {"missing", "retarget", "replacement", "space", "duplicate"}:
        with pytest.raises(IphoneBridgeError):
            thaw()
        assert control.read_text() == "1\n"
        return
    if case == "refreeze":
        unlink = Path.unlink

        def fail_state(path: Path, missing_ok: bool = False) -> None:
            if path == state:
                assert control.read_text() == "0\n"
                raise PermissionError
            unlink(path, missing_ok=missing_ok)

        with monkeypatch.context() as patch:
            patch.setattr(Path, "unlink", fail_state)
            patch.setattr(
                pool,
                "_finalize_in_place_invalidation",
                Mock(return_value=("failed", PermissionError())),
            )
            with pytest.raises(IphoneBridgeError, match="re-frozen"):
                thaw()
        assert control.read_text() == "1\n"
    thaw()
    assert control.read_text() == "0\n"
    assert not state.exists()


@pytest.mark.parametrize(
    "data",
    [
        "0::/a\n0::/a",
        "0::/a\n0::/b",
        "0::/a\ngarbage",
        "0::/a\n1::/b",
        "0::/a\n0:cpu:/b",
        "0::/a\n\n",
        "0::/a\r\n",
        "0::/a/../b",
        "0:://a",
        "0::/./a",
        "0::/a/",
        "0::/a\n1:cpu:relative",
        "0::/a\n1:cpu:/b\n1:io:/c",
        "0::/a\n1:cpu:/b\n2:cpu:/c",
        "1:cpu:/a",
        pytest.param("0::/a\n" + "x" * 4096, id="oversize"),
    ],
)
def test_invalid_membership(tmp_path: Path, data: str) -> None:
    folder = tmp_path / "123"
    folder.mkdir()
    (folder / "cgroup").write_text(data)
    assert freeze.read_proc_cgroup_v2_relpath(123, proc_root=tmp_path) is None

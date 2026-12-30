"""The parity probe's file format, comparison card and Android commands, with a fake adb."""

from __future__ import annotations

import hashlib
import json
import math
import os
import runpy
import shutil
import signal
import subprocess
import sys
import time
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/parity-probe"
TOOL = runpy.run_path(str(EXAMPLE / "parity.py"))
ParityError = TOOL["ParityError"]
main = TOOL["main"]
parse = TOOL["parse"]

FACTS = {
    "os_version": "16 (API 36)",
    "file_round_trip": "ok",
    "case_names": "separate files",
}
EVENTS = {
    "android": ["pause", "stop", "save", "restart", "start", "resume"],
    "ios": ["resign", "background", "foreground", "active"],
}


def _still(
    noise: float = 0.01,
    count: int = 500,
    seconds: float = 10.0,
    gravity: float = 9.81,
    turning: float = 0.01,
    steady: float = 0.0,
) -> list[dict[str, Any]]:
    """One held-still step. Readings alternate around the average, so the noise is exact."""
    samples = []
    for index in range(count):
        time = round(index * seconds * 1e9 / (count - 1))
        offset = noise if index % 2 else -noise
        turn = steady + (turning if index % 2 else -turning)
        for sensor, z in (("accelerometer", gravity + offset), ("gyroscope", turn)):
            samples.append({"type": "sample", "sensor": sensor, "t": time, "v": [0.0, 0.0, z]})
    return samples


def _step(name: str, samples: list[dict[str, Any]], unit: str = "m/s2") -> list[dict[str, Any]]:
    return [
        {"type": "motion", "step": name, "accelerometer": unit, "gyroscope": "rad/s"},
        *samples,
        {"type": "motion_end", "samples": len(samples)},
    ]


def _lines(source: str = "phone", **changes: Any) -> list[dict[str, Any]]:
    platform = changes.get("platform", "android")
    facts = FACTS | changes.get("facts", {})
    records: list[dict[str, Any]] = [
        {
            "type": "start",
            "format": 1,
            "platform": platform,
            "source": source,
            "build": changes.get("build", "a" * 64),
            "recording": changes.get("id", ("1" if source == "phone" else "2") * 32),
            "model": f"Test {source}",
        },
        *({"type": "fact", "name": name, "value": value} for name, value in facts.items()),
        *(
            {"type": "lifecycle", "event": event}
            for event in changes.get("events", EVENTS[platform])
        ),
        *changes.get("motion", _step("still", _still(), "g" if platform == "ios" else "m/s2")),
    ]
    return [*records, {"type": "end", "records": len(records) + 1}]


def _encode(records: list[dict[str, Any]]) -> bytes:
    return b"".join(json.dumps(record).encode() + b"\n" for record in records)


def _rows(phone: dict[str, Any], simulator: dict[str, Any]) -> dict[str, Any]:
    device, other = TOOL["pair"](
        parse(_encode(_lines("simulator", **simulator))), parse(_encode(_lines("phone", **phone)))
    )
    return {row.item: row for row in TOOL["compare"](device, other)}


def _save(folder: Path, source: str, **changes: Any) -> str:
    path = folder / f"{source}.jsonl"
    path.write_bytes(_encode(_lines(source, **changes)))
    return str(path)


def test_card_shows_matches_and_everything_untested(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["compare", _save(tmp_path, "simulator"), _save(tmp_path, "phone")]) == 0
    card = capsys.readouterr().out
    assert "Real device: Test phone" in card
    assert "matched     System version: 16 (API 36)" in card
    assert "matched     Strength of gravity" in card
    assert "not tested  Database version: not recorded on the real device or the simulator" in card
    assert "not tested  Walking: not recorded on the real device" in card
    assert "not tested  Battery life and heat" in card
    assert "Total: 9 matched, 0 differed, 18 not tested. Not tested means unknown" in card


def test_printing_problems_never_look_like_a_difference(tmp_path: Path) -> None:
    command = [sys.executable, "-u", str(EXAMPLE / "parity.py"), "compare"]
    command += [_save(tmp_path, "phone"), _save(tmp_path, "simulator")]
    env = {**os.environ, "PYTHONIOENCODING": "ascii"}
    result = subprocess.run(command, env=env, capture_output=True, timeout=60, check=False)
    assert (result.returncode, result.stderr) == (0, b"")
    assert b"m/s\\xb2" in result.stdout

    reader, writer = os.pipe()
    os.close(reader)
    with open(writer, "wb") as closed:
        gone = subprocess.run(
            command, stdout=closed, stderr=subprocess.PIPE, timeout=60, check=False
        )
    assert gone.returncode not in (0, 1)
    assert b"parity: [Errno" in gone.stderr


def test_real_difference_reaches_the_card_json_and_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    phone = _save(tmp_path, "phone", facts={"case_names": "same file"})
    simulator = _save(tmp_path, "simulator")
    assert main(["compare", phone, simulator]) == 1
    expected = "DIFFERED    File names that differ only in capitals: real same file; simulator "
    assert expected + "separate files" in capsys.readouterr().out

    assert main(["compare", phone, simulator, "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    differed = [row for row in report["rows"] if row["result"] == "differed"]
    assert [row["item"] for row in differed] == ["File names that differ only in capitals"]


@pytest.mark.parametrize(
    ("check", "item"),
    [
        ("file_round_trip", "Save, rename and read a file"),
        ("sqlite_version", "Database version"),
    ],
)
@pytest.mark.parametrize(
    ("phone", "simulator", "result"),
    [
        ("ok", "failed: IOException", "differed"),
        ("failed: IOException", "ok", "not tested"),
        ("failed: IOException", "failed: IOException", "not tested"),
    ],
)
def test_a_failed_check_never_counts_as_a_match(
    check: str, item: str, phone: str, simulator: str, result: str
) -> None:
    rows = _rows({"facts": {check: phone}}, {"facts": {check: simulator}})
    assert rows[item].result == result


@pytest.mark.parametrize("check", TOOL["CHECKS"])
def test_an_unknown_check_result_is_refused(check: str) -> None:
    with pytest.raises(ParityError, match=f"{check} has an unknown result"):
        parse(_encode(_lines(facts={check: "not tested"})))


@pytest.mark.parametrize(
    ("phone", "simulator", "result"),
    [
        (EVENTS["android"], [], "not tested"),
        (["pause"], ["pause"], "not tested"),
        (["pause", "resume"], ["pause", "resume"], "not tested"),
        (EVENTS["android"], EVENTS["android"][:3], "not tested"),
        (EVENTS["android"][:3], EVENTS["android"], "not tested"),
        (["stop", "resume", "pause"], ["stop", "resume", "pause"], "not tested"),
        (EVENTS["android"], ["pause", "save", "stop", *EVENTS["android"][3:]], "differed"),
    ],
)
def test_leaving_the_app(phone: list[str], simulator: list[str], result: str) -> None:
    rows = _rows({"events": phone}, {"events": simulator})
    assert rows["Leaving the app and coming back"].result == result


def test_readings_at_the_same_moment_are_not_a_rate() -> None:
    samples = _still()
    for index, sample in enumerate(samples):
        sample["t"] = 0 if index < len(samples) // 2 else 5_000_000_000
    motion = {"motion": _step("still", samples)}
    row = _rows(motion, motion)["Accelerometer speed, held still"]
    assert (row.result, row.note) == (
        "not tested",
        "real device: readings arrived at only 2 moments",
    )


def test_readings_sent_twice_do_not_look_faster() -> None:
    twice = [sample for sample in _still() for _ in range(2)]
    row = _rows({}, {"motion": _step("still", twice)})["Accelerometer speed, held still"]
    assert (row.result, row.simulator) == ("matched", "50 a second")


def test_slow_speeds_that_differ_look_different() -> None:
    rows = _rows(
        {"motion": _step("still", _still(count=51, seconds=40))},
        {"motion": _step("still", _still(count=51, seconds=62.5))},
    )
    row = rows["Accelerometer speed, held still"]
    assert (row.result, row.device, row.simulator) == ("differed", "1.2 a second", "0.8 a second")


@pytest.mark.parametrize(
    ("phone", "simulator", "gravity", "speed", "noise"),
    [
        ({}, {"gravity": 9.4}, "matched", "matched", "matched"),
        ({}, {"gravity": 9.0}, "differed", "matched", "matched"),
        ({}, {"count": 250}, "matched", "differed", "matched"),
        ({}, {"noise": 0.0}, "matched", "matched", "differed"),
        ({}, {"noise": 0.06}, "matched", "matched", "differed"),
        ({"noise": 0.0}, {}, "matched", "matched", "not tested"),
        ({}, {"count": 3}, "not tested", "differed", "not tested"),
        ({}, {"seconds": 2.0}, "not tested", "differed", "not tested"),
        ({"count": 3}, {}, "not tested", "not tested", "not tested"),
    ],
)
def test_held_still_readings(
    phone: dict[str, Any], simulator: dict[str, Any], gravity: str, speed: str, noise: str
) -> None:
    rows = _rows(
        {"motion": _step("still", _still(**phone))},
        {"motion": _step("still", _still(**simulator))},
    )
    assert rows["Strength of gravity"].result == gravity
    assert rows["Accelerometer speed, held still"].result == speed
    assert rows["Accelerometer noise, held still"].result == noise


@pytest.mark.parametrize(
    ("noise", "turning", "steady", "moved"),
    [
        # A real phone left on a table, then the same phone touched during the step.
        (0.027, 0.0028, 0.0, False),
        (0.296, 0.191, 0.0, True),
        (0.027, 0.191, 0.0, True),
        (0.296, 0.0028, 0.0, True),
        # A gyroscope at rest that reads a little off zero, then a phone that turns steadily.
        (0.027, 0.0028, 0.05, False),
        (0.027, 0.0028, 0.3, True),
    ],
)
def test_a_real_device_that_moved_is_compared_only_on_speed(
    noise: float, turning: float, steady: float, moved: bool
) -> None:
    phone = _step("still", _still(noise=noise, turning=turning, steady=steady))
    speeds = {"Accelerometer speed, held still", "Gyroscope speed, held still"}
    noises = {"Accelerometer noise, held still", "Gyroscope noise, held still"}
    for simulator, speed, gravity, noisy in (
        (_still(), "matched", "matched", "matched"),
        (_still(noise=0.0, turning=0.0), "matched", "matched", "differed"),
        ([], "differed", "not tested", "not tested"),
    ):
        rows = _rows({"motion": phone}, {"motion": _step("still", simulator)})
        assert {rows[item].result for item in speeds} == {speed}
        if moved:
            gravity = noisy = "not tested"
        assert rows["Strength of gravity"].result == gravity
        assert {rows[item].result for item in noises} == {noisy}
        for item in noises | {"Strength of gravity"}:
            told = "real device moved; leave it flat" in (rows[item].note or "")
            assert told == (moved and bool(simulator))


def test_a_speed_difference_says_what_was_asked_for() -> None:
    rows = _rows({"motion": _step("still", _still(count=1000))}, {})
    row = rows["Accelerometer speed, held still"]
    assert (row.result, row.device, row.simulator) == ("differed", "100 a second", "50 a second")
    assert "asked for 50" in row.note


def test_missing_and_disordered_sensors_are_not_tested() -> None:
    samples = [sample for sample in _still() if sample["sensor"] == "accelerometer"]
    without = _step("still", samples)
    without[0]["gyroscope"] = None
    rows = _rows({}, {"motion": without})
    assert rows["Gyroscope speed, held still"].note == "no gyroscope on the simulator"
    assert rows["Accelerometer speed, held still"].result == "matched"

    rows = _rows({"motion": _step("still", _still()[::-1])}, {})
    assert rows["Strength of gravity"].note == "real device: the readings are out of order"


def test_a_step_without_readings_is_not_a_ready_recording() -> None:
    empty = _step("tilt", [])
    empty[0] |= {"accelerometer": None, "gyroscope": None}
    rows = _rows({"motion": [*empty, *_step("walk", _still())]}, {})
    assert rows["Tilting"].note == "not recorded on the real device"
    assert rows["Walking"].note.startswith("the real recording is ready")


@pytest.mark.parametrize(("platform", "unit"), [("android", "g"), ("ios", "m/s2")])
def test_the_other_systems_unit_is_refused(platform: str, unit: str) -> None:
    with pytest.raises(ParityError, match="unexpected value"):
        parse(_encode(_lines(platform=platform, motion=_step("still", _still(), unit))))


def test_iphone_events_and_units() -> None:
    motion = _step("still", _still(noise=0.001, gravity=1.0), unit="g")
    recording = parse(_encode(_lines(platform="ios", motion=motion)))
    assert recording.lifecycle == EVENTS["ios"]
    stats = TOOL["_measure"](recording.motions["still"].readings["accelerometer"])
    assert math.isclose(stats.average, 9.80665)
    assert math.isclose(stats.rate, 49.9)

    with pytest.raises(ParityError, match="unexpected value"):
        parse(_encode(_lines(platform="ios", events=["pause"])))

    item = "Leaving the app and coming back"
    for events, result in ((EVENTS["ios"], "matched"), (["resign", "active"], "not tested")):
        side = {"platform": "ios", "motion": motion, "events": events}
        assert _rows(side, side)[item].result == result


def test_pairs_that_would_mislead_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    phone = _save(tmp_path, "phone")
    for changes, problem in (
        ({"id": "1" * 32}, "same recording"),
        ({"platform": "ios"}, "Android and the other from Apple"),
        ({"build": "b" * 64}, "different versions of the app"),
    ):
        assert main(["compare", phone, _save(tmp_path, "simulator", **changes)]) == 2
        assert problem in capsys.readouterr().err
    other = tmp_path / "other.jsonl"
    other.write_bytes(_encode(_lines(id="3" * 32)))
    assert main(["compare", phone, str(other)]) == 2
    assert "one of each is needed" in capsys.readouterr().err


def test_nothing_in_common_is_not_a_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = []
    for source in ("phone", "simulator"):
        start = _lines(source)[0]
        path = tmp_path / source
        path.write_bytes(_encode([start, {"type": "end", "records": 2}]))
        paths.append(str(path))
    assert main(["compare", *paths]) == 2
    assert "nothing could be compared" in capsys.readouterr().err


def _broken() -> list[tuple[bytes, str]]:
    good = _encode(_lines())
    lines = good.splitlines(keepends=True)
    fact = lines[1]
    sample = next(line for line in lines if b'"sample"' in line)

    def change(old: bytes, new: bytes) -> bytes:
        assert old in good
        return good.replace(old, new, 1)

    return [
        (b"", "empty or cut short"),
        (good[:-1], "cut short"),
        (b"".join(lines[:-1]), "cut short"),
        (good + fact, "after the end"),
        (b"".join(lines[1:]), "out of place"),
        (good.replace(sample, b"", 1), "sensor readings are missing"),
        (good.replace(b'"t": 0,', b'"t": 1,'), "earliest reading"),
        (good.replace(fact, b"", 1), "records are missing"),
        (good.replace(fact, fact + fact, 1), "repeated"),
        (good.replace(sample, sample + fact, 1), "out of place"),
        (change(b'"format": 1', b'"format": 2'), "different version"),
        (change(b'"format": 1', b'"format": true'), "whole number"),
        (change(b'"value": "ok"', b'"value": "ok", "value": "ok"'), "field is repeated"),
        (change(b'"value": "ok"', b'"value": "ok", "extra": 1'), "unknown fields"),
        (change(b'"value": "ok"', b'"value": "\\u001b[2J"'), "not printable"),
        (change(b'"value": "ok"', b'"value": "' + b"x" * 201 + b'"'), "too long"),
        (change(b'"value": "ok"', b'"value": "' + b"x" * 5000 + b'"'), "line is too long"),
        (change(b'"value": "ok"', b'"value": "\xc3\xa9"'), "not a parity recording"),
        (change(b"[0.0, 0.0, 9.8", b"[NaN, 0.0, 9.8"), "not a usable number"),
        (change(b"[0.0, 0.0, 9.8", b"[1e999, 0.0, 9.8"), "too large"),
        (change(b"[0.0, 0.0, 9.8", b"[1e200, 0.0, 9.8"), "too large"),
        (change(b"[0.0, 0.0, 9.8", b"[true, 0.0, 9.8"), "not a number"),
        (change(b"[0.0, 0.0, 9.8", b"[0.0, 9.8"), "three values"),
        (b"[" * 4000 + b"\n", "not a parity recording"),
    ]


@pytest.mark.parametrize(("data", "problem"), _broken())
def test_damaged_recordings_are_refused(data: bytes, problem: str) -> None:
    with pytest.raises(ParityError, match=problem):
        parse(data)


def test_the_documented_example_is_a_recording() -> None:
    example = (EXAMPLE / "FORMAT.md").read_text().split("```json\n")[1].split("```")[0]
    readings = parse(example.encode()).motions["tilt"].readings["accelerometer"]
    assert readings == [(0, 0.12, -0.03, 9.81), (20_000_000, 0.13, -0.03, 9.8)]


def test_reading_limits() -> None:
    with pytest.raises(ParityError, match="too many sensor readings"):
        parse(_encode(_lines(motion=_step("still", _still(count=TOOL["MAX_SAMPLES"] // 2 + 1)))))
    with pytest.raises(ParityError, match="too many leave"):
        parse(_encode(_lines(events=["pause"] * 51)))
    with pytest.raises(ParityError, match="file is too large"):
        parse(b"x" * (TOOL["MAX_BYTES"] + 1))


def test_only_regular_files_are_read(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    assert main(["compare", str(pipe), str(pipe)]) == 2
    assert "not a regular file" in capsys.readouterr().err
    assert main(["compare", str(tmp_path / "none"), str(pipe)]) == 2
    assert "No such file" in capsys.readouterr().err


def test_a_file_name_cannot_control_the_terminal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    name = str(tmp_path / "\x1b[2J\nnone")
    assert main(["compare", name, name]) == 2
    error = capsys.readouterr().err
    assert "\\x1b[2J\\nnone: No such file" in error
    assert error.count("\n") == 1


# The fake keeps the phone's files in a folder and logs each call.
FAKE_ADB = r"""#!/bin/sh
printf '%s\n' "$*" >>"$FAKE/log"
[ "$1 $2" = "-s phone-1" ] || { echo "error: device '$2' not found" >&2; exit 1; }
shift 2
case "$*" in
    get-state) echo "${FAKE_STATE:-device}" ;;
    "install -r "*) echo "Failure [${FAKE_INSTALL:-}]"; [ -z "${FAKE_INSTALL:-}" ] || exit 1 ;;
    *"am get-current-user") echo "${FAKE_USER-0}" ;;
    *"am force-stop --user 0 org.example.simboxparity") rm -f "$FAKE/running" ;;
    *"am start"*) [ -z "${FAKE_MISSING:-}" ] || {
        printf 'Error type 3\nError: Activity class {x} does not exist.\n' >&2
        exit "$FAKE_MISSING"; } ;;
esac
case "$*" in
    *"--es auto "*) [ ! -e "$FAKE/running" ] || exit 0  # A running app ignores a new request.
        for last; do :; done; echo "$last" >"$FAKE/opened" ;;
    *"keyevent KEYCODE_HOME") [ ! -e "$FAKE/opened" ] || mv "$FAKE/opened" "$FAKE/left" ;;
    *"am start"*) [ -z "${FAKE_REFUSED:-}" ] || { printf "$FAKE_REFUSED"; exit 1; }
        echo "${FAKE_START:-Status: ok}"
        # Like the app, record only after it was opened, left and opened again.
        [ ! -e "$FAKE/left" ] || [ ! -e "$FAKE/template" ] ||
            sed "s/TOKEN/$(cat "$FAKE/left")/" "$FAKE/template" >"$FAKE/auto.jsonl" ;;
    *"run-as org.example.simboxparity --user 0 dd if=files/"*)
        [ -z "${FAKE_FETCH:-}" ] || { echo $$ >"$FAKE/pid"; eval "exec $FAKE_FETCH"; }
        name=${8#if=files/}
        [ -e "$FAKE/$name" ] || { echo "dd: files/$name: No such file or directory" >&2; exit 1; }
        dd if="$FAKE/$name" "$9" "${10}" ;;
esac
"""


@pytest.fixture
def phone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "fake"
    folder.mkdir()
    adb = folder / "adb"
    adb.write_text(FAKE_ADB)
    adb.chmod(0o755)
    # The shared fixtures hide every host tool, so point the example at the fake directly.
    monkeypatch.setattr(TOOL["shutil"], "which", lambda _name: str(adb))
    monkeypatch.setenv("FAKE", str(folder))
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(TOOL["time"], "sleep", lambda _seconds: None)
    return folder


def test_automatic_run_saves_its_own_recording(
    phone: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    facts = {"accent_names": "same file", "database_round_trip": "ok"}
    (phone / "template").write_bytes(_encode(_lines(id="TOKEN", facts=facts)))
    (phone / "running").touch()
    output = tmp_path / "phone.jsonl"
    assert main(["run", str(output), "--serial", "phone-1", "--json"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    run_id = receipt["run_id"]
    assert run_id == (phone / "left").read_text().strip()
    assert output.read_bytes() == (phone / "auto.jsonl").read_bytes()
    assert receipt["sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    log = (phone / "log").read_text().splitlines()
    assert "input keyevent KEYCODE_HOME" in log[4]
    assert all("--user 0" in line for line in log if "am start" in line or "run-as" in line)
    assert all(line.startswith("-s phone-1 ") for line in log)
    assert not list(tmp_path.glob(".parity-*"))
    verify = ["verify-save", str(output), "--platform", "android", "--source", "phone"]
    verify += ["--build", "a" * 64, "--run-id", run_id, "--sha256", receipt["sha256"]]
    assert main(verify) == 0
    assert "digest matched" in capsys.readouterr().out

    output.write_bytes(output.read_bytes().replace(b"Test phone", b"Other phone"))
    assert main([*verify, "--json"]) == 1
    changed = json.loads(capsys.readouterr().out)
    assert changed["save"]["status"] == "passed"
    assert changed["reason"] == "digest_mismatch"


@pytest.mark.parametrize(
    ("change", "code", "reason"),
    [
        ("none", 0, "save_verified"),
        ("no_id", 2, "invalid_or_missing_context"),
        ("old", 1, "recording_mismatch"),
        ("wrong_build", 1, "build_mismatch"),
        ("missing", 2, "database_round_trip_missing"),
        ("failed", 1, "file_round_trip_failed"),
        ("cut", 2, "invalid_recording"),
    ],
)
def test_verify_save_requires_this_runs_storage_results(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], change: str, code: int, reason: str
) -> None:
    facts = {"accent_names": "same file"}
    if change != "missing":
        facts["database_round_trip"] = "ok"
    if change == "failed":
        facts["file_round_trip"] = "failed: private diagnostic"
    lines = _lines(platform="ios", facts=facts, events=[], motion=[])
    path = tmp_path / "private.jsonl"
    path.write_bytes(_encode(lines[:-1] if change == "cut" else lines))
    args = ["verify-save", str(path), "--json", "--platform", "ios", "--source", "phone"]
    args += ["--build", ("b" if change == "wrong_build" else "a") * 64]
    if change != "no_id":
        args += ["--run-id", ("2" if change == "old" else "1") * 32]
    assert main(args) == code
    output = capsys.readouterr()
    assert not output.err and "private" not in output.out
    report = json.loads(output.out)
    assert report["status"] == ("passed", "failed", "inconclusive")[code]
    assert report["reason"] == reason


def test_verify_still_requires_fresh_sensor_evidence_beyond_a_save(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    facts = {"accent_names": "same file", "database_round_trip": "ok"}
    path = _save(tmp_path, "phone", platform="ios", facts=facts, motion=[])
    args = ["verify-still", path, "--json", "--platform", "ios", "--source", "phone"]
    args += ["--build", "a" * 64, "--run-id", "1" * 32]
    assert main(args) == 2
    missing = json.loads(capsys.readouterr().out)
    assert missing["save"]["status"] == "passed"
    assert missing["sensors"]["gyroscope"]["status"] == "inconclusive"

    android = _save(tmp_path, "simulator", facts=facts)
    pair = ["still-report", "--json", "--android", android, "simulator", "a" * 64, "2" * 32]
    pair += ["--ios", path, "phone", "a" * 64, "1" * 32]
    for gravity, speed, exit_code in [(1, 0.2, 1), (0.95, 0, 0), (1.05, 0.1, 0)]:
        samples = _still(count=53, gravity=-gravity, noise=0, steady=speed, turning=0)
        samples[1]["v"][0], samples[3]["v"][0] = -0.001, 0.001
        _save(tmp_path, "phone", platform="ios", facts=facts, motion=_step("still", samples, "g"))
        assert main(args) == exit_code
        tracks = json.loads(capsys.readouterr().out)["sensors"]
        assert tracks["accelerometer"]["average"] == pytest.approx(gravity * 9.80665)
        assert tracks["gyroscope"]["status"] == ("failed" if exit_code else "passed")
        assert main(pair) == exit_code
        report = json.loads(capsys.readouterr().out)
        assert report["platforms"]["ios"]["sensors"] == tracks
        assert report["first_difference"] == (
            {"checkpoint": "gyroscope", "android": "passed", "ios": "failed"} if exit_code else None
        )
        if exit_code:
            assert report["recheck"]["issues"] == {
                "ios": {"checkpoint": "gyroscope", "reason": "movement above limit"}
            }
            assert "verify-still" in report["recheck"]["instruction"]
        else:
            assert "recheck" not in report

    for source, platform, count in [("simulator", "android", 41), ("phone", "ios", 49)]:
        samples = _still(count=51, steady=0.2 if platform == "ios" else 0)
        acceleration = samples[::2]
        for sample in acceleration[count:]:
            sample["t"] = acceleration[count - 1]["t"]
        motion = _step("still", samples, "g" if platform == "ios" else "m/s2")
        _save(tmp_path, source, platform=platform, facts=facts, motion=motion)
    assert main(pair) == 1
    assert json.loads(capsys.readouterr().out)["first_difference"] == {
        "checkpoint": "gyroscope",
        "android": "passed",
        "ios": "failed",
    }

    # Each direction has length 499. Put the rounding remainder in the last
    # reading so the mean vector has exactly the requested magnitude.
    for speed, direction, exit_code in [
        (0.1, (15, 330, 374), 0),
        (math.nextafter(0.1, math.inf), (78, 321, 374), 1),
    ]:
        samples = _still(count=499, gravity=-1, noise=0)
        for axis, component in enumerate(direction):
            total = Fraction(speed) * component
            value = float(total / 499)
            for sample in samples[1::2]:
                sample["v"][axis] = value
            samples[-1]["v"][axis] = float(total - 498 * Fraction(value))
        _save(tmp_path, "phone", platform="ios", facts=facts, motion=_step("still", samples, "g"))
        assert main(args) == exit_code
        assert json.loads(capsys.readouterr().out)["sensors"]["gyroscope"]["average"] == speed

    above = math.nextafter(0.025, math.inf)
    for count, split, noise, exit_code in [
        (440, 440, 0.025, 0),
        (440, 440, above, 1),
        (442, 174, 0.025, 0),
        (442, 92, above, 1),
    ]:
        samples = _still(count=count, gravity=-1, noise=0, turning=noise)
        for sample in samples[2 * split + 1 :: 2]:
            sample["v"][0], sample["v"][2] = sample["v"][2], 0.0
        _save(tmp_path, "phone", platform="ios", facts=facts, motion=_step("still", samples, "g"))
        assert main(args) == exit_code
        assert json.loads(capsys.readouterr().out)["sensors"]["gyroscope"]["noise"] == noise

    assert main([*args[:-1], "2" * 32]) == 1
    assert json.loads(capsys.readouterr().out)["sensors"] == {}
    assert main([*args[:-1], "2" * 32, "--run-id", "1" * 32]) == 2
    assert "supply --run-id only once" in capsys.readouterr().err


def test_save_report_keeps_both_verdicts_and_finds_the_first_difference(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    facts = {"accent_names": "same file", "database_round_trip": "ok"}
    ios = _save(tmp_path, "phone", platform="ios", facts=facts, events=[], motion=[])
    android = str(tmp_path / "simulator.jsonl")
    args = ["save-report", "--json", "--android", android, "simulator", "b" * 64, "2" * 32]
    args += ["--ios", ios, "phone", "a" * 64, "1" * 32]
    assert main(args) == 2
    incomplete = json.loads(capsys.readouterr().out)
    assert incomplete["platforms"]["android"]["reason"] == "missing_recording"
    assert incomplete["platforms"]["ios"]["status"] == "passed"

    _save(tmp_path, "simulator", build="b" * 64, facts=facts, events=[], motion=[])
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["counts"]["passed"] == 2

    pins = [hashlib.sha256(Path(path).read_bytes()).hexdigest() for path in (android, ios)]
    with pytest.raises(SystemExit) as error:
        main(["save-report", *args[2:], "--sha256", pins[0], "--json"])
    assert error.value.code == 2
    assert not capsys.readouterr().out

    pinned = [*args, "--sha256", *pins]
    assert main(pinned) == 0
    assert json.loads(capsys.readouterr().out)["first_difference"] is None
    assert main([*args, "--sha256", pins[0], ""]) == 2
    assert json.loads(capsys.readouterr().out)["platforms"]["ios"]["reason"] == "missing_digest"

    Path(android).write_bytes(Path(android).read_bytes()[:-1])
    assert main(pinned) == 1
    report = json.loads(capsys.readouterr().out)
    result = report["platforms"]["android"]
    assert result["save"]["reason"] == "invalid_recording"
    assert result["reason"] == "digest_mismatch"
    recheck = report["recheck"]
    assert recheck["issues"] == {"android": {"checkpoint": "digest", "reason": "digest_mismatch"}}
    assert "verify-save" in recheck["instruction"] and "--sha256" in recheck["instruction"]
    assert main([pinned[0], *pinned[2:]]) == 1
    text = capsys.readouterr().out
    assert recheck["instruction"] in text and android not in text

    facts["file_round_trip"] = "failed: disk full"
    for source, platform, build in (("phone", "ios", "a"), ("simulator", "android", "b")):
        _save(tmp_path, source, platform=platform, build=build * 64, facts=facts, motion=[])
    assert main(args) == 1
    shared = json.loads(capsys.readouterr().out)
    assert shared["first_difference"] is None
    assert shared["recheck"]["issues"] == {
        platform: {"checkpoint": "save", "reason": "file_round_trip_failed"}
        for platform in ("android", "ios")
    }
    assert "--sha256" not in shared["recheck"]["instruction"]

    ios_pin = hashlib.sha256(Path(ios).read_bytes()).hexdigest()
    assert main([*args, "--sha256", pins[0], ios_pin]) == 1
    assert json.loads(capsys.readouterr().out)["first_difference"] == {
        "checkpoint": "digest",
        "android": "failed",
        "ios": "passed",
    }

    facts["database_round_trip"] = "failed: disk full"
    _save(tmp_path, "simulator", build="b" * 64, facts=facts, motion=[])
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["first_difference"] == {
        "checkpoint": "save.database_round_trip",
        "android": "failed",
        "ios": "passed",
    }

    Path(ios).unlink()
    _save(tmp_path, "simulator", build="b" * 64, id="3" * 32, facts=facts, motion=[])
    assert main(args) == 1
    failed = json.loads(capsys.readouterr().out)
    assert failed["counts"] == {"passed": 0, "failed": 1, "inconclusive": 1}
    assert failed["platforms"]["android"]["reason"] == "recording_mismatch"


def test_worker_receipts_cannot_hide_failed_cleanup_or_authorize_replaced_claims(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["save-report", "--json"]
    job = ["--receipts", "3" * 32, "f" * 40]
    pins = ["--receipt-sha256"]
    facts = {"accent_names": "same file", "database_round_trip": "ok"}
    for platform, source, launch in (
        ("android", "simulator", "2" * 32),
        ("ios", "phone", "1" * 32),
    ):
        path = _save(tmp_path, source, platform=platform, facts=facts, motion=[])
        args += [f"--{platform}", path, source, "a" * 64, launch]
        receipt = tmp_path / f"{platform}.json"
        worker = {
            "format": 1,
            "run_id": job[1],
            "revision": job[2],
            "platform": platform,
            "recording": launch,
            "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            "interaction": "passed",
            "cleanup": "passed",
        }
        receipt.write_text(json.dumps(worker))
        job.append(str(receipt))
        pins.append(hashlib.sha256(receipt.read_bytes()).hexdigest())

    phone = tmp_path / "phone.jsonl"
    recording = phone.read_bytes()
    phone.write_bytes(recording.replace(b"Test phone", b"Other phone"))
    assert main([*args, *job, *pins]) == 1
    checks = json.loads(capsys.readouterr().out)["platforms"]["ios"]["checkpoints"]
    assert checks["save"]["status"] == "passed"
    assert checks["digest"] == {"status": "failed", "reason": "digest_mismatch"}

    phone.write_bytes(recording)
    assert main([*args, *job, *pins]) == 0
    assert json.loads(capsys.readouterr().out)["checkpoint_counts"]["passed"] == 10
    assert main(["still-report", *args[1:], *job, *pins]) == 2
    still = json.loads(capsys.readouterr().out)
    assert still["checkpoint_counts"]["passed"] == 10
    assert still["checkpoint_counts"]["inconclusive"] == 4
    assert still["first_difference"] is None
    instruction = still["recheck"]["instruction"]
    assert "still-report" in instruction and "verify-still" not in instruction
    assert "--receipts" in instruction and "--receipt-sha256" in instruction
    assert main([*args, *job]) == 2
    assert json.loads(capsys.readouterr().out)["counts"]["inconclusive"] == 2

    wrong_pair = ["--receipts", "4" * 32, *job[2:]]
    assert main([*args, *wrong_pair, *pins]) == 1
    results = json.loads(capsys.readouterr().out)["platforms"]
    for platform in ("android", "ios"):
        result = results[platform]
        checks = result["checkpoints"]
        assert checks["identity"] == {"status": "failed", "reason": "run_id_mismatch"}
        assert "receipt" not in result
        for check in ("interaction", "digest", "cleanup"):
            assert checks[check]["status"] == "inconclusive"

    ios = tmp_path / "ios.json"
    original = ios.read_bytes()
    ios.write_text(json.dumps(json.loads(original) | {"cleanup": "failed", "sha256": None}))
    pins[2] = hashlib.sha256(ios.read_bytes()).hexdigest()
    phone.unlink()
    assert main([*args, *job, *pins]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["recheck"]["issues"] == {
        "ios": {"checkpoint": "cleanup", "reason": "cleanup_failed"}
    }
    assert "save-report" in report["recheck"]["instruction"]
    result = report["platforms"]["ios"]
    assert result["reason"] == "cleanup_failed"
    assert result["save"]["reason"] == "missing_recording"
    assert result["checkpoints"]["digest"]["reason"] == "missing_digest"

    ios.write_bytes(original)
    assert main([*args, *job, *pins]) == 1
    rejected = json.loads(capsys.readouterr().out)["platforms"]["ios"]
    assert rejected["reason"] == "receipt_sha256_mismatch"
    assert "receipt" not in rejected
    assert rejected["checkpoints"]["cleanup"]["status"] == "inconclusive"


def test_a_stale_recording_is_not_accepted(phone: Path) -> None:
    (phone / "auto.jsonl").write_bytes(_encode(_lines()))
    with pytest.raises(ParityError, match="did not finish; unlock the device"):
        TOOL["Android"]("phone-1").record(wait=0.2, pause=0)


def test_waiting_for_a_recording_stops_on_time(
    phone: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 0.0

    def pass_time(seconds: float) -> None:
        nonlocal now
        now += seconds

    def hang(_device: object, *args: str, timeout: float = 30) -> tuple[int, bytes, bytes]:
        if "run-as" in args:
            pass_time(timeout)
            raise ParityError("no answer")
        return 0, b"0" if "get-current-user" in args else b"", b""

    device = TOOL["Android"]("phone-1")
    monkeypatch.setattr(TOOL["time"], "monotonic", lambda: now)
    monkeypatch.setattr(TOOL["time"], "sleep", pass_time)
    monkeypatch.setattr(TOOL["Android"], "_adb", hang)
    with pytest.raises(ParityError, match="did not finish"):
        device.record()
    assert now == 44  # Two pauses of 2 seconds around leaving the app, then 40.


def test_saving_stays_in_the_folder_it_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    link = tmp_path / "link"
    link.symlink_to(first)
    sync = os.fsync

    def switch(descriptor: int) -> None:
        sync(descriptor)
        link.unlink()
        link.symlink_to(second)

    monkeypatch.setattr(TOOL["os"], "fsync", switch)
    TOOL["publish"](b"data", link / "out.jsonl")
    assert [path.name for path in first.iterdir()] == ["out.jsonl"]
    assert not list(second.iterdir())


def test_save_never_replaces_a_file(
    phone: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "walk\x1b[2J.jsonl"
    command = ["save", str(output), "--serial", "phone-1"]
    assert main(command) == 2
    assert "has not saved a recording yet" in capsys.readouterr().err
    (phone / "recording.jsonl").write_bytes(_encode(_lines()))
    assert main(command) == 0
    assert "walk\\x1b[2J.jsonl from Test phone" in capsys.readouterr().out
    saved = output.read_bytes()
    assert main(command) == 2
    assert "already exists" in capsys.readouterr().err
    with pytest.raises(ParityError, match="already exists"):
        TOOL["publish"](b"new", output)
    assert output.read_bytes() == saved

    assert main(["save", str(tmp_path / "manual.jsonl"), "--serial", "phone-1", "--json"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["run_id"] is None
    assert receipt["sha256"] == hashlib.sha256(saved).hexdigest()

    (phone / "recording.jsonl").write_bytes(saved[:-20])
    assert main(["save", str(tmp_path / "cut.jsonl"), "--serial", "phone-1"]) == 2
    assert not (tmp_path / "cut.jsonl").exists()

    device = TOOL["Android"]("phone-1")
    with open(phone / "recording.jsonl", "wb") as file:
        file.truncate(2 * TOOL["MAX_BYTES"])
    assert TOOL["MAX_BYTES"] < len(device.fetch("recording.jsonl")) <= TOOL["MAX_BYTES"] + 65536
    (phone / "adb").unlink()
    with pytest.raises(ParityError, match="adb could not start"):
        device.fetch("recording.jsonl")


def test_phone_problems_are_explained(
    phone: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    app = tmp_path / "app.apk"
    install = ["install", str(app), "--serial", "phone-1"]
    assert main(install) == 2
    assert "build.sh first" in capsys.readouterr().err
    app.write_bytes(b"app")
    assert main(install) == 0
    monkeypatch.setenv("FAKE_INSTALL", "INSTALL_FAILED_UPDATE_INCOMPATIBLE: x")
    assert main(install) == 2
    assert "signed by another computer" in capsys.readouterr().err

    run = ["run", str(tmp_path / "out.jsonl"), "--serial"]
    monkeypatch.setenv("FAKE_START", "Error: Activity class does not exist.")
    assert main([*run, "phone-1"]) == 2
    assert "install it first" in capsys.readouterr().err
    monkeypatch.delenv("FAKE_START")
    for code in "01":
        monkeypatch.setenv("FAKE_MISSING", code)
        assert main([*run, "phone-1"]) == 2
        assert "install it first" in capsys.readouterr().err
    monkeypatch.delenv("FAKE_MISSING")
    # A phone printed only this first line while Android was restarting.
    request = "Starting: Intent { cmp=org.example.simboxparity/.Probe (has extras) }\\n"
    for reason, shown in (
        ("", "(the device gave no reason)"),
        ("java.lang.RuntimeException: system\\n", "(java.lang.RuntimeException: system)"),
    ):
        monkeypatch.setenv("FAKE_REFUSED", request + reason)
        assert main([*run, "phone-1"]) == 2
        error = capsys.readouterr().err
        assert f"the app did not open {shown}; wait until the device has finished" in error
        assert "Intent" not in error
    monkeypatch.setenv("FAKE_STATE", "offline")
    assert main([*run, "phone-1"]) == 2
    assert "not ready: offline" in capsys.readouterr().err
    assert main([*run, "phone-2"]) == 2
    assert "phone-2 is not connected" in capsys.readouterr().err
    assert main([*run, "id;x"]) == 2


def test_only_the_main_user_is_used(
    phone: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (phone / "recording.jsonl").write_bytes(_encode(_lines()))
    app, output = tmp_path / "app.apk", tmp_path / "out.jsonl"
    app.touch()
    for user, problem in (("10", "switch to the main user"), ("", "not ready: no reason given")):
        monkeypatch.setenv("FAKE_USER", user)
        for command in (["install", str(app)], ["run", str(output)], ["save", str(output)]):
            assert main([*command, "--serial", "phone-1"]) == 2
            assert problem in capsys.readouterr().err
    assert not output.exists()
    log = (phone / "log").read_text()
    assert not any(command in log for command in ("install", "am start", "force-stop", "run-as"))


@pytest.mark.parametrize("stream", ["", " >&2"])
def test_adb_is_stopped_when_it_sends_too_much(
    phone: Path, monkeypatch: pytest.MonkeyPatch, stream: str
) -> None:
    device = TOOL["Android"]("phone-1")
    # It keeps the stream open after 20 MiB, so only the limit can end this early.
    flood = "head -c 20971520 /dev/zero"
    monkeypatch.setenv("FAKE_FETCH", f"sh -c 'echo $$ >$FAKE/pid; {flood}; exec sleep 30'{stream}")
    started = time.monotonic()
    with pytest.raises(ParityError, match="far more than expected"):
        device.fetch("recording.jsonl", timeout=20)
    assert time.monotonic() - started < 15
    with pytest.raises(ProcessLookupError):
        os.kill(int((phone / "pid").read_text()), 0)


def test_stopping_with_ctrl_c_is_quiet(phone: Path, tmp_path: Path) -> None:
    output = tmp_path / "out"
    output.mkdir()
    # A test run in the background ignores Ctrl-C, and its children would too.
    code = "import runpy, signal, sys; signal.signal(signal.SIGINT, signal.default_int_handler); "
    code += "sys.argv.pop(0); runpy.run_path(sys.argv[0], run_name='__main__')"
    command = [sys.executable, "-c", code, str(EXAMPLE / "parity.py"), "save"]
    command += [str(output / "walk.jsonl"), "--serial", "phone-1"]
    env = {**os.environ, "PATH": f"{phone}:/usr/bin:/bin", "FAKE_FETCH": "sleep 60"}
    with subprocess.Popen(command, env=env, stdout=-1, stderr=-1) as tool:
        pid = phone / "pid"
        deadline = time.monotonic() + 30
        while not (pid.exists() and pid.read_text().endswith("\n")):
            assert tool.poll() is None and time.monotonic() < deadline
            tool.poll()
        tool.send_signal(signal.SIGINT)
        assert tool.communicate(timeout=30) == (b"", b"")
    assert tool.returncode == 130
    assert not list(output.iterdir())
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid.read_text()), 0)


@pytest.mark.parametrize("moment", ["start", "stop"])
def test_ctrl_c_never_leaves_adb_running(
    phone: Path, monkeypatch: pytest.MonkeyPatch, moment: str
) -> None:
    started: list[subprocess.Popen[bytes]] = []
    popen = subprocess.Popen

    class Interrupted(popen):
        def __init__(self, *args: Any, **options: Any) -> None:
            super().__init__(*args, **options)
            started.append(self)
            if moment == "start":
                signal.raise_signal(signal.SIGINT)

        def kill(self) -> None:
            if moment == "stop":
                signal.raise_signal(signal.SIGINT)
            super().kill()

    device = TOOL["Android"]("phone-1")
    monkeypatch.setenv("FAKE_FETCH", "sleep 60")
    monkeypatch.setattr(subprocess, "Popen", Interrupted)
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        with pytest.raises(KeyboardInterrupt):
            device.fetch("recording.jsonl", timeout=20 if moment == "start" else 0.1)
        assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
        assert [process.returncode for process in started] == [-signal.SIGKILL]
    finally:
        signal.signal(signal.SIGINT, before)
        for process in started:
            popen.kill(process)
            process.wait()


def test_ctrl_c_while_saving_leaves_no_file(
    phone: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (phone / "recording.jsonl").write_bytes(_encode(_lines()))
    folder = tmp_path / "out"
    folder.mkdir()

    def interrupt(_descriptor: int) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(TOOL["os"], "fsync", interrupt)
    assert main(["save", str(folder / "walk.jsonl"), "--serial", "phone-1"]) == 130
    assert not list(folder.iterdir())


def test_the_build_script_reads_its_settings(tmp_path: Path) -> None:
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("javac", "keytool", "zip", "sha256sum", "timeout"):
        (programs / name).write_text("#!/bin/sh\nexit 1\n")
        (programs / name).chmod(0o755)

    def build(**settings: str) -> str:
        env = {"HOME": str(tmp_path), "PATH": f"{programs}:/usr/bin:/bin", **settings}
        command = ["/bin/bash", str(EXAMPLE / "android/build.sh")]
        result = subprocess.run(
            command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60, check=False
        )
        assert result.returncode != 0
        return result.stderr

    assert "Set ANDROID_HOME to the Android SDK folder" in build()
    assert f"Missing from the Android SDK: {tmp_path}/sdk/" in build(ANDROID_HOME="sdk")
    tools = tmp_path / "sdk/build-tools/35.0.0"
    jar = tmp_path / "sdk/platforms/android-35/android.jar"
    names = ("aapt2", "apksigner", "core-lambda-stubs.jar", "d8", "zipalign")
    for file in (jar, *(tools / name for name in names)):
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()
    # The fake programs stop the build just after it has made its folder.
    build(ANDROID_HOME="sdk", SIMBOX_HOME="home")
    assert (tmp_path / "home/parity-probe").is_dir()
    assert not (EXAMPLE / "android/home").exists()

    (programs / "dirname").symlink_to("/usr/bin/dirname")
    for name in ("sha256sum", "timeout"):
        (programs / name).rename(tmp_path / name)
        assert f"Install {name} first." in build(ANDROID_HOME="sdk", PATH=str(programs))
        (tmp_path / name).rename(programs / name)


def test_the_iphone_build_script_reads_its_settings(tmp_path: Path) -> None:
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("swiftc", "sha256sum", "timeout"):
        (programs / name).write_text("#!/bin/sh\nexit 1\n")
        (programs / name).chmod(0o755)

    def build(path: str = f"{programs}:/usr/bin:/bin", sdk: str = "sdk") -> str:
        result = subprocess.run(
            ["/bin/bash", str(EXAMPLE / "ios/build.sh"), "phone"],
            cwd=tmp_path,
            env={"HOME": str(tmp_path), "PATH": path, "DARWIN_SDK": sdk, "SIMBOX_HOME": "home"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode != 0
        return result.stderr

    assert "Set DARWIN_SDK" in build()
    developer = tmp_path / "sdk/Developer"
    (developer / "Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk").mkdir(parents=True)
    (developer / "Toolchains/XcodeDefault.xctoolchain/usr/lib/swift").mkdir(parents=True)
    linker = tmp_path / "sdk/toolset/bin/ld64.lld"
    linker.parent.mkdir(parents=True)
    linker.symlink_to("/bin/sh")
    # The fake programs stop the build just after it has made its folder.
    build()
    assert (tmp_path / "home/parity-probe").is_dir()
    assert not (EXAMPLE / "ios/home").exists()

    (programs / "dirname").symlink_to("/usr/bin/dirname")
    for name in ("sha256sum", "timeout"):
        (programs / name).rename(tmp_path / name)
        assert f"Install {name} first." in build(path=str(programs))
        (tmp_path / name).rename(programs / name)


HARNESS = r"""package org.example.simboxparity;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
final class Harness {
    public static void main(String[] args) throws Exception {
        Recording recording = new Recording(
                "android", "phone", "a".repeat(64), "b".repeat(32),
                "Say \"\u00e9\" \\ \ud83d\ude00");
        recording.checkFiles(new File(args[1]));
        recording.facts.put("database_round_trip", Recording.attempt(() -> {
            throw new IllegalStateException();
        }));
        recording.lifecycle.add("pause");
        Recording.Motion motion = new Recording.Motion("still", "m/s2", "rad/s");
        check(motion.add(true, 5_000_000_100L, 0.1f, -1.0e-10f, 9.80665f));
        check(motion.add(true, 5_000_000_000L, 1, 2, 3));
        check(motion.add(false, 5_000_000_050L, 4, 5, 6));
        check(!motion.add(true, 0, Float.NaN, 0, 0));
        recording.motions.put("still", motion);
        recording.write(new File(args[0]));
        // Saving again onto full storage must fail and leave only the first recording.
        Files.createSymbolicLink(Paths.get(args[0] + ".part"), Paths.get("/dev/full"));
        try {
            recording.write(new File(args[0]));
            throw new AssertionError();
        } catch (IOException expected) {
        }
        Recording.Motion full = new Recording.Motion("walk", "m/s2", null);
        for (int count = 0; count < Recording.MAX_SAMPLES; count++) {
            check(full.add(true, count, 0, 0, 0));
        }
        check(!full.add(true, 0, 0, 0, 0));
        // One of the two sensors sent nothing here, so the walk still has to be done.
        recording.motions.put("walk", new Recording.Motion("walk", null, "rad/s"));
        check(recording.missing().equals("3. Tilt, 4. Walk"));
        recording.lifecycle.clear();
        recording.motions.put("tilt", new Recording.Motion("tilt", null, null));
        recording.motions.put("walk", full);
        check(recording.missing().equals("1. Leave and come back"));
        for (String event : "pause stop save restart start resume".split(" ")) {
            recording.lifecycle.add(event);
        }
        check(recording.missing().isEmpty());
        check(Recording.getReady("tilt", true).startsWith("Step 1 is not finished"));
        check(Recording.getReady("tilt", false).startsWith("Get ready to tilt"));
    }
    private static void check(boolean fine) {
        if (!fine) throw new AssertionError();
    }
}
"""


@pytest.mark.skipif(
    not (shutil.which("javac") and shutil.which("java")), reason="needs a Java development kit"
)
def test_the_app_writes_what_the_tool_reads(tmp_path: Path) -> None:
    folder = tmp_path / "java"
    folder.mkdir()
    harness = folder / "Harness.java"
    harness.write_text(HARNESS)
    source = EXAMPLE / "android/Recording.java"
    output = folder / "out.jsonl"
    output.write_text("old")
    for command in (
        ["javac", "-encoding", "UTF-8", "-d", folder, harness, source],
        ["java", "-cp", folder, "org.example.simboxparity.Harness", output, folder],
    ):
        subprocess.run(command, check=True, timeout=120)
    recording = parse(output.read_bytes())
    assert recording.model == 'Say "é" \\ 😀'
    assert recording.facts["file_round_trip"] == "ok"
    assert recording.facts["database_round_trip"] == "failed: IllegalStateException"
    (tmp_path / "\u00e9").touch()
    for name, other in (("case_names", "JAVA"), ("accent_names", "e\u0301")):
        same = (tmp_path / other).exists()
        assert recording.facts[name] == ("same file" if same else "separate files")
    first, second = recording.motions["still"].readings["accelerometer"]
    # The shortest form of each 32-bit reading, so a replay gets the same bits back.
    assert first == (100, 0.1, -1.0e-10, 9.80665)
    assert second == (0, 1.0, 2.0, 3.0)
    assert recording.motions["still"].readings["gyroscope"] == [(50, 4.0, 5.0, 6.0)]
    assert sorted(path.name for path in folder.iterdir()) == [
        "Harness.java",
        "org",
        "out.jsonl",
    ]


SWIFT_HARNESS = r"""import Foundation

let place = URL(fileURLWithPath: CommandLine.arguments[1])
let recording = Recording(source: "simulator", build: String(repeating: "a", count: 64),
                          id: String(repeating: "b", count: 32), model: "Say \"é\" \\ 😀")
recording.checkFiles(in: place.deletingLastPathComponent())
let still = Recording.Motion("still", accelerometer: true, gyroscope: true)
precondition(still.add("accelerometer", seconds: 5.5, 0.1, -1.0e-10, 1))
precondition(still.add("gyroscope", seconds: 5.25, 4, 5, 6))
precondition(!still.add("accelerometer", seconds: 6, .nan, 0, 0))
// One of the two sensors sent nothing here, so the walk still has to be done.
let walk = Recording.Motion("walk", accelerometer: true, gyroscope: true)
precondition(walk.add("accelerometer", seconds: 1, 0, 0, 1))
recording.motions = [still, walk]
precondition(recording.missing() == "1. Leave and come back, 3. Tilt, 4. Walk")
for event in ["resign", "background", "foreground", "active"] { recording.note(event) }
precondition(walk.add("gyroscope", seconds: 1, 0, 0, 1))
recording.motions.append(Recording.Motion("tilt", accelerometer: false, gyroscope: false))
precondition(recording.missing().isEmpty)
precondition(Recording.getReady("tilt", leaving: true).hasPrefix("Step 1 is not finished"))
precondition(Recording.getReady("tilt", leaving: false).hasPrefix("Get ready to tilt"))
try recording.write(to: place)
"""


@pytest.mark.skipif(not shutil.which("swiftc"), reason="needs the Swift toolchain")
def test_the_iphone_app_writes_what_the_tool_reads(tmp_path: Path) -> None:
    (tmp_path / "main.swift").write_text(SWIFT_HARNESS, encoding="utf-8")
    program, output = tmp_path / "harness", tmp_path / "out.jsonl"
    source = EXAMPLE / "ios/Recording.swift"
    for command in (["swiftc", tmp_path / "main.swift", source, "-o", program], [program, output]):
        subprocess.run(command, check=True, timeout=240)
    recording = parse(output.read_bytes())
    assert recording.model == 'Say "é" \\ 😀'
    assert recording.facts["file_round_trip"] == "ok"
    assert recording.motions["still"].readings == {
        # The app writes g, which the tool reads as m/s2.
        "accelerometer": [(250_000_000, 0.1 * 9.80665, -1.0e-10 * 9.80665, 9.80665)],
        "gyroscope": [(0, 4.0, 5.0, 6.0)],
    }

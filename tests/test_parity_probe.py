"""The parity probe's file format, comparison card and Android commands, with a fake adb."""

from __future__ import annotations

import json
import math
import os
import runpy
import shutil
import subprocess
import sys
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
    noise: float = 0.01, count: int = 500, seconds: float = 10.0, gravity: float = 9.81
) -> list[dict[str, Any]]:
    """One held-still step. Readings alternate around the average, so the noise is exact."""
    samples = []
    for index in range(count):
        time = round(index * seconds * 1e9 / (count - 1))
        offset = noise if index % 2 else -noise
        for sensor, z in (("accelerometer", gravity + offset), ("gyroscope", offset)):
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
        ({"noise": 1.0}, {}, "not tested", "matched", "not tested"),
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

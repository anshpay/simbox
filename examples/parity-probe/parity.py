"""Record the parity probe on a real device and a simulator, then compare the two."""

from __future__ import annotations

import argparse
import io
import json
import math
import os
import re
import stat
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from itertools import pairwise
from pathlib import Path
from typing import Any

MAX_BYTES = 16 * 1024 * 1024
MAX_LINE = 4096
MAX_SAMPLES = 50_000
MAX_EVENTS = 50
MAX_TEXT = 200
MAX_VALUE = 1e6

STANDARD_GRAVITY = 9.80665
SENSORS = ("accelerometer", "gyroscope")
UNITS = {
    "android": {"accelerometer": "m/s2", "gyroscope": "rad/s"},
    "ios": {"accelerometer": "g", "gyroscope": "rad/s"},
}
# Readings a second, as set in both apps.
ASKED_RATE = 50
STEPS = ("still", "tilt", "walk")
EVENTS = {
    "android": {"pause", "stop", "save", "restart", "start", "resume"},
    "ios": {"resign", "background", "foreground", "active"},
}
FACTS = {
    "os_version": "System version",
    "processor": "Processor type",
    "screen_pixels": "Screen size in pixels",
    "screen_density": "Screen sharpness setting",
    "sensors": "Sensors present",
    "file_round_trip": "Save, rename and read a file",
    "case_names": "File names that differ only in capitals",
    "accent_names": "File names with two spellings of an accent",
    "sqlite_version": "Database version",
    "database_round_trip": "Save and read a database",
}
# What each check may report besides "failed: ...".
CHECKS = {
    "file_round_trip": {"ok"},
    "case_names": {"same file", "separate files"},
    "accent_names": {"same file", "separate files"},
    "database_round_trip": {"ok"},
}
FIELDS = {
    "start": {"format", "platform", "source", "build", "recording", "model"},
    "fact": {"name", "value"},
    "lifecycle": {"event"},
    "motion": {"step", "accelerometer", "gyroscope"},
    "sample": {"sensor", "t", "v"},
    "motion_end": {"samples"},
    "end": {"records"},
}

# Starting guesses, not measured limits. The card always shows the numbers behind a result.
GRAVITY_TOLERANCE = 0.05
RATE_TOLERANCE = 0.25
NOISE_RATIO = 5.0
MOVING = 0.5
MIN_SAMPLES = 50
MIN_SECONDS = 5.0

MATCHED = "matched"
DIFFERED = "differed"
NOT_TESTED = "not tested"
KINDS = {
    "exact": "Must match exactly",
    "replay": "Fed a real recording",
    "close": "Can only come close",
    "device": "Always needs the real device",
}


class ParityError(Exception):
    """A problem the person running the tool can act on."""


# Reading recordings

Reading = tuple[int, float, float, float]


@dataclass
class Motion:
    units: dict[str, str | None]
    readings: dict[str, list[Reading]]


@dataclass
class Recording:
    platform: str
    source: str
    build: str
    id: str
    model: str
    facts: dict[str, str] = field(default_factory=dict)
    lifecycle: list[str] = field(default_factory=list)
    motions: dict[str, Motion] = field(default_factory=dict)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ParityError("a field is repeated")
    return result


def _reject_constant(name: str) -> None:
    raise ParityError(f"{name} is not a usable number")


def _text(value: object) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= MAX_TEXT or not value.isprintable():
        raise ParityError("a text value is empty, too long or not printable")
    return value


def _integer(value: object) -> int:
    if type(value) is not int or not 0 <= value < 2**63:
        raise ParityError("a whole number is missing or out of range")
    return value


def _choice(value: object, allowed: Any) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ParityError(f"unexpected value {str(value)[:40]!a}")
    return value


def _hexadecimal(value: object, length: int) -> str:
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
        raise ParityError("an id is not in the expected form")
    return value


def _axis(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ParityError("a sensor value is not a number")
    # The limit also keeps the squares in the noise sum from overflowing.
    if not -MAX_VALUE <= value <= MAX_VALUE:
        raise ParityError("a sensor value is too large")
    return float(value)


def _records(data: bytes) -> Iterator[tuple[str, dict[str, Any]]]:
    if len(data) > MAX_BYTES:
        raise ParityError("the file is too large")
    if not data.endswith(b"\n"):
        raise ParityError("the file is empty or cut short")
    for number, line in enumerate(data[:-1].split(b"\n"), 1):
        try:
            if len(line) > MAX_LINE:
                raise ParityError("the line is too long")
            record = json.loads(
                line.decode("ascii"),
                object_pairs_hook=_unique,
                parse_constant=_reject_constant,
            )
            if not isinstance(record, dict):
                raise ParityError("the line is not a record")
            kind = _choice(record.pop("type", None), FIELDS)
            if record.keys() != FIELDS[kind]:
                raise ParityError(f"the {kind} record has missing or unknown fields")
            yield kind, record
        except ParityError as error:
            raise ParityError(f"line {number}: {error}") from None
        except (ValueError, RecursionError):
            raise ParityError(f"line {number}: this is not a parity recording") from None


class _Parser:
    """Accepts records only in the order the app writes them."""

    ORDER = ("start", "fact", "lifecycle", "motion", "end")

    def __init__(self) -> None:
        self.recording: Recording | None = None
        self.step: Motion | None = None
        self.stage = 0
        self.count = 0
        self.ended = False

    def add(self, kind: str, record: dict[str, Any]) -> None:
        self.count += 1
        if self.ended:
            raise ParityError("there is data after the end record")
        if self.step is not None:
            self._inside_step(self.step, kind, record)
            return
        if kind not in self.ORDER or (self.recording is None) != (kind == "start"):
            raise ParityError(f"a {kind} record is out of place")
        stage = self.ORDER.index(kind)
        if stage < self.stage:
            raise ParityError(f"a {kind} record is out of place")
        self.stage = stage
        if self.recording is None:
            self.recording = self._start(record)
        else:
            getattr(self, f"_{kind}")(self.recording, record)

    @staticmethod
    def _start(record: dict[str, Any]) -> Recording:
        if _integer(record["format"]) != 1:
            raise ParityError("this recording was made by a different version of the app")
        return Recording(
            platform=_choice(record["platform"], EVENTS),
            source=_choice(record["source"], ("phone", "simulator")),
            build=_hexadecimal(record["build"], 64),
            id=_hexadecimal(record["recording"], 32),
            model=_text(record["model"]),
        )

    @staticmethod
    def _fact(recording: Recording, record: dict[str, Any]) -> None:
        name = _choice(record["name"], FACTS)
        if name in recording.facts:
            raise ParityError(f"{name} is repeated")
        value = _text(record["value"])
        if name in CHECKS and value not in CHECKS[name] and not value.startswith("failed: "):
            raise ParityError(f"{name} has an unknown result")
        recording.facts[name] = value

    @staticmethod
    def _lifecycle(recording: Recording, record: dict[str, Any]) -> None:
        if len(recording.lifecycle) >= MAX_EVENTS:
            raise ParityError("there are too many leave and return events")
        recording.lifecycle.append(_choice(record["event"], EVENTS[recording.platform]))

    def _motion(self, recording: Recording, record: dict[str, Any]) -> None:
        name = _choice(record["step"], STEPS)
        if name in recording.motions:
            raise ParityError(f"the {name} step is repeated")
        units = {
            sensor: None if record[sensor] is None else _choice(record[sensor], (unit,))
            for sensor, unit in UNITS[recording.platform].items()
        }
        self.step = Motion(units, {sensor: [] for sensor in SENSORS})
        recording.motions[name] = self.step

    def _end(self, _recording: Recording, record: dict[str, Any]) -> None:
        if _integer(record["records"]) != self.count:
            raise ParityError("some records are missing")
        self.ended = True

    def _inside_step(self, step: Motion, kind: str, record: dict[str, Any]) -> None:
        total = sum(map(len, step.readings.values()))
        if kind == "motion_end":
            if _integer(record["samples"]) != total:
                raise ParityError("some sensor readings are missing")
            self.step = None
            return
        if kind != "sample":
            raise ParityError(f"a {kind} record is out of place")
        if total >= MAX_SAMPLES:
            raise ParityError("there are too many sensor readings")
        sensor = _choice(record["sensor"], SENSORS)
        unit = step.units[sensor]
        if unit is None:
            raise ParityError(f"there is a reading from a missing {sensor}")
        values = record["v"]
        if not isinstance(values, list) or len(values) != 3:
            raise ParityError("a sensor reading does not have three values")
        scale = STANDARD_GRAVITY if unit == "g" else 1.0
        x, y, z = (_axis(value) * scale for value in values)
        step.readings[sensor].append((_integer(record["t"]), x, y, z))


def parse(data: bytes) -> Recording:
    parser = _Parser()
    for kind, record in _records(data):
        try:
            parser.add(kind, record)
        except ParityError as error:
            raise ParityError(f"line {parser.count}: {error}") from None
    if parser.recording is None or not parser.ended:
        raise ParityError("the file is cut short")
    return parser.recording


def load(path: Path) -> Recording:
    try:
        # O_NONBLOCK keeps a named pipe from blocking before the regular-file check.
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        with open(descriptor, "rb") as file:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise ParityError("this is not a regular file")
            return parse(file.read(MAX_BYTES + 1))
    except ParityError as error:
        raise ParityError(f"{path}: {error}") from None
    except OSError as error:
        raise ParityError(f"{path}: {error.strerror}") from None


# Comparing


@dataclass(frozen=True)
class Row:
    kind: str
    item: str
    result: str
    device: str | None = None
    simulator: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class Stats:
    rate: float
    average: float
    noise: float


def _missing(device: object, simulator: object, what: str) -> str:
    where = [
        name for name, value in (("real device", device), ("simulator", simulator)) if not value
    ]
    return f"{what} on the {' or the '.join(where)}"


def _compare_facts(device: Recording, simulator: Recording) -> Iterator[Row]:
    for name, item in FACTS.items():
        one, two = device.facts.get(name), simulator.facts.get(name)
        note = None
        if one is None or two is None:
            result = NOT_TESTED
            note = _missing(one, two, "not recorded")
        elif one.startswith("failed: "):
            # Without a good result from the real device there is nothing to hold the simulator to.
            result = NOT_TESTED
            note = "the check did not work on the real device"
        else:
            result = MATCHED if one == two else DIFFERED
        yield Row("exact", item, result, one, two, note)


def _compare_lifecycle(device: Recording, simulator: Recording) -> Row:
    item = "Leaving the app and coming back"
    one, two = (", ".join(recording.lifecycle) or None for recording in (device, simulator))
    if one is None or two is None:
        return Row("exact", item, NOT_TESTED, one, two, _missing(one, two, "not recorded"))
    left, returned = (
        ("stop", "resume") if device.platform == "android" else ("background", "active")
    )
    if any(
        left not in recording.lifecycle or recording.lifecycle[-1] != returned
        for recording in (device, simulator)
    ):
        note = "the app was not left and opened again on both"
        return Row("exact", item, NOT_TESTED, one, two, note)
    return Row("exact", item, MATCHED if one == two else DIFFERED, one, two)


def _measure(readings: list[Reading]) -> Stats | str:
    """Returns the reason as text when the readings cannot support a comparison."""
    times = [reading[0] for reading in readings]
    moments = len(set(times))
    if moments < MIN_SAMPLES:
        return f"readings arrived at only {moments} moments"
    if any(later < earlier for earlier, later in pairwise(times)):
        return "the readings are out of order"
    seconds = (times[-1] - times[0]) / 1e9
    if seconds < MIN_SECONDS:
        return f"the readings cover only {seconds:.1f} seconds"
    count = len(readings)
    means = [math.fsum(reading[axis] for reading in readings) / count for axis in (1, 2, 3)]
    # A frozen sensor must come out as exactly zero, so rounding in the mean cannot add noise.
    frozen = all(reading[1:] == readings[0][1:] for reading in readings)
    spread = math.fsum(
        (reading[axis] - means[axis - 1]) ** 2 for reading in readings for axis in (1, 2, 3)
    )
    return Stats(
        rate=(moments - 1) / seconds,
        average=math.hypot(*means),
        noise=0.0 if frozen else math.sqrt(spread / count),
    )


def _within(one: float, two: float, tolerance: float) -> str:
    return MATCHED if abs(one - two) <= tolerance * abs(one) else DIFFERED


def _speed(rate: float) -> str:
    return f"{rate:.0f} a second" if rate >= 10 else f"{rate:.2g} a second"


def _compare_noise(item: str, unit: str, device: Stats, simulator: Stats) -> Row:
    shown = (f"{device.noise:.3g} {unit}", f"{simulator.noise:.3g} {unit}")
    if device.noise == 0:
        return Row("close", item, NOT_TESTED, *shown, "the real sensor reported no change at all")
    if simulator.noise == 0:
        return Row("close", item, DIFFERED, *shown, "the simulator's sensor is frozen")
    ratio = max(device.noise / simulator.noise, simulator.noise / device.noise)
    return Row("close", item, MATCHED if ratio <= NOISE_RATIO else DIFFERED, *shown)


def _compare_sensor(sensor: str, device: Motion | None, simulator: Motion | None) -> Iterator[Row]:
    label = sensor.capitalize()
    unit = "m/s²" if sensor == "accelerometer" else "rad/s"
    rate = f"{label} speed, held still"
    others = [f"{label} noise, held still"]
    if sensor == "accelerometer":
        others.insert(0, "Strength of gravity")

    def untested(items: list[str], note: str) -> Iterator[Row]:
        return (Row("close", item, NOT_TESTED, note=note) for item in items)

    if device is None or simulator is None:
        yield from untested([rate, *others], _missing(device, simulator, "not recorded"))
        return
    if device.units[sensor] is None or simulator.units[sensor] is None:
        note = _missing(device.units[sensor], simulator.units[sensor], f"no {sensor}")
        yield from untested([rate, *others], note)
        return
    one, two = _measure(device.readings[sensor]), _measure(simulator.readings[sensor])
    if isinstance(one, str):
        yield from untested([rate, *others], f"real device: {one}")
        return
    speed = _speed(one.rate)
    if isinstance(two, str):
        # The step always runs to the end, so missing readings are the simulator's own behaviour.
        yield Row("close", rate, DIFFERED, speed, two)
        yield from untested(others, f"simulator: {two}")
        return
    result = _within(one.rate, two.rate, RATE_TOLERANCE)
    asked = f"the app asked for {ASKED_RATE}; systems may send more" if result == DIFFERED else None
    yield Row("close", rate, result, speed, _speed(two.rate), asked)
    movement = _measure(device.readings["accelerometer"])
    if isinstance(movement, Stats) and movement.noise > MOVING:
        yield from untested(others, "the real device was moving; put it on a table and try again")
        return
    if sensor == "accelerometer":
        result = _within(one.average, two.average, GRAVITY_TOLERANCE)
        shown = (f"{one.average:.3g} {unit}", f"{two.average:.3g} {unit}")
        yield Row("close", others[0], result, *shown)
    yield _compare_noise(others[-1], unit, one, two)


def _untested(device: Recording) -> Iterator[Row]:
    for step, item in (("tilt", "Tilting"), ("walk", "Walking")):
        motion = device.motions.get(step)
        ready = motion is not None and any(motion.readings.values())
        yield Row(
            "replay",
            item,
            NOT_TESTED,
            note="the real recording is ready, but it is not played into the simulator yet"
            if ready
            else "not recorded on the real device",
        )
    later = "this check is not built yet"
    yield Row("replay", "Scanning a QR code", NOT_TESTED, note=later)
    yield Row("replay", "Bluetooth dropping out", NOT_TESTED, note=later)
    yield Row("exact", "Getting a notification", NOT_TESTED, note=later)
    yield Row("close", "Running low on memory", NOT_TESTED, note=later)
    for item in (
        "Camera picture quality",
        "Secure hardware, face and fingerprint unlock",
        "How vibration feels",
        "Mobile, Wi-Fi and Bluetooth signal",
        "Battery life and heat",
    ):
        yield Row("device", item, NOT_TESTED, note="a simulator cannot show this")


def pair(one: Recording, two: Recording) -> tuple[Recording, Recording]:
    """Returns the real device first, or refuses a pair whose card would mislead."""
    if one.id == two.id:
        raise ParityError("both files are the same recording")
    if one.source == two.source:
        kind = "real devices" if one.source == "phone" else "simulators"
        raise ParityError(f"both recordings come from {kind}; one of each is needed")
    if one.platform != two.platform:
        raise ParityError("one recording is from Android and the other from Apple")
    if one.build != two.build:
        raise ParityError("the recordings come from different versions of the app; record again")
    return (one, two) if one.source == "phone" else (two, one)


def compare(device: Recording, simulator: Recording) -> list[Row]:
    rows = [*_compare_facts(device, simulator), _compare_lifecycle(device, simulator)]
    for sensor in SENSORS:
        rows += _compare_sensor(sensor, device.motions.get("still"), simulator.motions.get("still"))
    rows += _untested(device)
    return sorted(rows, key=lambda row: list(KINDS).index(row.kind))


def _describe(row: Row) -> str:
    if row.result == MATCHED and row.device == row.simulator:
        detail = row.device
    elif row.device is None and row.simulator is None:
        detail = None
    else:
        detail = f"real {row.device or 'nothing'}; simulator {row.simulator or 'nothing'}"
    return ". ".join(part for part in (detail, row.note) if part)


def card(device: Recording, simulator: Recording, rows: list[Row]) -> str:
    counts = Counter(row.result for row in rows)
    lines = [
        "Parity card",
        f"Real device: {device.model}",
        f"Simulator:   {simulator.model}",
    ]
    for kind, title in KINDS.items():
        lines += ["", title]
        for row in rows:
            if row.kind == kind:
                mark = row.result.upper() if row.result == DIFFERED else row.result
                lines.append(f"  {mark:<10}  {row.item}: {_describe(row)}")
    totals = ", ".join(f"{counts[result]} {result}" for result in (MATCHED, DIFFERED, NOT_TESTED))
    lines += ["", f"Total: {totals}. Not tested means unknown, not fine."]
    return "\n".join(lines) + "\n"


def compare_command(args: argparse.Namespace) -> int:
    device, simulator = pair(load(args.one), load(args.two))
    rows = compare(device, simulator)
    if args.json:
        report = {
            "format": 1,
            "platform": device.platform,
            "build": device.build,
            "device": {"model": device.model, "recording": device.id},
            "simulator": {"model": simulator.model, "recording": simulator.id},
            "rows": [asdict(row) for row in rows],
        }
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        sys.stdout.write(card(device, simulator, rows))
    results = {row.result for row in rows}
    if DIFFERED in results:
        return 1
    if MATCHED not in results:
        raise ParityError("nothing could be compared")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    comparison = commands.add_parser("compare", help="compare a real device with a simulator")
    comparison.add_argument("one", type=Path)
    comparison.add_argument("two", type=Path)
    comparison.add_argument("--json", action="store_true", help="print the card as JSON")
    comparison.set_defaults(action=compare_command)
    return parser


def _printable(text: object) -> str:
    """Escapes control characters, which a file name can carry to the terminal."""
    return "".join(
        letter if letter.isprintable() else letter.encode("unicode_escape").decode()
        for letter in str(text)
    )


def main(arguments: list[str] | None = None) -> int:
    """Exit 0 when nothing tested differed, 1 when something did, 2 when it could not run."""
    # A crash while printing would exit 1, which means that something differed.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")
    args = _parser().parse_args(arguments)
    try:
        return int(args.action(args))
    except (ParityError, OSError) as error:
        sys.stderr.write(f"parity: {_printable(error)}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())

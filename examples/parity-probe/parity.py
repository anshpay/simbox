"""Record a probe, check saves and hold-still readings or compare a phone and simulator."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import math
import os
import re
import secrets
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from fractions import Fraction
from itertools import pairwise
from pathlib import Path
from typing import Any

PACKAGE = "org.example.simboxparity"
ACTIVITY = f"{PACKAGE}/.Probe"
# The device's main user. Each user has a separate copy of the app's files.
MAIN_USER = ("--user", "0")

MAX_BYTES = 16 * 1024 * 1024
BLOCK = 65536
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
# From one phone: untouched on a table 0.027 and 0.0028, touched during the step 0.30 and 0.19.
MOVING = {"accelerometer": 0.1, "gyroscope": 0.025}
# Steady turning adds no noise. In rad/s, well above what a gyroscope at rest may show.
TURNING = 0.1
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
            if total and not any(r[0] == 0 for track in step.readings.values() for r in track):
                raise ParityError("the earliest reading of a step must be at time 0")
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


def _read(path: Path, flags: int = 0, *, limit: int = MAX_BYTES) -> bytes:
    # O_NONBLOCK keeps a named pipe from blocking before the regular-file check.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | flags)
    with os.fdopen(descriptor, "rb") as file:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ParityError("this is not a regular file")
        return file.read(limit + 1)


def load(path: Path) -> Recording:
    try:
        return parse(_read(path))
    except ParityError as error:
        raise ParityError(f"{path}: {error}") from None
    except OSError as error:
        raise ParityError(f"{path}: {error.strerror}") from None


# Verifying one save


def _read_save(
    path: Path, *, platform: str, source: str, build: str, run_id: str | None, pinned: bool
) -> tuple[dict[str, Any], Recording | None]:
    report: dict[str, Any] = {"format": 1, "status": "inconclusive"}
    try:
        _choice(platform, EVENTS)
        _choice(source, ("phone", "simulator"))
        _hexadecimal(build, 64)
        _hexadecimal(run_id, 32)
        report["expected"] = {
            "platform": platform,
            "source": source,
            "build": build,
            "recording": run_id,
        }
    except ParityError:
        if not pinned:
            return report | {"reason": "invalid_or_missing_context"}, None
    try:
        data = _read(path, os.O_NOFOLLOW)
        if len(data) > MAX_BYTES:
            return report | {"reason": "invalid_recording"}, None
        digest = hashlib.sha256(data).hexdigest()
        if pinned:
            report["sha256"] = digest
        if "expected" not in report:
            return report | {"reason": "invalid_or_missing_context"}, None
        recording = parse(data)
    except FileNotFoundError:
        return report | {"reason": "missing_recording"}, None
    except OSError:
        return report | {"reason": "unreadable_recording"}, None
    except ParityError:
        return report | {"reason": "invalid_recording"}, None

    observed = {
        "platform": recording.platform,
        "source": recording.source,
        "build": recording.build,
        "recording": recording.id,
    }
    report.update(observed=observed, sha256=digest, records=data.count(b"\n"))
    for name, value in report["expected"].items():
        if observed[name] != value:
            return report | {"status": "failed", "reason": f"{name}_mismatch"}, None

    return _check_storage(report, recording), recording


def _check_storage(report: dict[str, Any], recording: Recording) -> dict[str, Any]:
    checks: dict[str, str] = {}
    for name, allowed in CHECKS.items():
        result = recording.facts.get(name)
        if result is None:
            checks[name] = "missing"
        else:
            checks[name] = "passed" if result in allowed else "failed"
    report["checks"] = checks
    for name, outcome in checks.items():
        if outcome == "failed":
            return report | {"status": "failed", "reason": f"{name}_failed"}
    for name, outcome in checks.items():
        if outcome == "missing":
            return report | {"reason": f"{name}_missing"}
    return report | {"status": "passed", "reason": "save_verified"}


def _digest_check(expected: str, observed: str | None) -> dict[str, str]:
    try:
        _hexadecimal(expected, 64)
    except ParityError:
        return {
            "status": "inconclusive",
            "reason": "invalid_digest" if expected else "missing_digest",
        }
    if observed is None:
        return {"status": "inconclusive", "reason": "recording_digest_unavailable"}
    if observed != expected:
        return {"status": "failed", "reason": "digest_mismatch"}
    return {"status": "passed", "reason": "digest_matched"}


def verify_save(
    path: Path,
    *,
    platform: str,
    source: str,
    build: str,
    run_id: str | None,
    sha256: str | None = None,
    require_still: bool = False,
    with_receipt: bool = False,
) -> dict[str, Any]:
    save, recording = _read_save(
        path,
        platform=platform,
        source=source,
        build=build,
        run_id=run_id,
        pinned=sha256 is not None or with_receipt,
    )
    if sha256 is None and not require_still:
        return save
    result: dict[str, Any] = {"save": save}
    checks = [save]
    if sha256 is not None:
        result["digest"] = _digest_check(sha256, save.get("sha256"))
        checks.append(result["digest"])
    if require_still:
        sensors = {}
        if recording is not None:
            sensors = {sensor: _still_result(recording, sensor) for sensor in SENSORS}
        result["sensors"] = sensors
        checks.extend(sensors.values())
    verdict = _worst(*checks)
    return {"format": 1, "status": verdict["status"], "reason": verdict["reason"], **result}


def _worst(*checks: dict[str, Any]) -> dict[str, Any]:
    return min(
        checks,
        key=lambda check: ("failed", "inconclusive", "unsupported", "passed").index(
            check["status"]
        ),
    )


def _save_summary(report: dict[str, Any]) -> str:
    status = report["status"]
    if "digest" in report:
        detail = report["digest"]["reason"].replace("_", " ")
        return f"Result {status}. {_save_summary(report['save'])} SHA-256 {detail}."
    detail = report["reason"].replace("_", " ")
    if status == "passed":
        detail = f"{report['records']} records, all file and database checks passed"
    elif report["reason"] == "recording_mismatch":
        detail = "stale recording or wrong run ID"
    return f"Save {status}: {detail}."


SAVE_EXIT = {"passed": 0, "failed": 1, "inconclusive": 2}


def _digest_argument(value: str) -> str:
    # With integer nargs, argparse can consume the next option as a missing digest.
    if value.startswith("-"):
        raise argparse.ArgumentTypeError("expected a SHA-256 value")
    return value


def _pin(args: argparse.Namespace, index: int) -> str | None:
    if args.sha256 is None:
        return None
    if len(args.sha256) != 1:
        raise ParityError("supply --sha256 only once")
    return args.sha256[0][index]


def verify_save_command(args: argparse.Namespace) -> int:
    if args.run_id and len(args.run_id) > 1:
        raise ParityError("supply --run-id only once")
    report = verify_save(
        args.file,
        platform=args.platform,
        source=args.source,
        build=args.build,
        run_id=args.run_id[0] if args.run_id else None,
        sha256=_pin(args, 0),
        require_still=args.command == "verify-still",
    )
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    elif "sensors" in report:
        sys.stdout.write(_save_summary(report["save"]) + "\n")
        if "digest" in report:
            sys.stdout.write(f"SHA-256 {report['digest']['reason'].replace('_', ' ')}.\n")
        for name, track in report["sensors"].items():
            sys.stdout.write(f"{name}: {track['status']} ({track['reason']})\n")
        sys.stdout.write(f"Overall: {report['status']}.\n")
    else:
        sys.stdout.write(_save_summary(report) + "\n")
    return SAVE_EXIT[report["status"]]


def _report_argument(value: str) -> str:
    if value.startswith("--") or value == "-h":
        raise argparse.ArgumentTypeError("missing report argument")
    return value


def _worker_receipt(raw: bytes) -> dict[str, Any]:
    item = json.loads(
        raw.decode("ascii"), object_pairs_hook=_unique, parse_constant=_reject_constant
    )
    fields = {
        "format",
        "run_id",
        "revision",
        "platform",
        "recording",
        "sha256",
        "interaction",
        "cleanup",
    }
    if not isinstance(item, dict) or item.keys() != fields or _integer(item["format"]) != 1:
        raise ParityError("invalid worker receipt")
    _hexadecimal(item["run_id"], 32)
    _hexadecimal(item["revision"], 40)
    _choice(item["platform"], EVENTS)
    _hexadecimal(item["recording"], 32)
    if item["sha256"] is not None:
        _hexadecimal(item["sha256"], 64)
    _choice(item["interaction"], (*SAVE_EXIT, "unsupported"))
    _choice(item["cleanup"], SAVE_EXIT)
    return item


def _match_receipt(
    path: Path, pin: str, expected: dict[str, str]
) -> tuple[dict[str, Any] | None, dict[str, str]]:
    unknown = {"status": "inconclusive"}
    if pin in ("", "-"):
        return None, unknown | {"reason": "missing_receipt_sha256"}
    try:
        _hexadecimal(pin, 64)
    except ParityError:
        return None, unknown | {"reason": "invalid_receipt_sha256"}
    try:
        raw = _read(path, os.O_NOFOLLOW, limit=MAX_LINE)
        if len(raw) > MAX_LINE:
            return None, unknown | {"reason": "oversized_receipt"}
        if hashlib.sha256(raw).hexdigest() != pin:
            return None, {"status": "failed", "reason": "receipt_sha256_mismatch"}
        receipt = _worker_receipt(raw)
    except FileNotFoundError:
        return None, unknown | {"reason": "missing_receipt"}
    except OSError:
        return None, unknown | {"reason": "unreadable_receipt"}
    except (ParityError, ValueError, RecursionError):
        return None, unknown | {"reason": "invalid_receipt"}
    for key, value in expected.items():
        if key == "recording":
            try:
                _hexadecimal(value, 32)
            except ParityError:
                return None, unknown | {"reason": "invalid_or_missing_context"}
        if receipt[key] != value:
            return None, {"status": "failed", "reason": f"{key}_mismatch"}
    return receipt, {"status": "passed", "reason": "identity_matched"}


def _platform_report(
    verified: dict[str, Any], worker: tuple[Path, str, dict[str, str]] | None
) -> dict[str, Any]:
    if worker is None and "sensors" not in verified:
        return verified
    save = verified.get("save", verified)
    checks = {"save": {"status": save["status"], "reason": save["reason"]}}
    result: dict[str, Any] = {"save": save}
    cleanup = None
    if worker is not None:
        receipt, identity = _match_receipt(*worker)
        unknown = {"status": "inconclusive", "reason": "no_matching_receipt"}
        checks = {"identity": identity, "interaction": unknown, **checks, "digest": unknown}
        cleanup = unknown
        if receipt is not None:
            result["receipt"] = receipt
            interaction = receipt["interaction"]
            checks["interaction"] = {"status": interaction, "reason": f"interaction_{interaction}"}
            checks["digest"] = _digest_check(receipt["sha256"] or "", save.get("sha256"))
            cleanup = {"status": receipt["cleanup"], "reason": f"cleanup_{receipt['cleanup']}"}
    elif "digest" in verified:
        checks["digest"] = verified["digest"]
    if "sensors" in verified:
        sensors = verified["sensors"]
        result["sensors"] = sensors
        for name in SENSORS:
            if name in sensors:
                track = sensors[name]
                checks[name] = {"status": track["status"], "reason": track["reason"]}
            else:
                checks[name] = {"status": "inconclusive", "reason": "no matching recording"}
    if cleanup is not None:
        checks["cleanup"] = cleanup
    result["checkpoints"] = checks
    verdict = _worst(*checks.values())
    return result | {
        "status": verdict["status"],
        "reason": "verified" if verdict["status"] == "passed" else verdict["reason"],
    }


def _checkpoints(result: dict[str, Any]) -> dict[str, Any]:
    if "checkpoints" in result:
        return dict(result["checkpoints"])
    # Format 1 compares save reasons directly, even when statuses differ.
    save = result.get("save", result)
    checks = {"save": {"reason": save["reason"]}}
    if "digest" in result:
        checks["digest"] = result["digest"]
    return checks


def _first_difference(android: dict[str, Any], ios: dict[str, Any]) -> dict[str, str] | None:
    other = _checkpoints(ios)
    for name, left in _checkpoints(android).items():
        right = other[name]
        if name == "save":
            a, b = android.get("save", android), ios.get("save", ios)
            if "checks" in a and "checks" in b:
                for check in CHECKS:
                    x, y = a["checks"][check], b["checks"][check]
                    if x != y:
                        return {"checkpoint": f"save.{check}", "android": x, "ios": y}
        for key in left:
            if left[key] != right[key]:
                return {"checkpoint": name, "android": left[key], "ios": right[key]}
    return None


def _platform_summary(result: dict[str, Any]) -> str:
    lines = [f"{result['status']}  {result['reason']}"]
    for name, check in result["checkpoints"].items():
        if name == "save":
            lines.append(_save_summary(result["save"]))
        else:
            prefix = "Reported " if name in ("interaction", "cleanup") else ""
            detail = check["reason"]
            if detail == f"{name}_{check['status']}" or check["status"] == "passed":
                detail = ""
            lines.append(f"{prefix}{name} {check['status']} {detail}".rstrip())
    return "\n  ".join(lines)


def _offline_recheck(args: argparse.Namespace, results: dict[str, Any]) -> dict[str, Any]:
    issues = {}
    for platform, result in results.items():
        if result["status"] == "passed":
            continue
        for name, check in _checkpoints(result).items():
            if check["reason"] == result["reason"]:
                issues[platform] = {"checkpoint": name, "reason": check["reason"]}
                break
    if args.receipts:
        instruction = (
            f"Repeat {args.command} with both original recordings, trusted launch inputs "
            "and --receipts (pair ID, revision and both receipts). "
            "Keep the original --receipt-sha256 values if supplied."
        )
    else:
        verify = "verify-still" if args.command == "still-report" else "verify-save"
        trusted = "original recording and trusted launch inputs"
        options = "--source SOURCE --build BUILD --run-id RUN_ID"
        if args.sha256:
            trusted += " plus the hash kept at collection"
            options += " --sha256 DIGEST"
        platform = next(iter(issues)) if len(issues) == 1 else "PLATFORM"
        instruction = (
            f"For each affected platform, use its {trusted} with {verify} FILE "
            f"--platform {platform} {options}"
        )
    return {"issues": issues, "instruction": instruction}


def save_report_command(args: argparse.Namespace) -> int:
    for name in ("android", "ios", "receipts", "receipt_sha256"):
        if len(getattr(args, name) or []) > 1:
            raise ParityError(f"supply --{name.replace('_', '-')} only once")
    if args.receipt_sha256 and not args.receipts:
        raise ParityError("--receipt-sha256 requires --receipts")

    platforms = ("android", "ios")
    context: dict[str, Any] = {"format": 1}
    if args.receipts:
        pair_id, revision, *paths = args.receipts[0]
        pins = args.receipt_sha256[0] if args.receipt_sha256 else ["-", "-"]
        context.update(
            format=2,
            run_id=_hexadecimal(pair_id, 32),
            revision=_hexadecimal(revision, 40),
            receipt_sha256={
                platform: pin if re.fullmatch("[0-9a-f]{64}", pin) else None
                for platform, pin in zip(platforms, pins, strict=True)
            },
        )

    still = args.command == "still-report"
    if still:
        context.update(format=3, scenario="still")
    detailed = still or bool(args.receipts)
    results = {}
    for index, platform in enumerate(platforms):
        path, source, build, run_id = getattr(args, platform)[0]
        verified = verify_save(
            Path(path),
            platform=platform,
            source=source,
            build=build,
            run_id=run_id,
            sha256=_pin(args, index),
            require_still=still,
            with_receipt=bool(args.receipts),
        )
        worker = None
        if args.receipts:
            expected = {
                "run_id": pair_id,
                "revision": revision,
                "platform": platform,
                "recording": run_id,
            }
            worker = Path(paths[index]), pins[index], expected
        results[platform] = _platform_report(verified, worker)
    counts = Counter(item["status"] for item in results.values())
    status = _worst(*results.values())["status"]
    if status == "unsupported":
        status = "inconclusive"
    difference = _first_difference(results["android"], results["ios"])
    recheck = _offline_recheck(args, results) if status != "passed" else None
    if args.json:
        outcomes = (*SAVE_EXIT, "unsupported") if args.receipts else tuple(SAVE_EXIT)
        if detailed:
            totals = Counter(
                check["status"]
                for result in results.values()
                for check in result["checkpoints"].values()
            )
            context["checkpoint_counts"] = {key: totals[key] for key in outcomes}
        report = {
            **context,
            "status": status,
            "first_difference": difference,
            "counts": {key: counts[key] for key in outcomes},
            "platforms": results,
        }
        if recheck:
            report["recheck"] = recheck
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        summary = _platform_summary if detailed else _save_summary
        for platform, result in results.items():
            sys.stdout.write(f"{platform}  {summary(result)}\n")
        if difference:
            sys.stdout.write(
                f"First difference at {difference['checkpoint']} "
                f"(Android {difference['android']}, iOS {difference['ios']}).\n"
            )
        if recheck:
            sys.stdout.write("Recheck offline\n")
            for platform, issue in recheck["issues"].items():
                sys.stdout.write(f"  {platform}  {issue['checkpoint']} ({issue['reason']})\n")
            sys.stdout.write(f"{recheck['instruction']}\n")
        sys.stdout.write(f"Overall: {status}.\n")
    return SAVE_EXIT[status]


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


def _sqrt(value: Fraction) -> float:
    # Keep two extra bits below the smallest float spacing. Round to odd so
    # the final division preserves which side of a float midpoint the root is on.
    scale = 4 * math.ulp(0.0).as_integer_ratio()[1]
    scaled = value * scale**2
    root = math.isqrt(scaled.numerator // scaled.denominator)
    if root * root != scaled:
        root |= 1
    return root / scale


@dataclass(frozen=True)
class MeasurementIssue:
    reason: str
    detail: str | None = None

    def __str__(self) -> str:
        return self.detail or self.reason


def _measure(readings: list[Reading]) -> Stats | MeasurementIssue:
    times = [reading[0] for reading in readings]
    moments = len(set(times))
    if moments < MIN_SAMPLES:
        return MeasurementIssue(
            "too few distinct timestamps", f"readings arrived at only {moments} moments"
        )
    if any(later < earlier for earlier, later in pairwise(times)):
        return MeasurementIssue("the readings are out of order")
    seconds = (times[-1] - times[0]) / 1e9
    if seconds < MIN_SECONDS:
        return MeasurementIssue(
            "recording too short",
            f"the readings cover {seconds} seconds, below the {MIN_SECONDS:g}-second minimum",
        )
    rate = (moments - 1) / seconds
    # Rounding any axis before combining them can flip an inclusive limit.
    mean_squared = variance = Fraction()
    for axis in (1, 2, 3):
        values = [Fraction(reading[axis]) for reading in readings]
        mean = statistics.mean(values)
        mean_squared += mean * mean
        variance += statistics.pvariance(values)
    return Stats(rate=rate, average=_sqrt(mean_squared), noise=_sqrt(variance))


def _within(one: float, two: float, tolerance: float) -> str:
    return MATCHED if abs(one - two) <= tolerance * abs(one) else DIFFERED


def _moving(sensor: str, stats: Stats) -> bool:
    return stats.noise > MOVING[sensor] or (sensor == "gyroscope" and stats.average > TURNING)


def _still_result(recording: Recording, sensor: str) -> dict[str, Any]:
    motion = recording.motions.get("still")
    if motion is None:
        return {"status": "inconclusive", "reason": "step not recorded"}
    if motion.units[sensor] is None:
        return {"status": "inconclusive", "reason": "sensor unavailable"}
    readings = motion.readings[sensor]
    stats = _measure(readings)
    if isinstance(stats, MeasurementIssue):
        return {"status": "inconclusive", **asdict(stats)}
    result = {
        **asdict(stats),
        "samples": len(readings),
        "seconds": (readings[-1][0] - readings[0][0]) / 1e9,
        "unit": "m/s2" if sensor == "accelerometer" else "rad/s",
    }
    if _moving(sensor, stats):
        return result | {"status": "failed", "reason": "movement above limit"}
    if sensor == "accelerometer":
        low = STANDARD_GRAVITY * (1 - GRAVITY_TOLERANCE)
        high = STANDARD_GRAVITY * (1 + GRAVITY_TOLERANCE)
        if not low <= stats.average <= high:
            return result | {"status": "failed", "reason": "gravity outside tolerance"}
    return result | {"status": "passed", "reason": "within stillness limits"}


def _moved(motion: Motion) -> bool:
    """Either sensor can show that the device was not left alone."""
    for sensor in SENSORS:
        found = _measure(motion.readings[sensor])
        if isinstance(found, Stats) and _moving(sensor, found):
            return True
    return False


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
    if isinstance(one, MeasurementIssue):
        yield from untested([rate, *others], f"real device: {one}")
        return
    speed = _speed(one.rate)
    if isinstance(two, MeasurementIssue):
        # The step always runs to the end, so missing readings are the simulator's own behaviour.
        yield Row("close", rate, DIFFERED, speed, str(two))
        yield from untested(others, f"simulator: {two}")
        return
    result = _within(one.rate, two.rate, RATE_TOLERANCE)
    asked = f"the app asked for {ASKED_RATE}; systems may send more" if result == DIFFERED else None
    yield Row("close", rate, result, speed, _speed(two.rate), asked)
    if _moved(device):
        note = "the real device moved; leave it flat on a table and record again"
        yield from untested(others, note)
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


# Android devices


@contextlib.contextmanager
def _ctrl_c_waits() -> Iterator[list[bool]]:
    """Holds Ctrl-C back until the end, so that it cannot leave a started program running.

    The list it gives is no longer empty once Ctrl-C was pressed.
    """
    pressed: list[bool] = []
    if signal.getsignal(signal.SIGINT) is not signal.default_int_handler:
        yield pressed
        return
    signal.signal(signal.SIGINT, lambda *_: pressed.append(True))
    try:
        yield pressed
    finally:
        signal.signal(signal.SIGINT, signal.default_int_handler)
        if pressed:
            raise KeyboardInterrupt


class Android:
    def __init__(self, serial: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", serial):
            raise ParityError("that is not a device serial; `adb devices` lists them")
        self.serial = serial
        home = os.environ.get("ANDROID_HOME")
        found = shutil.which("adb") or (home and shutil.which(f"{home}/platform-tools/adb"))
        if not found:
            raise ParityError("adb is missing; install Android platform-tools or set ANDROID_HOME")
        self.program = found
        code, output, errors = self._adb("get-state")
        if code or output.strip() != b"device":
            raise ParityError(self._advice(_first_line(errors or output)))
        code, output, errors = self._adb("shell", "-T", "am", "get-current-user")
        user = _first_line(output)
        if code or not user.isdecimal():
            raise ParityError(self._advice(_first_line(errors or output)))
        if user != "0":
            raise ParityError(
                "another user is on the device's screen, and this tool only reads the main "
                "user's recordings; switch to the main user, then try again"
            )

    def _advice(self, problem: str) -> str:
        if "unauthorized" in problem:
            return "unlock the phone and allow USB debugging for this computer, then try again"
        if "not found" in problem:
            return f"{self.serial} is not connected; `adb devices` lists what is"
        return f"the device is not ready: {problem or 'no reason given'}"

    def _adb(self, *args: str, timeout: float = 30) -> tuple[int, bytes, bytes]:
        # Files instead of pipes: a leftover child of adb cannot keep this waiting.
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            with _ctrl_c_waits() as pressed:
                try:
                    process = subprocess.Popen(
                        [self.program, "-s", self.serial, *args],
                        stdin=subprocess.DEVNULL,
                        stdout=output,
                        stderr=errors,
                        env={**os.environ, "LC_ALL": "C"},
                    )
                except OSError as error:
                    raise ParityError(f"adb could not start: {error.strerror}") from None
                deadline = time.monotonic() + timeout
                try:
                    code = None
                    while code is None and not pressed:
                        if time.monotonic() >= deadline:
                            raise ParityError(f"adb did not answer within {timeout:.0f} seconds")
                        with contextlib.suppress(subprocess.TimeoutExpired):
                            code = process.wait(timeout=0.02)
                        for file, limit in ((output, MAX_BYTES + BLOCK), (errors, BLOCK)):
                            if os.fstat(file.fileno()).st_size > limit:
                                raise ParityError(
                                    "adb sent far more than expected, so it was stopped"
                                )
                finally:
                    process.kill()
                    process.wait()
            output.seek(0)
            errors.seek(0)
            return code, output.read(MAX_BYTES + 1), errors.read(MAX_LINE)

    def install(self, app: Path) -> None:
        if not app.is_file():
            raise ParityError(f"{app} is missing; run examples/parity-probe/android/build.sh first")
        code, output, errors = self._adb("install", "-r", str(app.resolve()), timeout=180)
        if code == 0:
            return
        if b"INSTALL_FAILED_UPDATE_INCOMPATIBLE" in errors + output:
            raise ParityError(
                "the probe on this device was signed by another computer; "
                "remove the Simbox parity app from the device, then install again"
            )
        raise ParityError(f"the app did not install: {_first_line(errors or output)}")

    def shell(self, *args: str, timeout: float = 30) -> bytes:
        code, output, errors = self._adb("shell", "-T", *args, timeout=timeout)
        if code:
            raise ParityError(_first_line(errors or output) or "the device refused a command")
        return output

    def open_app(self, *extra: str) -> None:
        command = ("shell", "-T", "am", "start", *MAIN_USER, "-W", "-n", ACTIVITY, *extra)
        code, output, errors = self._adb(*command)
        # am reports some failures only in its text, on either stream.
        text = errors + b"\n" + output
        if code == 0 and not re.search(rb"^Error", text, re.MULTILINE):
            return
        if b"does not exist" in text:
            raise ParityError("the app did not open; install it first with `parity.py install`")
        # The first line only repeats the request, so look for one that names a problem.
        found = re.search(rb"^.*(?:error|exception|fail).*", text, re.I | re.M)
        problem = _first_line(found[0] if found else errors)
        raise ParityError(
            f"the app did not open ({problem or 'the device gave no reason'}); "
            "wait until the device has finished starting, then try again"
        )

    def fetch(self, name: str, timeout: float = 30) -> bytes:
        # dd stops just past the size limit. Android 8.0 has no `head -c`.
        size = (f"bs={BLOCK}", f"count={MAX_BYTES // BLOCK + 1}")
        file = f"files/{name}"
        try:
            command = ("run-as", PACKAGE, *MAIN_USER, "dd", f"if={file}", *size)
            return self.shell(*command, timeout=timeout)
        except ParityError as error:
            if f"{file}: No such file" in str(error):
                raise ParityError("the app has not saved a recording yet") from None
            raise

    def record(self, wait: float = 40, pause: float = 2, *, token: str | None = None) -> bytes:
        token = secrets.token_hex(16) if token is None else _hexadecimal(token, 32)
        self.shell("am", "force-stop", *MAIN_USER, PACKAGE)
        self.open_app("--es", "auto", token)
        time.sleep(pause)
        self.shell("input", "keyevent", "KEYCODE_HOME")
        time.sleep(pause)
        self.open_app()
        problem = "no recording yet"
        deadline = time.monotonic() + wait
        while (left := deadline - time.monotonic()) > 0:
            try:
                data = self.fetch("auto.jsonl", timeout=min(left, 30))
                if parse(data).id == token:
                    return data
            except ParityError as error:
                problem = str(error)
            time.sleep(max(0, min(pause, deadline - time.monotonic())))
        raise ParityError(
            "the recording did not finish; unlock the device, keep its screen on "
            f"and do not touch it, then try again ({problem})"
        )


def _first_line(data: bytes) -> str:
    line = data[:MAX_LINE].decode(errors="replace").strip().partition("\n")[0]
    return "".join(letter for letter in line if letter.isprintable())[:MAX_TEXT]


def _check_free(path: Path) -> None:
    if os.path.lexists(path):
        raise ParityError(f"{path} already exists; choose another name")
    if not path.parent.is_dir():
        raise ParityError(f"{path.parent} is not a folder")


def publish(data: bytes, path: Path) -> None:
    """Writes the whole file or nothing, and never replaces an existing one."""
    partial = f".parity-{secrets.token_hex(8)}"
    try:
        # Every step uses this one opened folder, even if its path is changed meanwhile.
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
            try:
                with open(os.open(partial, flags, 0o600, dir_fd=folder), "wb") as file:
                    file.write(data)
                    file.flush()
                    os.fsync(file.fileno())
                    os.link(partial, path.name, src_dir_fd=folder, dst_dir_fd=folder)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(partial, dir_fd=folder)
        finally:
            os.close(folder)
    except FileExistsError:
        raise ParityError(f"{path} already exists; choose another name") from None
    except OSError as error:
        raise ParityError(f"{path} could not be saved: {error.strerror}") from None


def install_command(args: argparse.Namespace) -> int:
    Android(args.serial).install(args.app)
    sys.stdout.write("Installed.\n")
    return 0


def record_command(args: argparse.Namespace) -> int:
    _check_free(args.output)
    device = Android(args.serial)
    run_id = secrets.token_hex(16) if args.command == "run" else None
    data = device.record(token=run_id) if run_id else device.fetch("recording.jsonl")
    recording = parse(data)
    publish(data, args.output)
    if args.json:
        receipt = {"format": 1, "run_id": run_id, "sha256": hashlib.sha256(data).hexdigest()}
        sys.stdout.write(json.dumps(receipt) + "\n")
        return 0
    source = "real device" if recording.source == "phone" else "simulator"
    sys.stdout.write(f"Saved {_printable(args.output)} from {recording.model} ({source}).\n")
    return 0


def _parser() -> argparse.ArgumentParser:
    home = os.environ.get("SIMBOX_HOME") or Path.home() / ".local/share/simbox"
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    install = commands.add_parser("install", help="put the probe app on an Android device")
    install.add_argument(
        "app", type=Path, nargs="?", default=home / Path("parity-probe/ParityProbe.apk")
    )
    install.set_defaults(action=install_command)

    run = commands.add_parser("run", help="run the automatic checks and save the recording")
    run.add_argument(
        "--json", action="store_true", help="return the launch ID and recording SHA-256"
    )
    save = commands.add_parser(
        "save",
        help="save a recording made by hand in the app",
        description="Fetch files/recording.jsonl from Android. For a fresh manual run, launch "
        "with the manual string extra, tap Start over once, then Hold still and Save. "
        "Keep the launch ID separately for verify-save or verify-still.",
    )
    save.add_argument(
        "--json", action="store_true", help="return the recording SHA-256 without a launch ID"
    )
    for command in (run, save):
        command.add_argument("output", type=Path)
        command.set_defaults(action=record_command)
    for command in (install, run, save):
        command.add_argument("--serial", required=True, help="which device, from `adb devices`")

    verify = commands.add_parser(
        "verify-save",
        help="check one recording against a trusted run and build offline",
        description="Check file and database results. Use the ID chosen before launch, "
        "never an ID copied from the file. Without --run-id, the save check is inconclusive. "
        "A digest mismatch still makes the command fail (exit 1).",
    )
    still = commands.add_parser(
        "verify-still",
        help="check a fresh save and both hold-still tracks offline",
        description="Require a verified save and usable accelerometer and gyroscope readings "
        "within provisional limits. Supply the ID chosen before launch. Without --run-id the "
        "save is inconclusive. A digest mismatch still fails. Readings cannot prove physical "
        "stillness or a UI action.",
    )
    for command in (verify, still):
        command.add_argument("file", type=Path, help="local format 1 recording")
        command.add_argument(
            "--platform", choices=EVENTS, required=True, help="expected app platform"
        )
        command.add_argument(
            "--source", choices=("phone", "simulator"), required=True, help="expected target"
        )
        command.add_argument(
            "--build", required=True, help="64 lowercase hex digits from build.txt"
        )
        command.add_argument(
            "--run-id",
            action="append",
            help="32 lowercase hex digits chosen before launch (iOS --manual or Android manual "
            "extra for the first Start over, or the automatic run ID)",
        )
        command.add_argument(
            "--sha256",
            type=_digest_argument,
            nargs=1,
            action="append",
            metavar="DIGEST",
            help="require the SHA-256 kept at collection (64 lowercase hex digits)",
        )
        command.add_argument("--json", action="store_true", help="print the verdict as JSON")
        command.set_defaults(action=verify_save_command)

    report = commands.add_parser(
        "save-report",
        help="verify Android and iOS saves together offline",
        description="Check each save against its own trusted build and ID chosen before launch. "
        "Both saves and all requested checks must pass. Worker interaction and cleanup "
        "are reported claims. No sensor or UI checks are performed.",
    )
    still_report = commands.add_parser(
        "still-report",
        help="check Android and iOS saves and hold-still tracks together offline",
        description="Require each trusted launch to pass verify-still and any requested digest "
        "or receipt checks. Show the first difference. Interaction and cleanup are reported "
        "claims. Readings cannot prove physical stillness.",
    )
    for command in (report, still_report):
        command.epilog = (
            "Failed and incomplete reports include offline recheck instructions in text "
            "and JSON. With --receipts, recheck the full pair."
        )
        for platform in ("android", "ios"):
            command.add_argument(
                f"--{platform}",
                nargs=4,
                type=_report_argument,
                action="append",
                required=True,
                metavar=("FILE", "SOURCE", "BUILD", "RUN_ID"),
                help="recording, phone or simulator, trusted build fingerprint (64 lowercase hex "
                "digits) and launch ID (32 lowercase hex digits)",
            )
        evidence = command.add_mutually_exclusive_group()
        evidence.add_argument(
            "--sha256",
            type=_digest_argument,
            nargs=2,
            action="append",
            metavar=("ANDROID", "IOS"),
            help="require both SHA-256 values kept at collection (64 lowercase hex digits each)",
        )
        evidence.add_argument(
            "--receipts",
            type=_report_argument,
            nargs=4,
            action="append",
            metavar=("PAIR_ID", "REVISION", "ANDROID_FILE", "IOS_FILE"),
            help="check automatic worker receipts against the scheduled pair and full Git revision "
            "(32 and 40 lowercase hex digits). Missing receipt hashes leave claims inconclusive",
        )
        command.add_argument(
            "--receipt-sha256",
            type=_report_argument,
            nargs=2,
            action="append",
            metavar=("ANDROID", "IOS"),
            help="with --receipts, supply the independently retained receipt hashes "
            "(64 lowercase hex digits each, or - if unavailable)",
        )
        command.add_argument("--json", action="store_true", help="print the full report as JSON")
        command.set_defaults(action=save_report_command)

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
    """Exit 0 when nothing tested differed, 1 when something did, 2 when it could not run.

    Stopping it with Ctrl-C exits 130.
    """
    # A crash while printing would exit 1, which means that something differed.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        args = _parser().parse_args(arguments)
        return int(args.action(args))
    except KeyboardInterrupt:
        return 130
    except (ParityError, OSError) as error:
        sys.stderr.write(f"parity: {_printable(error)}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())

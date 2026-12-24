"""Outbound simulator worker. The console has no access to local setup or HTTP routes."""

from __future__ import annotations

import base64
import getpass
import http.client
import json
import re
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from simbox.core.fs import atomic_write_json, read_bounded_regular_bytes
from simbox.core.net import read_bounded_stream
from simbox.core.validate import strict_json_loads
from simbox.deploy.models import DeployConfig
from simbox.deploy.onboarding import OnboardingManager
from simbox.deploy.relay import MAX_FRAME, command, targetable
from simbox.errors import HostCheckError, SimboxError
from simbox.native.client import NativeSimulatorClient
from simbox.paths import SimboxPaths


class UploadRejected(HostCheckError):
    """A proxy or gateway explicitly rejected the payload size."""


class Rejected(HostCheckError):
    """The operator must pair again."""


def connection(origin: str) -> http.client.HTTPConnection:
    try:
        url = urlsplit(origin)
        if (
            not re.fullmatch(r"https?://[a-zA-Z0-9.\[\]:-]+/?", origin)
            or not url.hostname
            or url.port == 0
        ):
            raise ValueError
        if url.scheme == "https":
            return http.client.HTTPSConnection(url.hostname, url.port, timeout=12)
        if url.hostname in {"127.0.0.1", "::1"}:
            return http.client.HTTPConnection(url.hostname, url.port, timeout=12)
    except ValueError:
        pass
    raise HostCheckError("Use the HTTPS console origin or HTTP on 127.0.0.1 or [::1]")


def exchange(
    conn: http.client.HTTPConnection, route: str, key: str, data: dict[str, Any]
) -> dict[str, Any]:
    deadline = time.monotonic() + 15
    conn.request(
        "POST",
        "/worker/" + route,
        json.dumps(data, allow_nan=False).encode(),
        {"Authorization": "Worker " + key, "Content-Type": "application/json"},
    )
    with conn.getresponse() as resp:
        if resp.status == 401:
            conn.close()
            raise Rejected(
                "Worker code expired or access revoked. Generate a fresh code and pair again."
            )
        if resp.status == 413:
            raise UploadRejected("Console rejected the upload size")
        if resp.status != 200:
            raise HostCheckError(f"Console returned HTTP {resp.status}")
        raw = read_bounded_stream(resp, max_bytes=65536, deadline=deadline, url="console")
        result = strict_json_loads(raw.decode())
        if not isinstance(result, dict):
            raise ValueError
        return result


def summary(manager: OnboardingManager) -> dict[str, Any]:
    if manager.capabilities.mode == "dev-only":
        # Match execute(): the copy-mode experiment is local to the console.
        return {"simulator": "unavailable", "job": "", "devices": []}
    state = manager.snapshot_state()
    devices = [d for d in state["onboarding"]["devices"] if targetable(d["name"])]
    job = state["active_job"] or state["last_job"] or {}
    return {
        "simulator": state["simulator"],
        "job": job.get("status", ""),
        "devices": [{"name": d["name"], "state": d["state"][:32]} for d in devices[:64]],
    }


def execute(manager: OnboardingManager, data: dict[str, Any]) -> dict[str, Any]:
    request = command(data)
    name = request["name"]
    op = request["op"]
    if manager.capabilities.mode not in {"native", "full"}:
        raise HostCheckError("Worker lacks simulator support")
    if op == "boot":
        manager.trigger_boot_device(name=name, preset=request["preset"], start_proxy=False)
    elif op in ("freeze", "thaw"):
        manager.trigger_freeze_or_thaw(name, freeze=op == "freeze")
    else:
        client = NativeSimulatorClient(
            paths=manager.paths,
            env_overrides={}
            if manager.capabilities.fuse_available
            else {"APPIMAGE_EXTRACT_AND_RUN": "1"},
        )
        if op == "tap":
            client.tap(name, x=request["x"], y=request["y"], timeout=8)
        elif op == "home":
            client.button(name, "home", timeout=8)
        elif op == "frame":
            with tempfile.TemporaryDirectory(dir=manager.paths.home) as tmp:
                path = client.screenshot(name, Path(tmp) / "frame.png", timeout=8)
                image = read_bounded_regular_bytes(path, MAX_FRAME)
                return {"ok": True, "png": base64.b64encode(image).decode("ascii")}
    return {"ok": True}


_INITIAL_REPORT_WAIT_SECONDS = 0.35


def serve(manager: OnboardingManager, origin: str, key: str) -> None:
    report_lock = threading.Lock()
    ready_event = threading.Event()
    raw_state_event = getattr(manager, "state_event", None)
    state_event = raw_state_event if isinstance(raw_state_event, threading.Event) else None
    report: dict[str, Any] = {}

    def refresh() -> None:
        nonlocal report
        while not manager.stop_event.is_set():
            # Clear before probing so completions arriving mid-probe wake the next pass.
            if state_event is not None:
                state_event.clear()
            try:
                fresh = summary(manager)
            except (SimboxError, OSError, ValueError):
                fresh = {"simulator": "check-failed"}
            with report_lock:
                report = fresh
            ready_event.set()
            if manager.stop_event.is_set():
                return
            if state_event is not None:
                state_event.wait(3)
            elif manager.stop_event.wait(3):
                return

    conn = connection(origin)
    reporter = threading.Thread(target=refresh, daemon=True)
    reporter.start()
    ready_event.wait(_INITIAL_REPORT_WAIT_SECONDS)
    reply: dict[str, Any] = {}
    delay = 1
    try:
        while not manager.stop_event.is_set():
            with report_lock:
                current_report = dict(report)
            try:
                message = exchange(conn, "poll", key, {"report": current_report, **reply})
                delay = 1
                reply = {}
            except Rejected:
                raise
            except (
                OSError,
                http.client.HTTPException,
                SimboxError,
                ValueError,
                RecursionError,
            ) as exc:
                conn.close()
                # A proxy may reject a large frame. Resume polling with a small error.
                if isinstance(exc, UploadRejected) and "png" in reply.get("result", {}):
                    reply["result"] = {
                        "ok": False,
                        "error": "Frame transfer failed. Check proxy upload limits.",
                    }
                sys.stderr.write(f"Console unavailable. Retrying in {delay}s.\n")
                manager.stop_event.wait(delay)
                delay = min(delay * 2, 30)
                continue
            if isinstance(message.get("command"), dict) and isinstance(message.get("id"), str):
                try:
                    result = execute(manager, message["command"])
                except (SimboxError, OSError, ValueError):
                    result = {
                        "ok": False,
                        "error": "Check the device. Run simbox native status on the worker.",
                    }
                reply = {"id": message["id"], "result": result}
    finally:
        conn.close()
        manager.request_shutdown()
        reporter.join(timeout=1)
        manager.wait_for_shutdown()


def run_worker(paths: SimboxPaths, pair: str | None) -> int:
    path = paths.home / "worker.json"
    try:
        paths.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        if pair is not None:
            conn = connection(pair)
            try:
                code = (
                    getpass.getpass("One-time pairing code: ").strip()
                    if sys.stdin.isatty()
                    else sys.stdin.readline(128).strip()
                )
                if not re.fullmatch(r"[A-Za-z0-9_-]{24}", code):
                    raise HostCheckError("Enter the one-time pairing code from the console")
                key = exchange(conn, "pair", code, {})["key"]
            finally:
                conn.close()
            record = {"origin": pair, "key": key}
        else:
            record = strict_json_loads(read_bounded_regular_bytes(path, 4096).decode())
        if (
            not isinstance(record, dict)
            or not isinstance(record.get("origin"), str)
            or not isinstance(record.get("key"), str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", record["key"])
        ):
            raise ValueError
        if pair is not None:
            atomic_write_json(path, record, mode=0o600)
        sys.stderr.write("Starting worker. Keep this process running.\n")
        serve(OnboardingManager(paths, DeployConfig()), record["origin"], record["key"])
    except (
        OSError,
        ValueError,
        KeyError,
        EOFError,
        RecursionError,
        http.client.HTTPException,
    ) as exc:
        raise HostCheckError(
            "Cannot load worker settings or reach the console. "
            "Check SIMBOX_HOME and run simbox serve worker --pair URL with a new code."
        ) from exc
    return 0

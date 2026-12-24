"""UI accessibility automation, screen recording/comparison, live server, and network mocks."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from simbox.core.validate import strict_json_loads
from simbox.errors import HostCheckError, IphoneBridgeError, SubprocessError
from simbox.native.models import (
    build_x86sim_argv,
    run_x86sim,
    validate_bundle_id,
    validate_device_name,
    validate_non_neg_int,
    validate_path,
    validate_timeout,
    validate_url,
)
from simbox.turbo.freeze import (
    ASCII_COORD_RE,
    LISTEN_ADDR_RE,
    THRESHOLD_RE,
    VALID_FIDELITY_MODES,
    VALID_NET_FAIL_KINDS,
    VALID_PS_SORTS,
    validate_abs_path_arg,
    validate_duration,
    validate_filter_text,
    validate_non_flag_text,
    validate_value_text,
)
from simbox.turbo.runtime import TurboRuntimeBase

_strict_json_loads = strict_json_loads
_run_x86sim = run_x86sim
_validate_bundle_id = validate_bundle_id
_validate_url = validate_url
_validate_abs_path_arg = validate_abs_path_arg
_validate_non_flag_text = validate_non_flag_text

_ASCII_COORD_RE = ASCII_COORD_RE
_LISTEN_ADDR_RE = LISTEN_ADDR_RE
_THRESHOLD_RE = THRESHOLD_RE
_VALID_FIDELITY_MODES = VALID_FIDELITY_MODES
_VALID_NET_FAIL_KINDS = VALID_NET_FAIL_KINDS
_VALID_PS_SORTS = VALID_PS_SORTS
_validate_device_name = validate_device_name
_validate_non_neg_int = validate_non_neg_int
_validate_path = validate_path
_validate_timeout = validate_timeout
_validate_duration = validate_duration
_validate_filter_text = validate_filter_text
_validate_value_text = validate_value_text


class TurboAutomationMixin(TurboRuntimeBase):
    """UI automation, diagnostics, recording, browser streaming, and network mocking methods."""

    def snapshot(
        self,
        device: str,
        *,
        diff: bool = False,
        all_elements: bool = False,
        compact: bool = False,
        ocr: bool = False,
        as_json: bool = True,
        timeout: float = 30.0,
    ) -> dict[str, Any] | str:
        clean_dev = _validate_device_name(device)
        if compact and not as_json:
            raise HostCheckError(
                "Conflicting snapshot options: --compact outputs JSON "
                "and cannot be combined with --text"
            )
        args = ["--phone", clean_dev, "snapshot"]
        if diff:
            args.append("--diff")
        if all_elements:
            args.append("--all")
        if ocr:
            args.append("--ocr")
        if compact:
            args.append("--compact")
            return self._run_json(args, label="snapshot", timeout=timeout)
        if as_json:
            args.append("--json")
            return self._run_json(args, label="snapshot", timeout=timeout)
        return self._run(args, timeout=timeout).strip()

    def tap(
        self,
        device: str,
        target: str,
        y: int | None = None,
        *,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        if y is not None:
            if not isinstance(target, str) or not _ASCII_COORD_RE.match(target.strip()):
                raise IphoneBridgeError(f"Expected integer X coordinate (0..16384), got {target!r}")
            clean_x = _validate_non_neg_int(int(target.strip()), label="x", max_value=16_384)
            clean_y = _validate_non_neg_int(y, label="y", max_value=16_384)
            args = ["--phone", clean_dev, "tap", str(clean_x), str(clean_y)]
        else:
            args = ["--phone", clean_dev, "tap", _validate_non_flag_text(target, "tap target")]
        return self._run(args, timeout=timeout).strip()

    def type_text(
        self,
        device: str,
        text: str,
        *,
        into: str | None = None,
        clear: bool = False,
        submit: bool = False,
        keys: bool = False,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        if not isinstance(text, str) or "\x00" in text:
            raise IphoneBridgeError("Invalid text input (NUL bytes are not allowed)")
        args = ["--phone", clean_dev, "type"]
        if into is not None:
            args.extend(["--into", _validate_non_flag_text(into, "target field")])
        if clear:
            args.append("--clear")
        if submit:
            args.append("--submit")
        if keys:
            args.append("--keys")
        args.extend(["--", text])
        return self._run(args, timeout=timeout).strip()

    def wait_for(
        self,
        device: str,
        target: str,
        *,
        gone: bool = False,
        value: str | None = None,
        wait_seconds: float = 15.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        clean_target = _validate_non_flag_text(target, "wait target")
        clean_wait = _validate_timeout(wait_seconds, label="wait_seconds", max_value=3600.0)
        args = [
            "--phone",
            clean_dev,
            "wait-for",
            clean_target,
            "--timeout",
            str(math.ceil(clean_wait)),
        ]
        if gone:
            args.append("--gone")
        if value is not None:
            args.append(f"--value={_validate_value_text(value, 'expected value')}")
        return self._run(args, timeout=clean_wait + 15.0).strip()

    def expect(
        self,
        device: str,
        target: str,
        *,
        gone: bool = False,
        contains: str | None = None,
        value: str | None = None,
        wait_seconds: float = 10.0,
    ) -> tuple[bool, str]:
        clean_dev = _validate_device_name(device)
        clean_target = _validate_non_flag_text(target, "expect target")
        clean_wait = _validate_timeout(wait_seconds, label="wait_seconds", max_value=3600.0)
        args = [
            "--phone",
            clean_dev,
            "expect",
            clean_target,
            "--timeout",
            str(math.ceil(clean_wait)),
        ]
        if gone:
            args.append("--gone")
        if contains is not None:
            args.append(f"--contains={_validate_filter_text(contains, 'contains')}")
        if value is not None:
            args.append(f"--value={_validate_value_text(value, 'value')}")
        proc = _run_x86sim(
            self.binary,
            args,
            timeout=clean_wait + 15.0,
            env_overrides=self._effective_env(),
            allowed_returncodes=frozenset({0, 1}),
        )
        return proc.returncode == 0, (proc.stdout.strip() or proc.stderr.strip())

    def ax_audit(
        self,
        device: str,
        *,
        dynamic_type: bool = False,
        all_rules: bool = False,
        timeout: float = 60.0,
    ) -> tuple[bool, dict[str, Any]]:
        clean_dev = _validate_device_name(device)
        args = ["ax-audit", clean_dev]
        if dynamic_type:
            args.append("--dynamic-type")
        if all_rules:
            args.append("--all")
        args.append("--json")
        resolved = self.binary
        proc = _run_x86sim(
            resolved,
            args,
            timeout=timeout,
            env_overrides=self._effective_env(),
            allowed_returncodes=frozenset({0, 1}),
        )
        if not proc.stdout.strip():
            stderr_snippet = proc.stderr.strip()[:500]
            raise SubprocessError(
                f"x86sim ax-audit failed (exit code {proc.returncode})"
                + (f": {stderr_snippet}" if stderr_snippet else ""),
                cmd=build_x86sim_argv(resolved, args),
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        try:
            doc = _strict_json_loads(proc.stdout)
            if not isinstance(doc, dict):
                raise ValueError("expected JSON object")
        except (json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Failed to parse x86sim ax-audit JSON: {exc}") from exc
        return proc.returncode == 0, doc

    def ps(
        self,
        device: str,
        *,
        filter_text: str | None = None,
        sort_by: str | None = None,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        args = ["--phone", clean_dev, "ps"]
        if filter_text is not None:
            args.append(_validate_non_flag_text(filter_text, "process filter"))
        if sort_by is not None:
            if sort_by not in _VALID_PS_SORTS:
                valid = ", ".join(sorted(_VALID_PS_SORTS))
                raise HostCheckError(f"Invalid sort key {sort_by!r}; expected one of: {valid}")
            args.extend(["--sort", sort_by])
        args.append("--json")
        return self._run_json(args, label="ps", timeout=timeout)

    def logs(
        self,
        device: str,
        target: str | None = None,
        *,
        lines: int | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        args = ["--phone", clean_dev, "logs"]
        if target is not None:
            args.append(_validate_non_flag_text(target, "log target"))
        if lines is not None:
            clean_lines = _validate_non_neg_int(lines, label="lines", max_value=50_000)
            if clean_lines < 1:
                raise HostCheckError("lines must be >= 1")
            args.extend(["--lines", str(clean_lines)])
        return self._run(args, timeout=timeout).strip()

    def fidelity(
        self,
        device: str,
        mode: str | None = None,
        *,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        args = ["--phone", clean_dev, "fidelity"]
        if mode is not None:
            if mode not in _VALID_FIDELITY_MODES:
                valid = ", ".join(sorted(_VALID_FIDELITY_MODES))
                raise HostCheckError(f"Invalid fidelity mode {mode!r}; expected one of: {valid}")
            args.append(mode)
        return self._run(args, timeout=timeout).strip()

    def compare_screen(
        self,
        device: str,
        baseline_path: Path | str,
        *,
        tolerance: int | None = None,
        threshold: str | None = None,
        diff_out: Path | str | None = None,
        record_missing: bool = False,
        timeout: float = 45.0,
    ) -> tuple[bool, dict[str, Any]]:
        clean_dev = _validate_device_name(device)
        baseline_arg = _validate_abs_path_arg(baseline_path, "baseline PNG")
        args = ["compare", clean_dev, baseline_arg]
        if tolerance is not None:
            clean_tol = _validate_non_neg_int(tolerance, label="tolerance", max_value=255)
            args.extend(["--tolerance", str(clean_tol)])
        if threshold is not None:
            if not isinstance(threshold, str) or not _THRESHOLD_RE.match(threshold.strip()):
                raise HostCheckError(f"Invalid compare threshold: {threshold!r}")
            args.extend(["--threshold", threshold.strip()])
        if diff_out is not None:
            args.extend(["--diff", _validate_abs_path_arg(diff_out, "diff PNG")])
        if record_missing:
            args.append("--record-missing")
        args.append("--json")
        resolved = self.binary
        proc = _run_x86sim(
            resolved,
            args,
            timeout=timeout,
            env_overrides=self._effective_env(),
            allowed_returncodes=frozenset({0, 1}),
        )
        if not proc.stdout.strip():
            stderr_snippet = proc.stderr.strip()[:500]
            raise SubprocessError(
                f"x86sim compare failed (exit code {proc.returncode})"
                + (f": {stderr_snippet}" if stderr_snippet else ""),
                cmd=build_x86sim_argv(resolved, args),
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        try:
            doc = _strict_json_loads(proc.stdout)
            if not isinstance(doc, dict):
                raise ValueError("expected JSON object")
        except (json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Failed to parse x86sim compare JSON: {exc}") from exc
        return proc.returncode == 0, doc

    def record_start(
        self,
        device: str,
        out_path: Path | str,
        *,
        max_seconds: int = 300,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        out_arg = _validate_abs_path_arg(out_path, "recording output")
        clean_max = _validate_non_neg_int(max_seconds, label="max_seconds", max_value=300)
        if clean_max < 1:
            raise HostCheckError("max_seconds must be between 1 and 300")
        return self._run_json(
            ["record", clean_dev, "start", out_arg, "--max", str(clean_max)],
            label="record start",
            timeout=timeout,
        )

    def record_stop(self, device: str, *, timeout: float = 60.0) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        return self._run_json(["record", clean_dev, "stop"], label="record stop", timeout=timeout)

    def record_status(self, device: str, *, timeout: float = 30.0) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        return self._run_json(
            ["record", clean_dev, "status"], label="record status", timeout=timeout
        )

    def serve_start(
        self,
        *,
        background: bool = True,
        listen: str | None = None,
        tailscale: bool = False,
        funnel: bool = False,
        cloudflared: bool = False,
        ttl: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        tunnels = sum(int(flag) for flag in (tailscale, funnel, cloudflared))
        if tunnels > 1:
            raise HostCheckError(
                "Specify at most one tunnel: --tailscale, --funnel, or --cloudflared"
            )
        args = ["serve"]
        if background:
            args.append("--bg")
        if listen is not None:
            if (
                not isinstance(listen, str)
                or not _LISTEN_ADDR_RE.match(listen.strip())
                or listen.strip().startswith("-")
            ):
                raise HostCheckError(f"Invalid --listen address: {listen!r}")
            args.extend(["--listen", listen.strip()])
        if tailscale:
            args.append("--tailscale")
        elif funnel:
            args.append("--funnel")
        elif cloudflared:
            args.append("--cloudflared")
        if ttl is not None:
            args.extend(["--ttl", _validate_duration(ttl, "ttl")])
        return self._run(args, timeout=timeout).strip()

    def serve_status(self, *, timeout: float = 30.0) -> str:
        return self._run(["serve", "status"], timeout=timeout).strip()

    def serve_stop(self, *, timeout: float = 30.0) -> str:
        return self._run(["serve", "stop"], timeout=timeout).strip()

    def serve_link(
        self,
        *,
        device: str | None = None,
        control: bool = False,
        ttl: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        args = ["serve", "link"]
        if device is not None:
            args.extend(["--phone", _validate_device_name(device)])
        if control:
            args.append("--control")
        if ttl is not None:
            args.extend(["--ttl", _validate_duration(ttl, "ttl")])
        return self._run(args, timeout=timeout).strip()

    def net_capture(
        self,
        device: str,
        bundle_id: str,
        enabled: bool,
        *,
        relaunch: bool = False,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        clean_bid = _validate_bundle_id(bundle_id)
        args = ["net", clean_dev, "capture", clean_bid, "on" if enabled else "off"]
        if relaunch:
            args.append("--relaunch")
        return self._run(args, timeout=timeout).strip()

    def net_log(
        self,
        device: str,
        *,
        bundle_id: str | None = None,
        filter_text: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        args = ["net", clean_dev, "log"]
        if bundle_id is not None:
            args.append(_validate_bundle_id(bundle_id))
        if filter_text is not None:
            args.extend(["--filter", _validate_non_flag_text(filter_text, "net log filter")])
        return self._run(args, timeout=timeout).strip()

    def net_mock_add(
        self,
        device: str,
        url: str,
        *,
        status_code: int | None = None,
        body: str | None = None,
        latency_ms: int | None = None,
        fail_kind: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        clean_url = _validate_url(url)
        if fail_kind is not None:
            if status_code is not None or body is not None:
                raise HostCheckError(
                    "Conflicting mock options: --fail cannot be combined with --status or --body"
                )
            if not isinstance(fail_kind, str) or fail_kind not in _VALID_NET_FAIL_KINDS:
                valid = ", ".join(sorted(_VALID_NET_FAIL_KINDS))
                raise HostCheckError(f"Invalid mock fail kind {fail_kind!r}; expected: {valid}")
            args = ["net", clean_dev, "mock", "add", clean_url, "--fail", fail_kind]
        else:
            effective_status = 200 if status_code is None else status_code
            clean_status = _validate_non_neg_int(
                effective_status, label="status_code", max_value=599
            )
            if clean_status < 100:
                raise HostCheckError("HTTP status_code must be between 100 and 599")
            args = ["net", clean_dev, "mock", "add", clean_url, "--status", str(clean_status)]
            if body is not None:
                if not isinstance(body, str) or "\x00" in body:
                    raise HostCheckError("Mock response body must be a string without NUL bytes")
                args.append(f"--body={body}")
        if latency_ms is not None:
            clean_lat = _validate_non_neg_int(latency_ms, label="latency_ms", max_value=60_000)
            args.extend(["--latency", str(clean_lat)])
        return self._run(args, timeout=timeout).strip()

    def net_mock_list(self, device: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        return self._run(["net", clean_dev, "mock", "list"], timeout=timeout).strip()

    def net_mock_clear(self, device: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        return self._run(["net", clean_dev, "mock", "clear"], timeout=timeout).strip()

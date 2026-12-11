"""Hardened stdlib HTTP gateway, auth sessions, streaming upload, and loopback simulator proxy."""

from __future__ import annotations

import contextlib
import errno
import hmac
import http.client
import http.cookies
import http.server
import json
import logging
import os
import secrets
import shutil
import signal
import socket
import stat
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from simbox import get_version
from simbox.core.fs import fsync_dir
from simbox.core.validate import has_control_chars, strict_json_loads
from simbox.deploy.models import (
    DeployConfig,
    is_ipv6_host,
    validate_auth_token,
    validate_xcode_upload_filename,
)
from simbox.deploy.onboarding import OnboardingManager, ensure_runtime_dirs
from simbox.deploy.ui import CONSOLE_HTML
from simbox.errors import DiskSpaceError, HostCheckError, SimboxError
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.deploy")

_SESSION_COOKIE_NAME = "simbox_session"
_SESSION_TTL_SECONDS = 12 * 3600
_MAX_SESSIONS = 256
_MAX_LOGIN_FAILURES = 10
_LOGIN_WINDOW_SECONDS = 60.0
_MAX_RATE_LIMIT_CLIENTS = 1024
_MAX_CONCURRENT_REQUESTS = 64
_HANDLER_SOCKET_TIMEOUT = 30.0
_MAX_JSON_BODY_BYTES = 64 * 1024  # 64 KiB
_MAX_PROXY_REQ_BYTES = 16 * 1024 * 1024  # 16 MiB
_UPLOAD_CHUNK_BYTES = 1024 * 1024  # 1 MiB
_UPLOAD_HEADROOM_BYTES = 1024 * 1024 * 1024  # 1 GiB
_UPLOAD_DEADLINE_SECONDS = 1800.0
_MAX_TOKEN_FILE_BYTES = 4096
_PROXY_TIMEOUT_SECONDS = 30.0
_PROXY_STREAM_CHUNK_BYTES = 16 * 1024
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_STRIP_UPSTREAM_REQ_HEADERS = _HOP_BY_HOP_HEADERS | frozenset(
    {"host", "authorization", "cookie", "content-length", "expect", "x-simbox-request"}
)
_STRIP_UPSTREAM_RESP_HEADERS = _HOP_BY_HOP_HEADERS | frozenset(
    {
        "set-cookie",
        "server",
        "date",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
    }
)
_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "frame-src 'self'; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


def _read_existing_token_fd(token_path: Path) -> str | None:
    """Open and read an existing deploy token without TOCTOU symlink races."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC
    try:
        fd = os.open(token_path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise HostCheckError(f"Refusing non-regular deploy token path: {token_path}") from exc
        raise HostCheckError(f"Failed to open deploy token file {token_path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HostCheckError(f"Refusing non-regular deploy token path: {token_path}")
        if (st.st_mode & 0o077) != 0:
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw_bytes = handle.read(_MAX_TOKEN_FILE_BYTES + 1)
    except SimboxError:
        raise
    except OSError as exc:
        raise HostCheckError(f"Failed to read deploy token file {token_path}: {exc}") from exc
    finally:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)

    if len(raw_bytes) > _MAX_TOKEN_FILE_BYTES:
        raise HostCheckError(
            f"Deploy token file {token_path} exceeds {_MAX_TOKEN_FILE_BYTES} bytes"
        )
    try:
        raw_text = raw_bytes.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise HostCheckError(
            f"Deploy token file {token_path} contains invalid UTF-8 bytes"
        ) from exc
    return validate_auth_token(raw_text)


def resolve_or_create_deploy_token(
    paths: SimboxPaths,
    config: DeployConfig,
) -> tuple[str | None, bool]:
    """Return ``(effective_token, newly_generated)``.

    If ``config.auth_token`` is provided, returns it directly.
    If ``config.auto_token`` is True, loads or atomically creates a ``0o600`` token file
    at ``SIMBOX_HOME/deploy-token`` via ``O_NOFOLLOW`` / ``O_EXCL`` (refusing symlinks).
    """
    if config.auth_token is not None:
        return config.auth_token, False
    if config.allow_unauthenticated or not config.auto_token:
        return None, False

    token_path = paths.home / "deploy-token"
    try:
        paths.home.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise HostCheckError(f"Failed to create data directory {paths.home}: {exc}") from exc

    existing = _read_existing_token_fd(token_path)
    if existing is not None:
        return existing, False

    generated = secrets.token_urlsafe(32)
    create_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(token_path, create_flags, 0o600)
    except FileExistsError:
        # Another process raced to create the token file simultaneously; read it safely.
        raced = _read_existing_token_fd(token_path)
        if raced is not None:
            return raced, False
        raise HostCheckError(f"Deploy token file {token_path} vanished during startup") from None
    except OSError as exc:
        raise HostCheckError(f"Failed to create deploy token file {token_path}: {exc}") from exc

    success = False
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write((generated + "\n").encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        fsync_dir(token_path.parent)
        success = True
        return generated, True
    except OSError as exc:
        raise HostCheckError(f"Failed to write deploy token file {token_path}: {exc}") from exc
    finally:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)
        if not success:
            with contextlib.suppress(OSError):
                token_path.unlink(missing_ok=True)


class _AuthManager:
    """Thread-safe Bearer token + HttpOnly session store with login/bearer rate limiting."""

    def __init__(self, token: str | None) -> None:
        self._token_bytes = token.encode("utf-8") if token is not None else None
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}
        self._failures: dict[str, list[float]] = {}

    @property
    def enabled(self) -> bool:
        return self._token_bytes is not None

    def is_rate_limited(self, client_key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            self._prune_failures_locked(now)
            entries = self._failures.get(client_key, [])
            return len(entries) >= _MAX_LOGIN_FAILURES

    def record_failure(self, client_key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._prune_failures_locked(now)
            if client_key not in self._failures and len(self._failures) >= _MAX_RATE_LIMIT_CLIENTS:
                oldest = next(iter(self._failures))
                del self._failures[oldest]
            self._failures.setdefault(client_key, []).append(now)

    def _prune_failures_locked(self, now: float) -> None:
        cutoff = now - _LOGIN_WINDOW_SECONDS
        for k in list(self._failures):
            fresh = [t for t in self._failures[k] if t >= cutoff]
            if fresh:
                self._failures[k] = fresh
            else:
                del self._failures[k]

    def verify_token(self, candidate: str | None) -> bool:
        if self._token_bytes is None:
            return True
        if not isinstance(candidate, str) or not candidate:
            return False
        try:
            candidate_bytes = candidate.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            return False
        return hmac.compare_digest(candidate_bytes, self._token_bytes)

    def create_session(self) -> str:
        now = time.monotonic()
        sid = secrets.token_urlsafe(32)
        with self._lock:
            expired = [k for k, exp in self._sessions.items() if exp <= now]
            for k in expired:
                del self._sessions[k]
            while len(self._sessions) >= _MAX_SESSIONS:
                oldest = min(self._sessions.items(), key=lambda item: item[1])[0]
                del self._sessions[oldest]
            self._sessions[sid] = now + _SESSION_TTL_SECONDS
        return sid

    def validate_session(self, sid: str | None) -> bool:
        if self._token_bytes is None:
            return True
        if not sid:
            return False
        now = time.monotonic()
        with self._lock:
            exp = self._sessions.get(sid)
            if exp is None:
                return False
            if exp <= now:
                del self._sessions[sid]
                return False
            return True

    def revoke_session(self, sid: str | None) -> None:
        if not sid:
            return
        with self._lock:
            self._sessions.pop(sid, None)


class SimboxDeployServer(http.server.ThreadingHTTPServer):
    """Threaded stdlib HTTP server hosting the clean-room onboarding UI and loopback proxy."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        paths: SimboxPaths,
        config: DeployConfig,
        manager: OnboardingManager,
        auth_token: str | None,
    ) -> None:
        self.paths = paths
        self.config = config
        self.manager = manager
        self.auth = _AuthManager(auth_token)
        self._conn_semaphore = threading.BoundedSemaphore(_MAX_CONCURRENT_REQUESTS)
        if is_ipv6_host(server_address[0]):
            self.address_family = socket.AF_INET6
        super().__init__(server_address, _DeployRequestHandler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_semaphore.acquire(blocking=False):
            with contextlib.suppress(OSError):
                request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_semaphore.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()


def _get_all_headers(headers: Any, name: str) -> list[str]:
    """Safely return all values for header ``name`` from HTTPMessage or plain dict headers."""
    if headers is None:
        return []
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        raw = get_all(name)
        return [str(v) for v in raw] if raw else []
    if isinstance(headers, dict):
        target = name.lower()
        return [str(v) for k, v in headers.items() if str(k).lower() == target]
    return []


def _connection_nominated_headers(headers: Any) -> set[str]:
    """Extract RFC 9110 §7.6.1 header names nominated in ``Connection`` header(s)."""
    nominated: set[str] = set()
    for raw in _get_all_headers(headers, "Connection"):
        for token in raw.split(","):
            cleaned = token.strip().lower()
            if cleaned:
                nominated.add(cleaned)
    return nominated


def _parse_proxy_upstream_content_length(resp: http.client.HTTPResponse) -> int | None:
    """Return validated Content-Length for an upstream proxy response, or None if streaming/TE.

    Per RFC 9112 §6.3, Transfer-Encoding overrides Content-Length. Oversized (>16 digits)
    or conflicting Content-Length headers fail closed to None (strip CL + Connection: close).
    """
    if getattr(resp, "chunked", False) or _get_all_headers(resp.headers, "Transfer-Encoding"):
        return None
    raw_values = _get_all_headers(resp.headers, "Content-Length")
    if not raw_values:
        return None
    parsed_values: set[int] = set()
    for raw in raw_values:
        for part in raw.split(","):
            token = part.strip(" \t")
            if not token or not token.isascii() or not token.isdigit():
                return None
            normalized = token.lstrip("0") or "0"
            if len(normalized) > 16:
                return None
            parsed_values.add(int(normalized))
    if len(parsed_values) != 1:
        return None
    return next(iter(parsed_values))


def _rewrite_upstream_location(location: str, upstream_port: int) -> str | None:
    """Safely rewrite same-host or relative upstream ``Location`` headers under ``/sim``."""
    cleaned = location.strip()
    if not cleaned or has_control_chars(cleaned):
        return None
    if cleaned == "/sim" or cleaned.startswith(("/sim/", "/sim?")):
        return cleaned
    if cleaned.startswith("/") and not cleaned.startswith("//"):
        return "/sim" + cleaned
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return None
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    if host in {"127.0.0.1", "localhost"} and port == upstream_port:
        path = parsed.path or "/"
        rewritten = path if (path == "/sim" or path.startswith("/sim/")) else ("/sim" + path)
        return f"{rewritten}?{parsed.query}" if parsed.query else rewritten
    return None


class _DeployRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = _HANDLER_SOCKET_TIMEOUT

    server: SimboxDeployServer

    def log_message(self, format: str, *args: Any) -> None:
        logger.info("%s - " + format, self.address_string(), *args)

    def _client_key(self) -> str:
        addr = self.client_address[0] if self.client_address else "unknown"
        return str(addr)

    def _is_https_request(self) -> bool:
        if self.server.config.secure_cookie is not None:
            return self.server.config.secure_cookie
        raw_values = _get_all_headers(self.headers, "X-Forwarded-Proto")
        if not raw_values:
            return False
        # Inspect the rightmost hop appended by the trusted reverse proxy.
        last_parts = [p.strip().lower() for p in raw_values[-1].split(",") if p.strip()]
        return bool(last_parts and last_parts[-1] == "https")

    def _extract_session_cookie(self) -> str | None:
        raw_cookie = self.headers.get("Cookie")
        if not raw_cookie:
            return None
        jar: http.cookies.SimpleCookie = http.cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except http.cookies.CookieError:
            return None
        morsel = jar.get(_SESSION_COOKIE_NAME)
        return morsel.value if morsel is not None else None

    def _validate_request_framing(self) -> bool:
        """Strictly validate RFC 9112 framing headers across ALL header occurrences."""
        self._declared_body_len = 0
        self._body_consumed = True

        if self.request_version == "HTTP/0.9":
            self.request_version = "HTTP/1.0"
            self._body_consumed = False
            self._send_json(505, {"ok": False, "error": "HTTP/0.9 is not supported"})
            return False

        if _get_all_headers(self.headers, "Transfer-Encoding"):
            self._body_consumed = False
            self._send_json(400, {"ok": False, "error": "Transfer-Encoding is not supported"})
            return False

        cl_headers = _get_all_headers(self.headers, "Content-Length")
        if cl_headers:
            tokens: list[str] = []
            for raw in cl_headers:
                tokens.extend(part.strip(" \t") for part in raw.split(","))
            if len(tokens) != 1:
                self._body_consumed = False
                self._send_json(
                    400,
                    {"ok": False, "error": "Duplicate or comma-separated Content-Length rejected"},
                )
                return False
            token = tokens[0]
            if not token or not token.isascii() or not token.isdigit() or len(token) > 16:
                self._body_consumed = False
                self._send_json(400, {"ok": False, "error": "Invalid Content-Length header"})
                return False
            declared = int(token)
            self._declared_body_len = declared
            self._body_consumed = declared == 0

            if self.command in {"GET", "HEAD"} and declared > 0:
                self._send_json(
                    400,
                    {"ok": False, "error": f"{self.command} requests must not include a body"},
                )
                return False
        return True

    def _is_same_origin_post(self) -> bool:
        """Verify same-origin defense-in-depth for cookie-authenticated POST requests."""
        if self.headers.get("X-Simbox-Request") == "1":
            return True
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs != "same-origin":
            return False
        origin = (self.headers.get("Origin") or "").strip()
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if origin:
            if not host_hdr:
                return False
            try:
                parsed = urllib.parse.urlsplit(origin)
            except ValueError:
                return False
            scheme = parsed.scheme.lower()
            if scheme not in {"http", "https"}:
                return False
            if parsed.path or parsed.query or parsed.fragment:
                return False
            if self._is_https_request() and scheme != "https":
                return False
            return parsed.netloc.lower() == host_hdr
        return sfs == "same-origin"

    def _check_auth(
        self,
        *,
        require_csrf_header: bool = False,
        require_same_origin: bool = False,
    ) -> bool:
        """Verify Bearer token (rate-limited) or HttpOnly session cookie (+ CSRF checks)."""
        if not self.server.auth.enabled:
            return True

        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            client_key = self._client_key()
            if self.server.auth.is_rate_limited(client_key):
                self._send_json(
                    429,
                    {"ok": False, "error": "Too many failed authentication attempts"},
                    extra_headers=[("Retry-After", str(int(_LOGIN_WINDOW_SECONDS)))],
                )
                return False
            candidate = auth_header[len("Bearer ") :].strip()
            if self.server.auth.verify_token(candidate):
                return True
            self.server.auth.record_failure(client_key)
            self._send_json(401, {"ok": False, "error": "Invalid bearer token"})
            return False

        sid = self._extract_session_cookie()
        if self.server.auth.validate_session(sid):
            if require_csrf_header and self.headers.get("X-Simbox-Request") != "1":
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "error": "Missing X-Simbox-Request header on authenticated POST",
                    },
                )
                return False
            if require_same_origin and not self._is_same_origin_post():
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "error": "Cross-origin POST rejected on cookie-authenticated proxy",
                    },
                )
                return False
            return True

        self._send_json(
            401,
            {
                "ok": False,
                "error": "Authentication required",
                "hint": "Send Authorization: Bearer <token> or sign in via /.",
            },
        )
        return False

    def _send_security_headers(self, *, is_html: bool = False, is_api: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        if is_api:
            self.send_header("Cache-Control", "no-store")
        if is_html:
            self.send_header("Content-Security-Policy", _CSP_HEADER)

    def _must_close_connection(self) -> bool:
        return not getattr(self, "_body_consumed", True)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(payload, allow_nan=False).encode("utf-8")
        must_close = self._must_close_connection()
        if must_close:
            self.close_connection = True
        self.send_response(status)
        self._send_security_headers(is_api=True)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if must_close:
            self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        must_close = self._must_close_connection()
        if must_close:
            self.close_connection = True
        self.send_response(status)
        self._send_security_headers(is_html=True)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if must_close:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_redirect(self, status: int, location: str) -> None:
        must_close = self._must_close_connection()
        if must_close:
            self.close_connection = True
        self.send_response(status)
        self._send_security_headers()
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        if must_close:
            self.send_header("Connection", "close")
        self.end_headers()

    def _read_exact_body(self, *, max_bytes: int, required: bool = False) -> bytes:
        length = getattr(self, "_declared_body_len", 0)
        if required and length <= 0:
            raise HostCheckError("Missing required non-empty request body")
        if length > max_bytes:
            raise HostCheckError(
                f"Request body ({length} bytes) exceeds maximum allowed ({max_bytes} bytes)"
            )
        if length == 0:
            self._body_consumed = True
            return b""
        raw = self.rfile.read(length)
        if len(raw) != length:
            self._body_consumed = False
            raise HostCheckError("Truncated request body")
        self._body_consumed = True
        return raw

    def _read_json_body(self) -> dict[str, Any]:
        raw = self._read_exact_body(max_bytes=_MAX_JSON_BODY_BYTES, required=False)
        if not raw:
            return {}
        try:
            decoded = raw.decode("utf-8")
            parsed = strict_json_loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Invalid JSON body: {exc}") from exc
        if not isinstance(parsed, dict):
            raise HostCheckError("JSON body must be an object")
        return parsed

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if not self._validate_request_framing():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/healthz":
            caps = self.server.manager.capabilities
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "simbox",
                    "version": get_version(),
                    "mode": caps.mode,
                    "platform": caps.platform_hint,
                },
            )
            return

        if path in {"/", "/index.html"}:
            self._send_html(200, CONSOLE_HTML)
            return

        if path == "/api/status":
            if not self._check_auth():
                return
            self._send_json(200, self.server.manager.snapshot_state())
            return

        if path == "/sim":
            if not self._check_auth():
                return
            if has_control_chars(parsed.query):
                self._send_json(400, {"ok": False, "error": "Invalid query string"})
                return
            loc = f"/sim/?{parsed.query}" if parsed.query else "/sim/"
            self._send_redirect(308, loc)
            return

        if path.startswith("/sim/"):
            if not self._check_auth():
                return
            self._proxy_to_upstream(parsed)
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self) -> None:
        if not self._validate_request_framing():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/api/auth/login":
            self._handle_login()
            return

        if path == "/api/auth/logout":
            if self._extract_session_cookie() and self.headers.get("X-Simbox-Request") != "1":
                self._send_json(
                    403,
                    {"ok": False, "error": "Missing X-Simbox-Request header on logout"},
                )
                return
            with contextlib.suppress(SimboxError):
                self._read_json_body()
            sid = self._extract_session_cookie()
            self.server.auth.revoke_session(sid)
            cookie = f"{_SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            if self._is_https_request():
                cookie += "; Secure"
            self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", cookie)])
            return

        if path == "/sim" or path.startswith("/sim/"):
            if not self._check_auth(require_same_origin=True):
                return
            self._proxy_to_upstream(parsed)
            return

        if not self._check_auth(require_csrf_header=True):
            return

        try:
            if path == "/api/actions/install-engine":
                self._read_json_body()
                job = self.server.manager.trigger_install_engine()
                self._send_json(202, {"ok": True, "job": job})
                return

            if path == "/api/actions/fetch-runtime":
                body = self._read_json_body()
                build_id = body.get("build_id")
                if not isinstance(build_id, str) or not build_id.strip():
                    raise HostCheckError("Missing required 'build_id' string")
                job = self.server.manager.trigger_fetch_runtime(build_id.strip())
                self._send_json(202, {"ok": True, "job": job})
                return

            if path == "/api/actions/setup-xcode-url":
                body = self._read_json_body()
                url = body.get("url")
                if not isinstance(url, str) or not url.strip():
                    raise HostCheckError("Missing required 'url' string")
                raw_include_3d = body.get("include_3d_models", False)
                if not isinstance(raw_include_3d, bool):
                    raise HostCheckError("'include_3d_models' must be a JSON boolean")
                job = self.server.manager.trigger_setup_xcode_url(
                    url.strip(),
                    include_3d_models=raw_include_3d,
                )
                self._send_json(202, {"ok": True, "job": job})
                return

            if path == "/api/actions/upload-xcode":
                self._handle_upload_xcode()
                return

            if path == "/api/actions/setup-dev":
                body = self._read_json_body()
                raw_mode = body.get("mode", "no-xcode")
                if not isinstance(raw_mode, str):
                    raise HostCheckError("'mode' must be a string")
                job = self.server.manager.trigger_setup_dev(raw_mode)
                self._send_json(202, {"ok": True, "job": job})
                return

            if path == "/api/actions/boot-device":
                body = self._read_json_body()
                raw_name = body.get("name")
                raw_preset = body.get("preset")
                raw_gpu = body.get("gpu")
                if raw_name is not None and not isinstance(raw_name, str):
                    raise HostCheckError("'name' must be a string")
                if raw_preset is not None and not isinstance(raw_preset, str):
                    raise HostCheckError("'preset' must be a string")
                if raw_gpu is not None and not isinstance(raw_gpu, str):
                    raise HostCheckError("'gpu' must be a string")
                job = self.server.manager.trigger_boot_device(
                    name=raw_name,
                    preset=raw_preset,
                    gpu=raw_gpu,
                )
                self._send_json(202, {"ok": True, "job": job})
                return

            if path in {"/api/actions/freeze-device", "/api/actions/thaw-device"}:
                body = self._read_json_body()
                raw_name = body.get("name")
                if not isinstance(raw_name, str) or not raw_name.strip():
                    raise HostCheckError("Missing required 'name' string")
                job = self.server.manager.trigger_freeze_or_thaw(
                    raw_name.strip(),
                    freeze=(path == "/api/actions/freeze-device"),
                )
                self._send_json(202, {"ok": True, "job": job})
                return

            self._send_json(404, {"ok": False, "error": "Not found"})
        except DiskSpaceError as exc:
            self._send_json(507, {"ok": False, "error": exc.message, "hint": exc.hint})
        except SimboxError as exc:
            status = 409 if "already running" in exc.message.lower() else 400
            self._send_json(status, {"ok": False, "error": exc.message, "hint": exc.hint})
        except OSError as exc:
            status = 507 if exc.errno == errno.ENOSPC else 500
            self._send_json(status, {"ok": False, "error": f"Filesystem or I/O error: {exc}"})

    def _handle_login(self) -> None:
        client_key = self._client_key()
        if self.server.auth.is_rate_limited(client_key):
            self._send_json(
                429,
                {"ok": False, "error": "Too many failed login attempts; try again later"},
                extra_headers=[("Retry-After", str(int(_LOGIN_WINDOW_SECONDS)))],
            )
            return

        try:
            body = self._read_json_body()
        except SimboxError as exc:
            self._send_json(400, {"ok": False, "error": exc.message})
            return

        token = body.get("token")
        if not isinstance(token, str) or not self.server.auth.verify_token(token):
            self.server.auth.record_failure(client_key)
            self._send_json(401, {"ok": False, "error": "Invalid authentication token"})
            return

        sid = self.server.auth.create_session()
        cookie = (
            f"{_SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; "
            f"Path=/; Max-Age={_SESSION_TTL_SECONDS}"
        )
        if self._is_https_request():
            cookie += "; Secure"
        self._send_json(200, {"ok": True}, extra_headers=[("Set-Cookie", cookie)])

    def _handle_upload_xcode(self) -> None:
        filename = self.headers.get("X-Simbox-Filename", "")
        suffix = validate_xcode_upload_filename(filename)
        declared_len = getattr(self, "_declared_body_len", 0)
        if declared_len <= 0:
            raise HostCheckError("Uploaded Xcode archive must be non-empty")
        if declared_len > self.server.config.max_upload_bytes:
            raise HostCheckError(
                f"Upload size ({declared_len} bytes) exceeds limit "
                f"({self.server.config.max_upload_bytes} bytes)",
                hint="Increase SIMBOX_MAX_UPLOAD_MB if uploading a full Xcode.xip.",
            )

        # Acquire single-flight upload reservation BEFORE touching disk or reading bytes.
        self.server.manager.reserve_upload_slot()
        slot_owned = True
        stage_dir: Path | None = None
        handed_off = False
        try:
            tmp_root = self.server.paths.home / "tmp"
            tmp_root.mkdir(parents=True, exist_ok=True)
            try:
                free_bytes = shutil.disk_usage(tmp_root).free
            except OSError:
                free_bytes = None
            if free_bytes is not None and free_bytes < declared_len + _UPLOAD_HEADROOM_BYTES:
                raise DiskSpaceError(
                    f"Insufficient disk space at {tmp_root} for upload "
                    f"({declared_len / (1024**2):.1f} MiB + 1 GiB headroom required)"
                )

            stage_dir = Path(tempfile.mkdtemp(prefix="xcode-upload-", dir=tmp_root))
            staged_file = stage_dir / f"upload{suffix}"
            fd = os.open(staged_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            received = 0
            deadline = time.monotonic() + _UPLOAD_DEADLINE_SECONDS
            try:
                with os.fdopen(fd, "wb") as sink:
                    fd = -1
                    while received < declared_len:
                        if time.monotonic() > deadline:
                            raise HostCheckError(
                                "Xcode archive upload exceeded wall-clock deadline"
                            )
                        to_read = min(_UPLOAD_CHUNK_BYTES, declared_len - received)
                        chunk = self.rfile.read(to_read)
                        if not chunk:
                            raise HostCheckError(
                                f"Upload truncated after {received} of {declared_len} bytes"
                            )
                        sink.write(chunk)
                        received += len(chunk)
                    sink.flush()
                    os.fsync(sink.fileno())
            finally:
                if fd != -1:
                    with contextlib.suppress(OSError):
                        os.close(fd)

            self._body_consumed = True
            slot_owned = False
            job = self.server.manager.trigger_setup_xcode_staged_file(
                staged_file,
                stage_dir,
                consume_upload_slot=True,
            )
            handed_off = True
            self._send_json(202, {"ok": True, "job": job})
        finally:
            if slot_owned:
                self.server.manager.release_upload_slot()
            if not handed_off and stage_dir is not None:
                with contextlib.suppress(OSError):
                    shutil.rmtree(stage_dir)

    def _proxy_to_upstream(self, parsed: urllib.parse.SplitResult) -> None:
        raw_subpath = parsed.path[len("/sim") :] or "/"
        if (
            has_control_chars(raw_subpath)
            or has_control_chars(parsed.query)
            or not raw_subpath.startswith("/")
        ):
            self._send_json(400, {"ok": False, "error": "Invalid simulator proxy path or query"})
            return
        target = f"{raw_subpath}?{parsed.query}" if parsed.query else raw_subpath

        req_body: bytes | None = None
        if self.command == "POST":
            try:
                req_body = self._read_exact_body(max_bytes=_MAX_PROXY_REQ_BYTES, required=False)
            except SimboxError as exc:
                self._send_json(400, {"ok": False, "error": exc.message})
                return

        nominated_req = _connection_nominated_headers(self.headers)
        strip_req = _STRIP_UPSTREAM_REQ_HEADERS | nominated_req
        fwd_headers: dict[str, str] = {}
        for k, v in self.headers.items():
            if k.lower() in strip_req:
                continue
            fwd_headers[k] = v
        fwd_headers["Host"] = f"127.0.0.1:{self.server.config.upstream_port}"

        conn = http.client.HTTPConnection(
            "127.0.0.1",
            self.server.config.upstream_port,
            timeout=_PROXY_TIMEOUT_SECONDS,
        )
        headers_sent = False
        try:
            conn.request(self.command, target, body=req_body, headers=fwd_headers)
            resp = conn.getresponse()

            nominated_resp = _connection_nominated_headers(resp.headers)
            strip_resp = _STRIP_UPSTREAM_RESP_HEADERS | nominated_resp
            declared_resp_len = _parse_proxy_upstream_content_length(resp)
            must_close = self._must_close_connection() or declared_resp_len is None

            # Prepare all forwarded headers BEFORE emitting any response bytes on the wire.
            out_headers: list[tuple[str, str]] = []
            for k, v in resp.getheaders():
                kl = k.lower()
                if kl in strip_resp or kl == "content-length":
                    continue
                if kl == "location":
                    rewritten = _rewrite_upstream_location(v, self.server.config.upstream_port)
                    if rewritten is not None:
                        out_headers.append(("Location", rewritten))
                    continue
                out_headers.append((k, v))
            if declared_resp_len is not None:
                out_headers.append(("Content-Length", str(declared_resp_len)))

            if must_close:
                self.close_connection = True

            headers_sent = True
            self.send_response(resp.status, resp.reason)
            self._send_security_headers()
            for k, v in out_headers:
                self.send_header(k, v)
            if must_close:
                self.send_header("Connection", "close")
            self.end_headers()

            if self.command != "HEAD":
                if declared_resp_len is not None:
                    sent = 0
                    while sent < declared_resp_len:
                        chunk = resp.read(min(64 * 1024, declared_resp_len - sent))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
                        sent += len(chunk)
                    if sent != declared_resp_len:
                        self.close_connection = True
                else:
                    # Stream live chunked/SSE/MJPEG responses immediately via read1().
                    while True:
                        chunk = resp.read1(_PROXY_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
        except (http.client.HTTPException, OSError, TimeoutError) as exc:
            if headers_sent:
                self.close_connection = True
                return
            self._send_json(
                503,
                {
                    "ok": False,
                    "error": (
                        "Simulator stream server is not reachable on "
                        f"127.0.0.1:{self.server.config.upstream_port}"
                    ),
                    "detail": str(exc),
                    "hint": "Boot a simulator device first from the console or CLI.",
                },
            )
        finally:
            with contextlib.suppress(Exception):
                conn.close()


def create_deploy_server(
    paths: SimboxPaths,
    config: DeployConfig,
) -> tuple[SimboxDeployServer, str | None, bool]:
    """Construct a configured ``SimboxDeployServer`` without blocking."""
    ensure_runtime_dirs(paths)
    effective_token, generated = resolve_or_create_deploy_token(paths, config)
    manager = OnboardingManager(paths, config)
    server = SimboxDeployServer(
        (config.host, config.port),
        paths=paths,
        config=config,
        manager=manager,
        auth_token=effective_token,
    )
    return server, effective_token, generated


def run_deploy_server(paths: SimboxPaths, config: DeployConfig) -> int:
    """Start the clean-room ``simbox serve`` gateway and block until SIGINT/SIGTERM."""
    server, effective_token, generated = create_deploy_server(paths, config)
    caps = server.manager.capabilities
    bind_host, bind_port = server.server_address[:2]

    logger.warning(
        "simbox serve listening on http://%s:%s (platform=%s, mode=%s, auth=%s)",
        bind_host,
        bind_port,
        caps.platform_hint,
        caps.mode,
        "enabled" if effective_token is not None else "disabled",
    )
    if generated and effective_token is not None:
        logger.warning(
            "Generated persistent SIMBOX_AUTH_TOKEN at %s: %s",
            paths.home / "deploy-token",
            effective_token,
        )

    if config.auto_bootstrap:
        server.manager.start_auto_bootstrap()

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    try:
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, _on_signal)
            signal.signal(signal.SIGTERM, _on_signal)
        server.serve_forever(poll_interval=0.5)
    finally:
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)
        server.server_close()
    return 0

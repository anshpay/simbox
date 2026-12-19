"""Hardened stdlib HTTP gateway, auth sessions, streaming upload, and loopback simulator proxy."""

from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import hmac
import http.client
import http.cookies
import http.server
import ipaddress
import json
import logging
import os
import re
import secrets
import selectors
import shutil
import signal
import socket
import stat
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from simbox import get_version
from simbox.core.fs import fsync_dir
from simbox.core.handoff import HANDOFF_ROLES
from simbox.core.validate import has_control_chars, strict_json_loads
from simbox.deploy.mesh import MeshBroker
from simbox.deploy.models import (
    DeployConfig,
    is_ipv6_host,
    is_loopback_authority,
    is_loopback_host,
    normalize_trusted_proxy_network,
    validate_auth_token,
    validate_xcode_upload_filename,
)
from simbox.deploy.onboarding import (
    OnboardingManager,
    cleanup_abandoned_staging_dirs,
    create_locked_stage_dir,
    ensure_runtime_dirs,
    release_stage_lock,
)
from simbox.deploy.private_handoff import PrivateHandoff, exchange, failure, serve_private_handoff
from simbox.deploy.relay import MAX_FRAME, Relay, ValidatedFrame, targetable
from simbox.deploy.ui import CONSOLE_HTML, HANDOFF_PANEL
from simbox.errors import DiskSpaceError, FabricError, HostCheckError, SimboxError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.cas_transfer import (
    MAX_CAS_WIRE_BYTES,
    ArtifactUnavailable,
    pack_artifact_archive,
    unpack_and_import_artifact_archive,
    validate_cas_artifact_id,
)
from simbox.fabric.handoff import validate_request
from simbox.fabric.mesh_protocol import (
    DEFAULT_JOIN_CODE_TTL_SECONDS,
    MAX_MESH_BODY_BYTES,
    MAX_MESH_REQUEST_BYTES,
    MeshOperationError,
    validate_lease_generation,
    validate_op_id,
    validate_session_id,
)
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.deploy")

_SESSION_COOKIE_NAME = "simbox_session"
_SESSION_TTL_SECONDS = 12 * 3600
_MAX_SESSIONS = 256
_MAX_LOGIN_FAILURES = 10
_LOGIN_WINDOW_SECONDS = 60.0
_MAX_RATE_LIMIT_CLIENTS = 1024
_MAX_CONCURRENT_REQUESTS = 128
_MAX_CONCURRENT_WEBSOCKETS = 24
_HANDLER_SOCKET_TIMEOUT = 30.0
_MAX_JSON_BODY_BYTES = 64 * 1024  # 64 KiB
_MAX_PROXY_REQ_BYTES = 16 * 1024 * 1024  # 16 MiB
_UPLOAD_CHUNK_BYTES = 1024 * 1024  # 1 MiB
_CAS_STREAM_CHUNK_BYTES = 64 * 1024  # 64 KiB
_CAS_TRANSFER_DEADLINE_SECONDS = 600.0
_UPLOAD_HEADROOM_BYTES = 1024 * 1024 * 1024  # 1 GiB
_UPLOAD_DEADLINE_SECONDS = 1800.0
_MAX_TOKEN_FILE_BYTES = 4096
_PROXY_TIMEOUT_SECONDS = 30.0
_PROXY_STREAM_CHUNK_BYTES = 16 * 1024
_WS_MAX_HANDSHAKE_BYTES = 16 * 1024
_WS_MAX_BUFFER_BYTES = 256 * 1024
_WS_WRITE_STALL_SECONDS = 30.0
_WS_IDLE_TIMEOUT_SECONDS = 300.0
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_WS_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{22}==\Z")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_QUOTED_TOKEN_RE = re.compile(r"'[^']*'")
_WS_FORBIDDEN_RESP_HEADERS = frozenset({"content-length", "transfer-encoding"})
_WS_ALLOWLIST_RESP_HEADERS = frozenset(
    {
        "upgrade",
        "connection",
        "sec-websocket-accept",
        "sec-websocket-protocol",
        "sec-websocket-extensions",
    }
)
_UPSTREAM_ROOT_EXACT = frozenset(
    {
        "/api/me",
        "/api/limits",
        "/api/links",
        "/api/phones",
        "/api/qr.svg",
        "/api/tunnel",
        "/api/urls",
    }
)
_UPSTREAM_ROOT_PREFIXES = (
    "/ws/",
    "/devicemodel/",
    "/api/hub/",
    "/api/phones/",
    "/api/links/",
    "/api/mcp/",
    "/api/queue/",
    "/api/web/",
)
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_STRIP_UPSTREAM_REQ_HEADERS = _HOP_BY_HOP_HEADERS | frozenset(
    {
        "host",
        "origin",
        "authorization",
        "cookie",
        "content-length",
        "expect",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-real-ip",
        "x-client-ip",
        "cf-connecting-ip",
        "true-client-ip",
        "fly-client-ip",
        "x-simbox-request",
    }
)
_STRIP_UPSTREAM_RESP_HEADERS = _HOP_BY_HOP_HEADERS | frozenset(
    {
        "set-cookie",
        "server",
        "date",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-expose-headers",
        "access-control-max-age",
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
        self.relay = (
            Relay(paths.home, offline_seconds=config.worker_offline_seconds)
            if self.auth.enabled
            else None
        )
        self.browser_handoff: tuple[PrivateHandoff, str] | None = None
        self.mesh: MeshBroker | None = None
        self.mesh_init_error: str | None = None
        if self.auth.enabled:
            try:
                self.mesh = MeshBroker(paths.home)
            except (FabricError, OSError, RecursionError) as exc:
                self.mesh_init_error = str(exc)
                logger.error("Mesh broker unavailable at startup (gateway remains online): %s", exc)
        self.trusted_proxy_networks = tuple(
            normalize_trusted_proxy_network(cidr) for cidr in config.trusted_proxies
        )
        self._conn_semaphore = threading.BoundedSemaphore(_MAX_CONCURRENT_REQUESTS)
        self._ws_semaphore = threading.BoundedSemaphore(_MAX_CONCURRENT_WEBSOCKETS)
        self._shutdown_r_fd, self._shutdown_w_fd = os.pipe()
        os.set_blocking(self._shutdown_r_fd, False)
        os.set_blocking(self._shutdown_w_fd, False)
        self._shutdown_lock = threading.Lock()
        self._shutdown_signaled = False
        self._active_uploads: dict[threading.Thread, socket.socket] = {}
        if is_ipv6_host(server_address[0]):
            self.address_family = socket.AF_INET6
        try:
            super().__init__(server_address, _DeployRequestHandler)
        except BaseException:
            self._close_shutdown_pipe()
            raise

    def enable_browser_handoff(self, endpoint: Path, request: dict[str, Any]) -> None:
        """Bind once before serving. The CLI shares this server-owned private socket."""
        if not self.auth.enabled or self.mesh is None or self.browser_handoff is not None:
            raise HostCheckError("Browser handoff requires an unbound authenticated broker")
        approved = validate_request(request)
        self.mesh.inspect_handoff(approved)
        private = serve_private_handoff(endpoint, self.mesh, approved)
        self.browser_handoff = (private, approved["op_id"])

    def open_shutdown_watch_fd(self) -> int:
        """Return a private dup'd read FD woken on shutdown, or -1 if shutting down."""
        with self._shutdown_lock:
            if self._shutdown_signaled or self._shutdown_r_fd < 0:
                return -1
            try:
                dup_fd = os.dup(self._shutdown_r_fd)
            except OSError:
                return -1
            with contextlib.suppress(OSError):
                os.set_inheritable(dup_fd, False)
                os.set_blocking(dup_fd, False)
            return dup_fd

    def register_active_upload(self, sock: socket.socket) -> bool:
        """Track an active upload handler thread/socket so shutdown aborts and joins it."""
        cur = threading.current_thread()
        with self._shutdown_lock:
            if self._shutdown_signaled:
                return False
            self._active_uploads[cur] = sock
            return True

    def unregister_active_upload(self) -> None:
        cur = threading.current_thread()
        with self._shutdown_lock:
            self._active_uploads.pop(cur, None)

    def signal_tunnels_shutdown(self) -> None:
        """Wake any active WebSocket tunnel selectors and unblock active upload sockets."""
        self.manager.request_shutdown()
        with self._shutdown_lock:
            if not self._shutdown_signaled:
                self._shutdown_signaled = True
                if self._shutdown_w_fd >= 0:
                    with contextlib.suppress(OSError):
                        os.write(self._shutdown_w_fd, b"x")
            if self.relay:
                self.relay.close()
            if self.mesh:
                self.mesh.close()
            # Call shutdown(SHUT_RDWR) under lock so the owner thread cannot concurrently
            # unregister & close the FD; FD closing stays strictly owned by the handler thread.
            for sock in list(self._active_uploads.values()):
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)

    def wait_for_active_uploads(self, *, timeout: float = 5.0) -> None:
        """Wait up to ``timeout`` seconds for active upload handlers to clean up staging dirs."""
        self.signal_tunnels_shutdown()
        deadline = time.monotonic() + max(0.0, timeout)
        with self._shutdown_lock:
            threads = [t for t in self._active_uploads if t is not threading.current_thread()]
        for thread in threads:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            thread.join(timeout=rem)

    def _close_shutdown_pipe(self) -> None:
        with self._shutdown_lock:
            if self._shutdown_w_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(self._shutdown_w_fd)
                self._shutdown_w_fd = -1
            if self._shutdown_r_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(self._shutdown_r_fd)
                self._shutdown_r_fd = -1

    def shutdown(self) -> None:
        self.signal_tunnels_shutdown()
        super().shutdown()

    def server_close(self) -> None:
        self.signal_tunnels_shutdown()
        try:
            super().server_close()
        finally:
            self._close_shutdown_pipe()
            if self.browser_handoff is not None:
                self.browser_handoff[0].close()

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


def _classify_fabric_error_status(message: str) -> int:
    """Map a ``FabricError`` message to an appropriate HTTP status code."""
    lower = _QUOTED_TOKEN_RE.sub("", message).lower()
    if "busy" in lower or "already enrolled" in lower:
        return 409
    if "not enrolled" in lower or "unknown" in lower:
        return 404
    if "offline" in lower or "restarting" in lower or "disconnected" in lower or "closed" in lower:
        return 503
    if "timed out" in lower:
        return 504
    return 400


_MAX_IF_NONE_MATCH_BYTES = 16 * 1024


def _extract_opaque_etag(etag: str) -> str | None:
    """Validate and extract the quoted opaque-tag portion of an RFC 9110 entity-tag."""
    if not isinstance(etag, str):
        return None
    cleaned = etag.strip(" \t")
    if cleaned.startswith("W/"):
        cleaned = cleaned[2:]
    if len(cleaned) < 2 or cleaned[0] != '"' or cleaned[-1] != '"':
        return None
    inner = cleaned[1:-1]
    if '"' in inner or has_control_chars(inner):
        return None
    return cleaned


def if_none_match_matches(header_value: str | None, etag: str) -> bool:
    """Evaluate RFC 9110 §13.1.2 ``If-None-Match`` using weak entity-tag comparison.

    Supports ``*``, strong tags (``"<hex>"``), weak tags (``W/"<hex>"``), and
    comma-separated lists including quoted tags containing commas. Fails closed
    (returns ``False``) on invalid entity-tags or malformed header syntax.
    """
    target_opaque = _extract_opaque_etag(etag)
    if target_opaque is None or header_value is None or not isinstance(header_value, str):
        return False
    if len(header_value) > _MAX_IF_NONE_MATCH_BYTES:
        return False
    stripped = header_value.strip(" \t")
    if not stripped:
        return False
    if stripped == "*":
        return True

    matched = False
    idx = 0
    length = len(stripped)
    while idx < length:
        while idx < length and stripped[idx] in " \t,":
            idx += 1
        if idx >= length:
            break
        if stripped.startswith("W/", idx):
            idx += 2
        if idx >= length or stripped[idx] != '"':
            return False
        end = stripped.find('"', idx + 1)
        if end == -1:
            return False
        opaque = stripped[idx : end + 1]
        if has_control_chars(opaque):
            return False
        if opaque == target_opaque:
            matched = True
        idx = end + 1
        while idx < length and stripped[idx] in " \t":
            idx += 1
        if idx < length:
            if stripped[idx] != ",":
                return False
            idx += 1
    return matched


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


def _is_printable_ascii(text: str, *, allow_space: bool = False) -> bool:
    low = 0x20 if allow_space else 0x21
    return all(low <= ord(ch) <= 0x7E for ch in text)


def _has_unsafe_path_traversal(path: str) -> bool:
    """Return True if path contains backslashes, encoded slashes, or dot-segments."""
    if not path.startswith("/") or "\\" in path:
        return True
    lower = path.lower()
    if "%2f" in lower or "%5c" in lower:
        return True
    raw_segments = path.split("/")
    if any(seg in {".", ".."} for seg in raw_segments):
        return True
    decoded = urllib.parse.unquote(path)
    if "\\" in decoded or has_control_chars(decoded):
        return True
    return any(seg in {".", ".."} for seg in decoded.split("/"))


def _is_upstream_root_path(path: str) -> bool:
    """Return True for safe, traversal-free root ``x86sim serve`` API/WebSocket/3D paths."""
    if not _is_printable_ascii(path) or _has_unsafe_path_traversal(path):
        return False
    return path in _UPSTREAM_ROOT_EXACT or path.startswith(_UPSTREAM_ROOT_PREFIXES)


def _rewrite_upstream_csp(csp: str) -> str:
    """Structurally normalize any ``frame-ancestors`` CSP directive to ``'self'``."""
    rewritten_policies: list[str] = []
    for policy in csp.split(","):
        rewritten_directives: list[str] = []
        for raw_dir in policy.split(";"):
            stripped = raw_dir.strip()
            if not stripped:
                continue
            directive_name = stripped.split(None, 1)[0].lower()
            if directive_name == "frame-ancestors":
                rewritten_directives.append("frame-ancestors 'self'")
            else:
                rewritten_directives.append(stripped)
        if rewritten_directives:
            rewritten_policies.append("; ".join(rewritten_directives))
    return ", ".join(rewritten_policies)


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
        # Match both origin-form and absolute-form targets, including rejected
        # requests logged before the HTTP parser has populated self.path.
        if "/api/mesh/handoff" in getattr(self, "requestline", ""):
            logger.info("%s - handoff request", self.address_string())
            return
        logger.info("%s - " + format, self.address_string(), *args)

    def _is_trusted_proxy_ip(self, raw_ip: str) -> bool:
        if not self.server.trusted_proxy_networks:
            return False
        try:
            addr = ipaddress.ip_address(raw_ip.strip().strip("[]"))
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return any(addr in net for net in self.server.trusted_proxy_networks)

    def _client_key(self) -> str:
        peer = str(self.client_address[0]) if self.client_address else "unknown"
        if not self._is_trusted_proxy_ip(peer):
            return peer
        # Trusted reverse proxy: walk X-Forwarded-For right-to-left and pick the first non-proxy IP.
        xff_values = _get_all_headers(self.headers, "X-Forwarded-For")
        hops: list[str] = []
        for raw in xff_values:
            for part in raw.split(","):
                cleaned = part.strip().strip("[]")
                if cleaned:
                    hops.append(cleaned)
        for hop in reversed(hops):
            try:
                parsed_ip = ipaddress.ip_address(hop)
            except ValueError:
                # Fail closed on malformed right-hand hops so spoofed left-hand IPs aren't trusted.
                break
            normalized = str(
                parsed_ip.ipv4_mapped
                if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped
                else parsed_ip
            )
            if not self._is_trusted_proxy_ip(normalized):
                return normalized
        return peer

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

        if not self.server.auth.enabled and is_loopback_host(str(self.server.server_address[0])):
            hosts = _get_all_headers(self.headers, "Host")
            if len(hosts) != 1 or not is_loopback_authority(hosts[0]):
                self._body_consumed = False
                self._send_json(403, {"ok": False, "error": "Loopback Host header required"})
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

    def _is_same_origin_request(self, *, allow_sec_fetch_none: bool = False) -> bool:
        """Verify same-origin defense-in-depth for browser mutations and WebSocket upgrades."""
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        allowed_sfs = {"same-origin", "none"} if allow_sec_fetch_none else {"same-origin"}
        if sfs and sfs not in allowed_sfs:
            return False

        origin = (self.headers.get("Origin") or "").strip()
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if origin:
            if not host_hdr:
                return False
            try:
                parsed = urllib.parse.urlsplit(origin)
                scheme = parsed.scheme.lower()
                if scheme not in {"http", "https"}:
                    return False
                if parsed.username is not None or parsed.password is not None:
                    return False
                if parsed.path or parsed.query or parsed.fragment:
                    return False
                if self._is_https_request() and scheme != "https":
                    return False
                default_port = 443 if scheme == "https" else 80
                origin_host = (parsed.hostname or "").lower()
                origin_port = parsed.port if parsed.port is not None else default_port
                parsed_host = urllib.parse.urlsplit(f"{scheme}://{host_hdr}")
                if parsed_host.username is not None or parsed_host.password is not None:
                    return False
                if parsed_host.path or parsed_host.query or parsed_host.fragment:
                    return False
                req_host = (parsed_host.hostname or "").lower()
                req_port = parsed_host.port if parsed_host.port is not None else default_port
                if origin_port <= 0 or req_port <= 0:
                    return False
            except ValueError:
                return False
            return bool(origin_host and origin_host == req_host and origin_port == req_port)

        if self.headers.get("X-Simbox-Request") == "1":
            return True
        return sfs in allowed_sfs

    def _check_auth(
        self,
        *,
        require_csrf_header: bool = False,
        require_same_origin: bool = False,
    ) -> bool:
        """Verify Bearer token (rate-limited) or HttpOnly session cookie (+ CSRF/CSWSH checks)."""
        if not self.server.auth.enabled:
            if (
                (require_same_origin or require_csrf_header)
                and (
                    self.headers.get("Origin") is not None
                    or self.headers.get("Sec-Fetch-Site") is not None
                )
                and not self._is_same_origin_request(allow_sec_fetch_none=True)
            ):
                self._send_json(
                    403,
                    {"ok": False, "error": "Cross-origin request rejected"},
                )
                return False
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
                        "error": "Missing X-Simbox-Request header on authenticated request",
                    },
                )
                return False
            if require_same_origin and not self._is_same_origin_request():
                self._send_json(
                    403,
                    {
                        "ok": False,
                        "error": "Cross-origin request rejected",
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

    def _read_json_body(self, limit: int = _MAX_JSON_BODY_BYTES) -> dict[str, Any]:
        raw = self._read_exact_body(max_bytes=limit, required=False)
        if not raw:
            return {}
        try:
            decoded = raw.decode("utf-8")
            parsed = strict_json_loads(decoded)
        except (ValueError, RecursionError) as exc:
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
            panel = HANDOFF_PANEL if self.server.browser_handoff else ""
            self._send_html(200, CONSOLE_HTML.replace("<!-- handoff -->", panel))
            return

        if path == "/api/worker/status":
            if self._check_auth():
                relay = self.server.relay
                self._send_json(200, {"enabled": bool(relay), **(relay.status() if relay else {})})
            return

        if path == "/api/worker/frame":
            self._handle_worker_frame(parsed.query)
            return

        if path == "/api/mesh/nodes":
            if not self._check_auth():
                return
            mesh = self.server.mesh
            if mesh is None:
                if self.server.mesh_init_error is not None:
                    self._send_json(
                        503,
                        {
                            "ok": False,
                            "enabled": False,
                            "code": "mesh_unavailable",
                            "error": f"Mesh broker unavailable: {self.server.mesh_init_error}",
                        },
                    )
                else:
                    self._send_json(200, {"ok": True, "enabled": False, "nodes": []})
            else:
                self._send_json(200, {"ok": True, "enabled": True, "nodes": mesh.list_nodes()})
            return

        if path.startswith("/api/mesh/artifacts/"):
            self._handle_operator_cas_get(path)
            return

        if path.startswith("/mesh/artifacts/"):
            self._handle_worker_cas_get(path)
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
            if self._is_websocket_upgrade():
                if not self._check_auth(require_same_origin=True):
                    return
                self._proxy_websocket(parsed, strip_sim_prefix=True)
                return
            if not self._check_auth():
                return
            self._proxy_to_upstream(parsed, strip_sim_prefix=True)
            return

        if _is_upstream_root_path(path):
            if self._is_websocket_upgrade():
                if not self._check_auth(require_same_origin=True):
                    return
                self._proxy_websocket(parsed, strip_sim_prefix=False)
                return
            if not self._check_auth():
                return
            self._proxy_to_upstream(parsed, strip_sim_prefix=False)
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def _handle_upstream_mutation(self) -> None:
        if not self._validate_request_framing():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path == "/sim" or path.startswith("/sim/"):
            if not self._check_auth(require_same_origin=True):
                return
            self._proxy_to_upstream(parsed, strip_sim_prefix=True)
            return
        if _is_upstream_root_path(path):
            if not self._check_auth(require_same_origin=True):
                return
            self._proxy_to_upstream(parsed, strip_sim_prefix=False)
            return
        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_PUT(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path.startswith("/api/mesh/artifacts/"):
            if not self._validate_request_framing():
                return
            self._handle_operator_cas_put(path)
            return
        if path.startswith("/mesh/artifacts/"):
            if not self._validate_request_framing():
                return
            self._handle_worker_cas_put(path)
            return
        self._handle_upstream_mutation()

    def do_DELETE(self) -> None:
        self._handle_upstream_mutation()

    def do_PATCH(self) -> None:
        self._handle_upstream_mutation()

    def do_POST(self) -> None:
        if not self._validate_request_framing():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path in {"/worker/pair", "/worker/poll"}:
            self._worker_exchange(path)
            return

        if path in {"/mesh/pair", "/mesh/poll"}:
            self._mesh_worker_exchange(path)
            return

        if path == "/api/mesh/handoff":
            self._browser_handoff()
            return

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
            self._proxy_to_upstream(parsed, strip_sim_prefix=True)
            return

        if _is_upstream_root_path(path):
            if not self._check_auth(require_same_origin=True):
                return
            self._proxy_to_upstream(parsed, strip_sim_prefix=False)
            return

        if not self._check_auth(require_csrf_header=True, require_same_origin=True):
            return

        try:
            if path in {"/api/worker/code", "/api/worker/revoke", "/api/worker/action"}:
                relay = self.server.relay
                if relay is None:
                    raise HostCheckError("Enable console authentication to use workers")
                data = self._read_json_body()
                if path == "/api/worker/code":
                    self._send_json(200, {"code": relay.issue()})
                elif path == "/api/worker/revoke":
                    relay.revoke()
                    self._send_json(200, {"ok": True})
                else:
                    self._send_json(200, relay.submit(data))
                return
            if path in {"/api/mesh/join-code", "/api/mesh/revoke", "/api/mesh/jobs"}:
                mesh = self.server.mesh
                if mesh is None:
                    if self.server.mesh_init_error is not None:
                        raise MeshOperationError(
                            f"Mesh broker unavailable: {self.server.mesh_init_error}",
                            code="mesh_unavailable",
                            http_status=503,
                            hint="Repair or inspect SIMBOX_HOME/mesh before using mesh endpoints.",
                        )
                    raise HostCheckError("Enable console authentication to use the multi-node mesh")
                if path == "/api/mesh/jobs":
                    declared_len = getattr(self, "_declared_body_len", 0)
                    if declared_len > MAX_MESH_REQUEST_BYTES:
                        raise MeshOperationError(
                            f"Mesh job request ({declared_len} bytes) exceeds "
                            f"{MAX_MESH_REQUEST_BYTES} byte limit",
                            code="payload_too_large",
                            http_status=413,
                            hint="Reduce launch argument or parameter sizes before dispatching.",
                        )
                    data = self._read_json_body(MAX_MESH_REQUEST_BYTES)
                else:
                    data = self._read_json_body(_MAX_JSON_BODY_BYTES)
                if path == "/api/mesh/join-code":
                    raw_node_id = data.get("node_id")
                    if raw_node_id is not None and not isinstance(raw_node_id, str):
                        raise FabricError("'node_id' must be a string or null")
                    raw_labels = data.get("labels", ())
                    if not isinstance(raw_labels, (list, tuple)):
                        raise FabricError("'labels' must be a list of strings")
                    raw_ttl = data.get("ttl_seconds", DEFAULT_JOIN_CODE_TTL_SECONDS)
                    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int):
                        raise FabricError("'ttl_seconds' must be an integer")
                    issued = mesh.issue_join_code(
                        node_id=raw_node_id,
                        labels=raw_labels,
                        ttl_seconds=raw_ttl,
                    )
                    self._send_json(200, {"ok": True, **issued})
                elif path == "/api/mesh/revoke":
                    raw_node_id = data.get("node_id")
                    if not isinstance(raw_node_id, str) or not raw_node_id:
                        raise FabricError("Missing required 'node_id' string")
                    revoked = mesh.revoke_node(raw_node_id)
                    self._send_json(
                        200,
                        {"ok": True, "node_id": raw_node_id, "revoked": revoked},
                    )
                else:
                    result = mesh.submit_job(data)
                    self._send_json(200, result)
                return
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
            with contextlib.suppress(OSError):
                self._send_json(507, {"ok": False, "error": exc.message, "hint": exc.hint})
        except FabricError as exc:
            self._send_fabric_error_response(exc)
        except SimboxError as exc:
            if self.server._shutdown_signaled or self.server.manager.stop_event.is_set():
                self.close_connection = True
                return
            status = 409 if "already running" in exc.message.lower() else 400
            with contextlib.suppress(OSError):
                self._send_json(status, {"ok": False, "error": exc.message, "hint": exc.hint})
        except OSError as exc:
            if self.server._shutdown_signaled or self.server.manager.stop_event.is_set():
                self.close_connection = True
                return
            status = 507 if exc.errno == errno.ENOSPC else 500
            with contextlib.suppress(OSError):
                self._send_json(status, {"ok": False, "error": f"Filesystem or I/O error: {exc}"})

    def _browser_handoff(self) -> None:
        binding = self.server.browser_handoff
        if binding is None or not self.server.auth.enabled or self.path != "/api/mesh/handoff":
            self._send_json(404, failure("unavailable"))
            return
        if not self._check_auth(require_csrf_header=True, require_same_origin=True):
            return
        # Bearer auth normally bypasses the console's cookie CSRF checks.
        if (
            self.headers.get_all("X-Simbox-Request") != ["1"]
            or len(self.headers.get_all("Origin", [])) != 1
            or len(self.headers.get_all("Host", [])) != 1
            or not self.headers.get("Origin", "").startswith(
                "https://" if self._is_https_request() else "http://"
            )
            or not self._is_same_origin_request()
            or self.headers.get_content_type() != "application/json"
        ):
            self._send_json(403, failure("permission_denied"))
            return
        private, op_id = binding
        try:
            data = self._read_json_body(limit=1024)
        except SimboxError:
            self._send_json(400, failure("invalid_request"))
            return
        action = data.get("action")
        fields = {"action", "op_id", "credential"}
        if action == "events":
            fields.add("after")
        if (
            data.keys() != fields
            or not isinstance(action, str)
            or action not in HANDOFF_ROLES
            or data["op_id"] != op_id
            or not isinstance(data["credential"], str)
        ):
            self._send_json(400, failure("invalid_request"))
            return
        reply = exchange(private.endpoint, action, op_id, data["credential"], data.get("after", 0))
        self._send_json(200 if reply["ok"] else 403, reply)

    def _send_fabric_error_response(self, exc: FabricError) -> None:
        if self.server._shutdown_signaled or self.server.manager.stop_event.is_set():
            self.close_connection = True
            err_payload: dict[str, Any] = {
                "ok": False,
                "error": exc.message or "Server is restarting",
                "hint": exc.hint,
                "type": type(exc).__name__,
            }
            if isinstance(exc, MeshOperationError):
                err_payload["code"] = exc.code
                if exc.op_id is not None:
                    err_payload["op_id"] = exc.op_id
                if exc.outcome is not None:
                    err_payload["outcome"] = exc.outcome
            with contextlib.suppress(OSError):
                self._send_json(503, err_payload)
            return

        if isinstance(exc, MeshOperationError):
            status = exc.http_status
            payload_out: dict[str, Any] = {
                "ok": False,
                "error": exc.message,
                "code": exc.code,
                "hint": exc.hint,
                "type": type(exc).__name__,
            }
            if exc.op_id is not None:
                payload_out["op_id"] = exc.op_id
            if exc.outcome is not None:
                payload_out["outcome"] = exc.outcome
        else:
            status = _classify_fabric_error_status(exc.message)
            payload_out = {
                "ok": False,
                "error": exc.message,
                "hint": exc.hint,
                "type": type(exc).__name__,
            }
        with contextlib.suppress(OSError):
            self._send_json(status, payload_out)

    def _handle_worker_frame(self, query: str) -> None:
        """Serve authenticated conditional GET/HEAD PNG worker frames with strong ETag."""
        if not self._check_auth():
            return
        relay = self.server.relay
        if relay is None:
            self._send_json(
                400,
                {"ok": False, "error": "Enable console authentication to use workers"},
            )
            return
        if not query or has_control_chars(query):
            self._send_json(
                400, {"ok": False, "error": "Missing or invalid 'name' query parameter"}
            )
            return
        params = urllib.parse.parse_qs(query, keep_blank_values=True, strict_parsing=False)
        names = params.get("name")
        if not names or len(names) != 1:
            self._send_json(400, {"ok": False, "error": "Expected a single 'name' query parameter"})
            return
        raw_name = names[0]
        if not raw_name or has_control_chars(raw_name) or not targetable(raw_name):
            self._send_json(400, {"ok": False, "error": "Invalid worker device name"})
            return

        try:
            result = relay.submit({"op": "frame", "name": raw_name})
        except SimboxError as exc:
            if self.server._shutdown_signaled or self.server.manager.stop_event.is_set():
                self.close_connection = True
                with contextlib.suppress(OSError):
                    self._send_json(503, {"ok": False, "error": "Restarting"})
                return
            lower = exc.message.lower()
            if "offline" in lower or "disconnected" in lower:
                status = 503
            elif "timed out" in lower:
                status = 504
            elif "busy" in lower:
                status = 409
            else:
                status = 400
            self._send_json(status, {"ok": False, "error": exc.message, "hint": exc.hint})
            return
        except OSError as exc:
            if self.server._shutdown_signaled or self.server.manager.stop_event.is_set():
                self.close_connection = True
                return
            self._send_json(500, {"ok": False, "error": f"Worker frame transport error: {exc}"})
            return

        if not isinstance(result, dict) or result.get("ok") is not True:
            err_msg = (
                result.get("error")
                if isinstance(result, dict) and isinstance(result.get("error"), str)
                else "Worker frame capture failed"
            )
            self._send_json(502, {"ok": False, "error": err_msg})
            return

        try:
            frame = (
                result if isinstance(result, ValidatedFrame) else ValidatedFrame(result.get("png"))
            )
        except ValueError:
            self._send_json(502, {"ok": False, "error": "Worker returned invalid PNG frame"})
            return
        png_bytes = frame.raw

        etag = f'"{hashlib.sha256(png_bytes).hexdigest()}"'
        inm_headers = _get_all_headers(self.headers, "If-None-Match")
        not_modified = any(if_none_match_matches(raw_inm, etag) for raw_inm in inm_headers)

        must_close = self._must_close_connection()
        if must_close:
            self.close_connection = True

        if not_modified:
            self.send_response(304)
            self._send_security_headers()
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "private, no-cache")
            self.send_header("Vary", "Authorization, Cookie")
            if must_close:
                self.send_header("Connection", "close")
            self.end_headers()
            return

        self.send_response(200)
        self._send_security_headers()
        self.send_header("Content-Type", "image/png")
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "private, no-cache")
        self.send_header("Vary", "Authorization, Cookie")
        self.send_header("Content-Length", str(len(png_bytes)))
        if must_close:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(png_bytes)

    def _worker_exchange(self, path: str) -> None:
        relay = self.server.relay
        auth = self.headers.get("Authorization", "")
        key = auth.removeprefix("Worker ")
        response: dict[str, Any] | None = None
        try:
            if relay and auth.startswith("Worker ") and key.isascii() and key:
                if path == "/worker/pair":
                    self._read_exact_body(max_bytes=2)
                    with self.server._shutdown_lock:
                        token = None if self.server._shutdown_signaled else relay.pair(key)
                    if token:
                        response = {"key": token}
                elif relay.authorized(key):
                    data = self._read_json_body(MAX_FRAME * 4 // 3 + _MAX_JSON_BODY_BYTES)
                    response = relay.poll(key, data)
            if response is None and self.server._shutdown_signaled:
                self._send_json(503, {"error": "Restarting"})
            elif response is None:
                self.close_connection = True
                self._send_json(401, {"error": "Invalid or expired worker credential"})
            else:
                self._send_json(200, response)
        except (SimboxError, ValueError, RecursionError):
            self._send_json(400, {"error": "Invalid worker message"})
        except ConnectionError:
            self.close_connection = True
        except OSError:
            self._send_json(500, {"error": "Worker registration or transport failed"})

    def _mesh_worker_exchange(self, path: str) -> None:
        mesh = self.server.mesh
        auth = self.headers.get("Authorization", "")
        has_mesh_scheme = auth.startswith("Mesh ")
        token = auth.removeprefix("Mesh ") if has_mesh_scheme else ""
        valid_token = has_mesh_scheme and bool(token) and token.isascii()

        if mesh is None:
            if self.server._shutdown_signaled:
                self._send_json(503, {"ok": False, "error": "Restarting"})
            elif self.server.mesh_init_error is not None:
                self._send_json(
                    503,
                    {
                        "ok": False,
                        "code": "mesh_unavailable",
                        "error": "Mesh broker unavailable",
                    },
                )
            else:
                self.close_connection = True
                self._send_json(401, {"ok": False, "error": "Mesh broker is not enabled"})
            return

        try:
            if path == "/mesh/pair":
                if not valid_token:
                    if self.server._shutdown_signaled:
                        self._send_json(503, {"ok": False, "error": "Restarting"})
                    else:
                        self.close_connection = True
                        self._send_json(
                            401, {"ok": False, "error": "Invalid or expired mesh join code"}
                        )
                    return
                declared = getattr(self, "_declared_body_len", 0)
                if declared > _MAX_JSON_BODY_BYTES:
                    self.close_connection = True
                    self._send_json(
                        413,
                        {
                            "ok": False,
                            "error": (
                                f"Mesh pair payload ({declared} bytes) exceeds "
                                f"{_MAX_JSON_BODY_BYTES} byte limit"
                            ),
                        },
                    )
                    return
                data = self._read_json_body(_MAX_JSON_BODY_BYTES)
                with self.server._shutdown_lock:
                    shutting_down = self.server._shutdown_signaled
                if shutting_down:
                    self._send_json(503, {"ok": False, "error": "Restarting"})
                    return
                paired = mesh.pair(token, data)
                if paired is None:
                    if self.server._shutdown_signaled:
                        self._send_json(503, {"ok": False, "error": "Restarting"})
                    else:
                        self.close_connection = True
                        self._send_json(
                            401, {"ok": False, "error": "Invalid or expired mesh join code"}
                        )
                    return
                self._send_json(200, {"ok": True, **paired})
                return

            if not valid_token or mesh.authenticate_worker(token) is None:
                if self.server._shutdown_signaled:
                    self._send_json(503, {"ok": False, "error": "Restarting"})
                else:
                    self.close_connection = True
                    self._send_json(
                        401, {"ok": False, "error": "Invalid or revoked mesh credential"}
                    )
                return

            declared = getattr(self, "_declared_body_len", 0)
            if declared > MAX_MESH_BODY_BYTES:
                self.close_connection = True
                self._send_json(
                    413,
                    {
                        "ok": False,
                        "error": (
                            f"Mesh poll payload ({declared} bytes) exceeds "
                            f"{MAX_MESH_BODY_BYTES} byte limit"
                        ),
                    },
                )
                return

            data = self._read_json_body(MAX_MESH_BODY_BYTES)
            response = mesh.poll(token, data)
            if response is None:
                if self.server._shutdown_signaled:
                    self._send_json(503, {"ok": False, "error": "Restarting"})
                else:
                    self.close_connection = True
                    self._send_json(
                        401, {"ok": False, "error": "Invalid or revoked mesh credential"}
                    )
                return
            self._send_json(200, response)
        except MeshOperationError as exc:
            worker_err: dict[str, Any] = {
                "ok": False,
                "error": exc.message,
                "code": exc.code,
                "hint": exc.hint,
                "type": type(exc).__name__,
            }
            if exc.op_id is not None:
                worker_err["op_id"] = exc.op_id
            with contextlib.suppress(OSError):
                self._send_json(exc.http_status, worker_err)
        except (SimboxError, ValueError, RecursionError) as exc:
            msg = exc.message if isinstance(exc, SimboxError) else (str(exc) or type(exc).__name__)
            with contextlib.suppress(OSError):
                self._send_json(400, {"ok": False, "error": msg})
        except ConnectionError:
            self.close_connection = True
        except OSError:
            with contextlib.suppress(OSError):
                self._send_json(
                    500, {"ok": False, "error": "Mesh worker registration or transport failed"}
                )

    def _require_enabled_mesh_for_operator(self) -> MeshBroker | None:
        mesh = self.server.mesh
        if mesh is not None:
            return mesh
        if self.server.mesh_init_error is not None:
            self._send_json(
                503,
                {
                    "ok": False,
                    "code": "mesh_unavailable",
                    "error": f"Mesh broker unavailable: {self.server.mesh_init_error}",
                    "hint": "Repair or inspect SIMBOX_HOME/mesh before using mesh endpoints.",
                },
            )
            return None
        self._send_json(
            400,
            {
                "ok": False,
                "error": "Enable console authentication to use the multi-node mesh",
            },
        )
        return None

    def _extract_worker_cas_headers(self) -> tuple[str, str, int, str] | None:
        auth = self.headers.get("Authorization", "")
        has_mesh_scheme = auth.startswith("Mesh ")
        token = auth.removeprefix("Mesh ") if has_mesh_scheme else ""
        if not has_mesh_scheme or not token or not token.isascii():
            self.close_connection = True
            self._send_json(401, {"ok": False, "error": "Invalid or revoked mesh credential"})
            return None
        raw_session = self.headers.get("X-Simbox-Session-Id", "")
        raw_gen = self.headers.get("X-Simbox-Lease-Generation", "")
        raw_op_id = self.headers.get("X-Simbox-Op-Id", "")
        try:
            session_id = validate_session_id(raw_session)
            if not raw_gen.isascii() or not raw_gen.isdigit() or len(raw_gen) > 20:
                raise FabricError("Invalid X-Simbox-Lease-Generation header")
            lease_gen = validate_lease_generation(int(raw_gen))
            op_id = validate_op_id(raw_op_id)
        except FabricError as exc:
            self._send_json(400, {"ok": False, "error": exc.message, "code": "invalid_cas_headers"})
            return None
        return token, session_id, lease_gen, op_id

    def _stream_cas_download(self, artifact_id: str) -> None:
        store = ArtifactStore(self.server.paths)
        store.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp_path = store.root / f".cas-dl-{secrets.token_hex(8)}.tar.gz"
        try:
            try:
                pack_artifact_archive(store, artifact_id, tmp_path)
            except ArtifactUnavailable:
                self._send_json(
                    404,
                    {
                        "ok": False,
                        "code": "artifact_not_found",
                        "error": f"CAS artifact {artifact_id!r} not found",
                    },
                )
                return
            size = tmp_path.stat().st_size
            must_close = self._must_close_connection()
            if must_close:
                self.close_connection = True
            self.send_response(200)
            self._send_security_headers(is_api=True)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Length", str(size))
            if must_close:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                deadline = time.monotonic() + _CAS_TRANSFER_DEADLINE_SECONDS
                timeout_saved = False
                prev_timeout: float | None = None
                with contextlib.suppress(OSError):
                    prev_timeout = self.connection.gettimeout()
                    timeout_saved = True
                try:
                    with tmp_path.open("rb") as fh:
                        while True:
                            rem_time = deadline - time.monotonic()
                            if rem_time <= 0.0:
                                self.close_connection = True
                                raise ConnectionError("CAS artifact download timed out")
                            chunk = fh.read(_CAS_STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            with contextlib.suppress(OSError):
                                self.connection.settimeout(
                                    min(_HANDLER_SOCKET_TIMEOUT, max(0.05, rem_time))
                                )
                            try:
                                self.wfile.write(chunk)
                            except TimeoutError as exc:
                                self.close_connection = True
                                raise ConnectionError("CAS artifact download timed out") from exc
                finally:
                    if timeout_saved:
                        with contextlib.suppress(OSError):
                            self.connection.settimeout(prev_timeout)
        finally:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)

    def _stream_cas_upload_to_store(self, artifact_id: str) -> dict[str, Any] | None:
        declared = getattr(self, "_declared_body_len", 0)
        if declared <= 0:
            self._send_json(400, {"ok": False, "error": "Missing required CAS archive body"})
            return None
        if declared > MAX_CAS_WIRE_BYTES:
            self.close_connection = True
            self._send_json(
                413,
                {
                    "ok": False,
                    "code": "payload_too_large",
                    "error": (
                        f"CAS archive ({declared} bytes) exceeds "
                        f"{MAX_CAS_WIRE_BYTES} byte wire limit"
                    ),
                },
            )
            return None
        store = ArtifactStore(self.server.paths)
        store.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp_path = store.root / f".cas-ul-{secrets.token_hex(8)}.tar.gz"
        if not self.server.register_active_upload(self.connection):
            self._send_json(503, {"ok": False, "error": "Restarting"})
            return None
        deadline = time.monotonic() + _CAS_TRANSFER_DEADLINE_SECONDS
        remaining = declared
        timeout_saved = False
        prev_timeout: float | None = None
        with contextlib.suppress(OSError):
            prev_timeout = self.connection.gettimeout()
            timeout_saved = True
        try:
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(tmp_path, flags, 0o600)
            try:
                rfile_read = (
                    self.rfile.read1
                    if callable(getattr(self.rfile, "read1", None))
                    else self.rfile.read
                )
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    while remaining > 0:
                        rem_time = deadline - time.monotonic()
                        if rem_time <= 0.0:
                            self._body_consumed = False
                            raise MeshOperationError(
                                "CAS artifact upload timed out",
                                code="upload_timeout",
                                http_status=408,
                            )
                        with contextlib.suppress(OSError):
                            self.connection.settimeout(
                                min(_HANDLER_SOCKET_TIMEOUT, max(0.05, rem_time))
                            )
                        try:
                            chunk = rfile_read(min(_CAS_STREAM_CHUNK_BYTES, remaining))
                        except TimeoutError as exc:
                            self._body_consumed = False
                            raise MeshOperationError(
                                "CAS artifact upload timed out",
                                code="upload_timeout",
                                http_status=408,
                            ) from exc
                        if not chunk:
                            self._body_consumed = False
                            raise FabricError("Truncated CAS artifact upload body")
                        fh.write(chunk)
                        remaining -= len(chunk)
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                if fd != -1:
                    with contextlib.suppress(OSError):
                        os.close(fd)
            self._body_consumed = True
            stored = unpack_and_import_artifact_archive(
                tmp_path, expected_artifact_id=artifact_id, store=store
            )
            return {
                "ok": True,
                "artifact_id": stored.artifact_id,
                "kind": stored.kind,
                "name": stored.name,
                "bundle_id": stored.bundle_id,
                "root_type": stored.root_type,
                "total_bytes": stored.total_bytes,
                "file_count": stored.file_count,
            }
        finally:
            if timeout_saved:
                with contextlib.suppress(OSError):
                    self.connection.settimeout(prev_timeout)
            self.server.unregister_active_upload()
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)

    def _handle_operator_cas_get(self, path: str) -> None:
        if not self._check_auth():
            return
        if self._require_enabled_mesh_for_operator() is None:
            return
        rest = path.removeprefix("/api/mesh/artifacts/")
        is_exists = False
        if rest.endswith("/exists"):
            is_exists = True
            raw_aid = rest.removesuffix("/exists")
        else:
            raw_aid = rest
        if "/" in raw_aid:
            self._send_json(404, {"ok": False, "error": "Not found"})
            return
        try:
            aid = validate_cas_artifact_id(raw_aid)
            if is_exists:
                store = ArtifactStore(self.server.paths)
                exists = store.verify(aid)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "artifact_id": aid,
                        "exists": exists,
                        "manifest": store.get_manifest(aid).to_dict() if exists else None,
                    },
                )
                return
            self._stream_cas_download(aid)
        except DiskSpaceError as exc:
            with contextlib.suppress(OSError):
                self._send_json(507, {"ok": False, "error": exc.message, "hint": exc.hint})
        except FabricError as exc:
            self._send_fabric_error_response(exc)
        except ConnectionError:
            self.close_connection = True
        except OSError as exc:
            status = 507 if exc.errno == errno.ENOSPC else 500
            with contextlib.suppress(OSError):
                self._send_json(status, {"ok": False, "error": f"CAS storage error: {exc}"})

    def _handle_operator_cas_put(self, path: str) -> None:
        if not self._check_auth(require_csrf_header=True, require_same_origin=True):
            return
        if self._require_enabled_mesh_for_operator() is None:
            return
        raw_aid = path.removeprefix("/api/mesh/artifacts/")
        if "/" in raw_aid:
            self._send_json(404, {"ok": False, "error": "Not found"})
            return
        try:
            aid = validate_cas_artifact_id(raw_aid)
            result = self._stream_cas_upload_to_store(aid)
            if result is not None:
                self._send_json(200, result)
        except DiskSpaceError as exc:
            with contextlib.suppress(OSError):
                self._send_json(507, {"ok": False, "error": exc.message, "hint": exc.hint})
        except FabricError as exc:
            self._send_fabric_error_response(exc)
        except ConnectionError:
            self.close_connection = True
        except OSError as exc:
            status = 507 if exc.errno == errno.ENOSPC else 500
            with contextlib.suppress(OSError):
                self._send_json(status, {"ok": False, "error": f"CAS storage error: {exc}"})

    def _handle_worker_cas_get(self, path: str) -> None:
        mesh = self.server.mesh
        if mesh is None:
            if self.server._shutdown_signaled:
                self._send_json(503, {"ok": False, "error": "Restarting"})
            elif self.server.mesh_init_error is not None:
                self._send_json(
                    503,
                    {"ok": False, "code": "mesh_unavailable", "error": "Mesh broker unavailable"},
                )
            else:
                self.close_connection = True
                self._send_json(401, {"ok": False, "error": "Mesh broker is not enabled"})
            return
        raw_aid = path.removeprefix("/mesh/artifacts/")
        if "/" in raw_aid:
            self._send_json(404, {"ok": False, "error": "Not found"})
            return
        hdrs = self._extract_worker_cas_headers()
        if hdrs is None:
            return
        token, session_id, lease_gen, op_id = hdrs
        try:
            aid = validate_cas_artifact_id(raw_aid)
            mesh.authorize_worker_artifact_download(
                token,
                session_id=session_id,
                lease_generation=lease_gen,
                op_id=op_id,
                artifact_id=aid,
            )
            self._stream_cas_download(aid)
        except MeshOperationError as exc:
            if exc.http_status == 401:
                self.close_connection = True
            self._send_fabric_error_response(exc)
        except DiskSpaceError as exc:
            with contextlib.suppress(OSError):
                self._send_json(507, {"ok": False, "error": exc.message, "hint": exc.hint})
        except FabricError as exc:
            self._send_fabric_error_response(exc)
        except ConnectionError:
            self.close_connection = True
        except OSError:
            with contextlib.suppress(OSError):
                self._send_json(500, {"ok": False, "error": "CAS artifact download failed"})

    def _handle_worker_cas_put(self, path: str) -> None:
        mesh = self.server.mesh
        if mesh is None:
            if self.server._shutdown_signaled:
                self._send_json(503, {"ok": False, "error": "Restarting"})
            elif self.server.mesh_init_error is not None:
                self._send_json(
                    503,
                    {"ok": False, "code": "mesh_unavailable", "error": "Mesh broker unavailable"},
                )
            else:
                self.close_connection = True
                self._send_json(401, {"ok": False, "error": "Mesh broker is not enabled"})
            return
        raw_aid = path.removeprefix("/mesh/artifacts/")
        if "/" in raw_aid:
            self._send_json(404, {"ok": False, "error": "Not found"})
            return
        hdrs = self._extract_worker_cas_headers()
        if hdrs is None:
            return
        token, session_id, lease_gen, op_id = hdrs
        slot_reserved = False
        committed_aid: str | None = None
        try:
            aid = validate_cas_artifact_id(raw_aid)
            mesh.begin_worker_artifact_upload(
                token,
                session_id=session_id,
                lease_generation=lease_gen,
                op_id=op_id,
                artifact_id=aid,
            )
            slot_reserved = True
            result = self._stream_cas_upload_to_store(aid)
            if result is not None:
                committed_aid = aid
                slot_reserved = False
                mesh.finish_worker_artifact_upload(
                    op_id=op_id,
                    committed_artifact_id=committed_aid,
                    token=token,
                    session_id=session_id,
                    lease_generation=lease_gen,
                )
                self._send_json(200, result)
        except MeshOperationError as exc:
            if exc.http_status == 401:
                self.close_connection = True
            self._send_fabric_error_response(exc)
        except DiskSpaceError as exc:
            with contextlib.suppress(OSError):
                self._send_json(507, {"ok": False, "error": exc.message, "hint": exc.hint})
        except FabricError as exc:
            self._send_fabric_error_response(exc)
        except ConnectionError:
            self.close_connection = True
        except OSError as exc:
            status = 507 if exc.errno == errno.ENOSPC else 500
            with contextlib.suppress(OSError):
                self._send_json(
                    status, {"ok": False, "error": f"CAS artifact upload failed: {exc}"}
                )
        finally:
            if slot_reserved:
                with contextlib.suppress(MeshOperationError, FabricError):
                    mesh.finish_worker_artifact_upload(op_id=op_id, committed_artifact_id=None)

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

        deadline = time.monotonic() + _UPLOAD_DEADLINE_SECONDS
        previous_timeout = self.connection.gettimeout()
        # Acquire single-flight upload reservation BEFORE touching disk or reading bytes.
        self.server.manager.reserve_upload_slot()
        slot_owned = True
        upload_registered = False
        stage_dir: Path | None = None
        stage_lock_fd: int | None = None
        handed_off = False
        try:
            if not self.server.register_active_upload(self.connection):
                raise HostCheckError("Upload cancelled during server shutdown")
            upload_registered = True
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

            stage_dir, stage_lock_fd = create_locked_stage_dir(
                tmp_root,
                "xcode-upload-",
                stop_event=self.server.manager.stop_event,
            )
            staged_file = stage_dir / f"upload{suffix}"
            fd = os.open(staged_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            received = 0
            try:
                with os.fdopen(fd, "wb") as sink:
                    fd = -1
                    while received < declared_len:
                        if (
                            self.server._shutdown_signaled
                            or self.server.manager.stop_event.is_set()
                        ):
                            raise HostCheckError("Upload cancelled during server shutdown")
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise HostCheckError(
                                "Xcode archive upload exceeded wall-clock deadline"
                            )
                        to_read = min(_UPLOAD_CHUNK_BYTES, declared_len - received)
                        self.connection.settimeout(min(_HANDLER_SOCKET_TIMEOUT, remaining))
                        try:
                            # BufferedReader.read() can loop across many socket timeouts.
                            chunk = self.rfile.read1(to_read)
                        except TimeoutError as exc:
                            raise HostCheckError("Xcode archive upload timed out") from exc
                        if time.monotonic() >= deadline:
                            raise HostCheckError(
                                "Xcode archive upload exceeded wall-clock deadline"
                            )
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

            if time.monotonic() >= deadline:
                raise HostCheckError("Xcode archive upload exceeded wall-clock deadline")
            self._body_consumed = True
            if self.server._shutdown_signaled or self.server.manager.stop_event.is_set():
                raise HostCheckError("Upload cancelled during server shutdown")
            slot_owned = False
            lock_to_pass = stage_lock_fd
            stage_lock_fd = None
            stage_to_pass = stage_dir
            stage_dir = None
            job = self.server.manager.trigger_setup_xcode_staged_file(
                staged_file,
                stage_to_pass,
                consume_upload_slot=True,
                stage_lock_fd=lock_to_pass,
            )
            handed_off = True
            self._send_json(202, {"ok": True, "job": job})
        finally:
            try:
                if slot_owned:
                    self.server.manager.release_upload_slot()
                if not handed_off and stage_dir is not None:
                    try:
                        with contextlib.suppress(OSError):
                            shutil.rmtree(stage_dir)
                    finally:
                        release_stage_lock(stage_lock_fd)
                elif stage_lock_fd is not None:
                    release_stage_lock(stage_lock_fd)
            finally:
                with contextlib.suppress(OSError):
                    self.connection.settimeout(previous_timeout)
                if upload_registered:
                    self.server.unregister_active_upload()

    def _is_websocket_upgrade(self) -> bool:
        if self.command != "GET" or self.request_version != "HTTP/1.1":
            return False
        upgrade_tokens: set[str] = set()
        for raw in _get_all_headers(self.headers, "Upgrade"):
            for part in raw.split(","):
                tok = part.strip().lower()
                if tok:
                    upgrade_tokens.add(tok)
        if "websocket" not in upgrade_tokens:
            return False
        return "upgrade" in _connection_nominated_headers(self.headers)

    def _drain_rfile_buffered(self) -> bytes:
        """Drain ALL bytes already buffered in ``self.rfile`` in one bounded read1() call."""
        try:
            data = self.rfile.read1()
        except (BlockingIOError, OSError):
            return b""
        return bytes(data) if data else b""

    def _run_ws_relay(
        self,
        client_sock: socket.socket,
        upstream_sock: socket.socket,
        *,
        initial_to_upstream: bytes,
    ) -> None:
        """Non-blocking bidirectional WebSocket TCP relay with backpressure and shutdown wakeup."""
        client_sock.setblocking(False)
        upstream_sock.setblocking(False)
        to_upstream = bytearray(initial_to_upstream)
        to_client = bytearray()
        client_eof = False
        upstream_eof = False
        client_wr_closed = False
        upstream_wr_closed = False
        up_write_since: float | None = time.monotonic() if to_upstream else None
        cl_write_since: float | None = None
        last_activity = time.monotonic()

        selector = selectors.DefaultSelector()
        shutdown_fd = self.server.open_shutdown_watch_fd()
        if shutdown_fd < 0:
            with contextlib.suppress(Exception):
                selector.close()
            return
        try:
            selector.register(shutdown_fd, selectors.EVENT_READ, data="shutdown")

            while True:
                now = time.monotonic()
                if self.server._shutdown_signaled or self.server.manager.stop_event.is_set():
                    break
                if now - last_activity > _WS_IDLE_TIMEOUT_SECONDS:
                    break
                if up_write_since is not None and (now - up_write_since) > _WS_WRITE_STALL_SECONDS:
                    break
                if cl_write_since is not None and (now - cl_write_since) > _WS_WRITE_STALL_SECONDS:
                    break

                # Propagate half-close cleanly once buffered bytes flush.
                if client_eof and not to_upstream and not upstream_wr_closed:
                    with contextlib.suppress(OSError):
                        upstream_sock.shutdown(socket.SHUT_WR)
                    upstream_wr_closed = True
                if upstream_eof and not to_client and not client_wr_closed:
                    with contextlib.suppress(OSError):
                        client_sock.shutdown(socket.SHUT_WR)
                    client_wr_closed = True
                if upstream_wr_closed and client_wr_closed:
                    break

                cl_mask = 0
                if not client_eof and len(to_upstream) < _WS_MAX_BUFFER_BYTES:
                    cl_mask |= selectors.EVENT_READ
                if to_client and not client_wr_closed:
                    cl_mask |= selectors.EVENT_WRITE

                up_mask = 0
                if not upstream_eof and len(to_client) < _WS_MAX_BUFFER_BYTES:
                    up_mask |= selectors.EVENT_READ
                if to_upstream and not upstream_wr_closed:
                    up_mask |= selectors.EVENT_WRITE

                if cl_mask == 0 and up_mask == 0:
                    break

                for sock, mask, tag in (
                    (client_sock, cl_mask, "client"),
                    (upstream_sock, up_mask, "upstream"),
                ):
                    try:
                        existing = selector.get_key(sock)
                    except KeyError:
                        existing = None
                    if mask == 0:
                        if existing is not None:
                            selector.unregister(sock)
                    elif existing is None:
                        selector.register(sock, mask, data=tag)
                    elif existing.events != mask:
                        selector.modify(sock, mask, data=tag)

                wait_s = min(
                    5.0,
                    max(0.05, _WS_IDLE_TIMEOUT_SECONDS - (now - last_activity)),
                )
                if up_write_since is not None:
                    wait_s = min(
                        wait_s, max(0.05, _WS_WRITE_STALL_SECONDS - (now - up_write_since))
                    )
                if cl_write_since is not None:
                    wait_s = min(
                        wait_s, max(0.05, _WS_WRITE_STALL_SECONDS - (now - cl_write_since))
                    )

                events = selector.select(timeout=wait_s)
                if not events:
                    continue

                abort = False
                for key, mask in events:
                    if key.data == "shutdown":
                        abort = True
                        break
                    if key.data == "client":
                        if mask & selectors.EVENT_READ:
                            try:
                                chunk = client_sock.recv(_PROXY_STREAM_CHUNK_BYTES)
                            except BlockingIOError:
                                chunk = None
                            except OSError:
                                client_eof = True
                                chunk = None
                            if chunk == b"":
                                client_eof = True
                            elif chunk:
                                to_upstream.extend(chunk)
                                last_activity = time.monotonic()
                                if up_write_since is None:
                                    up_write_since = last_activity
                        if mask & selectors.EVENT_WRITE and to_client:
                            try:
                                sent = client_sock.send(to_client)
                            except BlockingIOError:
                                sent = 0
                            except OSError:
                                abort = True
                                break
                            if sent > 0:
                                del to_client[:sent]
                                last_activity = time.monotonic()
                                cl_write_since = last_activity if to_client else None
                    elif key.data == "upstream":
                        if mask & selectors.EVENT_READ:
                            try:
                                chunk = upstream_sock.recv(_PROXY_STREAM_CHUNK_BYTES)
                            except BlockingIOError:
                                chunk = None
                            except OSError:
                                upstream_eof = True
                                chunk = None
                            if chunk == b"":
                                upstream_eof = True
                            elif chunk:
                                to_client.extend(chunk)
                                last_activity = time.monotonic()
                                if cl_write_since is None:
                                    cl_write_since = last_activity
                        if mask & selectors.EVENT_WRITE and to_upstream:
                            try:
                                sent = upstream_sock.send(to_upstream)
                            except BlockingIOError:
                                sent = 0
                            except OSError:
                                abort = True
                                break
                            if sent > 0:
                                del to_upstream[:sent]
                                last_activity = time.monotonic()
                                up_write_since = last_activity if to_upstream else None
                if abort:
                    break
        finally:
            with contextlib.suppress(Exception):
                selector.close()
            with contextlib.suppress(OSError):
                os.close(shutdown_fd)

    def _proxy_websocket(
        self,
        parsed: urllib.parse.SplitResult,
        *,
        strip_sim_prefix: bool,
    ) -> None:
        raw_subpath = (parsed.path[len("/sim") :] or "/") if strip_sim_prefix else parsed.path
        if (
            not _is_printable_ascii(raw_subpath)
            or (parsed.query and not _is_printable_ascii(parsed.query))
            or _has_unsafe_path_traversal(raw_subpath)
        ):
            self._send_json(400, {"ok": False, "error": "Invalid WebSocket proxy path or query"})
            return

        ws_keys = _get_all_headers(self.headers, "Sec-WebSocket-Key")
        ws_vers = _get_all_headers(self.headers, "Sec-WebSocket-Version")
        if (
            len(ws_keys) != 1
            or len(ws_vers) != 1
            or not _WS_KEY_RE.match(ws_keys[0].strip())
            or ws_vers[0].strip() != "13"
        ):
            self._send_json(400, {"ok": False, "error": "Invalid WebSocket upgrade headers"})
            return
        ws_key = ws_keys[0].strip()

        target = f"{raw_subpath}?{parsed.query}" if parsed.query else raw_subpath
        req_lines = [
            f"GET {target} HTTP/1.1",
            f"Host: 127.0.0.1:{self.server.config.upstream_port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        for opt_hdr in ("Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions"):
            for raw_val in _get_all_headers(self.headers, opt_hdr):
                cleaned = raw_val.strip()
                if not cleaned:
                    continue
                if not _is_printable_ascii(cleaned, allow_space=True):
                    self._send_json(400, {"ok": False, "error": f"Invalid {opt_hdr} header"})
                    return
                req_lines.append(f"{opt_hdr}: {cleaned}")
        handshake_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")

        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_GUID).encode("ascii"), usedforsecurity=False).digest()
        ).decode("ascii")

        if not self.server._ws_semaphore.acquire(blocking=False):
            self._send_json(
                503,
                {"ok": False, "error": "Too many concurrent WebSocket simulator connections"},
            )
            return

        upstream_sock: socket.socket | None = None
        upgraded = False
        try:
            deadline = time.monotonic() + _PROXY_TIMEOUT_SECONDS
            upstream_sock = socket.create_connection(
                ("127.0.0.1", self.server.config.upstream_port),
                timeout=_PROXY_TIMEOUT_SECONDS,
            )
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Upstream WebSocket handshake exceeded deadline")
            upstream_sock.settimeout(rem)
            upstream_sock.sendall(handshake_req)

            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("Upstream WebSocket handshake exceeded deadline")
                if len(buf) >= _WS_MAX_HANDSHAKE_BYTES + 4:
                    self._send_json(
                        502, {"ok": False, "error": "Upstream WebSocket header too large"}
                    )
                    return
                upstream_sock.settimeout(rem)
                chunk = upstream_sock.recv(min(4096, (_WS_MAX_HANDSHAKE_BYTES + 4) - len(buf)))
                if not chunk:
                    self._send_json(
                        502,
                        {"ok": False, "error": "Upstream closed during WebSocket handshake"},
                    )
                    return
                buf.extend(chunk)

            head_end = buf.index(b"\r\n\r\n")
            if head_end > _WS_MAX_HANDSHAKE_BYTES:
                self._send_json(502, {"ok": False, "error": "Upstream WebSocket header too large"})
                return
            head_bytes = bytes(buf[:head_end])
            leftover = bytes(buf[head_end + 4 :])
            head_lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
            status_line = head_lines[0] if head_lines else ""
            status_parts = status_line.split(" ", 2)
            if (
                len(status_parts) < 2
                or status_parts[0] != "HTTP/1.1"
                or status_parts[1] != "101"
                or not _is_printable_ascii(status_line, allow_space=True)
            ):
                safe_status = "".join(
                    ch if _is_printable_ascii(ch, allow_space=True) else "?"
                    for ch in status_line[:80]
                )
                self._send_json(
                    502,
                    {"ok": False, "error": f"Upstream rejected WebSocket upgrade ({safe_status})"},
                )
                return

            parsed_hdrs: dict[str, list[str]] = {}
            safe_resp_lines = [status_line]
            for line in head_lines[1:]:
                if ":" not in line or not _is_printable_ascii(line, allow_space=True):
                    self._send_json(
                        502, {"ok": False, "error": "Malformed upstream WebSocket header"}
                    )
                    return
                raw_name, raw_val = line.split(":", 1)
                h_name = raw_name.strip().lower()
                if not h_name or not _HEADER_NAME_RE.match(h_name):
                    self._send_json(
                        502, {"ok": False, "error": "Malformed upstream WebSocket header name"}
                    )
                    return
                if h_name in _WS_FORBIDDEN_RESP_HEADERS:
                    self._send_json(
                        502,
                        {
                            "ok": False,
                            "error": "Upstream returned forbidden framing header on 101 response",
                        },
                    )
                    return
                h_val = raw_val.strip()
                parsed_hdrs.setdefault(h_name, []).append(h_val)
                if h_name in _WS_ALLOWLIST_RESP_HEADERS:
                    safe_resp_lines.append(f"{raw_name.strip()}: {h_val}")

            up_upgrade = {
                tok.strip().lower()
                for v in parsed_hdrs.get("upgrade", [])
                for tok in v.split(",")
                if tok.strip()
            }
            up_conn = {
                tok.strip().lower()
                for v in parsed_hdrs.get("connection", [])
                for tok in v.split(",")
                if tok.strip()
            }
            up_accept = parsed_hdrs.get("sec-websocket-accept", [])
            if (
                "websocket" not in up_upgrade
                or "upgrade" not in up_conn
                or len(up_accept) != 1
                or not hmac.compare_digest(up_accept[0], expected_accept)
            ):
                self._send_json(
                    502,
                    {"ok": False, "error": "Upstream returned invalid RFC 6455 handshake response"},
                )
                return

            self.close_connection = True
            upgraded = True
            self.wfile.write(("\r\n".join(safe_resp_lines) + "\r\n\r\n").encode("ascii"))
            if leftover:
                self.wfile.write(leftover)
            self.wfile.flush()

            client_sock = self.connection
            client_sock.setblocking(False)
            buffered_client = self._drain_rfile_buffered()
            self._run_ws_relay(
                client_sock,
                upstream_sock,
                initial_to_upstream=buffered_client,
            )
        except (OSError, TimeoutError) as exc:
            if not upgraded:
                self._send_json(
                    503,
                    {
                        "ok": False,
                        "error": (
                            "Simulator WebSocket upstream is not reachable on "
                            f"127.0.0.1:{self.server.config.upstream_port}"
                        ),
                        "detail": str(exc),
                    },
                )
        finally:
            if upstream_sock is not None:
                with contextlib.suppress(OSError):
                    upstream_sock.close()
            self.server._ws_semaphore.release()

    def _proxy_to_upstream(
        self,
        parsed: urllib.parse.SplitResult,
        *,
        strip_sim_prefix: bool = True,
    ) -> None:
        raw_subpath = (parsed.path[len("/sim") :] or "/") if strip_sim_prefix else parsed.path
        if (
            not _is_printable_ascii(raw_subpath)
            or (parsed.query and not _is_printable_ascii(parsed.query))
            or _has_unsafe_path_traversal(raw_subpath)
        ):
            self._send_json(400, {"ok": False, "error": "Invalid simulator proxy path or query"})
            return
        target = f"{raw_subpath}?{parsed.query}" if parsed.query else raw_subpath

        req_body: bytes | None = None
        if self.command in {"POST", "PUT", "DELETE", "PATCH"}:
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
                if kl == "content-security-policy":
                    out_headers.append(("Content-Security-Policy", _rewrite_upstream_csp(v)))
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
    cleanup_abandoned_staging_dirs(paths)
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
            "Generated persistent SIMBOX_AUTH_TOKEN at %s (mode 0600); "
            "retrieve it via a protected administrative shell or volume access.",
            paths.home / "deploy-token",
        )

    if config.auto_bootstrap:
        server.manager.start_auto_bootstrap()

    shutdown_started = False

    def _shutdown_worker() -> None:
        server.manager.request_shutdown()
        server.shutdown()

    def _on_signal(_signum: int, _frame: Any) -> None:
        nonlocal shutdown_started
        if shutdown_started:
            return
        shutdown_started = True
        threading.Thread(target=_shutdown_worker, daemon=True).start()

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
        server.manager.request_shutdown()
        server.server_close()
        server.wait_for_active_uploads(timeout=5.0)
        server.manager.wait_for_shutdown(timeout=5.0)
    return 0
